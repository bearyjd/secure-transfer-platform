package multihost

// One deployment of the tests: the programs of docs/ACCEPTANCE.md sections 6 to
// 10 as separate processes, each drop on its own loopback address from a topology
// file, and the keys, certificates, appliance records and directories of every
// host. Nothing here is delivered: a gateway's acknowledgement is a drop's word
// over TLS, and only a signed receipt that CONTROL has imported says more.

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/cdssim"
	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/judge"
	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/netkit"
	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/records"
)

const (
	sourceID  = "source-01"
	gatewayID = "gateway-01"
	controlID = "control-01"
	highID    = "high-drop-01"
	lowID     = "low-drop-01"

	// sizeLimit is every appliance's max_package_size: above every package here.
	sizeLimit = uint64(1 << 20)
	// issuedAt is the time of the appliance records.
	issuedAt = uint64(1_795_737_600)
	// validity is how long an authorization lasts, in seconds.
	validity = uint64(3600)
	// contentSize is the length of each file a transfer carries.
	contentSize = 300

	high = records.High
	low  = records.Low
)

// seeded is an Ed25519 key with the seed file a program reads.
type seeded struct {
	seed []byte
	key  records.SigningKey
}

func newSeeded(t testing.TB) seeded {
	t.Helper()
	seed := make([]byte, 32)
	if _, err := rand.Read(seed); err != nil {
		t.Fatalf("preparing the test: %v", err)
	}
	return seeded{seed: seed, key: records.KeyFromSeed(seed)}
}

// drop is one receiver that runs.
type drop struct {
	role   string // HIGH-DROP or LOW-DROP
	listen string // address:port
	url    string
	dns    string
	state  string
	outbox string

	// unchanged fails the test if the drop's state directory or outbox differs
	// from what it was when the drop was ready, before any client connected.
	unchanged func(what string)

	// unchangedBesidesAudit is unchanged for what a drop's refusal of a package
	// does not write: the directories of packages, held packages, receipts and
	// temporary files of the state directory, and the outbox. rootNames are the
	// names in the state directory itself, and audits the number of audit
	// records, both as they were then. See holdsNothingBesidesAudit.
	unchangedBesidesAudit func(what string)
	rootNames             []string
	audits                int
}

// target is where a client program connects and what it holds.
type target struct {
	url        string
	serverCert netkit.Identity
	client     netkit.Identity
}

// site is one deployment.
type site struct {
	t    testing.TB
	root string
	topo loaded

	ca    netkit.Authority
	roles roleCertificates
	// serverHigh and serverLow are the pinned certificates of the drops.
	serverHigh, serverLow netkit.Identity

	source, control, highReceipt, lowReceipt, promotion seeded
	recipientHigh, recipientLow                         []byte

	gateway, receiver, controlProg, sourceProg judge.Program
	sim                                        *cdssim.Sim

	high, low *drop

	// The directories of the hosts.
	ingress, highSpool, lowSpool, ingest string
	sourceState, gatewayHighState        string
	gatewayLowState, controlState        string

	// paths are the records a site wrote, by name.
	paths map[string]string
	made  int

	// ports hands out the site's port numbers.
	ports *portRun
}

// newSite makes the keys, certificates, files and directories of every host,
// builds the programs and starts the CDS simulator, the two drops and nothing
// else.
func newSite(t testing.TB) *site {
	t.Helper()
	s := &site{t: t, root: t.TempDir(), paths: map[string]string{}, ports: newPortRun(t)}
	s.topo = s.layout()
	s.ca = netkit.NewAuthority(t, "multihost test CA")
	s.roles = issueRoles(t, s.ca)
	s.serverHigh = dropCertificate(t, s.ca, s.topo.Drops[roleHighDrop].Peer.Host, netkit.HighDropName)
	s.serverLow = dropCertificate(t, s.ca, s.topo.Drops[roleLowDrop].Peer.Host, netkit.LowDropName)
	s.source, s.control, s.highReceipt, s.lowReceipt, s.promotion =
		newSeeded(t), newSeeded(t), newSeeded(t), newSeeded(t), newSeeded(t)
	s.recipientHigh, s.recipientLow = records.NewRecipientKey(t), records.NewRecipientKey(t)

	s.gateway, s.receiver = judge.Build(t, "./cmd/gateway"), judge.Build(t, "./cmd/receiver")
	s.controlProg, s.sourceProg = judge.Build(t, "./cmd/control"), judge.Build(t, "./cmd/source")

	s.ingress = s.dir(hostTransfer, "cds-ingress")
	s.highSpool, s.lowSpool = s.dir(hostTransfer, "high-side-spool"), s.dir(hostTransfer, "low-side-spool")
	s.ingest = s.dir(hostTransfer, "ingest")
	s.sourceState = s.dir(hostTransfer, "source-state")
	s.gatewayHighState, s.gatewayLowState = s.dir(hostTransfer, "gateway-high-state"), s.dir(hostTransfer, "gateway-low-state")
	s.controlState = s.dir(hostControl, "control-state")
	s.sim = cdssim.Start(t, cdssim.Build(t, nil), s.ingress, s.highSpool, s.lowSpool)

	s.writeRecords()
	s.high = s.startDrop(roleHighDrop, s.topo.Drops[roleHighDrop], s.serverHigh, "")
	s.low = s.startDrop(roleLowDrop, s.topo.Drops[roleLowDrop], s.serverLow, "")
	return s
}

// layout picks the ports, writes the topology file and has the real loader read
// it: what every program below is given is what the loader printed.
func (s *site) layout() loaded {
	s.t.Helper()
	highPort := s.ports.reserve(addressHigh)
	lowPort := s.ports.reserve(addressLow)
	topo := loadTopology(s.t, newTopology(highPort, lowPort).bytes(s.t))
	if err := topo.requireLoopback(); err != nil {
		s.t.Fatalf("preparing the test: the topology of the test: %v", err)
	}
	return topo
}

func (s *site) mustPrepare(err error) {
	s.t.Helper()
	if err != nil {
		s.t.Fatalf("preparing the test: %v", err)
	}
}

// dir makes a directory of a host.
func (s *site) dir(host, name string) string {
	s.t.Helper()
	path := filepath.Join(s.root, host, name)
	s.mustPrepare(os.MkdirAll(path, 0o700))
	return path
}

// write puts a file in a host's directory of configuration and returns its path.
func (s *site) write(host, name string, content []byte) string {
	s.t.Helper()
	dir := s.dir(host, "config")
	s.made++
	path := filepath.Join(dir, strconv.Itoa(s.made)+"-"+name)
	s.mustPrepare(os.WriteFile(path, content, 0o600))
	return path
}

// writeRecords writes the appliance records and the files the programs of the
// transfer host and of CONTROL are given.
func (s *site) writeRecords() {
	s.t.Helper()
	trust := func(id, purpose string, k seeded) records.TrustEntry {
		return records.Trusted(id, purpose, k.key.Public)
	}
	manifests := trust(sourceID, records.ManifestSigning, s.source)
	appliances := map[string]records.Appliance{
		"source": {
			ID: sourceID, Role: records.Source, Environment: records.Test, MaxPackageSize: sizeLimit,
			Keys: []records.KeyEntry{records.OwnKey(records.ManifestSigning, s.source.key.Public)},
			Trusted: []records.TrustEntry{
				trust(controlID, records.AuthorizationSigning, s.control),
				records.Trusted("recipient-high-01", records.RecipientHigh, s.recipientHigh),
				records.Trusted("recipient-low-01", records.RecipientLow, s.recipientLow),
			},
			IssuedAt: issuedAt,
		},
		"control": {
			ID: controlID, Role: records.Control, Environment: records.Test, MaxPackageSize: sizeLimit,
			Keys: []records.KeyEntry{records.OwnKey(records.AuthorizationSigning, s.control.key.Public)},
			Trusted: []records.TrustEntry{
				trust(highID, records.ReceiptSigningHigh, s.highReceipt),
				trust(lowID, records.ReceiptSigningLow, s.lowReceipt),
			},
			IssuedAt: issuedAt,
		},
		"gateway-high": {
			ID: gatewayID, Role: records.HighGateway, Environment: records.Test, MaxPackageSize: sizeLimit,
			Trusted: []records.TrustEntry{manifests}, IssuedAt: issuedAt,
		},
		"gateway-low": {
			ID: gatewayID, Role: records.LowGateway, Environment: records.Test, MaxPackageSize: sizeLimit,
			Trusted: []records.TrustEntry{manifests}, IssuedAt: issuedAt,
		},
		"drop-high": {
			ID: highID, Role: records.HighDrop, Environment: records.Test, MaxPackageSize: sizeLimit,
			Keys: []records.KeyEntry{records.OwnKey(records.ReceiptSigningHigh, s.highReceipt.key.Public)},
			Trusted: []records.TrustEntry{manifests,
				trust(lowID, records.ReceiptSigningLow, s.lowReceipt),
				trust(lowID, records.PromotionSigning, s.promotion)},
			IssuedAt: issuedAt,
		},
		"drop-low": {
			ID: lowID, Role: records.LowDrop, Environment: records.Test, MaxPackageSize: sizeLimit,
			Keys: []records.KeyEntry{
				records.OwnKey(records.ReceiptSigningLow, s.lowReceipt.key.Public),
				records.OwnKey(records.PromotionSigning, s.promotion.key.Public),
			},
			Trusted: []records.TrustEntry{manifests}, IssuedAt: issuedAt,
		},
	}
	for name, a := range appliances {
		host := map[string]string{
			"source": hostTransfer, "gateway-high": hostTransfer, "gateway-low": hostTransfer,
			"control": hostControl, "drop-high": hostHigh, "drop-low": hostLow,
		}[name]
		s.paths[name] = s.write(host, "appliance-"+name, a.Bytes())
	}
	s.paths["policy"] = s.write(hostTransfer, "policy.json", []byte(`{"policy_version":1,"purpose":"synthetic-test","routes":{`+
		`"HIGH":{"issuers":["`+controlID+`"],"max_validity_seconds":86400,"max_attempts":2},`+
		`"LOW":{"issuers":["`+controlID+`"],"max_validity_seconds":86400,"max_attempts":2,"promotable":true}}}`))
	s.paths["provenance"] = s.write(hostControl, "provenance.json", []byte(
		`{"who":"Synthetic originator","what":"Synthetic test package","when":1795809600,`+
			`"where":"Test environment","why":"Integration testing"}`))
	for name, k := range map[string]seeded{
		"source-seed": s.source, "control-seed": s.control, "high-seed": s.highReceipt, "low-seed": s.lowReceipt,
	} {
		host := map[string]string{
			"source-seed": hostTransfer, "control-seed": hostControl, "high-seed": hostHigh, "low-seed": hostLow,
		}[name]
		s.paths[name] = s.write(host, name, k.seed)
	}
}

func (s *site) file(name string) string { return s.paths[name] }

// pem writes the certificate of an identity, and its key, for a host.
func (s *site) cert(host string, id netkit.Identity) string {
	return s.write(host, "cert.pem", id.PEM)
}

func (s *site) key(host string, id netkit.Identity) string {
	return s.write(host, "key.pem", id.KeyPEM)
}

// startDrop starts a receiver for the entry, with the certificate as its own.
// The role certificates are the site's. A drop of an entry other than the
// site's is a second receiver on the same address.
func (s *site) startDrop(role string, entry dropOut, server netkit.Identity, tag string) *drop {
	s.t.Helper()
	host, name, dns, who := hostHigh, "drop-high", netkit.HighDropName, s.roles
	if role == roleLowDrop {
		host, name, dns = hostLow, "drop-low", netkit.LowDropName
	}
	d := &drop{
		role: role, listen: entry.Listen.hostPort(), url: "https://" + entry.Peer.hostPort(), dns: dns,
		state: s.dir(host, "state"+tag),
	}
	args := []string{"serve",
		"--appliance", s.file(name), "--state", d.state, "--listen", d.listen,
		"--tls-cert", s.cert(host, server), "--tls-key", s.key(host, server),
		"--client-ca", s.write(host, "ca.pem", s.ca.PEM),
	}
	if role == roleHighDrop {
		args = append(args, "--signing-key", s.file("high-seed"),
			"--gateway-cert", s.cert(host, who.gatewayHigh),
			"--management-cert", s.cert(host, who.managementHigh),
			"--promotion-cert", s.cert(host, who.promotion))
	} else {
		d.outbox = s.dir(host, "outbox"+tag)
		args = append(args, "--signing-key", s.file("low-seed"),
			"--gateway-cert", s.cert(host, who.gatewayLow),
			"--management-cert", s.cert(host, who.managementLow),
			"--promotion-outbox", d.outbox)
	}
	running := s.receiver.Spawn(s.t, args...)
	s.t.Cleanup(func() { running.Terminate(s.t, "receiver of "+role) })
	ready := running.Ready(s.t, "receiver of "+role)
	if ready["address"] != d.listen || ready["ready"] != true {
		s.t.Fatalf("the receiver of %s says %v, want it listening on %s as its topology says", role, ready, d.listen)
	}
	// One request of the test's own, so that what a first request writes is in
	// the baseline, and then the state is recorded as it is before any client.
	s.receipts(d)
	roots := []string{d.state}
	if d.outbox != "" {
		roots = append(roots, d.outbox)
	}
	d.unchanged = judge.Unchanged(s.t, roots...)
	// The directory names are those of internal/storage/storage.go (packagesDir,
	// heldDir, receiptsDir, auditDir, tempDir and the lock file).
	besides := []string{
		filepath.Join(d.state, "packages"), filepath.Join(d.state, "held"),
		filepath.Join(d.state, "receipts"), filepath.Join(d.state, "tmp"),
	}
	if d.outbox != "" {
		besides = append(besides, d.outbox)
	}
	d.unchangedBesidesAudit = judge.Unchanged(s.t, besides...)
	d.rootNames = s.entries(d.state)
	d.audits = len(s.entries(filepath.Join(d.state, "audit")))
	return d
}

// legit is the pinned certificates of a client of a drop and the drop's URL: what
// the topology and the bundle of the client's host give it.
func (s *site) legit(role string) target {
	switch role {
	case roleHighGateway:
		return target{s.high.url, s.serverHigh, s.roles.gatewayHigh}
	case roleLowGateway:
		return target{s.low.url, s.serverLow, s.roles.gatewayLow}
	case roleControl:
		return target{s.high.url, s.serverHigh, s.roles.managementHigh}
	}
	s.t.Fatalf("preparing the test: no target for %s", role)
	return target{}
}

// noDeliveryClaim fails the test if a program's answer says a transfer was
// delivered: nothing of the sort may be said without a signed receipt, and no
// program prints one in these answers.
func (s *site) noDeliveryClaim(label string, r judge.Result) {
	s.t.Helper()
	line, err := json.Marshal(r.Line)
	if err != nil {
		s.t.Fatalf("%s: %v", label, err)
	}
	if strings.Contains(strings.ToLower(string(line)), "deliver") {
		s.t.Fatalf("%s: the answer speaks of delivery: %s", label, line)
	}
}

// run runs a program once and checks its answer for a claim of delivery.
func (s *site) run(label string, prog judge.Program, args ...string) judge.Result {
	s.t.Helper()
	r := prog.Run(s.t, args...)
	s.noDeliveryClaim(label, r)
	return r
}

// ---- transfers

// authorization is one issued authorization.
type authorization struct {
	id    string
	route string
	path  string
}

// issue has CONTROL issue an authorization of the route as of a time, valid for
// a number of seconds.
func (s *site) issue(label, route string, now, validFor uint64) authorization {
	s.t.Helper()
	s.made++
	out := filepath.Join(s.root, hostControl, fmt.Sprintf("authorization-%d", s.made))
	r := s.run(label, s.controlProg, "issue", "--appliance", s.file("control"), "--signing-key", s.file("control-seed"),
		"--state", s.controlState, "--route", route, "--valid-for", strconv.FormatUint(validFor, 10),
		"--provenance", s.file("provenance"), "--out", out, "--now", strconv.FormatUint(now, 10))
	id, _ := r.Line["transfer_id"].(string)
	if r.Status != judge.Accepted || id == "" || r.Line["route"] != route {
		s.t.Fatalf("%s: issue: exit status %d with line %v", label, r.Status, r.Line)
	}
	return authorization{id: id, route: route, path: out}
}

// send has SOURCE make the package of an authorization, from a file of its own,
// and returns SOURCE's answer.
func (s *site) send(label string, a authorization, now uint64) judge.Result {
	s.t.Helper()
	s.made++
	item := fmt.Sprintf("item-%d.bin", s.made)
	tmp := filepath.Join(s.ingest, "."+item+".tmp")
	s.mustPrepare(os.WriteFile(tmp, records.Content("multihost "+item, contentSize), 0o600))
	s.mustPrepare(os.Rename(tmp, filepath.Join(s.ingest, item)))
	return s.run(label, s.sourceProg, "send", "--appliance", s.file("source"), "--signing-key", s.file("source-seed"),
		"--policy", s.file("policy"), "--authorization", a.path, "--ingest", s.ingest, "--item", item,
		"--state", s.sourceState, "--spool", s.ingress, "--now", strconv.FormatUint(now, 10))
}

// spoolOf is the egress spool of the gateway of the route.
func (s *site) spoolOf(route string) string {
	if route == high {
		return s.highSpool
	}
	return s.lowSpool
}

// parcel is a package that has reached an egress spool of the CDS.
type parcel struct {
	id     string
	route  string
	path   string
	digest string
	body   []byte
}

// transfer takes an authorization of the route through CONTROL and SOURCE and the
// CDS, to the gateway's spool.
func (s *site) transfer(label, route string) (authorization, parcel) {
	s.t.Helper()
	now := uint64(time.Now().Unix()) //nolint:gosec // The clock is after 1970.
	a := s.issue(label, route, now, validity)
	r := s.send(label, a, now)
	flow := map[string]string{high: "route-high", low: "route-low"}[route]
	if r.Status != judge.Accepted || r.Line["status"] != "PENDING" || r.Line["transfer_id"] != a.id ||
		r.Line["route"] != route || r.Line["flow"] != flow {
		s.t.Fatalf("%s: send: exit status %d with line %v", label, r.Status, r.Line)
	}
	path := filepath.Join(s.spoolOf(route), a.id+".pkg")
	judge.WaitFor(s.t, path, "the package in the spool of the route")
	body, err := os.ReadFile(path) //nolint:gosec // The test's own spool.
	s.mustPrepare(err)
	sum := sha256.Sum256(body)
	return a, parcel{id: a.id, route: route, path: path, digest: hex.EncodeToString(sum[:]), body: body}
}

// ---- gateways

// outcome is what a gateway's run-once says.
type outcome struct {
	received, acknowledged []parcel
	pending                []parcel
	pendingCode            string
	quarantined            []parcel
	quarantineCode         string
}

func (o outcome) status() int {
	if len(o.quarantined) > 0 {
		return judge.Refused
	}
	return judge.Accepted
}

func idDigest(p parcel) map[string]any {
	return map[string]any{"transfer_id": p.id, "package_digest": p.digest}
}

func list(parcels []parcel, member func(parcel) map[string]any) []any {
	out := []any{}
	for _, p := range parcels {
		out = append(out, member(p))
	}
	return out
}

func (o outcome) line() map[string]any {
	return map[string]any{
		"received":   list(o.received, idDigest),
		"duplicates": []any{},
		"quarantined": list(o.quarantined, func(p parcel) map[string]any {
			return map[string]any{"name": p.id + ".pkg", "code": o.quarantineCode}
		}),
		"acknowledged": list(o.acknowledged, func(p parcel) map[string]any {
			m := idDigest(p)
			m["result"] = "COLLECTED"
			return m
		}),
		"held": []any{},
		"pending": list(o.pending, func(p parcel) map[string]any {
			m := idDigest(p)
			m["code"] = o.pendingCode
			return m
		}),
	}
}

// gatewayRun runs the gateway of the route once against a target, with the
// spool and state of its host, and holds the answer to what is expected.
func (s *site) gatewayRun(label, route string, to target, want outcome) {
	s.t.Helper()
	state, spool, appliance := s.gatewayLowState, s.lowSpool, s.file("gateway-low")
	if route == high {
		state, spool, appliance = s.gatewayHighState, s.highSpool, s.file("gateway-high")
	}
	r := s.run(label, s.gateway, "run-once", "--appliance", appliance, "--spool", spool, "--state", state,
		"--receiver", to.url, "--server-ca", s.write(hostTransfer, "ca.pem", s.ca.PEM),
		"--server-cert", s.cert(hostTransfer, to.serverCert),
		"--client-cert", s.cert(hostTransfer, to.client), "--client-key", s.key(hostTransfer, to.client))
	if err := r.Expect(want.status(), want.line()); err != nil {
		s.t.Fatalf("%s: gateway of %s: %v", label, route, err)
	}
}

// ---- CONTROL

// controlStatus holds CONTROL's authoritative state to what it should show.
func (s *site) controlStatus(label string, want map[string]string) {
	s.t.Helper()
	ids := make([]string, 0, len(want))
	for id := range want {
		ids = append(ids, id)
	}
	sortStrings(ids)
	transfers := []any{}
	for _, id := range ids {
		route := low
		if strings.HasPrefix(want[id], "HIGH:") {
			route = high
		}
		transfers = append(transfers, map[string]any{
			"transfer_id": id, "route": route, "state": strings.TrimPrefix(strings.TrimPrefix(want[id], "HIGH:"), "LOW:"),
		})
	}
	r := s.run(label, s.controlProg, "status", "--appliance", s.file("control"), "--state", s.controlState)
	if err := r.Accepts(map[string]any{"transfers": transfers}); err != nil {
		s.t.Fatalf("%s: status: %v", label, err)
	}
}

func sortStrings(a []string) {
	for i := 1; i < len(a); i++ {
		for j := i; j > 0 && a[j] < a[j-1]; j-- {
			a[j], a[j-1] = a[j-1], a[j]
		}
	}
}

// copyDir copies a tree of regular files and directories.
func (s *site) copyDir(from, to string) {
	s.t.Helper()
	s.mustPrepare(filepath.Walk(from, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(from, path)
		if err != nil {
			return err
		}
		dest := filepath.Join(to, rel)
		if info.IsDir() {
			return os.MkdirAll(dest, 0o700)
		}
		data, err := os.ReadFile(path) //nolint:gosec // The test's own state.
		if err != nil {
			return err
		}
		return os.WriteFile(dest, data, 0o600) //nolint:gosec // A path of the test's own tree.
	}))
}

// syncState is a state directory for one run of sync: CONTROL's own state as it
// is now, with an empty inbox of receipts, as the networked container is given
// (docs/ACCEPTANCE.md section 9).
type syncState struct{ state, inbox string }

func (s *site) newSyncState() syncState {
	s.t.Helper()
	s.made++
	state := filepath.Join(s.root, hostControl, fmt.Sprintf("sync-state-%d", s.made))
	s.copyDir(s.controlState, state)
	inbox := filepath.Join(state, "receipts")
	s.mustPrepare(os.RemoveAll(inbox))
	s.mustPrepare(os.Mkdir(inbox, 0o700))
	return syncState{state: state, inbox: inbox}
}

// syncRun runs CONTROL's sync against a target.
func (s *site) syncRun(label string, st syncState, to target) judge.Result {
	s.t.Helper()
	return s.run(label, s.controlProg, "sync", "--appliance", s.file("control"), "--state", st.state,
		"--high-drop", to.url, "--server-ca", s.write(hostControl, "ca.pem", s.ca.PEM),
		"--server-cert", s.cert(hostControl, to.serverCert),
		"--client-cert", s.cert(hostControl, to.client), "--client-key", s.key(hostControl, to.client))
}

// importRun has CONTROL take what a sync left in its inbox.
func (s *site) importRun(label string, st syncState) judge.Result {
	s.t.Helper()
	return s.run(label, s.controlProg, "import", "--appliance", s.file("control"),
		"--state", s.controlState, "--inbox", st.inbox)
}

// ---- asking a drop

// ask sends one request to a drop as a role, with a client of the test's own,
// and returns the status and body. The drop is judged by the certificate chain
// to the site's authority and its own DNS name.
func (s *site) ask(d *drop, who netkit.Identity, method, target, contentType string, body []byte) (int, []byte, error) {
	cfg := &tls.Config{
		MinVersion: tls.VersionTLS13, RootCAs: s.ca.Pool(), ServerName: d.dns,
		Certificates: []tls.Certificate{who.TLS()}, NextProtos: []string{"http/1.1"},
	}
	client := &http.Client{
		Transport:     &http.Transport{TLSClientConfig: cfg, DisableKeepAlives: true, Proxy: nil},
		Timeout:       netkit.Wait,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	ctx, cancel := context.WithTimeout(s.t.Context(), netkit.Wait)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, d.url+target, reader)
	if err != nil {
		return 0, nil, err
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close() //nolint:errcheck // Read only.
	data, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	return resp.StatusCode, data, err
}

// receipts is the receipts the drop has signed, as base64 envelopes.
func (s *site) receipts(d *drop) []string {
	s.t.Helper()
	who := s.roles.managementHigh
	if d.role == roleLowDrop {
		who = s.roles.managementLow
	}
	status, body, err := s.ask(d, who, http.MethodGet, "/v1/receipts", "", nil)
	if err != nil || status != http.StatusOK {
		s.t.Fatalf("asking %s for its receipts: status %d, %v, %q", d.role, status, err, body)
	}
	var answer struct {
		Receipts []string `json:"receipts"`
	}
	if err := json.Unmarshal(body, &answer); err != nil {
		s.t.Fatalf("the receipts of %s are not as section 7.5 says: %v", d.role, err)
	}
	for _, r := range answer.Receipts {
		if _, err := base64.StdEncoding.DecodeString(r); err != nil {
			s.t.Fatalf("a receipt of %s is not padded base64: %v", d.role, err)
		}
	}
	return answer.Receipts
}

// holdsNothing fails the test unless the drop kept nothing: its state directory
// and outbox are as they were when it was ready, so that a package stored
// without a receipt fails as well, and it has signed no receipt.
func (s *site) holdsNothing(label string, d *drop) {
	s.t.Helper()
	d.unchanged(label + ": " + d.role)
	if got := s.receipts(d); len(got) != 0 {
		s.t.Fatalf("%s: %s has signed %d receipt(s), want none", label, d.role, len(got))
	}
}

// holdsNothingBesidesAudit is holdsNothing for a drop that was reached and
// refused a package after TLS: it wrote audit records and nothing else. A
// refused package is audited (internal/api/api.go, rejected, through
// Store.Audit into the state directory's audit directory, which
// internal/api/api_test.go asserts), so the state directory as a whole does
// change and holdsNothing would fail on the record. This fails if a package, a
// held package, a receipt, a temporary file or an outbox entry appears or
// changes, if the state directory gains or loses an entry of its own, if the
// drop has signed a receipt, or if the audit records are not the number that
// the baseline and the refusals since give.
func (s *site) holdsNothingBesidesAudit(label string, d *drop, refusals int) {
	s.t.Helper()
	d.unchangedBesidesAudit(label + ": " + d.role)
	if got := s.entries(d.state); !slices.Equal(got, d.rootNames) {
		s.t.Fatalf("%s: the state directory of %s holds %v, was %v", label, d.role, got, d.rootNames)
	}
	if got, want := len(s.entries(filepath.Join(d.state, "audit"))), d.audits+refusals; got != want {
		s.t.Fatalf("%s: %s holds %d audit records, want %d: one for each of %d refusals", label, d.role, got, want, refusals)
	}
	if got := s.receipts(d); len(got) != 0 {
		s.t.Fatalf("%s: %s has signed %d receipt(s), want none", label, d.role, len(got))
	}
}

// entries is the names in a directory, in order.
func (s *site) entries(dir string) []string {
	s.t.Helper()
	list, err := os.ReadDir(dir)
	if err != nil {
		s.t.Fatalf("preparing the test: %v", err)
	}
	names := make([]string, len(list))
	for i, e := range list {
		names[i] = e.Name()
	}
	return names
}

// refusesConnection fails the test unless nothing accepts a connection at the
// address.
func (s *site) refusesConnection(label, address string) {
	s.t.Helper()
	conn, err := (&net.Dialer{Timeout: netkit.Wait}).DialContext(s.t.Context(), "tcp", address)
	if err == nil {
		_ = conn.Close()
		s.t.Fatalf("%s: something accepts a connection at %s", label, address)
	}
}

// acceptsConnection fails the test unless something accepts a connection.
func (s *site) acceptsConnection(label, address string) {
	s.t.Helper()
	conn, err := (&net.Dialer{Timeout: netkit.Wait}).DialContext(s.t.Context(), "tcp", address)
	if err != nil {
		s.t.Fatalf("%s: no connection at %s: %v", label, address, err)
	}
	if err := conn.Close(); err != nil {
		s.t.Fatalf("%s: %v", label, err)
	}
}

// copyFile copies one regular file.
func copyFile(from, to string) error {
	data, err := os.ReadFile(from) //nolint:gosec // The test's own spool.
	if err != nil {
		return err
	}
	return os.WriteFile(to, data, 0o600) //nolint:gosec // A path of the test's own tree.
}

func asSlice(v any) []any {
	s, _ := v.([]any)
	return s
}
