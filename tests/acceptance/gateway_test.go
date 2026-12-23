package acceptance

// The bench of AT-09, AT-11, AT-16, AT-17 and AT-28: the gateway of
// docs/ACCEPTANCE.md section 6.
//
//	gateway run-once --appliance <file> --spool <dir> --state <dir> --receiver <url>
//	                 --server-ca <file> --server-cert <file> --client-cert <file>
//	                 --client-key <file> [--now <seconds>] [--crash-at <point>]
//	gateway status   --appliance <file> --state <dir>
//
// Packages reach the gateway's spool through the real clapet-sim, from a flow
// directory the judge writes. The receiver is the judge's own server, which does
// what each case tells it to.
//
// Nothing here is "delivered": an acknowledgement is the judge's server's word,
// and only a signed receipt shows collection.

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/cdssim"
	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/judge"
	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/netkit"
	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/records"
)

// gatewayLimit is the gateway's max_package_size: below the parser ceiling, and
// above every package these tests send.
const gatewayLimit = uint64(1 << 20)

type gatewayBench struct {
	*netBench
	world
	role, route string

	appliance, state string
	// The spools of clapet-sim: its ingress spool and the two egress spools, of
	// which the gateway is given the one of its route.
	ingress, high, low, spool string
	sim                       *cdssim.Sim
	// released are the ids the running simulator has released.
	released map[string]bool

	ca             netkit.Authority
	server, client netkit.Identity
	drop           *judgeDrop

	// model is what the state directory must record.
	model gatewayModel
}

func newGatewayBench(t testing.TB, prog judge.Program, role string) *gatewayBench {
	t.Helper()
	b := &gatewayBench{netBench: newNetBench(t, prog), world: newWorld(t), role: role, route: high}
	b.prog.Secrets.Include(b.secrets)
	if role == records.LowGateway {
		b.route = low
	}
	b.appliance = b.file("appliance", b.world.appliance(role, gatewayLimit).Bytes())
	b.state = b.directory("state")
	b.ingress, b.high, b.low = b.directory("ingress"), b.directory("egress-high"), b.directory("egress-low")
	b.spool = b.high
	if b.route == low {
		b.spool = b.low
	}
	b.ca = netkit.NewAuthority(t, "gateway test CA")
	b.server, b.client = b.ca.Server(t, netkit.Names(b.dropName())), b.ca.Client(t, "gateway", netkit.ForDrop(t, b.dropName()))
	b.drop = b.newDrop(netkit.ServerConfig{})
	b.startSim()
	return b
}

func (b *gatewayBench) startSim() {
	b.t.Helper()
	b.sim = cdssim.Start(b.t, cdssim.Build(b.t, nil), b.ingress, b.high, b.low)
	b.released = map[string]bool{}
}

// dropName is the name of the drop this gateway's role leads to.
func (b *gatewayBench) dropName() string {
	if b.route == low {
		return netkit.LowDropName
	}
	return netkit.HighDropName
}

// routeParcel is a new package for a route.
func (b *gatewayBench) routeParcel(seed, route string) pack {
	return b.pack(b.role+" "+seed, route, 300)
}

// own is a new package of the gateway's route.
func (b *gatewayBench) own(seed string) pack { return b.routeParcel(seed, b.route) }

func (b *gatewayBench) other() string {
	if b.route == high {
		return low
	}
	return high
}

// deliver has clapet-sim carry content under the name into the gateway's spool:
// the judge writes it into the flow directory of the gateway's route.
func (b *gatewayBench) deliver(name string, content []byte) {
	b.t.Helper()
	id := strings.TrimSuffix(name, ".pkg")
	released := filepath.Join(b.spool, name)
	if _, err := os.Lstat(released); !errors.Is(err, fs.ErrNotExist) {
		b.t.Fatalf("preparing the test: %s is still in the spool (%v)", name, err)
	}
	// A running device drops other content under an id it has released, so it
	// is started again first.
	if b.released[id] {
		b.sim.Stop(b.t)
		b.startSim()
	}
	flow := filepath.Join(b.ingress, flowOf(b.route))
	sent := filepath.Join(flow, "sent", name)
	if err := os.Remove(sent); err != nil && !errors.Is(err, fs.ErrNotExist) {
		b.mustPrepare(err)
	}
	tmp := filepath.Join(flow, "."+name+".tmp")
	b.mustPrepare(os.WriteFile(tmp, content, 0o600))
	b.mustPrepare(os.Rename(tmp, filepath.Join(flow, name)))
	judge.WaitFor(b.t, released, "the package in the gateway's spool")
	judge.WaitFor(b.t, sent, "the package in sent/")
	got, err := os.ReadFile(released) //nolint:gosec // The test's own spool.
	b.mustPrepare(err)
	if !bytes.Equal(got, content) {
		b.t.Fatalf("preparing the test: the device released %s with other content", name)
	}
	b.released[id] = true
}

// send delivers a package under its own name.
func (b *gatewayBench) send(p pack) {
	b.t.Helper()
	b.deliver(p.name(), p.bytes)
}

// spoolIsEmpty fails the test unless nothing is left in the gateway's spool that
// it should have taken.
func (b *gatewayBench) spoolIsEmpty(label string) {
	b.t.Helper()
	if left := slices.DeleteFunc(b.dirNames(b.spool), temporary); len(left) != 0 {
		b.t.Fatalf("%s: %q is still in the spool", label, left)
	}
}

// judgeDrop is the judge's receiver: a server that reads each upload and answers
// as it is told.
type judgeDrop struct {
	server   *netkit.Server
	identity netkit.Identity
	ca       netkit.Authority
	// seen is how many requests the test has accounted for.
	seen int

	mu     sync.Mutex
	handle func(x *netkit.Exchange)
	stored map[string]bool
}

// newDrop starts a receiver of the judge's. Its zero configuration is that of
// the bench: the server certificate given to the gateway, and only the gateway
// accepted. It collects every package until it is told otherwise.
func (b *gatewayBench) newDrop(config netkit.ServerConfig) *judgeDrop {
	b.t.Helper()
	d := &judgeDrop{identity: b.server, ca: b.ca, stored: map[string]bool{}}
	if config.Identity.DER != nil {
		d.identity = config.Identity
	}
	config.Identity, config.Clients, config.Pinned = d.identity, b.ca, []netkit.Identity{b.client}
	d.handle = d.collects
	config.Handle = func(x *netkit.Exchange) {
		d.mu.Lock()
		handle := d.handle
		d.mu.Unlock()
		handle(x)
	}
	d.server = netkit.Serve(b.t, config)
	return d
}

// behave sets what the drop does with the next requests.
func (d *judgeDrop) behave(handle func(x *netkit.Exchange)) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.handle = handle
}

// store records a package as received and says whether it had it already.
func (d *judgeDrop) store(digest string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	had := d.stored[digest]
	d.stored[digest] = true
	return had
}

// uploaded is what the drop read of one upload: the digest of the body, and the
// transfer id its manifest names, empty if it is not a package.
func uploaded(x *netkit.Exchange) (id, digest string, err error) {
	body, err := x.ReadAll()
	if err != nil {
		return "", "", err
	}
	return manifestID(body), hexDigest(body), nil
}

func answer(status int, kind string, members string) netkit.Answer {
	return netkit.Answer{Status: status, ContentType: kind, Body: []byte(members)}
}

// result is the body of an answer to an upload.
func result(result, id, digest string, extra ...string) string {
	members := `{"result":"` + result + `","transfer_id":"` + id + `","package_digest":"` + digest + `"`
	for _, e := range extra {
		members += "," + e
	}
	return members + "}"
}

func reply(x *netkit.Exchange, a netkit.Answer) {
	// A client that has gone cannot be answered, and the test sees what it did.
	if err := x.Reply(a); err != nil {
		return
	}
}

// collects answers an upload as a receiver that stores it does.
func (d *judgeDrop) collects(x *netkit.Exchange) {
	id, digest, err := uploaded(x)
	if err != nil {
		return
	}
	outcome := records.Collected
	if d.store(digest) {
		outcome = records.Duplicate
	}
	reply(x, answer(200, json, result(outcome, id, digest)))
}

// answering reads the upload and answers what the function says.
func answering(say func(id, digest string) netkit.Answer) func(*netkit.Exchange) {
	return func(x *netkit.Exchange) {
		id, digest, err := uploaded(x)
		if err != nil {
			return
		}
		reply(x, say(id, digest))
	}
}

// drops reads the upload and closes the connection without an answer.
func drops(x *netkit.Exchange) {
	if _, _, err := uploaded(x); err != nil {
		return
	}
}

// manifestID reads the transfer id of a package's manifest without verifying
// anything, for the answer of the judge's server.
func manifestID(body []byte) string {
	id, ok := looseTransferID(body)
	if !ok {
		return ""
	}
	return id.String()
}

// uploads fails the test unless the requests that arrived at the drop since the
// last call are exactly one upload of each of these packages, in this order,
// each as section 6.3 says.
func (b *gatewayBench) uploads(label string, d *judgeDrop, packs ...pack) {
	b.t.Helper()
	requests := d.server.Requests(b.t)
	fresh := requests[d.seen:]
	d.seen = len(requests)
	describe := func() string {
		var all []string
		for _, r := range fresh {
			all = append(all, r.Method+" "+r.Target+" "+manifestID(r.Body))
		}
		return "[" + strings.Join(all, ", ") + "]"
	}
	if len(fresh) != len(packs) {
		var want []string
		for _, p := range packs {
			want = append(want, p.id())
		}
		b.t.Fatalf("%s: the receiver got %d request(s) %s, want one upload of each of %q",
			label, len(fresh), describe(), want)
	}
	for i, p := range packs {
		r := fresh[i]
		switch {
		case r.Method != "POST" || r.Target != "/v1/ingest/direct":
			b.t.Fatalf("%s: request %d is %s %s, want POST /v1/ingest/direct", label, i, r.Method, r.Target)
		case !slices.Equal(r.Header.Values("Content-Type"), []string{octets}):
			b.t.Fatalf("%s: the upload's content type is %q, want %s", label, r.Header.Values("Content-Type"), octets)
		case r.Chunked || r.ContentLength != int64(len(p.bytes)) || r.Header.Get("Content-Encoding") != "":
			b.t.Fatalf("%s: the upload declares length %d (chunked %v, encoding %q), want Content-Length %d",
				label, r.ContentLength, r.Chunked, r.Header.Get("Content-Encoding"), len(p.bytes))
		case !bytes.Equal(r.Client, b.client.DER):
			b.t.Fatalf("%s: the upload came with another client certificate", label)
		case !r.Complete || !bytes.Equal(r.Body, p.bytes):
			b.t.Fatalf("%s: upload %d of %s is not the package %s byte for byte, in ascending order of id",
				label, i, describe(), p.id())
		}
	}
}

// coded is a package and the code or the result reported of it.
type coded struct {
	p    pack
	code string
}

// report is what a run-once must answer.
type report struct {
	received []pack
	// duplicates are names, and quarantined names and codes.
	duplicates  []string
	quarantined []quarantine
	// acknowledged carries each package's result, held and pending its code.
	acknowledged, held, pending []coded
}

type quarantine struct{ name, code string }

// collectedNow is a package taken in and acknowledged as collected in one run.
func collectedNow(packs ...pack) report {
	var r report
	for _, p := range packs {
		r.received = append(r.received, p)
		r.acknowledged = append(r.acknowledged, coded{p, records.Collected})
	}
	return r
}

// pendingAll is the packages, all pending with the code.
func pendingAll(code string, packs ...pack) []coded {
	var out []coded
	for _, p := range packs {
		out = append(out, coded{p, code})
	}
	return out
}

func named(p pack, extra ...string) element {
	e := element{"transfer_id": p.id(), "package_digest": p.digest()}
	if len(extra) == 2 {
		e[extra[0]] = extra[1]
	}
	return e
}

func codedElements(member string, list []coded) []element {
	var out []element
	for _, c := range list {
		out = append(out, named(c.p, member, c.code))
	}
	return out
}

func packElements(list []pack) []element {
	var out []element
	for _, p := range list {
		out = append(out, named(p))
	}
	return out
}

func quarantineElements(list []quarantine) []element {
	var out []element
	for _, q := range list {
		out = append(out, element{"name": q.name, "code": q.code})
	}
	return out
}

func (r report) wantLine() map[string]any {
	var duplicates []element
	for _, name := range r.duplicates {
		duplicates = append(duplicates, element{"name": name})
	}
	return map[string]any{
		"received":     array("transfer_id", packElements(r.received)),
		"duplicates":   array("name", duplicates),
		"quarantined":  array("name", quarantineElements(r.quarantined)),
		"acknowledged": array("transfer_id", codedElements("result", r.acknowledged)),
		"held":         array("transfer_id", codedElements("code", r.held)),
		"pending":      array("transfer_id", codedElements("code", r.pending)),
	}
}

// gatewayModel is what the state directory records.
type gatewayModel struct {
	queued, acknowledged []pack
	held                 []coded
	quarantined          []quarantine
}

// takeReport updates the model by what a run reported.
func (m *gatewayModel) takeReport(r report) {
	m.queued = append(m.queued, r.received...)
	leave := func(p pack) {
		m.queued = slices.DeleteFunc(m.queued, func(q pack) bool { return q.id() == p.id() })
	}
	for _, a := range r.acknowledged {
		leave(a.p)
		m.acknowledged = append(m.acknowledged, a.p)
	}
	for _, h := range r.held {
		leave(h.p)
		m.held = append(m.held, h)
	}
	m.quarantined = append(m.quarantined, r.quarantined...)
}

func (b *gatewayBench) gatewayFlags(d peerFlags, extra ...[2]string) [][2]string {
	b.t.Helper()
	flags := [][2]string{{"--appliance", b.appliance}, {"--spool", b.spool}, {"--state", b.state}}
	flags = append(flags, b.peerFlags("--receiver", d)...)
	return append(flags, extra...)
}

// to is the flags for a receiver of the judge's as it is meant to be called.
func (b *gatewayBench) to(d *judgeDrop) peerFlags {
	return peer(d.server.URL, d.ca, d.identity, b.client)
}

// runWith runs the gateway once and holds it to the report: the line, the exit
// status, which is 3 exactly when something is quarantined or held, and an empty
// spool. Every second run is given --now.
func (b *gatewayBench) runWith(label string, flags [][2]string, want report) {
	b.t.Helper()
	hasNow := slices.ContainsFunc(flags, func(f [2]string) bool { return f[0] == "--now" })
	if !hasNow && b.runs%2 == 0 {
		flags = append(flags, [2]string{"--now", decimal(testTime)})
	}
	result := b.invokeOnce(label, "run-once", flags)
	status := judge.Accepted
	if len(want.quarantined)+len(want.held) > 0 {
		status = judge.Refused
	}
	if err := result.Expect(status, want.wantLine()); err != nil {
		b.t.Fatalf("%s: %v", label, err)
	}
	b.model.takeReport(want)
	b.spoolIsEmpty(label)
}

// run runs the gateway once against a receiver of the judge's.
func (b *gatewayBench) run(label string, d *judgeDrop, want report) {
	b.t.Helper()
	b.runWith(label, b.gatewayFlags(b.to(d)), want)
}

// holdsModel asks the gateway for everything its state directory records, and holds
// it to the model.
func (b *gatewayBench) holdsModel(label string) {
	b.t.Helper()
	result := b.invokeOnce(label, "status", [][2]string{{"--appliance", b.appliance}, {"--state", b.state}})
	want := map[string]any{
		"queued":       array("transfer_id", packElements(b.model.queued)),
		"acknowledged": array("transfer_id", packElements(b.model.acknowledged)),
		"held":         array("transfer_id", codedElements("code", b.model.held)),
		"quarantined":  array("name", quarantineElements(b.model.quarantined)),
	}
	if err := result.Accepts(want); err != nil {
		b.t.Fatalf("%s: status: %v", label, err)
	}
}

// accepted is the accepted case, and the good case after a refusal or a fault: a
// new package of the gateway's route is delivered, taken in and acknowledged,
// and exactly it is sent, once.
func (b *gatewayBench) accepted(label string) pack {
	b.t.Helper()
	p := b.own(label + " good")
	b.send(p)
	label += ": a good package"
	b.run(label, b.drop, collectedNow(p))
	b.uploads(label, b.drop, p)
	return p
}

// nothing runs the gateway with nothing to do: it reports nothing and sends
// nothing.
func (b *gatewayBench) nothing(label string) {
	b.t.Helper()
	b.run(label, b.drop, report{})
	b.uploads(label, b.drop)
}

// quarantines delivers content under the name and expects it quarantined with
// the code: never sent, in this run or the next. Then comes the good case.
func (b *gatewayBench) quarantines(label, name string, content []byte, code string) {
	b.t.Helper()
	b.deliver(name, content)
	b.run(label, b.drop, report{quarantined: []quarantine{{name, code}}})
	b.uploads(label+": a refused entry is not sent", b.drop)
	b.nothing(label + ": the run after")
	b.holdsModel(label)
	b.accepted(label)
}
