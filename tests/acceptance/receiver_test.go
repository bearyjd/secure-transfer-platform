package acceptance

// The bench of AT-13, AT-14, AT-27, AT-29 and AT-30: the receiver of docs/ACCEPTANCE.md
// section 7, HIGH-DROP or LOW-DROP.
//
//	receiver serve --appliance <file> --signing-key <file> --state <dir>
//	               --listen <address> --tls-cert <file> --tls-key <file>
//	               --client-ca <file> --gateway-cert <file> --management-cert <file>
//	               [--promotion-cert <file>] [--promotion-outbox <dir>]
//	               [--now <seconds>]
//
// The judge calls it as its gateway, promotion and management identities. After
// every request it holds the receiver to the list of receipts it serves, each
// verified against its own receipt key, and LOW-DROP to its promotion outbox.
//
// A receipt shows collection; nothing here calls a package delivered.

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/contract"
	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/judge"
	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/netkit"
	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/records"
)

// dropLimit is the receiver's max_package_size: below the parser ceiling.
const dropLimit = uint64(4096)

const (
	directPath    = "/v1/ingest/direct"
	promotionPath = "/v1/ingest/promotion"
	receiptsPath  = "/v1/receipts"
)

type dropBench struct {
	*netBench
	world
	high bool
	// id is the receiver's appliance id and route what it collects.
	id, route string

	appliance, signingKey, state, outbox string

	ca                                    netkit.Authority
	server, gateway, management, promoter netkit.Identity

	// The files of the certificates the receiver is given, so that a case can
	// give another.
	gatewayFile string

	// now is the --now the receiver runs with.
	now     uint64
	running *judge.Running
	address string

	// receipts are every receipt the receiver has served, in order.
	receipts [][]byte
	// entries maps an id to what its outbox entry must hold.
	entriesWanted map[string]outboxEntry
	// outboxSeen is the outbox as it was last read.
	outboxSeen judge.Tree
	// killed says that the receiver was killed and has answered no upload
	// since, so a temporary name it was using may still be there.
	killed bool
	// verified keeps what each receipt served says, once it has been verified.
	verified map[string]contract.Receipt
}

type outboxEntry struct{ pkg, receipt []byte }

// newDropBench makes a receiver's files, without starting it. The receiver of
// the program under test runs on the world's keys and under the CA.
func newDropBench(t testing.TB, prog judge.Program, w world, ca netkit.Authority, isHigh bool) *dropBench {
	t.Helper()
	b := &dropBench{
		netBench: newNetBench(t, prog), world: w, high: isHigh, id: lowDropID, route: low, ca: ca, now: testTime,
		entriesWanted: map[string]outboxEntry{}, outboxSeen: judge.Tree{},
		verified: map[string]contract.Receipt{},
	}
	role, key := records.LowDrop, w.lowReceiptKey
	if isHigh {
		b.id, b.route = highDropID, high
		role, key = records.HighDrop, w.highReceiptKey
	}
	b.appliance = b.file("appliance", w.appliance(role, dropLimit).Bytes())
	b.prog.Secrets.Include(b.secrets)
	b.givenKey(key.Seed())
	b.signingKey = b.file("receipt.key", key.Seed())
	b.state = b.directory("state")
	if !isHigh {
		b.outbox = b.directory("outbox")
	}
	b.server = ca.Server(t, netkit.Names(b.dropName()))
	b.gateway = ca.Client(t, "gateway", netkit.ForDrop(t, b.dropName()))
	b.management = ca.Client(t, "management", netkit.ForDrop(t, b.dropName()))
	b.promoter = ca.Client(t, "promotion", netkit.ForDrop(t, netkit.HighDropName))
	b.gatewayFile = b.file("gateway.pem", b.gateway.PEM)
	return b
}

// startDrop makes a receiver with keys and a CA of its own and starts it.
func startDrop(t testing.TB, prog judge.Program, isHigh bool) *dropBench {
	t.Helper()
	b := newDropBench(t, prog, newWorld(t), netkit.NewAuthority(t, "receiver test CA"), isHigh)
	b.startServing("the start")
	return b
}

// dropName is the name the drop's server certificate carries.
func (b *dropBench) dropName() string {
	if b.high {
		return netkit.HighDropName
	}
	return netkit.LowDropName
}

// name is the drop's, for a label.
func (b *dropBench) name() string {
	if b.high {
		return "HIGH-DROP"
	}
	return "LOW-DROP"
}

// startServing starts the receiver and waits for its readiness line.
func (b *dropBench) startServing(label string) {
	b.t.Helper()
	b.givenKey(b.server.KeyPEM)
	flags := [][2]string{
		{"--appliance", b.appliance}, {"--signing-key", b.signingKey}, {"--state", b.state},
		{"--listen", netkit.Loopback + ":0"}, {"--tls-cert", b.file("tls.pem", b.server.PEM)},
		{"--tls-key", b.file("tls.key", b.server.KeyPEM)}, {"--client-ca", b.file("client-ca.pem", b.ca.PEM)},
		{"--gateway-cert", b.gatewayFile}, {"--management-cert", b.file("management.pem", b.management.PEM)},
		{"--now", decimal(b.now)},
	}
	if b.high {
		flags = append(flags, [2]string{"--promotion-cert", b.file("promotion.pem", b.promoter.PEM)})
	} else {
		flags = append(flags, [2]string{"--promotion-outbox", b.outbox})
	}
	b.running = b.prog.Spawn(b.t, b.arguments("serve", flags)...)
	line := b.running.Ready(b.t, label)
	address, _ := line["address"].(string)
	port, found := strings.CutPrefix(address, netkit.Loopback+":")
	if n, err := strconv.Atoi(port); len(line) != 2 || !found || err != nil || n < 1 || n > 65535 {
		b.t.Fatalf("%s: the readiness line is %v, want the members ready and address, a 127.0.0.1:<port>",
			label, line)
	}
	b.address = address
}

// stop ends the receiver with SIGTERM, and kill with SIGKILL.
func (b *dropBench) stop(label string) {
	b.t.Helper()
	b.running.Terminate(b.t, label)
}

func (b *dropBench) kill(label string) {
	b.t.Helper()
	b.running.Kill(b.t, label)
}

// restart stops the receiver and starts it again a little later by its own
// clock, with the same files. What it served it serves still.
func (b *dropBench) restart(label string) {
	b.t.Helper()
	b.stop(label)
	b.now += 100
	b.startServing(label + ": started again")
	b.unchanged(label + ": after the restart")
}

// client is the identity calling the receiver; nil shows no certificate.
func (b *dropBench) client(identity *netkit.Identity) netkit.Client {
	return netkit.Client{Address: b.address, Roots: b.ca, Server: b.server, Identity: identity}
}

// asGateway posts a body as the gateway does.
func (b *dropBench) asGateway(body []byte) (netkit.Response, error) {
	b.t.Helper()
	return b.client(&b.gateway).Do(b.t, "POST", directPath, octets, body)
}

func (b *dropBench) asPromotion(body []byte) (netkit.Response, error) {
	b.t.Helper()
	return b.client(&b.promoter).Do(b.t, "POST", promotionPath, cbor, body)
}

// trusted verifies the receiver's receipts: its own receipt key.
func (b *dropBench) trusted() []contract.Trust {
	if b.high {
		return []contract.Trust{trust(b.id, records.ReceiptSigningHigh, b.highReceiptKey)}
	}
	return []contract.Trust{trust(b.id, records.ReceiptSigningLow, b.lowReceiptKey)}
}

// list asks the management identity's question and returns the envelopes.
func (b *dropBench) list(label, path string) [][]byte {
	b.t.Helper()
	response, err := b.client(&b.management).Do(b.t, "GET", path, "", nil)
	if err != nil {
		b.t.Fatalf("%s: GET %s: %v", label, path, err)
	}
	badAnswer := func(why any) {
		b.t.Helper()
		b.t.Fatalf("%s: GET %s: %v: the answer is %v", label, path, why, response.Describe())
	}
	if response.Status != 200 || !isJSON(response.Header.Values("Content-Type")) {
		badAnswer("not a 200 application/json answer")
	}
	object, err := judge.ParseObject(response.Body)
	if err != nil {
		badAnswer(err)
	}
	items, ok := object["receipts"].([]any)
	if !ok || len(object) != 1 {
		badAnswer("not exactly the member receipts, an array")
	}
	out := [][]byte{}
	for _, item := range items {
		s, isText := item.(string)
		envelope, err := base64.StdEncoding.Strict().DecodeString(s)
		if !isText || err != nil || strings.ContainsAny(s, "\r\n") {
			badAnswer("an element that is not padded base64")
		}
		out = append(out, envelope)
	}
	return out
}

// signed is a receipt a step expects the receiver to have signed.
type signed struct {
	p       pack
	outcome string
	// reason is the code of a quarantine.
	reason string
	// promotion is the digest of the promotion record of a bundle, nil for a
	// direct upload.
	promotion []byte
}

// differs names the fields of a receipt that do not say what section 7.5 says
// for what was sent.
func (b *dropBench) differs(r contract.Receipt, want signed) []string {
	m := want.p.manifest
	ingest, original := records.Direct, m.Route
	if want.promotion != nil {
		ingest, original = records.Promoted, low
	}
	var out []string
	for _, f := range []struct {
		name  string
		right bool
	}{
		{"receiver", r.Receiver == b.id}, {"collection", r.Collection == b.route}, {"ingest", r.Ingest == ingest},
		{"original_route", r.OriginalRoute == original}, {"transfer_id", r.TransferID == m.TransferID},
		{"authorization_digest", bytes.Equal(r.AuthorizationDigest, m.AuthorizationDigest)},
		{"manifest_digest", bytes.Equal(r.ManifestDigest, records.Digest(want.p.signed))},
		{"ciphertext_digest", bytes.Equal(r.CiphertextDigest, m.CiphertextDigest)},
		{"received_at", r.ReceivedAt == b.now}, {"outcome", r.Outcome == want.outcome},
		{"reason", r.Reason == want.reason}, {"promotion_digest", bytes.Equal(r.PromotionDigest, want.promotion)},
	} {
		if !f.right {
			out = append(out, f.name)
		}
	}
	return out
}

// signs holds the receiver to its receipts after a step: those it served before
// are served still, in their places; every new one verifies and is one of those
// wanted; each wanted one is there, new unless an identical one was served
// already, and a COLLECTED one exactly once; no id has two COLLECTED receipts;
// the list for one id is that id's part of the whole; and LOW-DROP's outbox
// holds what it must. It returns the envelope of each wanted one, in their
// order.
func (b *dropBench) signs(label string, want ...signed) [][]byte {
	t := b.t
	t.Helper()
	all := b.list(label, receiptsPath)
	if len(all) < len(b.receipts) || !slices.EqualFunc(all[:len(b.receipts)], b.receipts, bytes.Equal) {
		t.Fatalf("%s: the receipts served before are not served as they were, in the order signed", label)
	}
	fresh := all[len(b.receipts):]
	b.receipts = all
	found := make([][]byte, len(want))
	count := make([]int, len(want))
	collected := map[records.TransferID]int{}
	ids := map[records.TransferID]bool{}
	for i, envelope := range all {
		r := b.receipt(label, i, envelope)
		if r.Outcome == records.Collected {
			if collected[r.TransferID]++; collected[r.TransferID] > 1 {
				t.Fatalf("%s: a second COLLECTED receipt for %s", label, r.TransferID)
			}
		}
		if i < len(all)-len(fresh) {
			continue
		}
		ids[r.TransferID] = true
		match := slices.IndexFunc(want, func(w signed) bool { return len(b.differs(r, w)) == 0 })
		if match < 0 {
			var unfit []string
			for _, w := range want {
				unfit = append(unfit, w.outcome+" receipt of "+w.p.id()+" in "+strings.Join(b.differs(r, w), ", "))
			}
			t.Fatalf("%s: a receipt nothing here accounts for: %s for %s, collection %s, ingest %s, original route "+
				"%s, reason %q, received_at %d, from %s; it differs from the %s", label, r.Outcome, r.TransferID,
				r.Collection, r.Ingest, r.OriginalRoute, r.Reason, r.ReceivedAt, r.Receiver,
				strings.Join(unfit, "; from the "))
		}
		found[match] = envelope
		count[match]++
	}
	for i, w := range want {
		ids[w.p.manifest.TransferID] = true
		if count[i] == 0 && w.outcome != records.Collected {
			// A repeat checked at the same time says the same, and signs to the
			// same bytes. The receiver may list them once: an answered duplicate
			// leaves at least one receipt.
			earlier := slices.IndexFunc(all[:len(all)-len(fresh)], func(envelope []byte) bool {
				return len(b.differs(b.receipt(label, 0, envelope), w)) == 0
			})
			if earlier >= 0 {
				found[i], count[i] = all[earlier], 1
			}
		}
		if count[i] == 0 {
			t.Fatalf("%s: no %s receipt %q for %s", label, w.outcome, w.reason, w.p.id())
		}
		if w.outcome == records.Collected && w.promotion == nil && !b.high {
			b.entriesWanted[w.p.id()] = outboxEntry{pkg: w.p.bytes, receipt: found[i]}
		}
	}
	for id := range ids {
		var part [][]byte
		for i, envelope := range all {
			if b.receipt(label, i, envelope).TransferID == id {
				part = append(part, envelope)
			}
		}
		if got := b.list(label, receiptsPath+"/"+id.String()); !slices.EqualFunc(got, part, bytes.Equal) {
			t.Fatalf("%s: GET %s/%s lists %d receipt(s), want the %d of that id", label, receiptsPath, id,
				len(got), len(part))
		}
	}
	b.checkOutbox(label)
	return found
}

// receipt verifies one receipt the receiver serves, the i-th of its list, with
// its receipt key.
func (b *dropBench) receipt(label string, i int, envelope []byte) contract.Receipt {
	b.t.Helper()
	if r, ok := b.verified[string(envelope)]; ok {
		return r
	}
	r, err := contract.VerifyReceipt(envelope, b.trusted())
	if err != nil {
		b.t.Fatalf("%s: receipt %d does not verify with the receiver's receipt key: %v", label, i, err)
	}
	b.verified[string(envelope)] = r
	return r
}

// unchangedAfterKill is unchanged for a receiver that was killed while a
// request was arriving and has been started again: until it has answered an
// upload, a temporary name of its own may still be in the outbox.
func (b *dropBench) unchangedAfterKill(label string) {
	b.t.Helper()
	b.killed = true
	defer func() { b.killed = false }()
	b.unchanged(label)
}

// unchanged holds the receiver to having signed nothing and changed nothing in
// its outbox.
func (b *dropBench) unchanged(label string) {
	b.t.Helper()
	b.signs(label)
}

// checkOutbox holds LOW-DROP to its outbox (section 7.6): one directory for each
// collected package with exactly the package and its COLLECTED receipt, nothing
// else, and nothing there ever changed.
func (b *dropBench) checkOutbox(label string) {
	t := b.t
	t.Helper()
	if b.high {
		return
	}
	var want []string
	for id := range b.entriesWanted {
		want = append(want, id+".promote")
	}
	slices.Sort(want)
	got := b.dirNames(b.outbox)
	if b.killed {
		got = slices.DeleteFunc(got, temporary)
	}
	if !slices.Equal(got, want) {
		t.Fatalf("%s: the outbox holds %q, want %q", label, got, want)
	}
	tree, err := judge.ReadTree(b.outbox)
	b.mustPrepare(err)
	for id, entry := range b.entriesWanted {
		dir := filepath.Join(b.outbox, id+".promote")
		info, err := os.Lstat(dir)
		b.mustPrepare(err)
		if !info.IsDir() {
			t.Fatalf("%s: the outbox entry %s is not a directory", label, id)
		}
		if got := b.dirNames(dir); !slices.Equal(got, []string{"package.pkg", "receipt.cose"}) {
			t.Fatalf("%s: the outbox entry %s holds %q", label, id, got)
		}
		for name, content := range map[string][]byte{"package.pkg": entry.pkg, "receipt.cose": entry.receipt} {
			node := tree[id+".promote/"+name]
			if !node.Mode.IsRegular() || node.Digest != hexDigest(content) {
				t.Fatalf("%s: the outbox file %s/%s is %s, want the collected package and its COLLECTED receipt",
					label, id, name, node)
			}
		}
	}
	if b.killed {
		for path := range tree {
			if top, _, _ := strings.Cut(path, "/"); temporary(top) {
				delete(tree, path)
			}
		}
	}
	for path, node := range b.outboxSeen {
		if d := judge.Diff(judge.Tree{path: node}, judge.Tree{path: tree[path]}); len(d) != 0 {
			t.Fatalf("%s: the receiver changed an outbox entry: %s", label, strings.Join(d, "; "))
		}
	}
	b.outboxSeen = tree
}

// collectedAnswer and the others are the answers of section 7.4.
func (b *dropBench) answered(label string, response netkit.Response, err error, outcome string, p pack,
	code ...string) {
	b.t.Helper()
	want := map[string]any{"result": outcome, "transfer_id": p.id(), "package_digest": p.digest()}
	status := 200
	if outcome == records.Quarantined {
		status = 409
		want["code"] = code[0]
	}
	answerIs(b.t, label, response, err, status, want)
}

// collects uploads a package and expects it collected. At LOW-DROP its outbox
// entry appears complete, by one rename.
func (b *dropBench) collects(label string, p pack) []byte {
	b.t.Helper()
	arrived := func(string) {}
	if !b.high {
		arrived = b.arrives(p.id() + ".promote")
	}
	response, err := b.asGateway(p.bytes)
	b.answered(label, response, err, records.Collected, p)
	arrived(label)
	return b.signs(label, signed{p: p, outcome: records.Collected})[0]
}

// arrives watches LOW-DROP's outbox and returns a check that, since then, the
// entry of this name came to be there only by one rename from a name that starts
// with a dot (section 7.6).
func (b *dropBench) arrives(name string) func(label string) {
	b.t.Helper()
	watch := judge.Watch(b.t, b.outbox)
	return func(label string) {
		b.t.Helper()
		events := watch.Events(b.t)
		watch.Close(b.t)
		temporaries := map[uint32]bool{}
		renamed := 0
		for _, e := range events {
			if e.Mask&syscall.IN_MOVED_FROM != 0 && strings.HasPrefix(e.Name, ".") {
				temporaries[e.Cookie] = true
			}
			if e.Name != name {
				continue
			}
			if e.Mask&syscall.IN_MOVED_TO == 0 || !temporaries[e.Cookie] {
				b.t.Fatalf("%s: the outbox entry %s may appear only by one rename from a name that starts with "+
					"a dot, but %s", label, name, e)
			}
			renamed++
		}
		if renamed != 1 {
			b.t.Fatalf("%s: the outbox entry %s was renamed into place %d times before the answer: %v", label, name,
				renamed, events)
		}
	}
}

// killedAfter uploads a package, reads the answer it must get and kills the
// receiver with no request in between: what an answer reports is stored before
// the answer is sent (section 7.2). Started again with the same flags, the
// receiver serves the receipt. At LOW-DROP the entry of a collected package was
// renamed into place before the kill.
//
// A receipt of a duplicate or a quarantine that repeats an earlier one byte for
// byte would show nothing, so want must be the first of its kind for the package
// at the receiver's --now.
func (b *dropBench) killedAfter(label string, want signed) {
	b.t.Helper()
	arrived := func(string) {}
	if !b.high && want.outcome == records.Collected {
		arrived = b.arrives(want.p.id() + ".promote")
	}
	response, err := b.asGateway(want.p.bytes)
	b.answered(label, response, err, want.outcome, want.p, want.reason)
	b.kill(label + ": killed after the answer")
	arrived(label)
	b.startServing(label + ": started again after the kill")
	b.signs(label+": the receipt is served after a kill", want)
}

// duplicate uploads a collected package again.
func (b *dropBench) duplicate(label string, p pack) {
	b.t.Helper()
	response, err := b.asGateway(p.bytes)
	b.answered(label, response, err, records.Duplicate, p)
	b.signs(label, signed{p: p, outcome: records.Duplicate})
}

// quarantines uploads a package the receiver must hold apart with the code.
func (b *dropBench) quarantines(label string, p pack, code string) {
	b.t.Helper()
	response, err := b.asGateway(p.bytes)
	b.answered(label, response, err, records.Quarantined, p, code)
	b.signs(label, signed{p: p, outcome: records.Quarantined, reason: code})
}

// refusesBody uploads a body the receiver must refuse: the status and the code, no
// receipt and no change to the outbox.
func (b *dropBench) refusesBody(label string, body []byte, status int, code string) {
	b.t.Helper()
	response, err := b.asGateway(body)
	answerIs(b.t, label, response, err, status, map[string]any{"code": code})
	b.unchanged(label)
}

// routePackage is a new package of the drop's route.
func (b *dropBench) routePackage(seed string, change ...func(*records.Manifest)) pack {
	return b.pack(b.name()+" "+seed, b.route, 300, change...)
}

// good is the accepted case, and the good case after a refusal: a new package is
// collected.
func (b *dropBench) good(label string) pack {
	b.t.Helper()
	p := b.routePackage(label + " good " + strconv.Itoa(len(b.receipts)))
	b.collects(label+": a good package", p)
	return p
}

// goodUnder is the good case after a refusal of a package: a good package under
// the same id is collected.
func (b *dropBench) goodUnder(label string, refused pack, size int) pack {
	b.t.Helper()
	p := b.pack(b.name()+" "+label+" good under the id", b.route, size,
		func(m *records.Manifest) { m.TransferID = refused.manifest.TransferID })
	b.collects(label+": a good package under that id", p)
	return p
}

// together sends two uploads at once: both connections are made, and only then
// is either upload sent, so that the first cannot be answered before the
// receiver has the second connection. It returns the answers to the first and to
// the second.
//
// The answers are two values and not an array of two, here and in the callers:
// the pinned toolchain (go1.27.4) can free memory that is still in use when a
// local array of two structs is indexed with a variable
// (docs/requests/T-041.md).
func (b *dropBench) together(label string, first, second pack) (netkit.Response, netkit.Response) {
	b.t.Helper()
	client := b.client(&b.gateway)
	one, two := client.Dial(b.t), client.Dial(b.t)
	ofFirst := b.sending(one, first)
	ofSecond := b.sending(two, second)
	ctx, cancel := context.WithTimeout(b.t.Context(), netkit.Wait)
	defer cancel()
	await := func(which string, done <-chan sent) netkit.Response {
		b.t.Helper()
		select {
		case got := <-done:
			if got.err != nil {
				b.t.Fatalf("%s: the %s of two uploads at once got no answer: %v", label, which, got.err)
			}
			return got.response
		case <-ctx.Done():
			b.t.Fatalf("%s: two uploads at once were not both answered within %s", label, netkit.Wait)
			return netkit.Response{}
		}
	}
	return await("first", ofFirst), await("second", ofSecond)
}

// sent is how one upload ended.
type sent struct {
	response netkit.Response
	err      error
}

// sending uploads a package on a connection while the test goes on.
func (b *dropBench) sending(conn *netkit.Conn, p pack) <-chan sent {
	done := make(chan sent, 1)
	go func() {
		response, err := conn.Send("POST", directPath, octets, p.bytes)
		done <- sent{response, err}
	}()
	return done
}

// bundle is a bundle LOW-DROP would send for a LOW package, with the receipt and
// the promotion record the judge signed with LOW-DROP's keys.
type bundle struct {
	p                       pack
	receipt, promotion, all []byte
}

func (b *dropBench) bundleOf(p pack) bundle {
	m := p.manifest
	receipt := records.Receipt{
		TransferID: m.TransferID, Receiver: lowDropID, Collection: low, Ingest: records.Direct, OriginalRoute: low,
		AuthorizationDigest: m.AuthorizationDigest, ManifestDigest: records.Digest(p.signed),
		CiphertextDigest: m.CiphertextDigest, ReceivedAt: testTime - 30, Outcome: records.Collected,
	}.Signed(b.lowReceiptKey)
	promotion := records.Promotion{
		TransferID: m.TransferID, Promoter: lowDropID, Destination: highDropID, Mode: records.Automatic,
		PromotedAt: testTime - 20, AuthorizationDigest: m.AuthorizationDigest,
		ManifestDigest: records.Digest(p.signed), LowReceiptDigest: records.Digest(receipt),
	}.Signed(b.promotionKey)
	return bundle{p: p, receipt: receipt, promotion: promotion, all: records.Bundle(p.bytes, receipt, promotion)}
}

// received sends a bundle HIGH-DROP must take and expects the receipt of its
// collection.
func (b *dropBench) received(label string, bun bundle) {
	b.t.Helper()
	response, err := b.asPromotion(bun.all)
	answerIs(b.t, label, response, err, 200,
		map[string]any{"result": "RECEIVED", "transfer_id": bun.p.id(), "package_digest": bun.p.digest()})
	b.signs(label, signed{p: bun.p, outcome: records.Collected, promotion: records.Digest(bun.promotion)})
}

// outboxFile reads one file of a collected package's outbox entry.
func (b *dropBench) outboxFile(id, name string) []byte {
	b.t.Helper()
	content, err := os.ReadFile(filepath.Join(b.outbox, id+".promote", name)) //nolint:gosec // The test's own outbox.
	if errors.Is(err, fs.ErrNotExist) {
		b.t.Fatalf("the outbox has no %s of %s", name, id)
	}
	b.mustPrepare(err)
	return content
}
