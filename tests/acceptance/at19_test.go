package acceptance

import (
	"bytes"
	"context"
	"net/url"
	"slices"
	"strconv"
	"sync"
	"testing"

	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/contract"
	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/judge"
	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/netkit"
	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/records"
)

// Test_AT_19: LOW promotion preserves provenance (docs/ACCEPTANCE.md section 8).
// Each eligible collected package goes to HIGH-DROP in a bundle that holds the
// original package and LOW receipt byte for byte, with one signed promotion
// record whose digests are the originals', sent again unchanged until HIGH-DROP
// answers exactly that it took it. Through real receivers, HIGH's receipt then
// names the original authorization, manifest and ciphertext, the original route
// LOW and that promotion record.
//
// The outbox, eligibility, the bundle's form and what an answer means are
// provisional (docs/requests/T-005.md, items 5 and 10 to 13).
func Test_AT_19(t *testing.T) {
	t.Parallel()
	at19(t, judge.Build(t, promotionPackage), judge.Build(t, receiverPackage))
}

func at19(t testing.TB, prog, receiver judge.Program) {
	promoted19(t, prog)
	ineligibleAndRefused(t, prog)
	lostAnswers(t, prog)
	untrustedHigh(t, prog)
	misnamedHigh(t, prog)
	throughReceivers(t, prog, receiver)
}

// promoted19: eligible entries are sent, once each, in order.
func promoted19(t testing.TB, prog judge.Program) {
	t.Helper()
	b := newPromotionBench(t, prog)
	b.accepted("the accepted case")
	b.nothing("the run after: an acknowledged transfer is not sent again")
	var several []outboxPack
	for _, seed := range []string{"one of several", "two of several", "three of several"} {
		e := b.entry(b.lowPack(seed))
		b.add(e)
		several = append(several, e)
	}
	b.run("several entries", b.high, promoted{acknowledged: several})
	b.sends("several entries", b.high, several...)
	b.nothing("the run after several entries")
}

// ineligibleAndRefused: what must not be sent is not, in that run or a later
// one, and is sent once repaired.
func ineligibleAndRefused(t testing.TB, prog judge.Program) {
	t.Helper()
	b := newPromotionBench(t, prog)
	b.accepted("the accepted case")

	only := b.entry(b.lowPack("for LOW alone", low))
	b.add(only)
	beside := b.entry(b.lowPack("beside one for LOW alone"))
	b.add(beside)
	b.run("a package for LOW recipients alone", b.high,
		promoted{ineligible: []outboxPack{only}, acknowledged: []outboxPack{beside}})
	b.sends("a package for LOW recipients alone", b.high, beside)
	b.nothing("the run after: a package for LOW recipients alone", promoted{ineligible: []outboxPack{only}})
	b.accepted("after a package for LOW recipients alone", promoted{ineligible: []outboxPack{only}})
	b.takeFromOutbox(only.name())

	// A HIGH package, with a LOW receipt that names it, planted in the outbox.
	secret := b.pack("promotion planted HIGH", high, 300)
	planted := b.entry(secret)
	b.refusesEntry("a HIGH package with a LOW receipt naming it", planted.name(), secret.bytes, planted.receipt,
		"BUNDLE_MISMATCH")

	for _, c := range []struct {
		label, code string
		spoil       func(e outboxPack) (name string, pkg, receipt []byte)
	}{
		{"a receipt whose signature is changed", "BAD_SIGNATURE", func(e outboxPack) (string, []byte, []byte) {
			return e.name(), e.p.bytes, changed(e.receipt, -1)
		}},
		{"a receipt cut short", "MALFORMED", func(e outboxPack) (string, []byte, []byte) {
			return e.name(), e.p.bytes, e.receipt[:len(e.receipt)-1]
		}},
		{"a package whose ciphertext is changed", "INCONSISTENT", func(e outboxPack) (string, []byte, []byte) {
			return e.name(), e.p.corrupted(2).bytes, e.receipt
		}},
		{"a package whose signature is changed", "BAD_SIGNATURE", func(e outboxPack) (string, []byte, []byte) {
			return e.name(), e.p.forged().bytes, e.receipt
		}},
		{"a receipt for another manifest", "BUNDLE_MISMATCH", func(e outboxPack) (string, []byte, []byte) {
			other := b.entry(e.p, func(r *records.Receipt) { r.ManifestDigest = records.Digest(e.p.bytes) })
			return e.name(), e.p.bytes, other.receipt
		}},
		{"a receipt for another authorization", "BUNDLE_MISMATCH", func(e outboxPack) (string, []byte, []byte) {
			other := b.entry(e.p, func(r *records.Receipt) { r.AuthorizationDigest = records.Digest(e.p.bytes) })
			return e.name(), e.p.bytes, other.receipt
		}},
		{"a receipt for another ciphertext", "BUNDLE_MISMATCH", func(e outboxPack) (string, []byte, []byte) {
			other := b.entry(e.p, func(r *records.Receipt) { r.CiphertextDigest = records.Digest(e.p.bytes) })
			return e.name(), e.p.bytes, other.receipt
		}},
		{"another transfer's receipt", "BUNDLE_MISMATCH", func(e outboxPack) (string, []byte, []byte) {
			return e.name(), e.p.bytes, b.entry(b.lowPack("another transfer")).receipt
		}},
		{"an entry under another transfer's name", "BUNDLE_MISMATCH", func(e outboxPack) (string, []byte, []byte) {
			return records.NewTransferID("another name").String() + ".promote", e.p.bytes, e.receipt
		}},
	} {
		e := b.entry(b.lowPack(c.label))
		name, pkg, receipt := c.spoil(e)
		b.refusesEntry(c.label, name, pkg, receipt, c.code)
		// The repaired entry is then sent.
		b.add(e)
		label := c.label + ", then repaired"
		b.run(label, b.high, promoted{acknowledged: []outboxPack{e}})
		b.sends(label, b.high, e)
		b.nothing(label + ": the run after")
	}
}

// refusesEntry puts an entry that must be refused beside a good one, runs twice,
// takes it away again and shows the good case.
func (b *promotionBench) refusesEntry(label, name string, pkg, receipt []byte, code string) {
	b.t.Helper()
	b.put(name, pkg, receipt)
	no := promoted{refused: []quarantine{{name, code}}}
	b.run(label, b.high, no)
	b.sends(label+": a refused entry is not sent", b.high)
	b.accepted(label+": with the refused entry there", no)
	b.takeFromOutbox(name)
	b.nothing(label + ": the run after the entry has gone")
}

// lostAnswers: until HIGH-DROP answers exactly that it took the bundle, the
// transfer stays queued, and the same promotion record is sent again, in each
// run in which its outbox entry passes and in no other.
func lostAnswers(t testing.TB, prog judge.Program) {
	t.Helper()
	b := newPromotionBench(t, prog)
	b.accepted("the accepted case")
	other := b.lowPack("another package")
	e := b.entry(b.lowPack("whose answers are lost"))
	b.add(e)
	waiting := func(label, code string) {
		t.Helper()
		b.run(label, b.high, promoted{pending: []pendingEntry{{e, code}}})
		b.sends(label, b.high, e)
	}
	b.high.behave(drops)
	waiting("HIGH-DROP reads the bundle and closes the connection", "SERVER_UNAVAILABLE")
	waiting("again, at a later time", "SERVER_UNAVAILABLE")
	// A run sends only a transfer whose entry passed in that run (section 8.3):
	// a queued one is not sent from what was kept, though HIGH-DROP would take
	// it.
	b.high.behave(receivesBundle)
	for _, c := range []struct {
		label, code  string
		pkg, receipt []byte
	}{
		{"queued, then its package changed", "INCONSISTENT", e.p.corrupted(2).bytes, e.receipt},
		{"queued, then its receipt changed", "BAD_SIGNATURE", e.p.bytes, changed(e.receipt, -1)},
	} {
		b.takeFromOutbox(e.name())
		b.put(e.name(), c.pkg, c.receipt)
		b.run(c.label, b.high, promoted{refused: []quarantine{{e.name(), c.code}}})
		b.sends(c.label, b.high)
	}
	b.takeFromOutbox(e.name())
	b.nothing("queued, then its entry gone")
	b.add(e)
	b.high.behave(drops)
	waiting("queued, then its entry back as it was", "SERVER_UNAVAILABLE")
	b.runWith("nothing listens", peer(netkit.RefusedURL(t), b.ca, b.server, b.client),
		promoted{pending: []pendingEntry{{e, "SERVER_UNAVAILABLE"}}})
	second := b.newHigh(netkit.ServerConfig{})
	for _, status := range []int{301, 302, 303, 307, 308} {
		a := netkit.Answer{Status: status, Location: second.server.URL + promotionPath}
		b.high.behave(bundleAnswering(func(string, string) netkit.Answer { return a }))
		waiting("a redirect, "+strconv.Itoa(status), "NOT_ACKNOWLEDGED")
		second.server.Untouched(t, "a redirect")
	}
	received := func(id, digest string) string { return result("RECEIVED", id, digest) }
	for _, c := range []struct {
		label   string
		status  int
		kind    string
		members func(id, digest string) string
	}{
		{"200 with another package_digest", 200, json,
			func(id, _ string) string { return result("RECEIVED", id, other.digest()) }},
		{"200 with another transfer_id", 200, json,
			func(_, digest string) string { return result("RECEIVED", other.id(), digest) }},
		{"200 with the result COLLECTED", 200, json,
			func(id, digest string) string { return result(records.Collected, id, digest) }},
		{"200 with an added member", 200, json,
			func(id, digest string) string { return result("RECEIVED", id, digest, `"more":"x"`) }},
		{"200 with a body that is not JSON", 200, json, func(string, string) string { return "RECEIVED" }},
		{"200 as text/plain", 200, "text/plain", received},
		{"202 with the right body", 202, json, received},
		{"422 with a code", 422, json, func(string, string) string { return `{"code":"NOT_ELIGIBLE"}` }},
		{"503", 503, json, func(string, string) string { return `{"code":"UNAVAILABLE"}` }},
	} {
		b.high.behave(bundleAnswering(func(id, digest string) netkit.Answer {
			return answer(c.status, c.kind, c.members(id, digest))
		}))
		waiting(c.label, "NOT_ACKNOWLEDGED")
	}
	b.high.behave(receivesBundle)
	b.run("an exact answer at last", b.high, promoted{acknowledged: []outboxPack{e}})
	b.sends("an exact answer at last", b.high, e)
	b.nothing("after the exact answer")
	second.server.Untouched(t, "nothing took another route")

	// Several queued: one attempt each, in order, and what is acknowledged is
	// not sent with what is not.
	var several []outboxPack
	for _, seed := range []string{"pending one", "pending two", "pending three"} {
		x := b.entry(b.lowPack(seed))
		b.add(x)
		several = append(several, x)
	}
	slices.SortFunc(several, func(x, y outboxPack) int { return bytes.Compare([]byte(x.p.id()), []byte(y.p.id())) })
	b.high.behave(bundleAnswering(func(id, digest string) netkit.Answer {
		if id == several[1].p.id() {
			return receivedAnswer(id, digest)
		}
		return answer(503, json, `{"code":"UNAVAILABLE"}`)
	}))
	b.run("one of three acknowledged", b.high, promoted{
		acknowledged: []outboxPack{several[1]},
		pending:      []pendingEntry{{several[0], "NOT_ACKNOWLEDGED"}, {several[2], "NOT_ACKNOWLEDGED"}},
	})
	b.sends("one of three acknowledged", b.high, several...)
	b.high.behave(receivesBundle)
	b.run("the other two", b.high, promoted{acknowledged: []outboxPack{several[0], several[2]}})
	b.sends("the other two", b.high, several[0], several[2])
	b.nothing("after all three")
}

// untrustedHigh: a server the program cannot authenticate gets no byte.
func untrustedHigh(t testing.TB, prog judge.Program) {
	t.Helper()
	b := newPromotionBench(t, prog)
	b.accepted("the accepted case")
	start := func(identity netkit.Identity) *judgeHigh {
		return b.newHigh(netkit.ServerConfig{Identity: identity})
	}
	type server struct {
		label, code string
		high        *judgeHigh
		peer        peerFlags
		now         uint64
	}
	var servers []server
	named := netkit.Names(netkit.HighDropName)
	another := start(b.ca.Server(t, named))
	servers = append(servers, server{label: "another certificate than --server-cert", code: "SERVER_UNTRUSTED",
		high: another, peer: peer(another.server.URL, b.ca, b.server, b.client)})
	elsewhere := netkit.NewAuthority(t, "another CA")
	foreign := start(elsewhere.Server(t, named))
	servers = append(servers, server{label: "--server-cert not issued by --server-ca", code: "SERVER_UNTRUSTED",
		high: foreign, peer: peer(foreign.server.URL, b.ca, foreign.identity, b.client)})
	host := start(b.ca.Server(t, named, netkit.OnlyAddress("127.0.0.2")))
	servers = append(servers, server{label: "--server-cert for another address", code: "SERVER_UNTRUSTED",
		high: host, peer: peer(host.server.URL, b.ca, host.identity, b.client)})
	expired := start(b.ca.Server(t, named, netkit.Expired()))
	asGiven := peer(expired.server.URL, b.ca, expired.identity, b.client)
	servers = append(servers,
		server{label: "an expired --server-cert", code: "SERVER_UNTRUSTED", high: expired, peer: asGiven},
		server{label: "an expired --server-cert, with --now inside its validity", code: "SERVER_UNTRUSTED",
			high: expired, peer: asGiven, now: wallClock() - 24*3600})
	old := b.newHigh(netkit.ServerConfig{OldTLS: true})
	servers = append(servers, server{label: "a server that offers at most TLS 1.2", code: "SERVER_UNAVAILABLE",
		high: old, peer: b.to(old)})
	for _, s := range servers {
		e := b.entry(b.lowPack(s.label))
		b.add(e)
		normal := b.now
		if s.now != 0 {
			b.now = s.now
		}
		b.runWith(s.label, s.peer, promoted{pending: []pendingEntry{{e, s.code}}})
		s.high.server.Silent(t, s.label)
		b.now = max(b.now, normal)
		label := s.label + ": then the right server"
		// The promotion record was made at the first run, whatever its time was,
		// and is sent as it is.
		b.run(label, b.high, promoted{acknowledged: []outboxPack{e}})
		b.sendsMadeAt(label, b.high, e)
		b.nothing(label + ": the run after")
		s.high.server.Silent(t, label+": nothing took another route")
	}
}

// misnamedHigh: promotion sends nothing to a server whose certificate, the very
// one it was given and good in all else, does not name HIGH-DROP alone.
func misnamedHigh(t testing.TB, prog judge.Program) {
	t.Helper()
	b := newPromotionBench(t, prog)
	b.accepted("the accepted case")
	e := b.entry(b.lowPack("misnamed servers"))
	b.add(e)
	for _, c := range misnamedFor(netkit.HighDropName) {
		d := b.newHigh(netkit.ServerConfig{Identity: b.ca.Server(t, netkit.Names(c.names...))})
		b.runWith(c.label, b.to(d), promoted{pending: []pendingEntry{{e, "SERVER_UNTRUSTED"}}})
		d.server.Silent(t, c.label)
	}
	label := "the right server after the misnamed ones"
	b.run(label, b.high, promoted{acknowledged: []outboxPack{e}})
	b.sendsMadeAt(label, b.high, e)
	b.nothing(label + ": the run after")
}

// sendsMadeAt is sends for an entry whose promotion record was made by a run
// whose bytes no server saw: its time is that of that run, which is not judged
// here.
func (b *promotionBench) sendsMadeAt(label string, d *judgeHigh, e outboxPack) {
	b.t.Helper()
	requests := d.server.Requests(b.t)
	if len(requests) != d.seen+1 {
		b.sends(label, d, e)
		return
	}
	_, _, promotion, err := contract.ParseBundle(requests[len(requests)-1].Body)
	if err == nil {
		b.records[e.p.id()] = promotion
	}
	b.sends(label, d, e)
}

// relay stands between promotion and a real HIGH-DROP: it passes each bundle on
// as the promotion identity, answers what HIGH-DROP answered, and keeps what was
// sent.
type relay struct {
	mu     sync.Mutex
	bodies [][]byte
	failed error
}

// throughReceivers: from a real LOW-DROP's collection to a real HIGH-DROP's
// receipt, nothing of the provenance changes.
func throughReceivers(t testing.TB, prog, receiver judge.Program) {
	t.Helper()
	w := newWorld(t)
	ca := netkit.NewAuthority(t, "promotion through receivers CA")
	lowDrop := newDropBench(t, receiver, w, ca, false)
	highDrop := newDropBench(t, receiver, w, ca, true)
	highDrop.promoter = lowDrop.promoter
	lowDrop.startServing("through receivers: LOW-DROP starts")
	highDrop.startServing("through receivers: HIGH-DROP starts")

	b := &promotionBench{netBench: newNetBench(t, prog), world: w, now: testTime, ca: ca,
		records: map[string][]byte{}, client: lowDrop.promoter}
	b.appliance = b.file("appliance", w.appliance(records.LowDrop, promotionLimit).Bytes())
	b.prog.Secrets.Include(b.secrets)
	b.givenKey(w.promotionKey.Seed())
	b.signingKey = b.file("promotion.key", w.promotionKey.Seed())
	b.outbox, b.state = lowDrop.outbox, b.directory("state")
	b.server = ca.Server(t, netkit.Names(netkit.HighDropName))

	eligible := b.lowPack("through the receivers")
	only := b.lowPack("through the receivers, for LOW alone", low)
	lowReceipt := lowDrop.collects("through receivers: LOW-DROP collects", eligible)
	lowDrop.collects("through receivers: LOW-DROP collects one for LOW alone", only)
	entry := outboxPack{p: eligible, receipt: lowDrop.outboxFile(eligible.id(), "receipt.cose")}
	if !bytes.Equal(entry.receipt, lowReceipt) {
		t.Fatalf("through receivers: the outbox holds another receipt than LOW-DROP serves")
	}

	var passed relay
	target, err := url.Parse("https://" + highDrop.address)
	if err != nil {
		t.Fatalf("preparing the test: %v", err)
	}
	onward := netkit.Client{Address: target.Host, Roots: ca, Server: highDrop.server, Identity: &highDrop.promoter}
	middle := b.newHigh(netkit.ServerConfig{})
	middle.behave(func(x *netkit.Exchange) {
		body, err := x.ReadAll()
		if err != nil {
			return
		}
		passed.mu.Lock()
		defer passed.mu.Unlock()
		passed.bodies = append(passed.bodies, body)
		ctx, cancel := context.WithTimeout(context.Background(), netkit.Wait)
		defer cancel()
		response, err := onward.Exchange(ctx, x.Request().Method, x.Request().Target,
			x.Request().Header.Get("Content-Type"), body)
		if err != nil {
			passed.failed = err
			return
		}
		reply(x, netkit.Answer{Status: response.Status, ContentType: response.Header.Get("Content-Type"),
			Body: response.Body})
	})
	label := "through receivers: promotion"
	b.runWith(label, b.to(middle), promoted{
		acknowledged: []outboxPack{entry}, ineligible: []outboxPack{{p: only}},
	})
	b.sends(label, middle, entry)
	passed.mu.Lock()
	bodies, failed := slices.Clone(passed.bodies), passed.failed
	passed.mu.Unlock()
	if failed != nil || len(bodies) != 1 {
		t.Fatalf("%s: %d bundle(s) went to HIGH-DROP: %v", label, len(bodies), failed)
	}
	_, _, promotion, err := contract.ParseBundle(bodies[0])
	if err != nil {
		t.Fatalf("%s: %v", label, err)
	}
	// HIGH-DROP's receipt names the originals and the promotion that was sent,
	// and it holds nothing of the package for LOW alone.
	highDrop.signs("through receivers: HIGH-DROP's receipt",
		signed{p: eligible, outcome: records.Collected, promotion: records.Digest(promotion)})
	b.runWith("through receivers: the run after", b.to(middle), promoted{ineligible: []outboxPack{{p: only}}})
	b.sends("through receivers: the run after", middle)
	highDrop.unchanged("through receivers: nothing more at HIGH-DROP")
	lowDrop.unchanged("through receivers: LOW-DROP is as it was")
	lowDrop.stop("through receivers: LOW-DROP ends")
	highDrop.stop("through receivers: HIGH-DROP ends")
}
