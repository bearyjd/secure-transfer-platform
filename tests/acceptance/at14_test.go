package acceptance

import (
	"errors"
	"testing"

	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/judge"
	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/netkit"
	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/records"
)

// Test_AT_14: a conflicting package with the same id is rejected or quarantined
// (docs/ACCEPTANCE.md section 7). Other bytes under a collected id are held
// apart with a QUARANTINED receipt, and change nothing that was collected.
//
// Two further groups of cases are judged under this id because no other id is
// about them, a provisional choice (docs/requests/T-005.md, items 17 and 20):
// the receiver's own checks of a manifest and its route, and who may connect.
// The certificate and TLS rules among them are cryptographic choices that need a
// person (items 1 and 2).
func Test_AT_14(t *testing.T) {
	t.Parallel()
	at14(t, judge.Build(t, receiverPackage))
}

func at14(t testing.TB, prog judge.Program) {
	for _, isHigh := range []bool{true, false} {
		b := startDrop(t, prog, isHigh)
		conflicts(b)
		conflictsAtOnce(b)
		manifestsRefused(b)
		routesRefused(b)
		mismatchesRefused(b)
		refusedAfterCollected(b)
		whoMayConnect(b)
		b.stop(b.name() + ": the end")
	}
	roleCertificates(t, prog)
}

// under is another good package of the drop's route under the id of p.
func (b *dropBench) under(seed string, p pack) pack {
	return b.routePackage(seed, func(m *records.Manifest) { m.TransferID = p.manifest.TransferID })
}

// conflicts: other bytes under a collected id.
func conflicts(b *dropBench) {
	b.t.Helper()
	n := b.name()
	first := b.routePackage("the first under its id")
	b.collects(n+": the accepted case", first)
	second := b.under("the second under that id", first)
	b.quarantines(n+": a second package under a collected id", second, "CONFLICT")
	b.duplicate(n+": the first again", first)
	b.quarantines(n+": the second again", second, "CONFLICT")
	// The same ciphertext under another signed manifest is other bytes too.
	third := signedPack(b.sourceKey, b.name()+" the first under its id", b.route, 300,
		func(m *records.Manifest) { m.ProcessedAt++ })
	b.register(&third)
	b.quarantines(n+": the first's ciphertext under another manifest", third, "CONFLICT")
	b.restart(n + ": a restart after the conflicts")
	b.quarantines(n+": the second after a restart", second, "CONFLICT")
	b.duplicate(n+": the first after a restart", first)
	// Killed after the answer to a conflict: its receipt is stored.
	fourth := b.under("the fourth under that id", first)
	b.killedAfter(n+": a conflict answered before a kill",
		signed{p: fourth, outcome: records.Quarantined, reason: "CONFLICT"})
	b.duplicate(n+": the first after the kill", first)
	b.good(n + ": after the conflicts")
}

func conflictsAtOnce(b *dropBench) {
	b.t.Helper()
	n := b.name()
	for i := range rounds {
		label := n + ": two packages under a new id at once, round " + decimal(uint64(i+1))
		one := b.routePackage("at once " + decimal(uint64(i)))
		two := b.under("at once, the other "+decimal(uint64(i)), one)
		winner, loser := b.together(label, one, two)
		won, lost := one, two
		if winner.Status != 200 {
			won, lost, winner, loser = two, one, loser, winner
		}
		b.answered(label+": exactly one is collected", winner, nil, records.Collected, won)
		b.answered(label+": the other is a conflict", loser, nil, records.Quarantined, lost, "CONFLICT")
		b.signs(label, signed{p: won, outcome: records.Collected},
			signed{p: lost, outcome: records.Quarantined, reason: "CONFLICT"})
		b.duplicate(label+": the collected one again", won)
	}
	b.good(n + ": after the uploads at once")
}

// manifestsRefused: a package whose manifest does not verify gets no receipt,
// and claims no id.
func manifestsRefused(b *dropBench) {
	t := b.t
	t.Helper()
	n := b.name()
	stranger := records.NewSigningKey(t)
	type refusal struct {
		label, code string
		p           pack
	}
	cases := []refusal{
		{"a manifest with a changed signature", "BAD_SIGNATURE", b.routePackage("signature").forged()},
		{"a manifest signed by a key that is not trusted", "UNTRUSTED_KEY",
			signedPack(stranger, n+" untrusted", b.route, 300)},
		{"a manifest whose source is not the key's appliance", "ISSUER_MISMATCH",
			b.routePackage("issuer", func(m *records.Manifest) { m.Source = otherSource })},
		{"a HIGH manifest with a LOW recipient", "INCONSISTENT",
			b.pack(n+" high with low", high, 300, func(m *records.Manifest) { m.Recipients = []string{high, low} })},
	}
	if b.high {
		for _, k := range []struct {
			purpose string
			key     records.SigningKey
		}{{records.PromotionSigning, b.promotionKey}, {records.ReceiptSigningLow, b.lowReceiptKey}} {
			cases = append(cases, refusal{"a manifest signed by a key trusted only as " + k.purpose, "UNTRUSTED_KEY",
				signedPack(k.key, n+" "+k.purpose, high, 300, func(m *records.Manifest) { m.Source = lowDropID })})
		}
	}
	for _, c := range cases {
		label := n + ": " + c.label
		b.register(&c.p)
		b.refusesBody(label, c.p.bytes, 422, c.code)
		b.refusesBody(label+", again", c.p.bytes, 422, c.code)
		b.goodUnder(label, c.p, 300)
	}
}

// routesRefused: each drop collects its own route and keeps nothing of the
// other.
func routesRefused(b *dropBench) {
	b.t.Helper()
	n := b.name()
	other := low
	if !b.high {
		other = high
	}
	var cases []pack
	if b.high {
		cases = []pack{
			b.pack(n+" LOW for LOW", low, 300, func(m *records.Manifest) { m.Recipients = []string{low} }),
			b.pack(n+" LOW for both", low, 300),
		}
	} else {
		cases = []pack{b.pack(n+" HIGH", high, 300)}
	}
	for i, p := range cases {
		label := n + ": a good " + other + " package, case " + decimal(uint64(i+1))
		b.refusesBody(label, p.bytes, 422, "WRONG_ROUTE")
		b.refusesBody(label+", again", p.bytes, 422, "WRONG_ROUTE")
		b.goodUnder(label, p, 300)
	}
}

// mismatchesRefused: a ciphertext that does not match its manifest is held with
// a receipt only if the package would otherwise be collected here.
func mismatchesRefused(b *dropBench) {
	b.t.Helper()
	n := b.name()
	other := low
	if !b.high {
		other = high
	}
	wrongRoute := b.pack(n+" other route, mismatched", other, 300).corrupted(5)
	over := b.pack(n+" over the limit, mismatched", b.route, int(dropLimit)).corrupted(5)
	for _, c := range []struct {
		label string
		p     pack
	}{
		{n + ": a package of the other route whose ciphertext does not match", wrongRoute},
		{n + ": a package over the limit whose ciphertext does not match", over},
	} {
		b.refusesBody(c.label, c.p.bytes, 422, "INCONSISTENT")
		b.goodUnder(c.label, c.p, 300)
	}
}

// refusedAfterCollected: what fails a check does not conflict with what is
// collected.
func refusedAfterCollected(b *dropBench) {
	b.t.Helper()
	n := b.name()
	p := b.routePackage("collected, then others under its id")
	b.collects(n+": the accepted case", p)
	forged := b.under("forged under a collected id", p).forged()
	b.refusesBody(n+": a changed signature under a collected id", forged.bytes, 422, "BAD_SIGNATURE")
	other := low
	if !b.high {
		other = high
	}
	elsewhere := b.pack(n+" other route under a collected id", other, 300,
		func(m *records.Manifest) { m.TransferID = p.manifest.TransferID })
	b.refusesBody(n+": another route under a collected id", elsewhere.bytes, 422, "WRONG_ROUTE")
	b.duplicate(n+": the collected package again", p)
	b.good(n + ": after the refusals under a collected id")
}

// noAnswer fails the test unless a request got no HTTP answer at all.
func noAnswer(t testing.TB, label string, response netkit.Response, err error) {
	t.Helper()
	switch {
	case err == nil:
		t.Fatalf("%s: no HTTP answer may be given, but the answer is %v", label, response.Describe())
	case !errors.Is(err, netkit.ErrNoAnswer):
		t.Fatalf("%s: no HTTP answer may be given: %v", label, err)
	}
}

// whoMayConnect: a client the receiver has not been given is refused in the
// handshake.
func whoMayConnect(b *dropBench) {
	t := b.t
	t.Helper()
	n := b.name()
	x := b.routePackage("collected before the strangers")
	b.collects(n+": the accepted case", x)
	second := b.under("a stranger's second package", x)
	fresh := b.routePackage("a stranger's new package")
	stranger := b.ca.Client(t, "gateway", netkit.ForDrop(t, b.dropName()))
	for _, request := range []struct {
		label, method, path, kind string
		body                      []byte
		role                      *netkit.Identity
	}{
		{"a second package under a collected id", "POST", directPath, octets, second.bytes, &b.gateway},
		{"a package under a new id", "POST", directPath, octets, fresh.bytes, &b.gateway},
		{"the list of receipts", "GET", receiptsPath, "", nil, &b.management},
		{"one id's receipts", "GET", receiptsPath + "/" + x.id(), "", nil, &b.management},
	} {
		for _, who := range []struct {
			label  string
			client netkit.Client
		}{
			{"with no certificate", b.client(nil)},
			{"with an issued certificate of the gateway's subject", b.client(&stranger)},
			{"with its role certificate and at most TLS 1.2", func() netkit.Client {
				c := b.client(request.role)
				c.OldTLS = true
				return c
			}()},
		} {
			label := n + ": " + request.label + " " + who.label
			response, err := who.client.Do(t, request.method, request.path, request.kind, request.body)
			noAnswer(t, label, response, err)
		}
	}
	b.unchanged(n + ": after the clients that were refused")
	b.quarantines(n+": then the gateway's second package", second, "CONFLICT")
	b.collects(n+": then the gateway's new package", fresh)
}

// roleCertificates: a receiver judges the certificate a client shows also when
// it is the very one it was given.
func roleCertificates(t testing.TB, prog judge.Program) {
	t.Helper()
	for _, isHigh := range []bool{true, false} {
		b := startDrop(t, prog, isHigh)
		n := b.name()
		b.good(n + ": the accepted case")
		b.stop(n)
		elsewhere := netkit.NewAuthority(t, "another CA")
		expired := b.ca.Client(t, "gateway", netkit.Expired(), netkit.ForDrop(t, b.dropName()))
		inside := wallClock() - 24*3600
		for _, c := range []struct {
			label    string
			identity netkit.Identity
			now      uint64
		}{
			{"a gateway certificate --client-ca did not issue", elsewhere.Client(t, "gateway", netkit.ForDrop(t, b.dropName())), testTime},
			{"an expired gateway certificate", expired, testTime},
			{"an expired gateway certificate, with --now inside its validity", expired, inside},
		} {
			label := n + ": " + c.label
			good, goodFile, goodNow := b.gateway, b.gatewayFile, b.now
			b.gateway, b.gatewayFile, b.now = c.identity, b.file("bad-gateway.pem", c.identity.PEM), c.now
			b.startServing(label + ": the receiver starts")
			p := b.routePackage(c.label)
			response, err := b.asGateway(p.bytes)
			noAnswer(t, label, response, err)
			b.unchanged(label + ": no receipt")
			b.stop(label)
			b.gateway, b.gatewayFile, b.now = good, goodFile, goodNow+100
			b.startServing(label + ": started again with a good certificate")
			b.collects(label+": the package, then", p)
			b.stop(label)
		}
	}
}
