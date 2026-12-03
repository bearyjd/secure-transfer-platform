package acceptance

import (
	"testing"

	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/contract"
	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/judge"
	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/netkit"
	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/records"
)

// Test_AT_27: a receiver given an oversized or incomplete package rejects it and
// never marks it complete (docs/ACCEPTANCE.md section 7): a direct upload at
// each drop, and a promotion bundle at HIGH-DROP. The limit is the appliance
// file's max_package_size, set below the parser ceiling here.
//
// Keeping nothing of an oversized package is provisional
// (docs/requests/T-005.md, item 9). No test can show that a receiver keeps no
// byte of what it refuses: only the receipts, the outbox and the free id are
// seen.
func Test_AT_27(t *testing.T) { at27(t, judge.Build(t, receiverPackage)) }

func at27(t testing.TB, prog judge.Program) {
	for _, isHigh := range []bool{true, false} {
		b := startDrop(t, prog, isHigh)
		oversized(b)
		refusedHeads(b)
		cutShort(b)
		stoppedBodies(b)
		killedWhileArriving(b)
		ciphertextMismatch(b)
		if isHigh {
			oversizedAndIncompleteBundles(b)
		}
		b.stop(b.name() + ": the end")
		killedWithALargeBody(t, prog, isHigh)
	}
}

// ofLength is a package of the drop's route of exactly the length.
func (b *dropBench) ofLength(seed string, length uint64) pack {
	b.t.Helper()
	return b.packOfLength(b.t, b.name()+" "+seed, b.route, int(length)) //nolint:gosec // A small length.
}

// refusedHeads: steps 1 to 3 of sections 7.4 and 7.7, which look at the head of
// the request alone, in order: a declared length, then the content type and no
// content encoding, then the length against the ceiling. A refused request is
// answered with its code, leaves no receipt and no outbox entry, and the good
// request after it is collected.
func refusedHeads(b *dropBench) {
	b.t.Helper()
	type endpoint struct {
		a       asker
		path    string
		kind    string
		ceiling int64
		body    func(label string) []byte
	}
	endpoints := []endpoint{{b.theGateway(), directPath, octets, int64(records.ParserCeiling), //nolint:gosec // A constant.
		func(label string) []byte { return b.unusedParcel(label).bytes }}}
	if b.high {
		endpoints = append(endpoints, endpoint{b.thePromotion(), promotionPath, cbor, int64(contract.BundleLimit),
			func(label string) []byte { return b.bundleOf(b.unusedLow(label)).all }})
	}
	chunked := "Transfer-Encoding: chunked"
	gzip := "Content-Encoding: gzip"
	for _, e := range endpoints {
		for _, c := range []struct {
			label  string
			kind   string
			length int64 // -1: none declared, -2: the body's
			extra  []string
			status int
			code   string
		}{
			{"no declared length", e.kind, -1, []string{chunked}, 411, "LENGTH_REQUIRED"},
			{"no declared length and another content type", "text/plain", -1, []string{chunked}, 411, "LENGTH_REQUIRED"},
			{"no declared length and a content encoding", e.kind, -1, []string{chunked, gzip}, 411, "LENGTH_REQUIRED"},
			{"no declared length and no content type", "", -1, []string{chunked}, 411, "LENGTH_REQUIRED"},
			{"another content type", "text/plain", -2, nil, 415, "UNSUPPORTED_MEDIA_TYPE"},
			{"the other endpoint's content type", otherKind(e.kind), -2, nil, 415, "UNSUPPORTED_MEDIA_TYPE"},
			{"no content type", "", -2, nil, 415, "UNSUPPORTED_MEDIA_TYPE"},
			{"a content encoding", e.kind, -2, []string{gzip}, 415, "UNSUPPORTED_MEDIA_TYPE"},
			{"another content type and a content encoding", "text/plain", -2, []string{gzip}, 415, "UNSUPPORTED_MEDIA_TYPE"},
			{"another content type and a length over the ceiling", "text/plain", e.ceiling + 1, nil, 415,
				"UNSUPPORTED_MEDIA_TYPE"},
			{"a content encoding and a length over the ceiling", e.kind, e.ceiling + 1, []string{gzip}, 415,
				"UNSUPPORTED_MEDIA_TYPE"},
		} {
			label := b.name() + ": " + e.a.who + ": " + c.label
			body := e.body(label)
			length, send := c.length, c.length == -2
			if send {
				length = int64(len(body))
			}
			conn := b.client(e.a.identity).Dial(b.t)
			if err := conn.Head("POST", e.path, c.kind, length, c.extra...); err != nil {
				b.t.Fatalf("%s: sending the head: %v", label, err)
			}
			if send {
				// A receiver may answer, and stop reading, before the body is
				// written; a write that fails says nothing.
				_ = conn.Write(body)
			}
			response, err := conn.Response()
			conn.Disconnect()
			answerIs(b.t, label, response, err, c.status, map[string]any{"code": c.code})
			b.unchanged(label)
			e.a.good(label + ": then its own request")
		}
	}
}

// otherKind is the content type of the other ingest endpoint.
func otherKind(kind string) string {
	if kind == octets {
		return cbor
	}
	return octets
}

func oversized(b *dropBench) {
	b.t.Helper()
	n := b.name()
	b.collects(n+": a package exactly at the limit", b.ofLength("exactly at the limit", dropLimit))
	for _, over := range []uint64{dropLimit + 1, 20 * dropLimit} {
		label := n + ": a package of " + decimal(over) + " bytes over the limit of " + decimal(dropLimit)
		p := b.ofLength("over by "+decimal(over), over)
		b.refusesBody(label, p.bytes, 413, "PACKAGE_OVER_LIMIT")
		b.refusesBody(label+", again", p.bytes, 413, "PACKAGE_OVER_LIMIT")
		b.goodUnder(label, p, 300)
	}
	// A length over the parser ceiling is refused without waiting for the body.
	for _, length := range []int64{records.ParserCeiling + 1, 1 << 40} {
		label := n + ": a Content-Length of " + decimal(uint64(length)) //nolint:gosec // Positive.
		conn := b.client(&b.gateway).Dial(b.t)
		if err := conn.Head("POST", directPath, octets, length); err != nil {
			b.t.Fatalf("%s: sending the head: %v", label, err)
		}
		response, err := conn.Response()
		conn.Disconnect()
		answerIs(b.t, label+", answered before any body", response, err, 413, map[string]any{"code": "TOO_LARGE"})
		b.unchanged(label)
		b.good(label)
	}
}

// cutShort sends packages that are not whole, as they are.
func cutShort(b *dropBench) {
	b.t.Helper()
	n := b.name()
	for _, c := range []struct {
		label string
		keep  func(length int) int
	}{
		{"without its last byte", func(l int) int { return l - 1 }},
		{"cut in half", func(l int) int { return l / 2 }},
		{"with its first ten bytes alone", func(int) int { return 10 }},
		{"that is empty", func(int) int { return 0 }},
	} {
		label := n + ": a package " + c.label + ", sent whole as it is"
		p := b.routePackage("cut " + c.label)
		b.refusesBody(label, p.bytes[:c.keep(len(p.bytes))], 422, "MALFORMED")
		b.goodUnder(label, p, 300)
	}
}

// stopped sends the head of an upload, part of its body, and closes the
// client's side for writing.
func (b *dropBench) stopped(label string, identity *netkit.Identity, path, kind string, body []byte, sent int) {
	b.t.Helper()
	conn := b.client(identity).Dial(b.t)
	defer conn.Disconnect()
	err := conn.Head("POST", path, kind, int64(len(body)))
	if err == nil && sent > 0 {
		err = conn.Write(body[:sent])
	}
	if err == nil {
		err = conn.CloseWrite()
	}
	if err != nil {
		b.t.Fatalf("%s: sending part of a body: %v", label, err)
	}
	response, err := conn.Response()
	answerIs(b.t, label, response, err, 400, map[string]any{"code": "INCOMPLETE"})
	b.unchanged(label)
}

func stoppedBodies(b *dropBench) {
	b.t.Helper()
	n := b.name()
	for _, c := range []struct {
		label string
		sent  func(length int) int
	}{
		{"before its first byte", func(int) int { return 0 }},
		{"half way", func(l int) int { return l / 2 }},
		{"one byte early", func(l int) int { return l - 1 }},
	} {
		label := n + ": a body that stops " + c.label
		p := b.routePackage("stops " + c.label)
		b.stopped(label, &b.gateway, directPath, octets, p.bytes, c.sent(len(p.bytes)))
		b.collects(label+": then the whole package", p)
	}
	// A body that declares more than the whole package it holds is not complete.
	label := n + ": a whole package declared longer than it is"
	p := b.routePackage("declared longer")
	conn := b.client(&b.gateway).Dial(b.t)
	err := conn.Head("POST", directPath, octets, int64(len(p.bytes))+1)
	if err == nil {
		err = conn.Write(p.bytes)
	}
	if err == nil {
		err = conn.CloseWrite()
	}
	if err != nil {
		b.t.Fatalf("%s: sending: %v", label, err)
	}
	response, err := conn.Response()
	conn.Disconnect()
	answerIs(b.t, label, response, err, 400, map[string]any{"code": "INCOMPLETE"})
	b.unchanged(label)
	b.collects(label+": then the package", p)
}

// killedWhileArriving kills the receiver while a body is arriving: it holds
// nothing of it, and takes the whole package afterwards.
func killedWhileArriving(b *dropBench) {
	b.t.Helper()
	n := b.name()
	for _, c := range []struct {
		label string
		sent  func(length int) int
	}{
		{"half of the body", func(l int) int { return l / 2 }},
		{"all but the last byte", func(l int) int { return l - 1 }},
	} {
		label := n + ": killed after " + c.label
		p := b.ofLength("killed after "+c.label, dropLimit)
		conn := b.client(&b.gateway).Dial(b.t)
		err := conn.Head("POST", directPath, octets, int64(len(p.bytes)), "Expect: 100-continue")
		if err == nil {
			// The receiver asks for the body: it is reading it.
			err = conn.Continue()
		}
		if err == nil {
			err = conn.Write(p.bytes[:c.sent(len(p.bytes))])
		}
		if err != nil {
			b.t.Fatalf("%s: sending part of a body: %v", label, err)
		}
		b.kill(label)
		conn.Disconnect()
		b.now += 100
		b.startServing(label + ": started again")
		b.unchangedAfterKill(label + ": no receipt")
		b.collects(label+": then the whole package", p)
	}
}

// largeLimit is the max_package_size of the receiver of the case below, far
// more than a connection holds on its way.
const largeLimit = uint64(8 << 20)

// killedWithALargeBody kills the receiver when all but the last byte of a large
// body has been sent: so much cannot be sent to a receiver that is not reading
// it, so it has taken most of it.
func killedWithALargeBody(t testing.TB, prog judge.Program, isHigh bool) {
	t.Helper()
	w := newWorld(t)
	b := newDropBench(t, prog, w, netkit.NewAuthority(t, "receiver test CA"), isHigh)
	role := records.LowDrop
	if isHigh {
		role = records.HighDrop
	}
	b.appliance = b.file("appliance-large", w.appliance(role, largeLimit).Bytes())
	b.startServing("the start with a larger limit")
	n := b.name()
	b.good(n + ": the accepted case with a larger limit")
	label := n + ": killed with most of a large body taken"
	p := b.ofLength("a large body", largeLimit)
	conn := b.client(&b.gateway).Dial(b.t)
	err := conn.SendWindow(64 << 10)
	if err == nil {
		err = conn.Head("POST", directPath, octets, int64(len(p.bytes)), "Expect: 100-continue")
	}
	if err == nil {
		err = conn.Continue()
	}
	if err == nil {
		err = conn.Write(p.bytes[:len(p.bytes)-1])
	}
	if err != nil {
		t.Fatalf("%s: sending part of a body: %v", label, err)
	}
	b.kill(label)
	conn.Disconnect()
	b.now += 100
	b.startServing(label + ": started again")
	b.unchangedAfterKill(label + ": no receipt")
	b.collects(label+": then the whole package", p)
	b.stop(label)
}

func ciphertextMismatch(b *dropBench) {
	b.t.Helper()
	n := b.name()
	p := b.routePackage("mismatched")
	label := n + ": a ciphertext that does not match its signed manifest"
	b.quarantines(label, p.corrupted(0), "INCONSISTENT")
	b.quarantines(label+", again", p.corrupted(0), "INCONSISTENT")
	b.collects(label+": then the good package", p)
	b.quarantines(label+", after the good one is collected", p.corrupted(1), "INCONSISTENT")
	b.duplicate(label+": the good package again", p)
}

// refusesBundle sends a bundle HIGH-DROP must refuse.
func (b *dropBench) refusesBundle(label string, body []byte, status int, code string) {
	b.t.Helper()
	response, err := b.asPromotion(body)
	answerIs(b.t, label, response, err, status, map[string]any{"code": code})
	b.unchanged(label)
}

func oversizedAndIncompleteBundles(b *dropBench) {
	b.t.Helper()
	lowPack := func(seed string, length uint64) pack {
		return b.packOfLength(b.t, "bundle "+seed, low, int(length)) //nolint:gosec // A small length.
	}
	goodBundle := func(label string) {
		b.t.Helper()
		b.received(label+": a good bundle", b.bundleOf(b.pack("bundle "+label, low, 300)))
	}
	b.received("a bundle: the accepted case", b.bundleOf(b.pack("bundle accepted", low, 300)))
	b.received("a bundle whose package is exactly at the limit",
		b.bundleOf(lowPack("exactly at the limit", dropLimit)))
	for _, over := range []uint64{dropLimit + 1, 10 * dropLimit} {
		label := "a good bundle whose package is " + decimal(over) + " bytes over the limit"
		bun := b.bundleOf(lowPack("over by "+decimal(over), over))
		b.refusesBundle(label, bun.all, 413, "PACKAGE_OVER_LIMIT")
		goodBundle(label)
	}
	for _, c := range []struct {
		label string
		sent  func(length int) int
	}{
		{"before its first byte", func(int) int { return 0 }},
		{"half way", func(l int) int { return l / 2 }},
		{"one byte early", func(l int) int { return l - 1 }},
	} {
		label := "a bundle body that stops " + c.label
		bun := b.bundleOf(b.pack("bundle stops "+c.label, low, 300))
		b.stopped(label, &b.promoter, promotionPath, cbor, bun.all, c.sent(len(bun.all)))
		b.received(label+": then the whole bundle", bun)
	}
	for _, c := range []struct {
		label string
		keep  func(bundle) int
	}{
		{"without its last byte", func(x bundle) int { return len(x.all) - 1 }},
		{"cut in half", func(x bundle) int { return len(x.all) / 2 }},
		{"without its promotion record", func(x bundle) int { return len(x.all) - len(x.promotion) }},
		{"that is empty", func(bundle) int { return 0 }},
	} {
		label := "a bundle " + c.label + ", sent whole as it is"
		bun := b.bundleOf(b.pack("bundle cut "+c.label, low, 300))
		b.refusesBundle(label, bun.all[:c.keep(bun)], 422, "BAD_BUNDLE")
		b.received(label+": then the whole bundle", bun)
	}
}
