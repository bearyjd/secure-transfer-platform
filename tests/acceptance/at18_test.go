package acceptance

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/judge"
	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/netkit"
	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/records"
)

// Test_AT_18: an invalid delivery receipt is not trusted (docs/ACCEPTANCE.md
// section 9). CONTROL records a receipt only if it verifies against a trusted
// receipt key for its collection and matches an authorization it issued; it
// takes receipts only from the HIGH-DROP it can authenticate, in the one answer
// of the interface; and two HIGH collections that disagree show CONFLICT.
//
// Which valid receipts are refused and CONTROL's states are provisional
// (docs/requests/T-005.md, items 15, 16 and 18).
func Test_AT_18(t *testing.T) {
	t.Parallel()
	at18(t, judge.Build(t, controlPackage))
}

func at18(t testing.TB, prog judge.Program) {
	receiptsRefused(t, prog)
	serversRefused(t, prog)
	misnamedLists(t, prog)
	answersRefused(t, prog)
	receiptsThatDisagree(t, prog)
}

func receiptsRefused(t testing.TB, prog judge.Program) {
	t.Helper()
	b := newControlBench(t, prog)
	b.reconciles("the accepted case")
	waiting := b.issue("a transfer that waits", high, testTime)
	other := b.issue("another transfer", high, testTime)
	lowOne := b.issue("a LOW transfer", low, testTime)
	lowCollectedOne := b.issue("a LOW transfer collected at LOW", low, testTime)
	b.holdsStates("issued, with no receipt")
	b.sync("the accepted case at LOW",
		[][]byte{b.receipt(lowCollectedOne, low, records.Direct, records.Collected)},
		takes(lowCollectedOne, low, records.Collected))
	b.becomes(lowCollectedOne, lowCollected)
	b.holdsStates("the accepted case at LOW")
	stranger := records.NewSigningKey(t)
	never := issued{id: records.NewTransferID("never issued"), route: high, envelope: waiting.envelope}
	signedBy := func(key records.SigningKey, change func(*records.Receipt)) []byte {
		r := records.Receipt{
			TransferID: waiting.id, Receiver: highDropID, Collection: high, Ingest: records.Direct,
			OriginalRoute: high, AuthorizationDigest: records.Digest(waiting.envelope),
			ManifestDigest: records.Digest(nil), CiphertextDigest: records.Digest(nil), ReceivedAt: testTime,
			Outcome: records.Collected,
		}
		if change != nil {
			change(&r)
		}
		return r.Signed(key)
	}
	good := b.highCollected(waiting)
	// A byte of the payload, which holds the transfer id.
	payloadOf := func(receipt []byte, a issued) []byte {
		return changed(receipt, strings.Index(string(receipt), string(a.id[:]))+3)
	}
	payload := payloadOf(good, waiting)
	// A receipt of a LOW collection, for a LOW authorization that waits.
	atLow := func(key records.SigningKey, change func(*records.Receipt)) []byte {
		r := receiptOf(lowOne, low, records.Direct, records.Collected)
		if change != nil {
			change(&r)
		}
		return r.Signed(key)
	}
	goodLow := atLow(b.lowReceiptKey, nil)
	neverLow := issued{id: records.NewTransferID("never issued at LOW"), route: low, envelope: lowOne.envelope}
	cases := []struct {
		label, code string
		receipt     []byte
	}{
		{"a payload byte changed", "BAD_SIGNATURE", payload},
		{"the signature changed", "BAD_SIGNATURE", changed(good, -1)},
		{"a key CONTROL does not trust", "UNTRUSTED_KEY", signedBy(stranger, nil)},
		{"the authorization key signing a receipt", "UNTRUSTED_KEY", signedBy(b.controlKey, nil)},
		{"a LOW receipt key signing a HIGH receipt", "ISSUER_MISMATCH", signedBy(b.lowReceiptKey, nil)},
		{"a receiver that is not the key's appliance", "ISSUER_MISMATCH",
			signedBy(b.highReceiptKey, func(r *records.Receipt) { r.Receiver = "high-drop-02" })},
		{"a LOW receipt key naming its own drop for a HIGH collection", "ISSUER_MISMATCH",
			signedBy(b.lowReceiptKey, func(r *records.Receipt) { r.Receiver = lowDropID })},
		{"an id never issued", "UNKNOWN_TRANSFER", b.highCollected(never)},
		{"an id never issued, with another digest", "UNKNOWN_TRANSFER",
			b.highCollected(never, func(r *records.Receipt) { r.AuthorizationDigest = records.Digest(nil) })},
		{"another authorization's digest", "AUTHORIZATION_MISMATCH",
			b.highCollected(waiting, func(r *records.Receipt) {
				r.AuthorizationDigest = records.Digest(other.envelope)
			})},
		{"another digest on a quarantine receipt", "AUTHORIZATION_MISMATCH",
			b.receipt(waiting, high, records.Direct, records.Quarantined, func(r *records.Receipt) {
				r.AuthorizationDigest = records.Digest(other.envelope)
			})},
		{"PROMOTED for a HIGH authorization", "ROUTE_MISMATCH",
			b.receipt(waiting, high, records.Promoted, records.Collected)},
		{"another digest and another route", "AUTHORIZATION_MISMATCH",
			b.receipt(waiting, high, records.Promoted, records.Collected, func(r *records.Receipt) {
				r.AuthorizationDigest = records.Digest(other.envelope)
			})},
		{"a direct HIGH receipt for a LOW authorization", "ROUTE_MISMATCH",
			b.receipt(lowOne, high, records.Direct, records.Collected)},
		{"a direct LOW receipt for a HIGH authorization", "ROUTE_MISMATCH",
			b.receipt(waiting, low, records.Direct, records.Collected)},
		// Every check is made of a LOW receipt too: it changes a state as well.
		{"a LOW receipt with a payload byte changed", "BAD_SIGNATURE", payloadOf(goodLow, lowOne)},
		{"a LOW receipt with the signature changed", "BAD_SIGNATURE", changed(goodLow, -1)},
		{"a LOW receipt by a key CONTROL does not trust", "UNTRUSTED_KEY", atLow(stranger, nil)},
		{"the authorization key signing a LOW receipt", "UNTRUSTED_KEY", atLow(b.controlKey, nil)},
		{"a HIGH receipt key signing a LOW receipt", "ISSUER_MISMATCH", atLow(b.highReceiptKey, nil)},
		{"a HIGH receipt key naming its own drop for a LOW collection", "ISSUER_MISMATCH",
			atLow(b.highReceiptKey, func(r *records.Receipt) { r.Receiver = highDropID })},
		{"a LOW receiver that is not the key's appliance", "ISSUER_MISMATCH",
			atLow(b.lowReceiptKey, func(r *records.Receipt) { r.Receiver = "low-drop-02" })},
		{"a LOW receipt for an id never issued", "UNKNOWN_TRANSFER",
			b.receipt(neverLow, low, records.Direct, records.Collected)},
		{"another authorization's digest on a LOW receipt", "AUTHORIZATION_MISMATCH",
			atLow(b.lowReceiptKey, func(r *records.Receipt) {
				r.AuthorizationDigest = records.Digest(other.envelope)
			})},
		{"another digest on a LOW quarantine receipt", "AUTHORIZATION_MISMATCH",
			b.receipt(lowOne, low, records.Direct, records.Quarantined, func(r *records.Receipt) {
				r.AuthorizationDigest = records.Digest(other.envelope)
			})},
	}
	for _, c := range cases {
		b.sync(c.label, [][]byte{c.receipt}, refusesWith(c.code))
		b.holdsStates(c.label + ": the state is unchanged")
		b.reconciles(c.label)
	}
	// All of them in one answer, each refused in its place.
	var all [][]byte
	var verdicts []verdict
	for _, c := range cases {
		all = append(all, c.receipt)
		verdicts = append(verdicts, refusesWith(c.code))
	}
	b.sync("every refused receipt in one answer", all, verdicts...)
	b.holdsStates("after every refused receipt")
	// Several good ones in one answer, in the order served.
	third := b.issue("a third transfer", high, testTime)
	b.sync("several good receipts", [][]byte{b.highCollected(third), good, b.highCollected(lowOne)},
		takes(third, high, records.Collected), takes(waiting, high, records.Collected),
		takes(lowOne, high, records.Collected))
	b.becomes(third, reconciled)
	b.becomes(waiting, reconciled)
	b.becomes(lowOne, reconciled)
	b.holdsStates("several good receipts")
	// What is recorded stays recorded when it is served no more, and when a
	// refused receipt is served about it.
	b.sync("an empty list", nil)
	b.holdsStates("recorded receipts that are not served again")
	b.sync("a refused receipt about a reconciled transfer", [][]byte{payload}, refusesWith("BAD_SIGNATURE"))
	b.holdsStates("after a refused receipt about a reconciled transfer")
}

// serversRefused: CONTROL takes nothing from a server it cannot authenticate.
func serversRefused(t testing.TB, prog judge.Program) {
	t.Helper()
	b := newControlBench(t, prog)
	b.reconciles("the accepted case")
	type server struct {
		label, code string
		list        *judgeList
		flags       [][2]string
	}
	var servers []server
	start := func(identity netkit.Identity) *judgeList {
		return b.newList(netkit.ServerConfig{Identity: identity})
	}
	add := func(label, code string, d *judgeList, p peerFlags) {
		servers = append(servers, server{label, code, d, b.syncFlags(p)})
	}
	named := netkit.Names(netkit.HighDropName)
	another := start(b.ca.Server(t, named))
	add("another certificate than --server-cert", "SERVER_UNTRUSTED", another,
		peer(another.server.URL, b.ca, b.server, b.client))
	elsewhere := netkit.NewAuthority(t, "another CA")
	foreign := start(elsewhere.Server(t, named))
	add("--server-cert not issued by --server-ca", "SERVER_UNTRUSTED", foreign,
		peer(foreign.server.URL, b.ca, foreign.identity, b.client))
	host := start(b.ca.Server(t, named, netkit.OnlyAddress("127.0.0.2")))
	add("--server-cert for another address", "SERVER_UNTRUSTED", host,
		peer(host.server.URL, b.ca, host.identity, b.client))
	expired := start(b.ca.Server(t, named, netkit.Expired()))
	add("an expired --server-cert", "SERVER_UNTRUSTED", expired,
		peer(expired.server.URL, b.ca, expired.identity, b.client))
	old := b.newList(netkit.ServerConfig{OldTLS: true})
	add("a server that offers at most TLS 1.2", "SERVER_UNAVAILABLE", old, b.to(old))
	for _, s := range servers {
		a := b.issue(s.label, high, testTime)
		s.list.say(listOf(b.highCollected(a)))
		b.refusedSync(s.label, s.code, s.flags)
		s.list.server.Silent(t, s.label)
		b.holdsStates(s.label + ": the state is unchanged")
		b.reconciles(s.label)
		s.list.server.Silent(t, s.label+": nothing took another route")
	}
	a := b.issue("while HIGH-DROP is away", high, testTime)
	b.refusedSync("nothing listens", "SERVER_UNAVAILABLE",
		b.syncFlags(peer(netkit.RefusedURL(t), b.ca, b.server, b.client)))
	b.high.hangUp()
	b.refusedSync("HIGH-DROP closes the connection", "SERVER_UNAVAILABLE", b.syncFlags(b.to(b.high)))
	b.asked("HIGH-DROP closes the connection", b.high, 1)
	b.holdsStates("after HIGH-DROP was away")
	b.sync("HIGH-DROP is back", [][]byte{b.highCollected(a)}, takes(a, high, records.Collected))
	b.becomes(a, reconciled)
	b.holdsStates("HIGH-DROP is back")
}

// misnamedLists: CONTROL sends nothing to a server whose certificate, the very
// one it was given and good in all else, does not name HIGH-DROP alone.
func misnamedLists(t testing.TB, prog judge.Program) {
	t.Helper()
	b := newControlBench(t, prog)
	b.reconciles("the accepted case")
	a := b.issue("served by misnamed servers", high, testTime)
	for _, c := range misnamedFor(netkit.HighDropName) {
		list := b.newList(netkit.ServerConfig{Identity: b.ca.Server(t, netkit.Names(c.names...))})
		list.say(listOf(b.highCollected(a)))
		b.refusedSync(c.label, "SERVER_UNTRUSTED", b.syncFlags(b.to(list)))
		list.server.Silent(t, c.label)
		b.holdsStates(c.label + ": the state is unchanged")
	}
	label := "the right server after the misnamed ones"
	b.sync(label, [][]byte{b.highCollected(a)}, takes(a, high, records.Collected))
	b.becomes(a, reconciled)
	b.holdsStates(label)
}

// answersRefused: anything but the one answer of the interface is refused as a
// whole.
func answersRefused(t testing.TB, prog judge.Program) {
	t.Helper()
	b := newControlBench(t, prog)
	b.reconciles("the accepted case")
	second := b.newList(netkit.ServerConfig{})
	for _, c := range []struct {
		label string
		say   func(receipt []byte) netkit.Answer
	}{
		{"status 503 with a good list", func(r []byte) netkit.Answer { return answer(503, json, listBody(r)) }},
		{"status 203 with a good list", func(r []byte) netkit.Answer { return answer(203, json, listBody(r)) }},
		{"a redirect", func(r []byte) netkit.Answer {
			second.say(listOf(r))
			return netkit.Answer{Status: 307, Location: second.server.URL + receiptsPath}
		}},
		{"a permanent redirect", func(r []byte) netkit.Answer {
			second.say(listOf(r))
			return netkit.Answer{Status: 301, Location: second.server.URL + receiptsPath}
		}},
		{"a good receipt beside an added member", func(r []byte) netkit.Answer {
			return answer(200, json, strings.TrimSuffix(listBody(r), "}")+`,"more":[]}`)
		}},
		{"the member twice", func(r []byte) netkit.Answer {
			return answer(200, json, strings.TrimSuffix(listBody(r), "}")+`,"receipts":[]}`)
		}},
		{"a body that is not JSON", func([]byte) netkit.Answer { return answer(200, json, "receipts") }},
		{"something after the object", func(r []byte) netkit.Answer {
			return answer(200, json, listBody(r)+"{}")
		}},
		{"a good list as text/plain", func(r []byte) netkit.Answer { return answer(200, "text/plain", listBody(r)) }},
		{"an object without receipts", func([]byte) netkit.Answer { return answer(200, json, `{}`) }},
		{"receipts that are not an array", func(r []byte) netkit.Answer {
			return answer(200, json, `{"receipts":"`+base64.StdEncoding.EncodeToString(r)+`"}`)
		}},
		{"an element that is not a string", func(r []byte) netkit.Answer {
			return answer(200, json, strings.TrimSuffix(listBody(r), "]}")+`,1]}`)
		}},
		{"an element that is not base64", func(r []byte) netkit.Answer {
			return answer(200, json, strings.TrimSuffix(listBody(r), "]}")+`,"****"]}`)
		}},
		{"base64 without its padding", func(r []byte) netkit.Answer {
			return answer(200, json, `{"receipts":["`+base64.RawStdEncoding.EncodeToString(r)+`"]}`)
		}},
	} {
		a := b.issue(c.label, high, testTime)
		b.high.say(c.say(b.paddedReceipt(a)))
		b.refusedSync(c.label, "BAD_RESPONSE", b.syncFlags(b.to(b.high)))
		b.asked(c.label, b.high, 1)
		second.server.Untouched(t, c.label+": a redirect is not followed")
		b.holdsStates(c.label + ": the state is unchanged")
		b.reconciles(c.label)
	}
}

// paddedReceipt is a HIGH collection receipt whose base64 form ends in padding,
// so that leaving the padding out shows.
func (b *controlBench) paddedReceipt(a issued) []byte {
	b.t.Helper()
	// A longer time takes more bytes, which changes the length's remainder.
	for _, at := range []uint64{testTime, 70000, 300, 30, 1} {
		r := b.highCollected(a, func(r *records.Receipt) { r.ReceivedAt = at })
		if len(r)%3 != 0 {
			return r
		}
	}
	b.t.Fatalf("preparing the test: no receipt with a padded form")
	return nil
}

// receiptsThatDisagree: two HIGH collections of one transfer that name other
// bytes show CONFLICT.
func receiptsThatDisagree(t testing.TB, prog judge.Program) {
	t.Helper()
	b := newControlBench(t, prog)
	b.reconciles("the accepted case")
	ciphertext := func(r *records.Receipt) { r.CiphertextDigest = records.Digest([]byte("another ciphertext")) }
	manifest := func(r *records.Receipt) { r.ManifestDigest = records.Digest([]byte("another manifest")) }
	later := func(r *records.Receipt) { r.ReceivedAt += 100 }
	for _, c := range []struct {
		label, state string
		differ       func(*records.Receipt)
	}{
		{"receipts that differ in ciphertext_digest", conflicted, ciphertext},
		{"receipts that differ in manifest_digest", conflicted, manifest},
		{"receipts that differ in received_at alone", reconciled, later},
	} {
		together := b.issue(c.label+", in one answer", high, testTime)
		label := c.label + ", in one answer"
		b.sync(label, [][]byte{b.highCollected(together), b.highCollected(together, c.differ)},
			takes(together, high, records.Collected), takes(together, high, records.Collected))
		b.becomes(together, c.state)
		b.holdsStates(label)

		apart := b.issue(c.label+", apart", high, testTime)
		label = c.label + ", the second served later"
		b.sync(label+": the first", [][]byte{b.highCollected(apart)}, takes(apart, high, records.Collected))
		b.becomes(apart, reconciled)
		b.holdsStates(label + ": the first")
		b.sync(label+": the second", [][]byte{b.highCollected(apart, c.differ)},
			takes(apart, high, records.Collected))
		b.becomes(apart, c.state)
		b.holdsStates(label)
	}
	b.sync("an empty list after the disagreements", nil)
	b.holdsStates("an empty list after the disagreements")
	b.reconciles("after the disagreements")
}
