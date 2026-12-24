package acceptance

import (
	"testing"

	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/judge"
	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/netkit"
	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/records"
)

// Test_AT_25: a CDS sender reporting completion is not treated as confirmed
// receipt (docs/ACCEPTANCE.md section 9). Only a recorded, verified receipt
// changes a transfer's state: not time, not a submission record, not a
// gateway's receipt, not a DUPLICATE receipt; and nothing but a HIGH receipt of
// a collection reconciles.
//
// CONTROL takes no input from SOURCE or the CDS, so what a CDS sender reports can
// reach it only as something HIGH-DROP serves, which is how it is tried here.
// The states are provisional (docs/requests/T-005.md, item 16).
func Test_AT_25(t *testing.T) {
	t.Parallel()
	at25(t, judge.Build(t, controlPackage))
}

func at25(t testing.TB, prog judge.Program) {
	nothingButReceipts(t, prog)
	statesFromReceipts(t, prog)
	laterReceipts(t, prog)
	receiptsServedAgain(t, prog)
}

// nothingButReceipts: with no receipt, a transfer waits, whatever else happens.
func nothingButReceipts(t testing.TB, prog judge.Program) {
	t.Helper()
	b := newControlBench(t, prog)
	// Issued long ago and just now: time says nothing.
	old := b.issue("issued long ago", high, 1_000_000_000)
	a := b.issue("a HIGH transfer", high, testTime)
	lowOne := b.issue("a LOW transfer", low, testTime)
	b.holdsStates("with no receipt")
	b.sync("an empty list", nil)
	b.holdsStates("after an empty list")

	// What the CDS side and a gateway record, served as receipts.
	submission := func(x issued) []byte {
		return records.Submission{
			TransferID: x.id, Source: sourceID, Route: x.route, Flow: flowOf(x.route),
			PackageDigest: records.Digest(x.envelope), PackageSize: 300, SubmittedAt: testTime, Attempt: 1,
			Status: submitted,
		}.Bytes()
	}
	gatewayReceipt := records.GatewayReceipt{
		TransferID: a.id, Gateway: gatewayID, Route: high, PackageDigest: records.Digest(a.envelope),
		PackageSize: 300, ReceivedAt: testTime, Outcome: "GATEWAY_RECEIVED",
		ManifestDigest: records.Digest(a.envelope),
	}.Bytes()
	for _, c := range []struct {
		label, code string
		served      []byte
	}{
		{"a submission record saying CDS_SUBMITTED", "ENVELOPE", submission(a)},
		{"a submission record of a LOW transfer", "ENVELOPE", submission(lowOne)},
		{"a gateway receipt", "ENVELOPE", gatewayReceipt},
		{"a submission record signed as a receipt is", "WRONG_RECORD", b.highReceiptKey.SignPayload(submission(a))},
		{"the authorization itself", "UNTRUSTED_KEY", a.envelope},
	} {
		b.sync(c.label, [][]byte{c.served}, refusesWith(c.code))
		b.holdsStates(c.label + ": still waiting")
		b.reconciles(c.label)
	}

	// Syncs that fail change nothing.
	b.refusedSync("a sync while HIGH-DROP is away", "SERVER_UNAVAILABLE",
		b.syncFlags(peer(netkit.RefusedURL(t), b.ca, b.server, b.client)))
	b.high.say(answer(503, json, `{"code":"UNAVAILABLE"}`))
	b.refusedSync("a sync answered 503", "BAD_RESPONSE", b.syncFlags(b.to(b.high)))
	b.asked("a sync answered 503", b.high, 1)
	b.holdsStates("after syncs that failed")

	// And the receipt reconciles those that waited.
	b.sync("the receipts of those that waited", [][]byte{b.highCollected(old), b.highCollected(a)},
		takes(old, high, records.Collected), takes(a, high, records.Collected))
	b.becomes(old, reconciled)
	b.becomes(a, reconciled)
	b.holdsStates("the receipts of those that waited")
}

// statesFromReceipts: what each kind of receipt makes of a transfer.
func statesFromReceipts(t testing.TB, prog judge.Program) {
	t.Helper()
	b := newControlBench(t, prog)
	old := b.issue("issued long ago", high, 1_000_000_000)
	a := b.issue("a HIGH transfer", high, testTime)
	lowOne := b.issue("a LOW transfer", low, testTime)
	b.holdsStates("issued")

	// A LOW receipt shows LOW collection and reconciles nothing; the HIGH
	// receipt of the promoted package then does.
	b.sync("a LOW receipt for the LOW transfer",
		[][]byte{b.receipt(lowOne, low, records.Direct, records.Collected)}, takes(lowOne, low, records.Collected))
	b.becomes(lowOne, lowCollected)
	b.holdsStates("a LOW receipt")
	b.sync("then the HIGH receipt, PROMOTED", [][]byte{b.highCollected(lowOne)},
		takes(lowOne, high, records.Collected))
	b.becomes(lowOne, reconciled)
	b.holdsStates("the HIGH receipt of the promoted package")

	// One receipt each, and no other.
	for _, c := range []struct {
		label, route, collection, ingest, outcome, state string
	}{
		{"a HIGH receipt QUARANTINED", high, high, records.Direct, records.Quarantined, quarantined},
		{"a HIGH receipt DUPLICATE", high, high, records.Direct, records.Duplicate, awaiting},
		{"a promoted HIGH receipt QUARANTINED", low, high, records.Promoted, records.Quarantined, quarantined},
		{"a promoted HIGH receipt DUPLICATE", low, high, records.Promoted, records.Duplicate, awaiting},
		{"a LOW receipt DUPLICATE", low, low, records.Direct, records.Duplicate, awaiting},
		{"a LOW receipt QUARANTINED", low, low, records.Direct, records.Quarantined, quarantined},
	} {
		x := b.issue(c.label, c.route, testTime)
		b.sync(c.label, [][]byte{b.receipt(x, c.collection, c.ingest, c.outcome)},
			takes(x, c.collection, c.outcome))
		b.becomes(x, c.state)
		b.holdsStates(c.label)
	}

	// The first row that holds decides.
	mixed := b.issue("collected at LOW, quarantined at HIGH", low, testTime)
	b.sync("collected at LOW", [][]byte{b.receipt(mixed, low, records.Direct, records.Collected)},
		takes(mixed, low, records.Collected))
	b.becomes(mixed, lowCollected)
	b.holdsStates("collected at LOW")
	b.sync("then quarantined at HIGH",
		[][]byte{b.receipt(mixed, high, records.Promoted, records.Quarantined)},
		takes(mixed, high, records.Quarantined))
	b.becomes(mixed, quarantined)
	b.holdsStates("collected at LOW, quarantined at HIGH")
	both := b.issue("collected and quarantined at HIGH", high, testTime)
	b.sync("collected and quarantined at HIGH", [][]byte{
		b.receipt(both, high, records.Direct, records.Quarantined, func(r *records.Receipt) {
			r.CiphertextDigest = records.Digest([]byte("the other upload"))
		}),
		b.highCollected(both),
	}, takes(both, high, records.Quarantined), takes(both, high, records.Collected))
	b.becomes(both, reconciled)
	b.holdsStates("collected and quarantined at HIGH")

	// Through all of it, the transfers with no receipt still wait; and the
	// receipt reconciles.
	b.sync("the receipts of the two that waited", [][]byte{b.highCollected(old), b.highCollected(a)},
		takes(old, high, records.Collected), takes(a, high, records.Collected))
	b.becomes(old, reconciled)
	b.becomes(a, reconciled)
	b.holdsStates("at the end")
}

// later is one receipt served after others about its transfer.
type later struct{ collection, outcome string }

// laterReceipts: the state is the first row that holds over every recorded
// receipt (section 9.3), whatever arrived last. A receipt of a lower row, served
// by a later sync, changes nothing: a conflicting upload that is quarantined
// after a transfer is reconciled leaves it reconciled. A receipt of a higher row,
// served by a later sync, moves the transfer up: a package collected after
// another upload under its id was quarantined reconciles it.
func laterReceipts(t testing.TB, prog judge.Program) {
	t.Helper()
	b := newControlBench(t, prog)
	// serves serves one receipt by a sync of its own, after which the transfer is
	// in the state.
	serves := func(label string, a issued, state string, r later, change ...func(*records.Receipt)) {
		t.Helper()
		ingest := records.Direct
		if r.collection == high && a.route == low {
			ingest = records.Promoted
		}
		b.sync(label, [][]byte{b.receipt(a, r.collection, ingest, r.outcome, change...)},
			takes(a, r.collection, r.outcome))
		b.becomes(a, state)
		b.holdsStates(label)
	}
	// then serves receipts of lower rows, after each of which the transfer is
	// still in the state.
	then := func(a issued, state string, receipts ...later) {
		t.Helper()
		for i, r := range receipts {
			label := "after " + state + ", a " + a.route + " transfer served a " + r.collection + " receipt " +
				r.outcome
			serves(label, a, state, r, func(x *records.Receipt) {
				x.ReceivedAt += uint64(i) + 1 //nolint:gosec // A small index.
				if r.outcome == records.Quarantined {
					x.CiphertextDigest = records.Digest([]byte("the other upload"))
				}
			})
		}
	}
	// rises serves a receipt of a higher row than the one the transfer is shown
	// in, which moves it to that row.
	rises := func(a issued, from, to string, r later, change ...func(*records.Receipt)) {
		t.Helper()
		label := "a " + a.route + " transfer shown " + from + ", then served a " + r.collection + " receipt " +
			r.outcome
		serves(label, a, to, r, change...)
	}
	first := func(a issued, state, collection, outcome string, change ...func(*records.Receipt)) {
		t.Helper()
		label := "a " + a.route + " transfer first shown " + state
		serves(label, a, state, later{collection, outcome}, change...)
	}
	anotherCiphertext := func(r *records.Receipt) {
		r.CiphertextDigest = records.Digest([]byte("another ciphertext"))
	}
	atHigh := []later{{high, records.Quarantined}, {high, records.Duplicate}}
	atBoth := append([]later{
		{low, records.Quarantined}, {low, records.Duplicate}, {low, records.Collected},
	}, atHigh...)

	direct := b.issue("reconciled at HIGH", high, testTime)
	first(direct, reconciled, high, records.Collected)
	then(direct, reconciled, atHigh...)

	promoted := b.issue("reconciled after promotion", low, testTime)
	first(promoted, reconciled, high, records.Collected)
	then(promoted, reconciled, atBoth...)

	// A quarantine does not claim the id (section 7.4): the HIGH collection of a
	// package that follows reconciles, whichever drop held the other upload.
	held := b.issue("quarantined at HIGH, promoted", low, testTime)
	first(held, quarantined, high, records.Quarantined, anotherCiphertext)
	then(held, quarantined, later{low, records.Collected}, later{low, records.Duplicate},
		later{high, records.Duplicate})
	rises(held, quarantined, reconciled, later{high, records.Collected})

	heldDirect := b.issue("quarantined at HIGH, direct", high, testTime)
	first(heldDirect, quarantined, high, records.Quarantined, anotherCiphertext)
	then(heldDirect, quarantined, later{high, records.Duplicate})
	rises(heldDirect, quarantined, reconciled, later{high, records.Collected})

	heldAtLow := b.issue("quarantined at LOW", low, testTime)
	first(heldAtLow, quarantined, low, records.Quarantined, anotherCiphertext)
	then(heldAtLow, quarantined, later{low, records.Collected}, later{low, records.Duplicate},
		later{high, records.Duplicate})
	rises(heldAtLow, quarantined, reconciled, later{high, records.Collected})

	atLow := b.issue("collected at LOW", low, testTime)
	first(atLow, lowCollected, low, records.Collected)
	then(atLow, lowCollected, later{low, records.Duplicate}, later{high, records.Duplicate})
	rises(atLow, lowCollected, quarantined, later{low, records.Quarantined}, anotherCiphertext)

	// Two HIGH collections that disagree show CONFLICT for good, also when one
	// that agrees with the first follows.
	for _, route := range []string{high, low} {
		torn := b.issue("two collections that disagree, "+route, route, testTime)
		first(torn, reconciled, high, records.Collected)
		first(torn, conflicted, high, records.Collected, anotherCiphertext)
		after := append([]later{{high, records.Collected}}, atHigh...)
		if route == low {
			after = append([]later{{high, records.Collected}}, atBoth...)
		}
		then(torn, conflicted, after...)
	}
	b.reconciles("after the later receipts")
}

// receiptsServedAgain: the one answer holds every receipt HIGH-DROP has signed
// (section 9.2), so every sync after the first is served receipts that are
// recorded already. They are not refused, do not fault the program and change no
// state, and the new ones among them are taken, in their positions.
func receiptsServedAgain(t testing.TB, prog judge.Program) {
	t.Helper()
	b := newControlBench(t, prog)
	collected := b.issue("collected", high, testTime)
	promoted := b.issue("promoted", low, testTime)
	held := b.issue("held", high, testTime)
	waiting := b.issue("waiting", high, testTime)

	var list [][]byte
	var verdicts []verdict
	// grows serves the list with one more receipt at its end, and the transfer is
	// then in the state.
	grows := func(label string, a issued, envelope []byte, v verdict, state string) {
		t.Helper()
		list, verdicts = append(list, envelope), append(verdicts, v)
		b.sync(label, list, verdicts...)
		b.becomes(a, state)
		b.holdsStates(label)
	}
	// again serves the list as it is: nothing changes.
	again := func(label string) {
		t.Helper()
		b.sync(label, list, verdicts...)
		b.holdsStates(label)
	}
	grows("the first receipt", collected, b.highCollected(collected),
		takes(collected, high, records.Collected), reconciled)
	again("the first receipt served again")
	grows("a LOW receipt after a recorded one", promoted,
		b.receipt(promoted, low, records.Direct, records.Collected),
		takes(promoted, low, records.Collected), lowCollected)
	grows("a quarantine receipt after recorded ones", held,
		b.receipt(held, high, records.Direct, records.Quarantined),
		takes(held, high, records.Quarantined), quarantined)
	grows("a duplicate receipt after recorded ones", collected,
		b.receipt(collected, high, records.Direct, records.Duplicate),
		takes(collected, high, records.Duplicate), reconciled)
	grows("a HIGH receipt after recorded ones", promoted, b.highCollected(promoted),
		takes(promoted, high, records.Collected), reconciled)
	again("every recorded receipt served again")
	again("every recorded receipt served a third time")

	// A drop may list receipts that are the same bytes each time it signed them.
	twice := b.highCollected(waiting)
	list, verdicts = append(list, twice), append(verdicts, takes(waiting, high, records.Collected))
	grows("a new receipt twice in one answer", waiting, twice, takes(waiting, high, records.Collected), reconciled)
	again("with a receipt twice in the answer, again")

	grows("a collection that disagrees, after recorded ones", collected,
		b.highCollected(collected, func(r *records.Receipt) {
			r.ManifestDigest = records.Digest([]byte("another manifest"))
		}), takes(collected, high, records.Collected), conflicted)
	again("with a conflict recorded, everything served again")

	// A refused receipt among the recorded ones is still refused, in its place.
	stranger := receiptOf(held, high, records.Direct, records.Collected).Signed(records.NewSigningKey(t))
	list, verdicts = append(list, stranger), append(verdicts, refusesWith("UNTRUSTED_KEY"))
	again("a refused receipt after recorded ones")
	last := b.issue("issued after the others were recorded", high, testTime)
	grows("a new receipt after a refused one and recorded ones", last, b.highCollected(last),
		takes(last, high, records.Collected), reconciled)
}
