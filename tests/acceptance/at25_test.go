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
func Test_AT_25(t *testing.T) { at25(t, judge.Build(t, controlPackage)) }

func at25(t testing.TB, prog judge.Program) {
	nothingButReceipts(t, prog)
	statesFromReceipts(t, prog)
}

// nothingButReceipts: with no receipt, a transfer waits, whatever else happens.
func nothingButReceipts(t testing.TB, prog judge.Program) {
	t.Helper()
	b := newControlBench(t, prog)
	// Issued long ago and just now: time says nothing.
	old := b.issue("issued long ago", high, 1_000_000_000)
	a := b.issue("a HIGH transfer", high, testTime)
	lowOne := b.issue("a LOW transfer", low, testTime)
	b.status("with no receipt")
	b.sync("an empty list", nil)
	b.status("after an empty list")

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
		b.status(c.label + ": still waiting")
		b.reconciles(c.label)
	}

	// Syncs that fail change nothing.
	b.refusedSync("a sync while HIGH-DROP is away", "SERVER_UNAVAILABLE",
		b.syncFlags(peer(netkit.RefusedURL(t), b.ca, b.server, b.client)))
	b.high.say(answer(503, json, `{"code":"UNAVAILABLE"}`))
	b.refusedSync("a sync answered 503", "BAD_RESPONSE", b.syncFlags(b.to(b.high)))
	b.asked("a sync answered 503", b.high, 1)
	b.status("after syncs that failed")

	// And the receipt reconciles those that waited.
	b.sync("the receipts of those that waited", [][]byte{b.highCollected(old), b.highCollected(a)},
		takes(old, high, records.Collected), takes(a, high, records.Collected))
	b.becomes(old, reconciled)
	b.becomes(a, reconciled)
	b.status("the receipts of those that waited")
}

// statesFromReceipts: what each kind of receipt makes of a transfer.
func statesFromReceipts(t testing.TB, prog judge.Program) {
	t.Helper()
	b := newControlBench(t, prog)
	old := b.issue("issued long ago", high, 1_000_000_000)
	a := b.issue("a HIGH transfer", high, testTime)
	lowOne := b.issue("a LOW transfer", low, testTime)
	b.status("issued")

	// A LOW receipt shows LOW collection and reconciles nothing; the HIGH
	// receipt of the promoted package then does.
	b.sync("a LOW receipt for the LOW transfer",
		[][]byte{b.receipt(lowOne, low, records.Direct, records.Collected)}, takes(lowOne, low, records.Collected))
	b.becomes(lowOne, lowCollected)
	b.status("a LOW receipt")
	b.sync("then the HIGH receipt, PROMOTED", [][]byte{b.highCollected(lowOne)},
		takes(lowOne, high, records.Collected))
	b.becomes(lowOne, reconciled)
	b.status("the HIGH receipt of the promoted package")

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
		b.status(c.label)
	}

	// The first row that holds decides.
	mixed := b.issue("collected at LOW, quarantined at HIGH", low, testTime)
	b.sync("collected at LOW", [][]byte{b.receipt(mixed, low, records.Direct, records.Collected)},
		takes(mixed, low, records.Collected))
	b.becomes(mixed, lowCollected)
	b.status("collected at LOW")
	b.sync("then quarantined at HIGH",
		[][]byte{b.receipt(mixed, high, records.Promoted, records.Quarantined)},
		takes(mixed, high, records.Quarantined))
	b.becomes(mixed, quarantined)
	b.status("collected at LOW, quarantined at HIGH")
	both := b.issue("collected and quarantined at HIGH", high, testTime)
	b.sync("collected and quarantined at HIGH", [][]byte{
		b.receipt(both, high, records.Direct, records.Quarantined, func(r *records.Receipt) {
			r.CiphertextDigest = records.Digest([]byte("the other upload"))
		}),
		b.highCollected(both),
	}, takes(both, high, records.Quarantined), takes(both, high, records.Collected))
	b.becomes(both, reconciled)
	b.status("collected and quarantined at HIGH")

	// Through all of it, the transfers with no receipt still wait; and the
	// receipt reconciles.
	b.sync("the receipts of the two that waited", [][]byte{b.highCollected(old), b.highCollected(a)},
		takes(old, high, records.Collected), takes(a, high, records.Collected))
	b.becomes(old, reconciled)
	b.becomes(a, reconciled)
	b.status("at the end")
}
