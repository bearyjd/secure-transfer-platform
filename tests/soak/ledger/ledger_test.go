package ledger_test

import (
	"slices"
	"testing"

	"github.com/bearyjd/secure-transfer-platform/tests/soak/ledger"
)

const (
	high = ledger.High
	low  = ledger.Low
	idH  = "01900000-0000-7000-8000-000000000001"
	idL  = "01900000-0000-7000-8000-000000000002"
	idN  = "01900000-0000-7000-8000-000000000003"
	idX  = "01900000-0000-7000-8000-00000000000f"
)

// clean is a book of a HIGH, a LOW and a never sent transfer, and the
// observation of programs that did everything right.
func clean(t *testing.T) (*ledger.Book, *ledger.Observation) {
	t.Helper()
	book := ledger.NewBook()
	for _, x := range []ledger.Transfer{
		{ID: idH, Route: high, Authorization: "ah", Package: "ph", Fate: ledger.Collected, Attempts: ledger.Exactly(1)},
		{ID: idL, Route: low, Authorization: "al", Package: "pl", Fate: ledger.Collected, Attempts: ledger.Exactly(1)},
		{ID: idN, Route: high, Authorization: "an", Fate: ledger.NeverSent},
	} {
		if _, err := book.Expect(x); err != nil {
			t.Fatal(err)
		}
	}
	return book, &ledger.Observation{
		Source: []ledger.SourceEntry{
			{ID: idH, Route: high, State: "CDS_SUBMITTED", Attempts: 1},
			{ID: idL, Route: low, State: "CDS_SUBMITTED", Attempts: 1},
		},
		HighGateway: ledger.Gateway{Acknowledged: []ledger.Package{{ID: idH, Digest: "ph"}}},
		LowGateway:  ledger.Gateway{Acknowledged: []ledger.Package{{ID: idL, Digest: "pl"}}},
		HighDrop: []ledger.Receipt{
			receipt("e1", idH, high, high, "DIRECT", "ah", "mh"),
			receipt("e2", idL, high, low, "PROMOTED", "al", "ml"),
		},
		LowDrop: []ledger.Receipt{receipt("e3", idL, low, low, "DIRECT", "al", "ml")},
		Control: []ledger.ControlEntry{
			{ID: idH, Route: high, State: "RECONCILED"},
			{ID: idL, Route: low, State: "RECONCILED"},
			{ID: idN, Route: high, State: "AWAITING_RECEIPT"},
		},
		Now: []ledger.Sighting{
			{Place: ledger.SentHigh, Name: idH + ".pkg"},
			{Place: ledger.SentLow, Name: idL + ".pkg"},
			{Place: ledger.Outbox, Name: idL + ".promote"},
		},
		Seen: []ledger.Sighting{
			{Place: ledger.PendingHigh, Name: idH + ".pkg"},
			{Place: ledger.EgressLow, Name: idL + ".pkg"},
		},
	}
}

func receipt(envelope, id, collection, route, ingest, authorization, manifest string) ledger.Receipt {
	return ledger.Receipt{
		Envelope: envelope, TransferID: id, Collection: collection, Outcome: "COLLECTED", Ingest: ingest,
		OriginalRoute: route, Authorization: authorization, Manifest: manifest, Ciphertext: "c" + manifest,
	}
}

// has requires a finding of the kind about the transfer.
func has(t *testing.T, found []ledger.Finding, kind ledger.Kind, id string) {
	t.Helper()
	if !slices.ContainsFunc(found, func(f ledger.Finding) bool { return f.Kind == kind && f.Transfer == id }) {
		t.Errorf("no %s finding about %s in %v", kind, id, found)
	}
}

func TestACleanObservationHasNoFinding(t *testing.T) {
	book, o := clean(t)
	for range 2 {
		if found := book.Audit(*o); len(found) != 0 {
			t.Fatalf("findings: %v", found)
		}
	}
	if book.Len() != 3 {
		t.Fatalf("the book holds %d transfers", book.Len())
	}
}

func TestEveryDifferenceIsFound(t *testing.T) {
	again := func(r ledger.Receipt, envelope, outcome string) ledger.Receipt {
		r.Envelope, r.Outcome = envelope, outcome
		return r
	}
	for name, c := range map[string]struct {
		spoil func(o *ledger.Observation)
		kind  ledger.Kind
		id    string
	}{
		"SOURCE forgot a transfer": {func(o *ledger.Observation) { o.Source = o.Source[1:] }, ledger.Lost, idH},
		"SOURCE lists one twice": {func(o *ledger.Observation) { o.Source = append(o.Source, o.Source[0]) },
			ledger.Duplicated, idH},
		"SOURCE shows a failure": {func(o *ledger.Observation) { o.Source[0].State = "TRANSFER_FAILED" },
			ledger.Unexpected, idH},
		"SOURCE counts another attempt": {func(o *ledger.Observation) { o.Source[0].Attempts = 2 },
			ledger.Unexpected, idH},
		"SOURCE records another route": {func(o *ledger.Observation) { o.Source[0].Route = low }, ledger.Mismatch, idH},
		"no HIGH receipt":              {func(o *ledger.Observation) { o.HighDrop = o.HighDrop[1:] }, ledger.Lost, idH},
		"a LOW transfer never promoted": {func(o *ledger.Observation) { o.HighDrop = o.HighDrop[:1] },
			ledger.Lost, idL},
		"no LOW receipt": {func(o *ledger.Observation) { o.LowDrop = nil }, ledger.Lost, idL},
		"a DUPLICATE receipt alone": {func(o *ledger.Observation) { o.HighDrop[0].Outcome = "DUPLICATE" },
			ledger.Lost, idH},
		"collected twice": {func(o *ledger.Observation) {
			o.HighDrop = append(o.HighDrop, again(o.HighDrop[0], "e9", "COLLECTED"))
		}, ledger.Duplicated, idH},
		"promoted twice": {func(o *ledger.Observation) {
			o.HighDrop = append(o.HighDrop, again(o.HighDrop[1], "e9", "COLLECTED"))
		}, ledger.Duplicated, idL},
		"an upload nothing explains": {func(o *ledger.Observation) {
			o.LowDrop = append(o.LowDrop, again(o.LowDrop[0], "e9", "DUPLICATE"))
		}, ledger.Unexpected, idL},
		"a quarantine receipt": {func(o *ledger.Observation) {
			o.HighDrop = append(o.HighDrop, again(o.HighDrop[0], "e9", "QUARANTINED"))
		}, ledger.Unexpected, idH},
		"a HIGH receipt of LOW-DROP": {func(o *ledger.Observation) {
			o.LowDrop = append(o.LowDrop, receipt("e9", idH, low, high, "DIRECT", "ah", "mh"))
		}, ledger.WrongRoute, idH},
		"a promoted transfer that says it came directly": {func(o *ledger.Observation) {
			o.HighDrop[1].Ingest = "DIRECT"
		}, ledger.Mismatch, idL},
		"a receipt of another authorization": {func(o *ledger.Observation) { o.HighDrop[0].Authorization = "al" },
			ledger.Mismatch, idH},
		"a receipt of another collection": {func(o *ledger.Observation) { o.HighDrop[0].Collection = low },
			ledger.Mismatch, idH},
		"a receipt of another route": {func(o *ledger.Observation) { o.HighDrop[0].OriginalRoute = low },
			ledger.Mismatch, idH},
		"two packages under one id": {func(o *ledger.Observation) { o.HighDrop[1].Manifest = "other" },
			ledger.Mismatch, idL},
		"two ciphertexts under one id": {func(o *ledger.Observation) { o.HighDrop[1].Ciphertext = "other" },
			ledger.Mismatch, idL},
		"CONTROL forgot a transfer": {func(o *ledger.Observation) { o.Control = o.Control[1:] }, ledger.Lost, idH},
		"CONTROL did not reconcile": {func(o *ledger.Observation) { o.Control[0].State = "AWAITING_RECEIPT" },
			ledger.Lost, idH},
		"CONTROL reconciled LOW only": {func(o *ledger.Observation) { o.Control[1].State = "LOW_COLLECTED" },
			ledger.Lost, idL},
		"CONTROL sees a conflict": {func(o *ledger.Observation) { o.Control[0].State = "CONFLICT" },
			ledger.Mismatch, idH},
		"CONTROL lists one twice": {func(o *ledger.Observation) { o.Control = append(o.Control, o.Control[0]) },
			ledger.Duplicated, idH},
		"CONTROL lists another route": {func(o *ledger.Observation) { o.Control[0].Route = low },
			ledger.Mismatch, idH},
		"the gateway forgot": {func(o *ledger.Observation) { o.HighGateway.Acknowledged = nil }, ledger.Lost, idH},
		"the gateway lists it twice": {func(o *ledger.Observation) {
			o.HighGateway.Acknowledged = append(o.HighGateway.Acknowledged, o.HighGateway.Acknowledged[0])
		}, ledger.Duplicated, idH},
		"the gateway sent other bytes": {func(o *ledger.Observation) { o.HighGateway.Acknowledged[0].Digest = "x" },
			ledger.Mismatch, idH},
		"the gateway still queues it": {func(o *ledger.Observation) {
			o.HighGateway.Queued = o.HighGateway.Acknowledged
		}, ledger.Unexpected, idH},
		"the gateway holds it": {func(o *ledger.Observation) { o.HighGateway.Held = o.HighGateway.Acknowledged },
			ledger.Unexpected, idH},
		"an unexplained quarantine": {func(o *ledger.Observation) {
			o.HighGateway.Quarantined = []ledger.Quarantine{{Name: idH + ".pkg", Code: "INCONSISTENT"}}
		}, ledger.Unexpected, idH},
		"the other gateway has it": {func(o *ledger.Observation) {
			o.LowGateway.Queued = []ledger.Package{{ID: idH, Digest: "ph"}}
		}, ledger.WrongRoute, idH},
		"the other gateway quarantined it": {func(o *ledger.Observation) {
			o.LowGateway.Quarantined = []ledger.Quarantine{{Name: idH + ".pkg", Code: "WRONG_ROUTE"}}
		}, ledger.WrongRoute, idH},
		"HIGH seen on the LOW path": {func(o *ledger.Observation) {
			o.Seen = append(o.Seen, ledger.Sighting{Place: ledger.PendingLow, Name: idH + ".pkg"})
		}, ledger.WrongRoute, idH},
		"HIGH in the promotion outbox": {func(o *ledger.Observation) {
			o.Now = append(o.Now, ledger.Sighting{Place: ledger.Outbox, Name: idH + ".promote"})
		}, ledger.WrongRoute, idH},
		"LOW seen on the HIGH path": {func(o *ledger.Observation) {
			o.Seen = append(o.Seen, ledger.Sighting{Place: ledger.EgressHigh, Name: idL + ".pkg"})
		}, ledger.WrongRoute, idL},
		"left in an egress spool": {func(o *ledger.Observation) {
			o.Now = append(o.Now, ledger.Sighting{Place: ledger.EgressHigh, Name: idH + ".pkg"})
		}, ledger.Unexpected, idH},
		"left pending": {func(o *ledger.Observation) {
			o.Now = append(o.Now, ledger.Sighting{Place: ledger.PendingLow, Name: idL + ".pkg"})
		}, ledger.Unexpected, idL},
		"rejected by the CDS": {func(o *ledger.Observation) {
			o.Now = append(o.Now, ledger.Sighting{Place: ledger.RejectedHigh, Name: idH + ".pkg"})
		}, ledger.Unexpected, idH},
		"never sent, yet recorded": {func(o *ledger.Observation) {
			o.Source = append(o.Source, ledger.SourceEntry{ID: idN, Route: high, State: "PENDING", Attempts: 1})
		}, ledger.Unexpected, idN},
		"never sent, yet collected": {func(o *ledger.Observation) {
			o.HighDrop = append(o.HighDrop, receipt("e9", idN, high, high, "DIRECT", "an", "mn"))
		}, ledger.Unexpected, idN},
		"never sent, yet reconciled": {func(o *ledger.Observation) { o.Control[2].State = "RECONCILED" },
			ledger.Unexpected, idN},
		"never sent, yet queued": {func(o *ledger.Observation) {
			o.HighGateway.Queued = []ledger.Package{{ID: idN}}
		}, ledger.Unexpected, idN},
		"never sent, yet quarantined": {func(o *ledger.Observation) {
			o.HighGateway.Quarantined = []ledger.Quarantine{{Name: idN + ".pkg", Code: "CONFLICT"}}
		}, ledger.Unexpected, idN},
		"never sent, yet in a spool": {func(o *ledger.Observation) {
			o.Now = append(o.Now, ledger.Sighting{Place: ledger.SentHigh, Name: idN + ".pkg"})
		}, ledger.Unexpected, idN},
		"a stranger at SOURCE": {func(o *ledger.Observation) {
			o.Source = append(o.Source, ledger.SourceEntry{ID: idX, Route: high})
		}, ledger.Unknown, idX},
		"a stranger at CONTROL": {func(o *ledger.Observation) {
			o.Control = append(o.Control, ledger.ControlEntry{ID: idX, Route: high})
		}, ledger.Unknown, idX},
		"a stranger at a gateway": {func(o *ledger.Observation) {
			o.LowGateway.Held = []ledger.Package{{ID: idX}}
		}, ledger.Unknown, idX},
		"a stranger in quarantine": {func(o *ledger.Observation) {
			o.LowGateway.Quarantined = []ledger.Quarantine{{Name: idX + ".pkg"}}
		}, ledger.Unknown, idX},
		"a stranger's receipt": {func(o *ledger.Observation) {
			o.LowDrop = append(o.LowDrop, receipt("e9", idX, low, low, "DIRECT", "a", "m"))
		}, ledger.Unknown, idX},
		"a stranger in a spool": {func(o *ledger.Observation) {
			o.Seen = append(o.Seen, ledger.Sighting{Place: ledger.EgressLow, Name: idX + ".pkg"})
		}, ledger.Unknown, idX},
	} {
		t.Run(name, func(t *testing.T) {
			book, o := clean(t)
			c.spoil(o)
			has(t, book.Audit(*o), c.kind, c.id)
		})
	}
}

// A drop that forgets what it collected and collects it again serves one
// COLLECTED receipt each time. The book remembers the first.
func TestAReceiptSeenOnceIsRemembered(t *testing.T) {
	book, o := clean(t)
	if found := book.Audit(*o); len(found) != 0 {
		t.Fatalf("findings: %v", found)
	}
	o.HighDrop[0].Envelope = "e1-again"
	found := book.Audit(*o)
	has(t, found, ledger.Withdrawn, idH)
	has(t, found, ledger.Duplicated, idH)
}

// A receipt signed twice in one second is the same envelope twice. It is two
// collections all the same, and taking one of the two away is seen.
func TestTheSameEnvelopeTwiceIsTwo(t *testing.T) {
	book, o := clean(t)
	once := o.HighDrop
	o.HighDrop = append(slices.Clone(once), once[0])
	has(t, book.Audit(*o), ledger.Duplicated, idH)
	o.HighDrop = once
	found := book.Audit(*o)
	has(t, found, ledger.Withdrawn, idH)
	has(t, found, ledger.Duplicated, idH)
}

func TestInjectedFaultsExplainTheirCounts(t *testing.T) {
	book := ledger.NewBook()
	x, err := book.Expect(ledger.Transfer{ID: idL, Route: low, Authorization: "al", Fate: ledger.Collected})
	if err != nil {
		t.Fatal(err)
	}
	x.Attempts = ledger.Range{Min: 1, Max: 2}
	x.LowRepeats, x.HighRepeats = ledger.Exactly(1), ledger.Range{Max: 1}
	x.Quarantined = []string{"INCONSISTENT"}
	direct := receipt("e3", idL, low, low, "DIRECT", "al", "ml")
	repeat := direct
	repeat.Envelope, repeat.Outcome = "e4", "DUPLICATE"
	o := ledger.Observation{
		Source: []ledger.SourceEntry{{ID: idL, Route: low, State: "CDS_SUBMITTED", Attempts: 2}},
		LowGateway: ledger.Gateway{
			Acknowledged: []ledger.Package{{ID: idL, Digest: "any"}},
			Quarantined:  []ledger.Quarantine{{Name: idL + ".pkg", Code: "INCONSISTENT"}},
		},
		HighDrop: []ledger.Receipt{receipt("e2", idL, high, low, "PROMOTED", "al", "ml")},
		LowDrop:  []ledger.Receipt{direct, repeat},
		Control:  []ledger.ControlEntry{{ID: idL, Route: low, State: "RECONCILED"}},
	}
	if found := book.Audit(o); len(found) != 0 {
		t.Fatalf("findings: %v", found)
	}
	// The same observation without the repeat the fault must cause.
	x.LowRepeats = ledger.Exactly(2)
	has(t, book.Audit(o), ledger.Unexpected, idL)
}

func TestExpectRefusesWhatIsNoTransfer(t *testing.T) {
	good := ledger.Transfer{ID: idH, Route: high, Fate: ledger.Collected}
	book := ledger.NewBook()
	if _, err := book.Expect(good); err != nil {
		t.Fatal(err)
	}
	for name, x := range map[string]ledger.Transfer{
		"twice":    good,
		"no id":    {Route: high, Fate: ledger.Collected},
		"no route": {ID: idL, Route: "BOTH", Fate: ledger.Collected},
		"no fate":  {ID: idL, Route: low},
	} {
		if _, err := book.Expect(x); err == nil {
			t.Errorf("%s: entered", name)
		}
	}
}
