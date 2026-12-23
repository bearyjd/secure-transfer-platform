package acceptance

import (
	"testing"

	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/judge"
	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/netkit"
	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/records"
)

// Test_AT_30: HIGH-DROP refuses a bundle that fails PROTOCOL.md section 8a, P1
// to P9, or whose package has no HIGH recipient (docs/ACCEPTANCE.md section
// 7.7). A refused bundle is answered with its step's code, gets no HIGH receipt
// and claims nothing. Step P5 cannot be reached at a receiver
// (docs/ACCEPTANCE.md, "What these tests do not show").
//
// Which signatures and keys HIGH-DROP must trust is cryptographic and needs a
// person.
func Test_AT_30(t *testing.T) {
	t.Parallel()
	at30(t, judge.Build(t, receiverPackage))
}

func at30(t testing.TB, prog judge.Program) {
	b := startBundles(t, prog)
	eligibleBundles(b)
	packagesRefused(b)
	lowReceiptsRefused(b)
	promotionsRefused(b)
	bundlesThatDoNotBelong(b)
	bundlesNotEligible(b)
	bundlesWithTwoFaults(b)
	b.stop(b.name() + ": the end")
}

const (
	// otherDropID is a second LOW-DROP whose receipts HIGH-DROP trusts too.
	otherDropID = "low-drop-02"
	// strangerID is an appliance HIGH-DROP knows nothing of.
	strangerID = "low-drop-09"
)

// bundleBench is a HIGH-DROP that trusts the receipts of two LOW-DROPs.
type bundleBench struct {
	*dropBench
	otherReceiptKey records.SigningKey
}

func startBundles(t testing.TB, prog judge.Program) *bundleBench {
	t.Helper()
	w := newWorld(t)
	b := &bundleBench{
		dropBench:       newDropBench(t, prog, w, netkit.NewAuthority(t, "receiver test CA"), true),
		otherReceiptKey: records.NewSigningKey(t),
	}
	appliance := w.appliance(records.HighDrop, dropLimit)
	appliance.Trusted = append(appliance.Trusted,
		records.Trusted(otherDropID, records.ReceiptSigningLow, b.otherReceiptKey.Public))
	b.appliance = b.file("appliance-two-low-drops", appliance.Bytes())
	b.startServing("the start")
	return b
}

// forgery is how a bundle differs from a good one. Every part left alone is as
// a good bundle has it, and the promotion links to the receipt as it is sent.
type forgery struct {
	receipt   func(r *records.Receipt)
	promotion func(p *records.Promotion)
	// receiptKey and promotionKey sign in the place of LOW-DROP's keys.
	receiptKey, promotionKey *records.SigningKey
	// receiptBytes and promotionBytes change a signed envelope.
	receiptBytes, promotionBytes func([]byte) []byte
}

func (b *bundleBench) forge(p pack, f forgery) bundle {
	m := p.manifest
	r := records.Receipt{
		TransferID: m.TransferID, Receiver: lowDropID, Collection: low, Ingest: records.Direct, OriginalRoute: low,
		AuthorizationDigest: m.AuthorizationDigest, ManifestDigest: records.Digest(p.signed),
		CiphertextDigest: m.CiphertextDigest, ReceivedAt: testTime - 30, Outcome: records.Collected,
	}
	if f.receipt != nil {
		f.receipt(&r)
	}
	key := b.lowReceiptKey
	if f.receiptKey != nil {
		key = *f.receiptKey
	}
	receipt := r.Signed(key)
	if f.receiptBytes != nil {
		receipt = f.receiptBytes(receipt)
	}
	record := records.Promotion{
		TransferID: m.TransferID, Promoter: lowDropID, Destination: highDropID, Mode: records.Automatic,
		PromotedAt: testTime - 20, AuthorizationDigest: m.AuthorizationDigest,
		ManifestDigest: records.Digest(p.signed), LowReceiptDigest: records.Digest(receipt),
	}
	if f.promotion != nil {
		f.promotion(&record)
	}
	key = b.promotionKey
	if f.promotionKey != nil {
		key = *f.promotionKey
	}
	promotion := record.Signed(key)
	if f.promotionBytes != nil {
		promotion = f.promotionBytes(promotion)
	}
	return bundle{p: p, receipt: receipt, promotion: promotion, all: records.Bundle(p.bytes, receipt, promotion)}
}

// rejects sends a bundle HIGH-DROP must refuse with the code, with no HIGH
// receipt, and then a good bundle under the same transfer id with other package
// bytes, which must be received: nothing refused was stored or claims the id.
func (b *bundleBench) rejects(label string, bun bundle, code string) {
	b.t.Helper()
	b.refusesBundle(label, bun.all, 422, code)
	good := b.pack("good under the id of "+label, low, 200,
		func(m *records.Manifest) { m.TransferID = bun.p.manifest.TransferID })
	b.received(label+": then a good bundle under that id", b.forge(good, forgery{}))
}

// eligiblePack is a LOW package for both recipient sets.
func (b *bundleBench) eligiblePack(seed string, change ...func(*records.Manifest)) pack {
	return b.pack("bundle: "+seed, low, 300, change...)
}

// bundleCase is one refused bundle; a nil pack is a good LOW package.
type bundleCase struct {
	label, code string
	pack        func(seed string) pack
	f           forgery
}

func (b *bundleBench) rejectsEach(step string, cases []bundleCase) {
	b.t.Helper()
	for _, c := range cases {
		label := step + ": " + c.label
		var p pack
		if c.pack != nil {
			p = c.pack(label)
		} else {
			p = b.eligiblePack(label)
		}
		b.rejects(label, b.forge(p, c.f), c.code)
	}
}

func eligibleBundles(b *bundleBench) {
	b.t.Helper()
	b.received("the accepted case", b.forge(b.eligiblePack("accepted"), forgery{}))
	b.received("a bundle whose LOW receipt says DUPLICATE", b.forge(b.eligiblePack("duplicate at LOW"), forgery{
		receipt: func(r *records.Receipt) { r.Outcome = records.Duplicate },
	}))
}

// signatureChanged changes a byte of an envelope's signature, which ends it.
func signatureChanged(envelope []byte) []byte { return changed(envelope, -1) }

// highPack is a HIGH package, which no bundle may carry.
func (b *bundleBench) highPack(seed string) pack { return b.pack("bundle: "+seed, high, 300) }

// forgedPack, tamperedPack and the others are packages that fail step P1.
func (b *bundleBench) forgedPack(seed string) pack { return b.eligiblePack(seed).forged() }

func (b *bundleBench) tamperedPack(seed string) pack { return b.eligiblePack(seed).corrupted(7) }

func (b *bundleBench) strangersPack(seed string) (p pack) {
	defer b.register(&p)
	return signedPack(records.NewSigningKey(b.t), "bundle: "+seed, low, 300)
}

func (b *bundleBench) shortPack(seed string) pack {
	p := b.eligiblePack(seed)
	p.bytes = p.bytes[:len(p.bytes)-1]
	return p
}

func packagesRefused(b *bundleBench) {
	b.t.Helper()
	b.rejectsEach("P1", []bundleCase{
		{"a manifest with a changed signature", "BAD_SIGNATURE", b.forgedPack, forgery{}},
		{"a changed ciphertext", "INCONSISTENT", b.tamperedPack, forgery{}},
		{"a manifest signed by a key that is not trusted", "UNTRUSTED_KEY", b.strangersPack, forgery{}},
		{"a package cut short", "MALFORMED", b.shortPack, forgery{}},
	})
}

func lowReceiptsRefused(b *bundleBench) {
	b.t.Helper()
	stranger := records.NewSigningKey(b.t)
	b.rejectsEach("P2", []bundleCase{
		{"a receipt with a changed signature", "BAD_SIGNATURE", nil, forgery{receiptBytes: signatureChanged}},
		{"a receipt signed by a key that is not trusted", "UNTRUSTED_KEY", nil, forgery{receiptKey: &stranger}},
		{"a receipt signed by the promotion key", "UNTRUSTED_KEY", nil, forgery{receiptKey: &b.promotionKey}},
		{"a receipt naming another receiver than its key's", "ISSUER_MISMATCH", nil, forgery{
			receipt: func(r *records.Receipt) { r.Receiver = strangerID },
		}},
		{"a HIGH collection receipt signed with HIGH-DROP's own key", "UNTRUSTED_KEY", nil, forgery{
			receiptKey: &b.highReceiptKey,
			receipt: func(r *records.Receipt) {
				r.Receiver, r.Collection, r.OriginalRoute = highDropID, high, high
			},
		}},
	})
}

func promotionsRefused(b *bundleBench) {
	b.t.Helper()
	stranger := records.NewSigningKey(b.t)
	b.rejectsEach("P3", []bundleCase{
		{"a promotion with a changed signature", "BAD_SIGNATURE", nil, forgery{promotionBytes: signatureChanged}},
		{"a promotion signed by a key that is not trusted", "UNTRUSTED_KEY", nil, forgery{promotionKey: &stranger}},
		{"a promotion signed by the LOW receipt key", "UNTRUSTED_KEY", nil,
			forgery{promotionKey: &b.lowReceiptKey}},
		{"a promoter that is not its key's appliance", "ISSUER_MISMATCH", nil, forgery{
			promotion: func(p *records.Promotion) { p.Promoter = strangerID },
		}},
		{"a MANUAL promotion with no approver", "INCONSISTENT", nil, forgery{
			promotion: func(p *records.Promotion) { p.Mode = records.Manual },
		}},
	})
}

func bundlesThatDoNotBelong(b *bundleBench) {
	b.t.Helper()
	other := records.Digest([]byte("another record"))
	elsewhere := records.NewTransferID("another transfer")
	receipt := func(label string, change func(r *records.Receipt)) bundleCase {
		return bundleCase{label, "BUNDLE_MISMATCH", nil, forgery{receipt: change}}
	}
	promotion := func(label string, change func(p *records.Promotion)) bundleCase {
		return bundleCase{label, "BUNDLE_MISMATCH", nil, forgery{promotion: change}}
	}
	b.rejectsEach("P4", []bundleCase{{"a HIGH package", "BUNDLE_MISMATCH", b.highPack, forgery{}}})
	b.rejectsEach("P6", []bundleCase{
		promotion("addressed to another appliance", func(p *records.Promotion) { p.Destination = "high-drop-02" }),
	})
	b.rejectsEach("P7", []bundleCase{
		receipt("a receipt of another transfer", func(r *records.Receipt) { r.TransferID = elsewhere }),
		promotion("a promotion of another transfer", func(p *records.Promotion) { p.TransferID = elsewhere }),
		{"a receipt of the other LOW-DROP", "BUNDLE_MISMATCH", nil, forgery{
			receiptKey: &b.otherReceiptKey,
			receipt:    func(r *records.Receipt) { r.Receiver = otherDropID },
		}},
	})
	b.rejectsEach("P8", []bundleCase{
		receipt("the receipt's manifest_digest", func(r *records.Receipt) { r.ManifestDigest = other }),
		promotion("the promotion's manifest_digest", func(p *records.Promotion) { p.ManifestDigest = other }),
		receipt("the receipt's authorization_digest", func(r *records.Receipt) { r.AuthorizationDigest = other }),
		promotion("the promotion's authorization_digest",
			func(p *records.Promotion) { p.AuthorizationDigest = other }),
		receipt("the receipt's ciphertext_digest", func(r *records.Receipt) { r.CiphertextDigest = other }),
		promotion("the promotion's low_receipt_digest", func(p *records.Promotion) { p.LowReceiptDigest = other }),
	})
}

// quarantinedReceipt makes the LOW receipt say its collection was quarantined.
func quarantinedReceipt(r *records.Receipt) { r.Outcome, r.Reason = records.Quarantined, "CONFLICT" }

// lowOnly leaves a package without a HIGH recipient.
func lowOnly(m *records.Manifest) { m.Recipients = []string{low} }

func (b *bundleBench) lowOnlyPack(seed string) pack { return b.eligiblePack(seed, lowOnly) }

func bundlesNotEligible(b *bundleBench) {
	b.t.Helper()
	b.rejectsEach("P9", []bundleCase{
		{"a quarantined LOW collection", "NOT_ELIGIBLE", nil, forgery{receipt: quarantinedReceipt}},
	})
	b.rejectsEach("recipients", []bundleCase{
		{"a package with no HIGH recipient", "NOT_ELIGIBLE", b.lowOnlyPack, forgery{}},
	})
}

func bundlesWithTwoFaults(b *bundleBench) {
	b.t.Helper()
	stranger := records.NewSigningKey(b.t)
	other := records.Digest([]byte("another record"))
	elsewhere := func(p *records.Promotion) { p.Destination = "high-drop-02" }
	b.rejectsEach("two faults", []bundleCase{
		{"P1 and P2", "INCONSISTENT", b.tamperedPack, forgery{receiptBytes: signatureChanged}},
		{"P2 and P3", "BAD_SIGNATURE", nil, forgery{receiptBytes: signatureChanged, promotionKey: &stranger}},
		{"P3 and P4", "BAD_SIGNATURE", b.highPack, forgery{promotionBytes: signatureChanged}},
		{"P8 and P9", "BUNDLE_MISMATCH", nil, forgery{receipt: func(r *records.Receipt) {
			quarantinedReceipt(r)
			r.ManifestDigest = other
		}}},
		{"no HIGH recipient, addressed to another appliance", "BUNDLE_MISMATCH", b.lowOnlyPack,
			forgery{promotion: elsewhere}},
		{"no HIGH recipient, over the limit", "NOT_ELIGIBLE", func(seed string) pack {
			return b.pack("bundle: "+seed, low, int(dropLimit)+500, lowOnly)
		}, forgery{}},
	})
}
