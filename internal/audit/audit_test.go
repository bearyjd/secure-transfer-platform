package audit

import (
	"bytes"
	"slices"
	"testing"

	"github.com/bearyjd/secure-transfer-platform/internal/authorization/wire"
	"github.com/bearyjd/secure-transfer-platform/internal/crypto"
	"github.com/bearyjd/secure-transfer-platform/internal/receipts"
	"github.com/bearyjd/secure-transfer-platform/internal/receipts/receiptstest"
)

const (
	highDrop = "high-drop-01"
	lowDrop  = "low-drop-01"
)

// world is a CONTROL that issued one HIGH transfer (id 1) and one LOW transfer
// (id 2), and the keys of the two drops. The keys are made in each run.
type world struct {
	high, low crypto.SigningKey
	keys      receipts.ReceiptKeys
	issued    Issued
}

func digestOf(t testing.TB, text string) crypto.Digest {
	t.Helper()
	d, err := crypto.Sum([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func newWorld(t testing.TB) world {
	t.Helper()
	w := world{high: receiptstest.Key(t), low: receiptstest.Key(t)}
	var err error
	w.keys, err = receipts.NewReceiptKeys(
		receiptstest.Trust(highDrop, w.high), receiptstest.Trust(lowDrop, w.low))
	if err != nil {
		t.Fatal(err)
	}
	w.issued = Issued{
		receiptstest.ID(1): {Route: receipts.High, Digest: digestOf(t, "authorization 1")},
		receiptstest.ID(2): {Route: receipts.Low, Digest: digestOf(t, "authorization 2")},
	}
	return w
}

// receipt is a direct COLLECTED receipt of the collection for transfer n,
// changed as said.
func (w world) receipt(t testing.TB, n byte, collection string, change ...func(*receipts.Receipt)) receipts.Receipt {
	t.Helper()
	r := receipts.Receipt{
		TransferID: receiptstest.ID(n), Receiver: highDrop, Collection: collection, Ingest: receipts.Direct,
		OriginalRoute: collection, AuthorizationDigest: w.issued[receiptstest.ID(n)].Digest,
		ManifestDigest: digestOf(t, "manifest"), CiphertextDigest: digestOf(t, "ciphertext"),
		ReceivedAt: 1_790_000_000, Outcome: receipts.Collected,
	}
	if collection == receipts.Low {
		r.Receiver = lowDrop
	}
	for _, c := range change {
		c(&r)
	}
	return r
}

func promoted(t testing.TB) func(*receipts.Receipt) {
	t.Helper()
	digest := digestOf(t, "promotion")
	return func(r *receipts.Receipt) {
		r.Ingest, r.OriginalRoute, r.PromotionDigest = receipts.Promoted, receipts.Low, &digest
	}
}

func outcome(o string) func(*receipts.Receipt) {
	return func(r *receipts.Receipt) { r.Outcome = o }
}

func (w world) sign(t testing.TB, r receipts.Receipt) []byte {
	t.Helper()
	key := w.high
	if r.Collection == receipts.Low {
		key = w.low
	}
	envelope, err := receipts.SignReceipt(r, key)
	if err != nil {
		t.Fatal(err)
	}
	return envelope
}

// signed is a signed receipt of the world.
func (w world) signed(t testing.TB, n byte, collection string, change ...func(*receipts.Receipt)) []byte {
	t.Helper()
	return w.sign(t, w.receipt(t, n, collection, change...))
}

// refused are envelopes that must not be recorded, each with its code.
type refusedCase struct {
	name     string
	code     wire.Code
	envelope []byte
}

func (w world) refusedCases(t testing.TB) []refusedCase {
	t.Helper()
	good := w.signed(t, 1, receipts.High)
	changed := bytes.Clone(good)
	changed[len(changed)-1] ^= 1
	stranger, err := receipts.SignReceipt(w.receipt(t, 1, receipts.High), receiptstest.Key(t))
	if err != nil {
		t.Fatal(err)
	}
	// A HIGH receipt under the LOW drop's key, naming the LOW drop.
	crossed := w.receipt(t, 1, receipts.High, func(r *receipts.Receipt) { r.Receiver = lowDrop })
	byLow, err := receipts.SignReceipt(crossed, w.low)
	if err != nil {
		t.Fatal(err)
	}
	other := func(r *receipts.Receipt) { r.AuthorizationDigest = w.issued[receiptstest.ID(2)].Digest }
	never := func(r *receipts.Receipt) { r.TransferID = receiptstest.ID(9) }
	return []refusedCase{
		{"nothing", wire.Malformed, nil},
		{"the signature changed", wire.BadSignature, changed},
		{"a key that is not trusted", wire.UntrustedKey, stranger},
		{"the LOW key for a HIGH collection", wire.IssuerMismatch, byLow},
		{"too long", wire.TooLarge, make([]byte, receipts.ReceiptLimit+1)},
		{"an id never issued", UnknownTransfer, w.signed(t, 1, receipts.High, never)},
		{"never issued, with another digest", UnknownTransfer, w.signed(t, 1, receipts.High, never, other)},
		{"another digest", AuthorizationMismatch, w.signed(t, 1, receipts.High, other)},
		{"another digest on a quarantine", AuthorizationMismatch,
			w.signed(t, 1, receipts.High, other, outcome(receipts.Quarantined))},
		{"another digest and another route", AuthorizationMismatch,
			w.signed(t, 1, receipts.High, promoted(t), other)},
		{"PROMOTED for a HIGH authorization", RouteMismatch, w.signed(t, 1, receipts.High, promoted(t))},
		{"direct HIGH for a LOW authorization", RouteMismatch, w.signed(t, 2, receipts.High)},
		{"LOW for a HIGH authorization", RouteMismatch, w.signed(t, 1, receipts.Low)},
	}
}

func TestCheckAccepts(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	for name, r := range map[string]receipts.Receipt{
		"direct HIGH": w.receipt(t, 1, receipts.High),
		"LOW":         w.receipt(t, 2, receipts.Low),
		"promoted":    w.receipt(t, 2, receipts.High, promoted(t)),
		"quarantined": w.receipt(t, 1, receipts.High, outcome(receipts.Quarantined)),
		"duplicate":   w.receipt(t, 1, receipts.High, outcome(receipts.Duplicate)),
		// No time is judged.
		"very old": w.receipt(t, 1, receipts.High, func(r *receipts.Receipt) { r.ReceivedAt = 0 }),
	} {
		got, err := Check(w.sign(t, r), w.keys, w.issued)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if got.TransferID != r.TransferID || got.Collection != r.Collection || got.Outcome != r.Outcome {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

func TestCheckRefuses(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	for _, c := range w.refusedCases(t) {
		got, err := Check(c.envelope, w.keys, w.issued)
		if code, ok := wire.CodeOf(err); !ok || code != c.code {
			t.Errorf("%s: %v, want %s", c.name, err, c.code)
		}
		if got != (receipts.Receipt{}) {
			t.Errorf("%s: a receipt came with the refusal", c.name)
		}
	}
}

// With no keys or no authorizations nothing passes.
func TestCheckTrustsNothingByDefault(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	good := w.signed(t, 1, receipts.High)
	if _, err := Check(good, receipts.ReceiptKeys{}, w.issued); err == nil {
		t.Error("passed with no trusted key")
	}
	_, err := Check(good, w.keys, nil)
	if code, _ := wire.CodeOf(err); code != UnknownTransfer {
		t.Errorf("with nothing issued: %v", err)
	}
}

func TestState(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	high := func(change ...func(*receipts.Receipt)) receipts.Receipt {
		return w.receipt(t, 2, receipts.High, append([]func(*receipts.Receipt){promoted(t)}, change...)...)
	}
	low := func(change ...func(*receipts.Receipt)) receipts.Receipt {
		return w.receipt(t, 2, receipts.Low, change...)
	}
	manifest := func(r *receipts.Receipt) { r.ManifestDigest = digestOf(t, "another manifest") }
	ciphertext := func(r *receipts.Receipt) { r.CiphertextDigest = digestOf(t, "another ciphertext") }
	later := func(r *receipts.Receipt) { r.ReceivedAt++ }
	quarantined, duplicate := outcome(receipts.Quarantined), outcome(receipts.Duplicate)
	for _, c := range []struct {
		name     string
		recorded []receipts.Receipt
		want     State
	}{
		{"none", nil, AwaitingReceipt},
		{"HIGH duplicate", []receipts.Receipt{high(duplicate)}, AwaitingReceipt},
		{"LOW duplicate", []receipts.Receipt{low(duplicate)}, AwaitingReceipt},
		{"two duplicates that differ", []receipts.Receipt{high(duplicate), high(duplicate, manifest)},
			AwaitingReceipt},
		{"LOW", []receipts.Receipt{low()}, LowCollected},
		{"two LOW that differ", []receipts.Receipt{low(), low(manifest)}, LowCollected},
		{"HIGH quarantine", []receipts.Receipt{high(quarantined)}, Quarantined},
		{"LOW quarantine over LOW", []receipts.Receipt{low(), low(quarantined)}, Quarantined},
		{"HIGH quarantine over LOW", []receipts.Receipt{low(), high(quarantined)}, Quarantined},
		{"HIGH", []receipts.Receipt{high()}, Reconciled},
		{"HIGH twice", []receipts.Receipt{high(), high()}, Reconciled},
		{"HIGH that differ in time", []receipts.Receipt{high(), high(later)}, Reconciled},
		{"HIGH over everything lower", []receipts.Receipt{
			low(), low(quarantined, manifest), high(quarantined, ciphertext), high(duplicate, manifest), high(),
		}, Reconciled},
		{"a LOW that differs from HIGH", []receipts.Receipt{low(manifest, ciphertext), high()}, Reconciled},
		{"manifests differ", []receipts.Receipt{high(), high(manifest)}, Conflict},
		{"ciphertexts differ", []receipts.Receipt{high(), high(ciphertext)}, Conflict},
		{"conflict with agreement after it", []receipts.Receipt{
			high(), high(ciphertext), high(later), low(), high(quarantined),
		}, Conflict},
		{"the last differs from the first", []receipts.Receipt{high(), high(later), high(manifest)}, Conflict},
	} {
		// The order of the receipts does not matter: every rotation, both ways.
		order := slices.Clone(c.recorded)
		for range 2 {
			for i := range max(len(order), 1) {
				turned := slices.Concat(order[min(i, len(order)):], order[:min(i, len(order))])
				if got := stateOf(turned); got != c.want {
					t.Errorf("%s: %s, want %s", c.name, got, c.want)
				}
			}
			slices.Reverse(order)
		}
	}
}
