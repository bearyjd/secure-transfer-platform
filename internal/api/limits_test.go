package api

import (
	"bytes"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/bearyjd/secure-transfer-platform/internal/crypto"
	"github.com/bearyjd/secure-transfer-platform/internal/queue"
	"github.com/bearyjd/secure-transfer-platform/internal/receipts"
	"github.com/bearyjd/secure-transfer-platform/internal/receipts/receiptstest"
	"github.com/bearyjd/secure-transfer-platform/internal/storage"
)

// altered is the package with its ciphertext changed in the nth way.
func altered(pkg []byte, n int) []byte {
	out := bytes.Clone(pkg)
	out[len(out)-1-n/255] ^= byte(n%255 + 1) //nolint:gosec // At most 255.
	return out
}

func (b *bench) promote(bundle receipts.Bundle, status int, member, value string) {
	b.t.Helper()
	frame, err := bundle.Encode()
	if err != nil {
		b.t.Fatal(err)
	}
	b.expect(request(Promotion, http.MethodPost, promotionPath, frame), status, member, value)
}

// staysQueued fails the test unless the gateway, given this answer to its
// package, keeps the package queued.
func (b *bench) staysQueued(pkg []byte) {
	b.t.Helper()
	w := httptest.NewRecorder()
	b.handler.ServeHTTP(w, request(Gateway, http.MethodPost, directPath, pkg))
	if got := queue.ParseAnswer(w.Code, w.Header(), w.Body.Bytes(), sentPackage(b.t, pkg)); got.Held || got.Result != "" {
		b.t.Errorf("the gateway takes %d %s for %+v", w.Code, w.Body, got)
	}
}

func sentPackage(t testing.TB, pkg []byte) queue.Package {
	t.Helper()
	digest, err := crypto.Sum(pkg)
	if err != nil {
		t.Fatal(err)
	}
	return queue.Package{TransferID: receiptstest.ID(1).String(), Digest: hex.EncodeToString(digest[:])}
}

// A gateway that sends one signed manifest with ever other ciphertexts has the
// first few held. The good package is collected all the same, and the promotion
// identity is not stopped.
func TestAFloodOfAlteredPackagesIsBounded(t *testing.T) {
	b := newBench(t, receipts.High)
	good := b.pack(1, receipts.High, []string{receipts.High}, 300)
	for n := range 50 {
		if n < 4 {
			b.direct(altered(good, n), 409, "result", receipts.Quarantined)
		} else {
			b.direct(altered(good, n), 422, "code", "INCONSISTENT")
		}
	}
	b.direct(altered(good, 0), 409, "result", receipts.Quarantined)
	if got := b.files("held"); got != 4 {
		t.Errorf("%d altered packages are held, want 4", got)
	}
	b.direct(good, 200, "result", receipts.Collected)
	both := []string{receipts.High, receipts.Low}
	bundle := func(size int) receipts.Bundle {
		return receiptstest.Bundle(t, b.manifestKey, b.lowKey, b.promoterKey, b.pack(2, receipts.Low, both, size))
	}
	b.promote(bundle(10), 200, "result", "RECEIVED")
	b.promote(bundle(11), 200, "result", "RECEIVED")
	if got := b.files("held"); got != 5 {
		t.Errorf("%d packages are held, want 5", got)
	}
	// Refusals 1, 2, 4, 8, 16 and 32 of the 46 are reported.
	if len(b.faults) != 6 {
		t.Errorf("%d reports: %v", len(b.faults), b.faults)
	}
}

// A conflict that cannot be held is refused, so that the gateway and promotion
// keep the package, and is recorded. LOW is not told what it was.
func TestAConflictOverTheLimitStaysWithTheSender(t *testing.T) {
	both := []string{receipts.High, receipts.Low}
	id := receiptstest.ID(1).String()

	low := newBench(t, receipts.Low)
	low.store.Limits.HeldPerTransfer = 0
	good := low.pack(1, receipts.Low, both, 10)
	low.direct(good, 200, "result", receipts.Collected)
	other := low.pack(1, receipts.Low, both, 11)
	low.direct(other, 409, "code", conflict)
	low.staysQueued(other)
	low.direct(good, 200, "result", receipts.Duplicate)
	low.receipts(2)
	refused := event{name: "TRANSFER_FAILED", reason: conflict, transfer: id}
	low.recorded(receiptstest.LowDrop, []event{refused, refused})

	high := newBench(t, receipts.High)
	high.store.Limits.HeldPerTransfer = 0
	bundle := func(size int) receipts.Bundle {
		return receiptstest.Bundle(t, high.manifestKey, high.lowKey, high.promoterKey,
			high.pack(1, receipts.Low, both, size))
	}
	high.promote(bundle(10), 200, "result", "RECEIVED")
	high.promote(bundle(11), 503, "code", busy)
	high.receipts(1)
	high.recorded(receiptstest.HighDrop, []event{{name: "PROMOTION_FAILED", reason: conflict, transfer: id}})
	if len(high.faults) != 1 || high.files("held") != 0 {
		t.Errorf("reports %v, %d held", high.faults, high.files("held"))
	}
}

// A package sent again and again is answered DUPLICATE each time, so that a
// gateway that lost an answer always gets one.
func TestDuplicatesAreAnsweredPastTheLimit(t *testing.T) {
	b := newBench(t, receipts.High)
	good := b.pack(1, receipts.High, []string{receipts.High}, 10)
	b.direct(good, 200, "result", receipts.Collected)
	b.store.Limits.SameReceipts = 0
	b.direct(good, 200, "result", receipts.Duplicate)
	b.receipts(1)
}

// Past its limit a role's refusals are the same, and only counted; the other
// role's are still recorded.
func TestRefusalsPastTheAuditLimit(t *testing.T) {
	b := newBench(t, receipts.High)
	b.store.Limits.Audits = 2
	send := func(role, path, code string) {
		t.Helper()
		b.expect(request(role, http.MethodPost, path, []byte("x")), 422, "code", code)
	}
	for range 5 {
		send(Promotion, promotionPath, "BAD_BUNDLE")
	}
	if len(b.faults) != 2 { // the first and the second of three
		t.Errorf("reports: %v", b.faults)
	}
	// The names say whose the records are, for the next start.
	promoted, err := filepath.Glob(filepath.Join(b.state, "audit", "*.promoted.cbor"))
	if err != nil || len(promoted) != 2 || b.files("audit") != 2 {
		t.Errorf("the records of promotion are %q, %v", promoted, err)
	}
	send(Gateway, directPath, "MALFORMED")
	send(Gateway, directPath, "MALFORMED")
	failed := event{name: "PROMOTION_FAILED", reason: "BAD_BUNDLE"}
	malformed := event{name: "TRANSFER_FAILED", reason: "MALFORMED"}
	b.recorded(receiptstest.HighDrop, []event{failed, failed, malformed, malformed})
	send(Gateway, directPath, "MALFORMED")
	if len(b.faults) != 3 {
		t.Errorf("reports: %v", b.faults)
	}
	b.direct(b.pack(1, receipts.High, []string{receipts.High}, 10), 200, "result", receipts.Collected)
}

func TestDefaultLimitsHoldTheLargestPackages(t *testing.T) {
	l := storage.DefaultLimits()
	if whole := uint64(l.HeldPerTransfer) << 26; l.HeldPerTransfer < 1 || l.HeldBytes < whole { //nolint:gosec // Small.
		t.Errorf("%+v does not hold one transfer's packages of the largest size", l)
	}
}

// One package that cannot be held and is sent again in every run is recorded a
// few times only, so that it does not use up the audit records of its role.
func TestAPackageSentAgainDoesNotFillTheAuditRecords(t *testing.T) {
	b := newBench(t, receipts.High)
	b.store.Limits.HeldPerTransfer, b.store.Limits.Audits = 0, 14
	var want []event
	times := func(n int, e event) {
		for range n {
			want = append(want, e)
		}
	}
	high, both := []string{receipts.High}, []string{receipts.High, receipts.Low}
	bundle := func(size int) receipts.Bundle {
		return receiptstest.Bundle(t, b.manifestKey, b.lowKey, b.promoterKey, b.pack(1, receipts.Low, both, size))
	}
	first, second := b.pack(1, receipts.High, high, 10), b.pack(2, receipts.High, high, 10)
	b.direct(first, 200, "result", receipts.Collected)
	for range 20 {
		b.direct(altered(first, 0), 422, "code", "INCONSISTENT")
	}
	times(4, event{name: "TRANSFER_FAILED", reason: "INCONSISTENT", transfer: receiptstest.ID(1).String()})
	// Another code and another transfer are still recorded.
	for range 20 {
		b.direct(b.pack(1, receipts.High, high, 11), 409, "code", conflict)
	}
	times(4, event{name: "TRANSFER_FAILED", reason: conflict, transfer: receiptstest.ID(1).String()})
	for range 20 {
		b.direct(altered(second, 0), 422, "code", "INCONSISTENT")
	}
	times(4, event{name: "TRANSFER_FAILED", reason: "INCONSISTENT", transfer: receiptstest.ID(2).String()})
	// So is the same code for the same transfer in the other role.
	for range 20 {
		b.promote(bundle(11), 503, "code", busy)
	}
	times(4, event{name: "PROMOTION_FAILED", reason: conflict, transfer: receiptstest.ID(1).String()})
	// So is an unrelated refusal: 12 of the 14 records are taken.
	b.expect(request(Gateway, http.MethodPost, directPath, []byte("x")), 422, "code", "MALFORMED")
	times(1, event{name: "TRANSFER_FAILED", reason: "MALFORMED"})
	b.recorded(receiptstest.HighDrop, want)
	// All 80 are counted: 1 to 32 of the gateway's 60, 1 to 16 of promotion's 20.
	if len(b.faults) != 6+5 {
		t.Errorf("%d reports: %v", len(b.faults), b.faults)
	}
}

// Altered packages that the gateway sent do not keep a promoted package of the
// same transfer that is in conflict from being held.
func TestTheGatewaysHeldPackagesDoNotCountForPromotion(t *testing.T) {
	b := newBench(t, receipts.High)
	good := b.pack(1, receipts.High, []string{receipts.High}, 10)
	for n := range 4 {
		b.direct(altered(good, n), 409, "result", receipts.Quarantined)
	}
	b.direct(altered(good, 4), 422, "code", "INCONSISTENT")
	b.direct(good, 200, "result", receipts.Collected)
	b.promote(receiptstest.Bundle(t, b.manifestKey, b.lowKey, b.promoterKey,
		b.pack(1, receipts.Low, []string{receipts.High, receipts.Low}, 11)), 200, "result", "RECEIVED")
	if got := b.files("held"); got != 5 {
		t.Errorf("%d packages are held, want 5", got)
	}
}
