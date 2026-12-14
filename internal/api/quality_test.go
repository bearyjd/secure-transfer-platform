package api

import (
	"net/http"
	"testing"

	"github.com/bearyjd/secure-transfer-platform/internal/receipts"
	"github.com/bearyjd/secure-transfer-platform/internal/receipts/receiptstest"
)

// A clock that fails, or a store that is gone, makes every upload and every
// listing a fault of the receiver's own: 500, a code that says nothing of the
// package, a report, and nothing collected.
func TestAFailedClockOrStoreIsAFaultThatClaimsNothing(t *testing.T) {
	for _, collection := range []string{receipts.High, receipts.Low} {
		b := newBench(t, collection)
		both := []string{receipts.High, receipts.Low}
		upload := func(status int, member, value string) {
			t.Helper()
			if collection == receipts.High {
				frame, err := receiptstest.Bundle(t, b.manifestKey, b.lowKey, b.promoterKey,
					b.pack(1, receipts.Low, both, 10)).Encode()
				if err != nil {
					t.Fatal(err)
				}
				b.expect(request(Promotion, http.MethodPost, promotionPath, frame), status, member, value)
				return
			}
			b.direct(b.pack(1, receipts.Low, both, 10), status, member, value)
		}
		b.clockFails = true
		upload(http.StatusInternalServerError, "code", fault)
		b.clockFails = false
		if len(b.faults) == 0 {
			t.Errorf("%s: the clock's failure was not reported", collection)
		}
		b.receipts(0)

		if err := b.store.Close(); err != nil {
			t.Fatal(err)
		}
		before := len(b.faults)
		upload(http.StatusInternalServerError, "code", fault)
		b.expect(request(Management, http.MethodGet, receiptsPath, nil), http.StatusInternalServerError, "code", fault)
		if len(b.faults) <= before {
			t.Errorf("%s: the store's failure was not reported", collection)
		}
	}
}
