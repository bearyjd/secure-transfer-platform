package receipts_test

import (
	"bytes"
	"testing"

	"github.com/bearyjd/secure-transfer-platform/internal/authorization/wire"
	"github.com/bearyjd/secure-transfer-platform/internal/receipts"
	"github.com/bearyjd/secure-transfer-platform/internal/receipts/receiptstest"
)

// EncodeLocalEvent encodes an event that fits the contract, as a record 9 that
// decodes, with the same fields, or refuses with an error; the random source
// that is short makes an error.
func FuzzEncodeLocalEvent(f *testing.F) {
	f.Add(receiptstest.HighDrop, uint64(7), receiptstest.Now, receipts.EventPromotionFailed, true, "BAD_BUNDLE", []byte("0123456789"))
	f.Add(receiptstest.LowDrop, uint64(0), uint64(0), receipts.EventWrongRoute, false, "WRONG_ROUTE", []byte("0123456789"))
	f.Add("", uint64(1), uint64(1), "DELIVERED", true, "it failed", []byte(nil))
	f.Add(receiptstest.HighDrop, uint64(1)<<63, uint64(1)<<62, receipts.EventTransferFailed, false, "X", []byte("short"))
	f.Fuzz(func(t *testing.T, appliance string, sequence, occurred uint64, event string, named bool, reason string, random []byte) {
		e := receipts.LocalEvent{Appliance: appliance, Sequence: sequence, OccurredAt: occurred, Event: event, Reason: reason}
		if named {
			id := receiptstest.ID(3)
			e.TransferID = &id
		}
		out, err := receipts.EncodeLocalEvent(e, bytes.NewReader(random))
		if err != nil {
			if out != nil {
				t.Fatalf("bytes with the error %v", err)
			}
			return
		}
		if len(out) > receipts.AuditLimit {
			t.Fatalf("%d bytes, over the limit", len(out))
		}
		item, err := wire.Decode(out, receipts.AuditLimit)
		if err != nil {
			t.Fatalf("an event that does not decode: %v", err)
		}
		m, ok := item.(wire.Map)
		if !ok {
			t.Fatalf("a %T", item)
		}
		for key, want := range map[uint64]any{3: appliance, 4: sequence, 5: occurred, 6: event, 10: reason} {
			if got, _ := m.Get(key); got != want {
				t.Fatalf("key %d holds %v, want %v", key, got, want)
			}
		}
		if _, has := m.Get(8); has != named {
			t.Fatalf("a transfer id present: %t, want %t", has, named)
		}
		if again, err := receipts.EncodeLocalEvent(e, bytes.NewReader(random)); err != nil || !bytes.Equal(again, out) {
			t.Fatalf("the same event and bytes gave other output: %v", err)
		}
	})
}
