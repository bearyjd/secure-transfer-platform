package receipts_test

import (
	"bytes"
	"strings"
	"testing"

	"github.com/bearyjd/secure-transfer-platform/internal/authorization/wire"
	"github.com/bearyjd/secure-transfer-platform/internal/crypto"
	"github.com/bearyjd/secure-transfer-platform/internal/receipts"
	"github.com/bearyjd/secure-transfer-platform/internal/receipts/receiptstest"
)

func code(t *testing.T, err error, want wire.Code) {
	t.Helper()
	if got, ok := wire.CodeOf(err); !ok || got != want {
		t.Errorf("got %v, want %s", err, want)
	}
}

func TestParseID(t *testing.T) {
	good := "01a21e97-e201-7b1b-aa7e-76cb5c5c64ab"
	if id, err := receipts.ParseID(good); err != nil || id.String() != good {
		t.Fatalf("%v, %v", id, err)
	}
	for _, bad := range []string{
		"", strings.ToUpper(good), strings.ReplaceAll(good, "-", ""), good + "0", good[:35] + "g",
		"01a21e97-e201-4b1b-aa7e-76cb5c5c64ab", "01a21e97-e201-7b1b-ca7e-76cb5c5c64ab",
		"01a21e97ae201-7b1b-aa7e-76cb5c5c64ab", "01a21e97-e2-1-7b1b-aa7e-76cb5c5c64ab",
		strings.Repeat("z", 36),
	} {
		if _, err := receipts.ParseID(bad); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
}

func TestCiphertextMismatch(t *testing.T) {
	key := receiptstest.Key(t)
	keys := receiptstest.KeySet(t, receiptstest.Source, key)
	pkg := receiptstest.Package(t, key, receiptstest.ID(1), receipts.High, []string{receipts.High}, []byte("synthetic"))
	if _, err := receipts.OpenPackage(pkg, keys); err != nil {
		t.Fatalf("the accepted case: %v", err)
	}
	changed := bytes.Clone(pkg)
	changed[len(changed)-1] ^= 1
	_, err := receipts.OpenPackage(changed, keys)
	code(t, err, wire.Inconsistent)
	if m, ok := receipts.MismatchOf(err); !ok || m.Manifest.TransferID != receiptstest.ID(1) {
		t.Errorf("no mismatch with the manifest: %v", err)
	}
	// A manifest that breaks its own rules is not a mismatch of the ciphertext.
	wrong := receiptstest.Package(t, key, receiptstest.ID(1), receipts.High,
		[]string{receipts.High, receipts.Low}, []byte("synthetic"))
	_, err = receipts.OpenPackage(wrong, keys)
	code(t, err, wire.Inconsistent)
	if _, ok := receipts.MismatchOf(err); ok {
		t.Error("a bad manifest was reported as a ciphertext mismatch")
	}
}

// The digest alone is not enough: a validly signed manifest that names the
// ciphertext's digest and another size is a mismatch too.
func TestCiphertextSize(t *testing.T) {
	key := receiptstest.Key(t)
	keys := receiptstest.KeySet(t, receiptstest.Source, key)
	ciphertext := []byte("synthetic")
	pack := func(size int) []byte {
		return receiptstest.PackageOfSize(t, key, receiptstest.ID(1), receipts.High, []string{receipts.High},
			ciphertext, uint64(size)) //nolint:gosec // A small length.
	}
	if _, err := receipts.OpenPackage(pack(len(ciphertext)), keys); err != nil {
		t.Fatalf("the accepted case: %v", err)
	}
	for _, size := range []int{len(ciphertext) - 1, len(ciphertext) + 1} {
		_, err := receipts.OpenPackage(pack(size), keys)
		code(t, err, wire.Inconsistent)
		if m, ok := receipts.MismatchOf(err); !ok || m.Manifest.TransferID != receiptstest.ID(1) {
			t.Errorf("size %d: no mismatch with the manifest: %v", size, err)
		}
	}
}

func TestItemBound(t *testing.T) {
	// An array of very many items is refused before it is decoded.
	many := append([]byte{0x9a, 0x00, 0x10, 0x00, 0x00}, make([]byte, 1<<20)...)
	_, err := receipts.OpenPackage(many, wire.KeySet{})
	code(t, err, wire.Malformed)
	_, err = receipts.ParseBundle(many)
	code(t, err, receipts.BadBundle)
}

func TestBundleFrame(t *testing.T) {
	good := []byte{0x83, 0x41, 'a', 0x41, 'b', 0x41, 'c'}
	if b, err := receipts.ParseBundle(good); err != nil || string(b.Package)+string(b.Receipt)+string(b.Promotion) != "abc" {
		t.Fatalf("%v, %v", b, err)
	}
	for name, bad := range map[string][]byte{
		"empty":            {},
		"two items":        {0x82, 0x41, 'a', 0x41, 'b'},
		"four items":       {0x84, 0x41, 'a', 0x41, 'b', 0x41, 'c', 0x41, 'd'},
		"text":             {0x83, 0x41, 'a', 0x41, 'b', 0x61, 'c'},
		"long length":      {0x83, 0x58, 0x01, 'a', 0x41, 'b', 0x41, 'c'},
		"indefinite":       {0x9f, 0x41, 'a', 0x41, 'b', 0x41, 'c', 0xff},
		"trailing byte":    append(bytes.Clone(good), 0),
		"cut short":        good[:len(good)-1],
		"huge byte string": {0x83, 0x5b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
		"a map":            {0xa0},
	} {
		if _, err := receipts.ParseBundle(bad); err == nil {
			t.Errorf("%s was accepted", name)
		} else {
			code(t, err, receipts.BadBundle)
		}
	}
}

func TestSignRefusesWhatWouldNotVerify(t *testing.T) {
	key := receiptstest.Key(t)
	good := receipts.Receipt{
		TransferID: receiptstest.ID(2), Receiver: receiptstest.HighDrop, Collection: receipts.High,
		Ingest: receipts.Direct, OriginalRoute: receipts.High, ReceivedAt: receiptstest.Now,
		Outcome: receipts.Collected,
	}
	envelope, err := receipts.SignReceipt(good, key)
	if err != nil {
		t.Fatalf("the accepted case: %v", err)
	}
	keys, err := receipts.NewReceiptKeys(receiptstest.Trust(receiptstest.HighDrop, key), nil)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := receipts.OpenReceipt(envelope, keys); err != nil || got != good {
		t.Fatalf("read back %+v: %v", got, err)
	}
	low, err := receipts.NewReceiptKeys(nil, receiptstest.Trust(receiptstest.HighDrop, key))
	if err != nil {
		t.Fatal(err)
	}
	_, err = receipts.OpenReceipt(envelope, low)
	code(t, err, wire.IssuerMismatch)
	_, err = receipts.OpenReceipt(envelope, receipts.ReceiptKeys{})
	code(t, err, wire.UntrustedKey)
	if _, err := receipts.NewReceiptKeys(receiptstest.Trust("a", key), receiptstest.Trust("b", key)); err == nil {
		t.Error("one key was taken for both collections")
	}
	for name, change := range map[string]func(*receipts.Receipt){
		"a reason without a quarantine": func(r *receipts.Receipt) { r.Reason = "CONFLICT" },
		"a bad reason":                  func(r *receipts.Receipt) { r.Outcome, r.Reason = receipts.Quarantined, "no" },
		"promoted without a digest":     func(r *receipts.Receipt) { r.Ingest, r.OriginalRoute = receipts.Promoted, receipts.Low },
		"a digest while direct":         func(r *receipts.Receipt) { r.PromotionDigest = &crypto.Digest{} },
		"another route":                 func(r *receipts.Receipt) { r.OriginalRoute = receipts.Low },
		"delivered":                     func(r *receipts.Receipt) { r.Outcome = "DELIVERED" },
		"no id":                         func(r *receipts.Receipt) { r.TransferID = receipts.ID{} },
		"no receiver":                   func(r *receipts.Receipt) { r.Receiver = "" },
	} {
		r := good
		change(&r)
		if _, err := receipts.SignReceipt(r, key); err == nil {
			t.Errorf("%s was signed", name)
		}
	}
	promotion := receipts.Promotion{
		TransferID: receiptstest.ID(2), Promoter: receiptstest.LowDrop, Destination: receiptstest.LowDrop,
		Mode: receipts.Automatic,
	}
	if _, err := receipts.SignPromotion(promotion, key); err == nil {
		t.Error("a promotion to itself was signed")
	}
}

func TestLocalEvent(t *testing.T) {
	id := receiptstest.ID(3)
	good := receipts.LocalEvent{
		Appliance: receiptstest.HighDrop, Sequence: 7, OccurredAt: receiptstest.Now,
		Event: receipts.EventPromotionFailed, TransferID: &id, Reason: "BAD_BUNDLE",
	}
	out, err := receipts.EncodeLocalEvent(good, crypto.Random())
	if err != nil {
		t.Fatalf("the accepted case: %v", err)
	}
	item, err := wire.Decode(out, receipts.AuditLimit)
	if err != nil {
		t.Fatalf("not canonical: %v", err)
	}
	any1 := func(any) error { return nil }
	var fields []wire.Field
	for _, key := range []uint64{2, 3, 4, 5, 6, 7, 8, 10} {
		fields = append(fields, wire.Field{Key: key, Required: true, Check: any1})
	}
	if err := wire.CheckRecord(item, 9, fields); err != nil {
		t.Fatalf("not a record 9: %v", err)
	}
	m, _ := item.(wire.Map)
	event, _ := m.Get(2)
	raw, ok := event.([]byte)
	if !ok || len(raw) != 16 || raw[6]>>4 != 7 || raw[8]>>6 != 2 {
		t.Errorf("the event id %x is no UUIDv7", raw)
	}
	for name, change := range map[string]func(*receipts.LocalEvent){
		"an unknown event": func(e *receipts.LocalEvent) { e.Event = "DELIVERED" },
		"free text":        func(e *receipts.LocalEvent) { e.Reason = "it failed" },
		"no appliance":     func(e *receipts.LocalEvent) { e.Appliance = "" },
		"a bad id":         func(e *receipts.LocalEvent) { e.TransferID = &receipts.ID{} },
	} {
		e := good
		change(&e)
		if _, err := receipts.EncodeLocalEvent(e, crypto.Random()); err == nil {
			t.Errorf("%s was encoded", name)
		}
	}
	if _, err := receipts.EncodeLocalEvent(good, strings.NewReader("")); err == nil {
		t.Error("an event without randomness was encoded")
	}
}
