package receipts_test

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"github.com/bearyjd/secure-transfer-platform/internal/authorization/wire"
	"github.com/bearyjd/secure-transfer-platform/internal/crypto"
	"github.com/bearyjd/secure-transfer-platform/internal/receipts"
)

type vector struct {
	Name           string `json:"name"`
	Hex            string `json:"hex"`
	Error          string `json:"error"`
	LocalAppliance string `json:"local_appliance"`
	Package        string `json:"package"`
	LowReceipt     string `json:"low_receipt"`
	Promotion      string `json:"promotion"`
}

type vectorFile struct {
	Trust []struct {
		ApplianceID string `json:"appliance_id"`
		Purpose     string `json:"purpose"`
		PublicKey   string `json:"public_key"`
	} `json:"trust"`
	Valid   []vector `json:"valid"`
	Invalid []vector `json:"invalid"`
}

func load(t testing.TB, name string) vectorFile {
	t.Helper()
	raw, err := os.ReadFile("../../tests/fixtures/vectors/" + name + ".json") //nolint:gosec // A golden vector file.
	if err != nil {
		t.Fatalf("read vectors: %v", err)
	}
	var f vectorFile
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatalf("parse vectors: %v", err)
	}
	if len(f.Trust) == 0 || len(f.Valid) < 3 || len(f.Invalid) < 3 {
		t.Fatalf("%s: %d keys, %d valid and %d invalid vectors", name, len(f.Trust), len(f.Valid), len(f.Invalid))
	}
	return f
}

func bytesOf(t testing.TB, text string) []byte {
	t.Helper()
	b, err := hex.DecodeString(text)
	if err != nil {
		t.Fatalf("hex: %v", err)
	}
	return b
}

func (f vectorFile) trusted(t testing.TB, purpose string) []wire.TrustedKey {
	t.Helper()
	var out []wire.TrustedKey
	for _, k := range f.Trust {
		if k.Purpose != purpose {
			continue
		}
		key, err := crypto.NewVerifyKey(crypto.AlgEd25519, bytesOf(t, k.PublicKey))
		if err != nil {
			t.Fatalf("trusted key: %v", err)
		}
		out = append(out, wire.TrustedKey{ApplianceID: k.ApplianceID, Key: key})
	}
	return out
}

func (f vectorFile) keySet(t testing.TB, purpose string) wire.KeySet {
	t.Helper()
	set, err := wire.NewKeySet(f.trusted(t, purpose))
	if err != nil {
		t.Fatalf("key set: %v", err)
	}
	return set
}

func (f vectorFile) receiptKeys(t testing.TB) receipts.ReceiptKeys {
	t.Helper()
	keys, err := receipts.NewReceiptKeys(f.trusted(t, "receipt-signing-high"), f.trusted(t, "receipt-signing-low"))
	if err != nil {
		t.Fatalf("receipt keys: %v", err)
	}
	return keys
}

// openers returns, for each record with golden vectors, the function that
// opens it under the vectors' keys.
func openers(t testing.TB) map[string]func([]byte) error {
	t.Helper()
	manifest, pkg := load(t, "manifest"), load(t, "package")
	receipt, promotion := load(t, "collection-receipt"), load(t, "promotion")
	manifestKeys, packageKeys := manifest.keySet(t, "manifest-signing"), pkg.keySet(t, "manifest-signing")
	receiptKeys, promotionKeys := receipt.receiptKeys(t), promotion.keySet(t, "promotion-signing")
	return map[string]func([]byte) error{
		"manifest": func(b []byte) error {
			m, err := receipts.OpenManifest(b, manifestKeys)
			return noPartial(err, m.Source == "")
		},
		"package": func(b []byte) error {
			p, err := receipts.OpenPackage(b, packageKeys)
			return noPartial(err, p.Manifest.Source == "")
		},
		"collection-receipt": func(b []byte) error {
			r, err := receipts.OpenReceipt(b, receiptKeys)
			return noPartial(err, r.Receiver == "")
		},
		"promotion": func(b []byte) error {
			p, err := receipts.OpenPromotion(b, promotionKeys)
			return noPartial(err, p.Promoter == "")
		},
	}
}

type partial struct{}

func (partial) Error() string { return "a refusal came with a record, or an acceptance without one" }

func noPartial(err error, empty bool) error {
	if (err != nil) != empty {
		return partial{}
	}
	return err
}

func TestGoldenVectors(t *testing.T) {
	for name, open := range openers(t) {
		f := load(t, name)
		for _, v := range f.Valid {
			if err := open(bytesOf(t, v.Hex)); err != nil {
				t.Errorf("%s, valid %s: %v", name, v.Name, err)
			}
		}
		for _, v := range f.Invalid {
			err := open(bytesOf(t, v.Hex))
			if code, ok := wire.CodeOf(err); !ok || string(code) != v.Error {
				t.Errorf("%s, invalid %s: got %v, want %s", name, v.Name, err, v.Error)
			}
		}
	}
}

func (f vectorFile) bundleTrust(t testing.TB, destination string) receipts.BundleTrust {
	t.Helper()
	low, err := receipts.NewReceiptKeys(nil, f.trusted(t, "receipt-signing-low"))
	if err != nil {
		t.Fatalf("receipt keys: %v", err)
	}
	return receipts.BundleTrust{
		Destination: destination, Manifest: f.keySet(t, "manifest-signing"),
		Promotion: f.keySet(t, "promotion-signing"), Receipt: low,
	}
}

func (v vector) bundle(t testing.TB) receipts.Bundle {
	t.Helper()
	return receipts.Bundle{
		Package: bytesOf(t, v.Package), Receipt: bytesOf(t, v.LowReceipt), Promotion: bytesOf(t, v.Promotion),
	}
}

// The vectors' own checker trusts the HIGH receipt key too, as the whole
// contract does; HIGH-DROP trusts LOW receipt keys alone.
func TestGoldenBundles(t *testing.T) {
	f := load(t, "promotion-bundle")
	whole := func(v vector) receipts.BundleTrust {
		trust := f.bundleTrust(t, v.LocalAppliance)
		trust.Receipt = f.receiptKeys(t)
		return trust
	}
	for _, v := range f.Valid {
		for _, trust := range []receipts.BundleTrust{whole(v), f.bundleTrust(t, v.LocalAppliance)} {
			frame, err := v.bundle(t).Encode()
			if err != nil {
				t.Fatalf("valid %s: %v", v.Name, err)
			}
			parsed, err := receipts.ParseBundle(frame)
			if err != nil {
				t.Fatalf("valid %s: %v", v.Name, err)
			}
			if _, err := receipts.CheckBundle(parsed, trust); err != nil {
				t.Errorf("valid %s: %v", v.Name, err)
			}
		}
	}
	for _, v := range f.Invalid {
		_, err := receipts.CheckBundle(v.bundle(t), whole(v))
		if code, ok := wire.CodeOf(err); !ok || string(code) != v.Error {
			t.Errorf("invalid %s: got %v, want %s", v.Name, err, v.Error)
		}
		if _, err := receipts.CheckBundle(v.bundle(t), f.bundleTrust(t, v.LocalAppliance)); err == nil {
			t.Errorf("invalid %s passed with HIGH-DROP's keys", v.Name)
		}
	}
	// A destination that was never set matches nothing.
	if _, err := receipts.CheckBundle(f.Valid[0].bundle(t), f.bundleTrust(t, "")); err == nil {
		t.Error("a bundle passed without a destination")
	}
}

func seed(f *testing.F, name string) {
	v := load(f, name)
	for _, c := range append(v.Valid, v.Invalid...) {
		f.Add(bytesOf(f, c.Hex))
	}
}

func fuzzOpener(f *testing.F, name string) {
	seed(f, name)
	open := openers(f)[name]
	f.Fuzz(func(t *testing.T, data []byte) {
		err := open(data)
		if err == nil {
			return
		}
		if _, ok := wire.CodeOf(err); !ok {
			t.Fatalf("a refusal without a code: %v", err)
		}
	})
}

func FuzzOpenManifest(f *testing.F)  { fuzzOpener(f, "manifest") }
func FuzzOpenPackage(f *testing.F)   { fuzzOpener(f, "package") }
func FuzzOpenReceipt(f *testing.F)   { fuzzOpener(f, "collection-receipt") }
func FuzzOpenPromotion(f *testing.F) { fuzzOpener(f, "promotion") }

func FuzzParseBundle(f *testing.F) {
	for _, v := range load(f, "promotion-bundle").Valid {
		frame, err := v.bundle(f).Encode()
		if err != nil {
			f.Fatal(err)
		}
		f.Add(frame)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		b, err := receipts.ParseBundle(data)
		if err != nil {
			if code, ok := wire.CodeOf(err); !ok || code != receipts.BadBundle {
				t.Fatalf("not BAD_BUNDLE: %v", err)
			}
			return
		}
		again, err := b.Encode()
		if err != nil || string(again) != string(data) {
			t.Fatalf("an accepted frame is not its own encoding: %v", err)
		}
	})
}

func FuzzCheckBundle(f *testing.F) {
	v := load(f, "promotion-bundle")
	for _, c := range append(v.Valid, v.Invalid...) {
		b := c.bundle(f)
		f.Add(b.Package, b.Receipt, b.Promotion)
	}
	trust := v.bundleTrust(f, v.Valid[0].LocalAppliance)
	f.Fuzz(func(t *testing.T, pkg, receipt, promotion []byte) {
		_, err := receipts.CheckBundle(receipts.Bundle{Package: pkg, Receipt: receipt, Promotion: promotion}, trust)
		if err != nil {
			if _, ok := wire.CodeOf(err); !ok {
				t.Fatalf("a refusal without a code: %v", err)
			}
		}
	})
}

func FuzzParseID(f *testing.F) {
	f.Add("01a21e97-e201-7b1b-aa7e-76cb5c5c64ab")
	f.Add("01A21E97-E201-7B1B-AA7E-76CB5C5C64AB")
	f.Add("../../../../../../../../etc/passwd..")
	f.Fuzz(func(t *testing.T, text string) {
		id, err := receipts.ParseID(text)
		if err == nil && id.String() != text {
			t.Fatalf("%q was accepted and reads back as %s", text, id)
		}
		if err != nil && id != (receipts.ID{}) {
			t.Fatal("an id came with a refusal")
		}
	})
}
