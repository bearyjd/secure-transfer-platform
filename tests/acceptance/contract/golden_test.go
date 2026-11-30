package contract_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/contract"
	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/records"
)

// This package is checked against the golden vectors: every valid one of the
// records it reads passes and every invalid one fails with its code. The records
// package then writes each valid record again from what was read, signed with
// the vectors' published key, and must reproduce the bytes. Those keys are
// published and are used for nothing else.

type vector struct {
	Name           string `json:"name"`
	Hex            string `json:"hex"`
	Error          string `json:"error"`
	Package        string `json:"package"`
	LowReceipt     string `json:"low_receipt"`
	Promotion      string `json:"promotion"`
	LocalAppliance string `json:"local_appliance"`
}

type vectorFile struct {
	Trust []struct {
		Appliance string `json:"appliance_id"`
		Purpose   string `json:"purpose"`
		KID       string `json:"kid"`
		Public    string `json:"public_key"`
	} `json:"trust"`
	Valid   []vector `json:"valid"`
	Invalid []vector `json:"invalid"`
}

func unhex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func load(t testing.TB, name string) (vectorFile, []contract.Trust) {
	t.Helper()
	raw, err := os.ReadFile("../../fixtures/vectors/" + name + ".json") //nolint:gosec // The repository's own vectors.
	if err != nil {
		t.Fatal(err)
	}
	var v vectorFile
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	if len(v.Valid) < 3 || len(v.Invalid) < 3 {
		t.Fatalf("%s: only %d valid and %d invalid vectors", name, len(v.Valid), len(v.Invalid))
	}
	var trust []contract.Trust
	for _, e := range v.Trust {
		trust = append(trust, contract.Trust{
			Appliance: e.Appliance, Purpose: e.Purpose, KID: unhex(t, e.KID), Public: unhex(t, e.Public),
		})
	}
	return v, trust
}

// readers verify one record of each kind this package reads.
func readers() map[string]func([]byte, []contract.Trust) error {
	return map[string]func([]byte, []contract.Trust) error{
		"provenance": func(b []byte, _ []contract.Trust) error {
			_, err := contract.VerifyProvenance(b)
			return err
		},
		"authorization": func(b []byte, trust []contract.Trust) error {
			_, err := contract.VerifyAuthorization(b, trust)
			return err
		},
		"manifest": func(b []byte, trust []contract.Trust) error {
			_, err := contract.VerifyManifest(b, trust)
			return err
		},
		"package": func(b []byte, trust []contract.Trust) error {
			_, err := contract.VerifyPackage(b, trust)
			return err
		},
		"collection-receipt": func(b []byte, trust []contract.Trust) error {
			_, err := contract.VerifyReceipt(b, trust)
			return err
		},
		"promotion": func(b []byte, trust []contract.Trust) error {
			_, err := contract.VerifyPromotion(b, trust)
			return err
		},
		"appliance": func(b []byte, _ []contract.Trust) error {
			_, err := contract.VerifyAppliance(b)
			return err
		},
		"cbor-profile": func(b []byte, _ []contract.Trust) error {
			_, err := contract.Decode(b, records.ParserCeiling)
			return err
		},
	}
}

func TestGoldenVectors(t *testing.T) {
	t.Parallel()
	for name, verify := range readers() {
		v, trust := load(t, name)
		for _, c := range v.Valid {
			if err := verify(unhex(t, c.Hex), trust); err != nil {
				t.Errorf("%s %s: a valid vector is refused: %v", name, c.Name, err)
			}
		}
		for _, c := range v.Invalid {
			err := verify(unhex(t, c.Hex), trust)
			if got := contract.Code(err); got != c.Error {
				t.Errorf("%s %s: code %q (%v), want %q", name, c.Name, got, err, c.Error)
			}
		}
	}
}

func TestGoldenBundles(t *testing.T) {
	t.Parallel()
	v, trust := load(t, "promotion-bundle")
	check := func(c vector) error {
		wantPkg, wantReceipt, wantPromotion := unhex(t, c.Package), unhex(t, c.LowReceipt), unhex(t, c.Promotion)
		pkg, receipt, promotion, err := contract.ParseBundle(records.Bundle(wantPkg, wantReceipt, wantPromotion))
		if err != nil || !bytes.Equal(pkg, wantPkg) || !bytes.Equal(receipt, wantReceipt) ||
			!bytes.Equal(promotion, wantPromotion) {
			t.Fatalf("%s: the bundle does not come apart as it was put together: %v", c.Name, err)
		}
		_, err = contract.VerifyBundle(pkg, receipt, promotion, c.LocalAppliance, trust)
		return err
	}
	for _, c := range v.Valid {
		if err := check(c); err != nil {
			t.Errorf("%s: a valid bundle is refused: %v", c.Name, err)
		}
	}
	for _, c := range v.Invalid {
		err := check(c)
		if got := contract.Code(err); got != c.Error {
			t.Errorf("%s: code %q (%v), want %q", c.Name, got, err, c.Error)
		}
	}
}

func TestParseBundleRefusesOtherBodies(t *testing.T) {
	t.Parallel()
	one := []byte{1}
	good := records.Bundle(one, one, one)
	if _, _, _, err := contract.ParseBundle(good); err != nil {
		t.Fatalf("a bundle: %v", err)
	}
	for name, body := range map[string][]byte{
		"nothing":           {},
		"two items":         records.Encode([]any{one, one}),
		"four items":        records.Encode([]any{one, one, one, one}),
		"a map":             records.Encode(records.Map{{Key: 0, Value: one}}),
		"a text item":       records.Encode([]any{one, "x", one}),
		"a long length":     append([]byte{0x98, 3}, good[1:]...),
		"indefinite":        append(append([]byte{0x9f}, good[1:]...), 0xff),
		"a byte after":      append(bytes.Clone(good), 0),
		"a byte short":      good[:len(good)-1],
		"a tagged array":    records.Encode(records.Tag{Number: 18, Content: []any{one, one, one}}),
		"one byte string":   records.Encode(good),
		"a nested bundle":   records.Encode([]any{[]any{one, one, one}}),
		"a wide inner head": {0x83, 0x58, 0x01, 1, 0x41, 1, 0x41, 1},
	} {
		if _, _, _, err := contract.ParseBundle(body); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func goldenKey(name string) records.SigningKey {
	sum := sha256.Sum256([]byte("secure-transfer-platform golden vector test key: " + name))
	return records.KeyFromSeed(sum[:])
}

// The records package writes the shared records without reading any; each valid
// vector, read here and written there, must come out the same.
func TestWritersMatchTheGoldenVectors(t *testing.T) {
	t.Parallel()
	same := func(name, kind string, got, want []byte) {
		if !bytes.Equal(got, want) {
			t.Errorf("%s %s:\n got %x\nwant %x", kind, name, got, want)
		}
	}
	manifests, trust := load(t, "manifest")
	for _, c := range manifests.Valid {
		raw := unhex(t, c.Hex)
		m, err := contract.VerifyManifest(raw, trust)
		if err != nil {
			t.Fatalf("%s: %v", c.Name, err)
		}
		written := records.Manifest{
			TransferID: m.TransferID, Source: m.Source, Route: m.Route,
			AuthorizationDigest: m.AuthorizationDigest, ProcessedAt: m.ProcessedAt,
			CiphertextDigest: m.CiphertextDigest, CiphertextSize: m.CiphertextSize, Recipients: m.Recipients,
		}.Signed(goldenKey(m.Source + " manifest-signing"))
		same(c.Name, "manifest", written, raw)
	}
	packages, trust := load(t, "package")
	for _, c := range packages.Valid {
		raw := unhex(t, c.Hex)
		p, err := contract.VerifyPackage(raw, trust)
		if err != nil {
			t.Fatalf("%s: %v", c.Name, err)
		}
		same(c.Name, "package", records.Package(p.Manifest.Envelope, p.Ciphertext), raw)
	}
	receipts, trust := load(t, "collection-receipt")
	for _, c := range receipts.Valid {
		raw := unhex(t, c.Hex)
		r, err := contract.VerifyReceipt(raw, trust)
		if err != nil {
			t.Fatalf("%s: %v", c.Name, err)
		}
		purpose := records.ReceiptSigningLow
		if r.Collection == records.High {
			purpose = records.ReceiptSigningHigh
		}
		written := records.Receipt{
			TransferID: r.TransferID, Receiver: r.Receiver, Collection: r.Collection, Ingest: r.Ingest,
			OriginalRoute: r.OriginalRoute, AuthorizationDigest: r.AuthorizationDigest,
			ManifestDigest: r.ManifestDigest, CiphertextDigest: r.CiphertextDigest, ReceivedAt: r.ReceivedAt,
			Outcome: r.Outcome, PromotionDigest: r.PromotionDigest, Reason: r.Reason,
		}.Signed(goldenKey(r.Receiver + " " + purpose))
		same(c.Name, "receipt", written, raw)
	}
	promotions, trust := load(t, "promotion")
	for _, c := range promotions.Valid {
		raw := unhex(t, c.Hex)
		p, err := contract.VerifyPromotion(raw, trust)
		if err != nil {
			t.Fatalf("%s: %v", c.Name, err)
		}
		written := records.Promotion{
			TransferID: p.TransferID, Promoter: p.Promoter, Destination: p.Destination, Mode: p.Mode,
			PromotedAt: p.PromotedAt, AuthorizationDigest: p.AuthorizationDigest,
			ManifestDigest: p.ManifestDigest, LowReceiptDigest: p.LowReceiptDigest, Approver: p.Approver,
		}.Signed(goldenKey(p.Promoter + " promotion-signing"))
		same(c.Name, "promotion", written, raw)
	}
}

// The unsigned records are only written: each valid vector, written again from
// its own fields, must come out the same.
func TestLocalRecordWritersMatchTheGoldenVectors(t *testing.T) {
	t.Parallel()
	fields := func(raw []byte) map[uint64]any {
		v, err := contract.Decode(raw, 1024)
		if err != nil {
			t.Fatal(err)
		}
		m, ok := v.(*contract.Map)
		if !ok {
			t.Fatalf("not a map: %T", v)
		}
		out := map[uint64]any{}
		for i, k := range m.Keys {
			n, ok := k.(uint64)
			if !ok {
				t.Fatalf("a key %v", k)
			}
			out[n] = m.Values[i]
		}
		return out
	}
	str := func(v any) string {
		s, _ := v.(string)
		return s
	}
	raw := func(v any) []byte {
		b, _ := v.([]byte)
		return b
	}
	num := func(v any) uint64 {
		n, _ := v.(uint64)
		return n
	}
	id := func(v any) records.TransferID {
		var out records.TransferID
		copy(out[:], raw(v))
		return out
	}
	submissions, _ := load(t, "submission")
	for _, c := range submissions.Valid {
		want := unhex(t, c.Hex)
		f := fields(want)
		got := records.Submission{
			TransferID: id(f[2]), Source: str(f[3]), Route: str(f[4]), Flow: str(f[5]), PackageDigest: raw(f[6]),
			PackageSize: num(f[7]), SubmittedAt: num(f[8]), Attempt: num(f[9]), Status: str(f[10]),
			Reason: str(f[11]),
		}.Bytes()
		if !bytes.Equal(got, want) {
			t.Errorf("submission %s:\n got %x\nwant %x", c.Name, got, want)
		}
	}
	gateway, _ := load(t, "gateway-receipt")
	for _, c := range gateway.Valid {
		want := unhex(t, c.Hex)
		f := fields(want)
		got := records.GatewayReceipt{
			TransferID: id(f[2]), Gateway: str(f[3]), Route: str(f[4]), PackageDigest: raw(f[5]),
			PackageSize: num(f[6]), ReceivedAt: num(f[7]), Outcome: str(f[8]), ManifestDigest: raw(f[9]),
			Reason: str(f[10]),
		}.Bytes()
		if !bytes.Equal(got, want) {
			t.Errorf("gateway receipt %s:\n got %x\nwant %x", c.Name, got, want)
		}
	}
}

func TestCiphertextMismatch(t *testing.T) {
	t.Parallel()
	signer := records.NewSigningKey(t)
	trust := []contract.Trust{{
		Appliance: "source-01", Purpose: records.ManifestSigning, KID: signer.KID(), Public: signer.Public,
	}}
	content := records.Content("mismatch", 400)
	manifest := records.Manifest{
		TransferID: records.NewTransferID("mismatch"), Source: "source-01", Route: records.Low,
		AuthorizationDigest: records.Digest(nil), CiphertextDigest: records.Digest(content),
		CiphertextSize: uint64(len(content)), Recipients: []string{records.Low},
	}
	changed := bytes.Clone(content)
	changed[7] ^= 1
	signed := manifest.Signed(signer)
	for name, c := range map[string]struct {
		data []byte
		only bool
	}{
		"the right ciphertext":  {records.Package(signed, content), false},
		"a changed ciphertext":  {records.Package(signed, changed), true},
		"a shorter ciphertext":  {records.Package(signed, content[:399]), true},
		"an empty ciphertext":   {records.Package(signed, nil), false},
		"a truncated package":   {records.Package(signed, content)[:200], false},
		"an untrusted manifest": {records.Package(manifest.Signed(records.NewSigningKey(t)), changed), false},
		"an inconsistent manifest": {records.Package(func() []byte {
			m := manifest
			m.Route = records.High
			m.Recipients = []string{records.High, records.Low}
			return m.Signed(signer)
		}(), content), false},
	} {
		got, only := contract.CiphertextMismatch(c.data, trust)
		if only != c.only {
			t.Errorf("%s: %v, want %v", name, only, c.only)
		}
		if only && got.TransferID != manifest.TransferID {
			t.Errorf("%s: another manifest: %v", name, got)
		}
	}
}

// seeds are every vector of the records a fuzz target reads.
func seeds(f *testing.F, name string) []contract.Trust {
	v, trust := load(f, name)
	for _, c := range append(v.Valid, v.Invalid...) {
		f.Add(unhex(f, c.Hex))
	}
	return trust
}

// fuzzed checks one reader: it answers every input with success or a code.
func fuzzed(f *testing.F, name string) {
	trust := seeds(f, name)
	verify := readers()[name]
	f.Fuzz(func(t *testing.T, data []byte) {
		if err := verify(data, trust); contract.Code(err) == "?" {
			t.Fatalf("an error with no code: %v", err)
		}
	})
}

func FuzzDecode(f *testing.F)              { fuzzed(f, "cbor-profile") }
func FuzzVerifyProvenance(f *testing.F)    { fuzzed(f, "provenance") }
func FuzzVerifyAuthorization(f *testing.F) { fuzzed(f, "authorization") }
func FuzzVerifyManifest(f *testing.F)      { fuzzed(f, "manifest") }
func FuzzVerifyPackage(f *testing.F)       { fuzzed(f, "package") }
func FuzzVerifyReceipt(f *testing.F)       { fuzzed(f, "collection-receipt") }
func FuzzVerifyPromotion(f *testing.F)     { fuzzed(f, "promotion") }
func FuzzVerifyAppliance(f *testing.F)     { fuzzed(f, "appliance") }

func FuzzCiphertextMismatch(f *testing.F) {
	trust := seeds(f, "package")
	f.Fuzz(func(t *testing.T, data []byte) {
		if _, only := contract.CiphertextMismatch(data, trust); only {
			if _, err := contract.VerifyPackage(data, trust); contract.Code(err) != contract.Inconsistent {
				t.Fatalf("a mismatch in a package that gives %v", err)
			}
		}
	})
}

func FuzzParseBundle(f *testing.F) {
	v, _ := load(f, "promotion-bundle")
	for _, c := range v.Valid {
		f.Add(records.Bundle(unhex(f, c.Package), unhex(f, c.LowReceipt), unhex(f, c.Promotion)))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		pkg, receipt, promotion, err := contract.ParseBundle(data)
		if err == nil && !bytes.Equal(records.Bundle(pkg, receipt, promotion), data) {
			t.Fatalf("a bundle that is not written as it was read: %x", data)
		}
	})
}

func FuzzVerifyBundle(f *testing.F) {
	v, trust := load(f, "promotion-bundle")
	for _, c := range v.Valid {
		f.Add(unhex(f, c.Package), unhex(f, c.LowReceipt), unhex(f, c.Promotion))
	}
	f.Fuzz(func(t *testing.T, pkg, receipt, promotion []byte) {
		if _, err := contract.VerifyBundle(pkg, receipt, promotion, "high-drop-01", trust); contract.Code(err) == "?" {
			t.Fatalf("an error with no code: %v", err)
		}
	})
}
