package pkgrecord_test

// Keys are made at test time. The golden vectors' published keys are used only
// to read the vectors.

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"slices"
	"testing"

	"github.com/bearyjd/secure-transfer-platform/internal/authorization"
	"github.com/bearyjd/secure-transfer-platform/internal/authorization/wire"
	"github.com/bearyjd/secure-transfer-platform/internal/crypto"
	"github.com/bearyjd/secure-transfer-platform/internal/queue/pkgrecord"
)

type vectors struct {
	Trust []struct {
		Appliance string `json:"appliance_id"`
		Purpose   string `json:"purpose"`
		Key       string `json:"public_key"`
	} `json:"trust"`
	Valid, Invalid []struct {
		Name  string `json:"name"`
		Hex   string `json:"hex"`
		Error string `json:"error"`
	}
}

func goldenVectors(t testing.TB, name string) vectors {
	t.Helper()
	raw, err := os.ReadFile("../../../tests/fixtures/vectors/" + name + ".json") //nolint:gosec // The repository's own vectors.
	if err != nil {
		t.Fatalf("read vectors: %v", err)
	}
	var v vectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("parse vectors: %v", err)
	}
	if len(v.Valid) < 3 || len(v.Invalid) < 3 {
		t.Fatalf("%s: %d valid and %d invalid vectors", name, len(v.Valid), len(v.Invalid))
	}
	return v
}

func unhex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("hex: %v", err)
	}
	return b
}

// signers are the vectors' keys of the purpose manifest-signing.
func (v vectors) signers(t testing.TB) wire.KeySet {
	t.Helper()
	var keys []wire.TrustedKey
	for _, entry := range v.Trust {
		if entry.Purpose != "manifest-signing" {
			continue
		}
		key, err := crypto.NewVerifyKey(crypto.AlgEd25519, unhex(t, entry.Key))
		if err != nil {
			t.Fatalf("key: %v", err)
		}
		keys = append(keys, wire.TrustedKey{ApplianceID: entry.Appliance, Key: key})
	}
	if len(keys) == 0 {
		t.Fatal("no manifest-signing key in the vectors")
	}
	set, err := wire.NewKeySet(keys)
	if err != nil {
		t.Fatalf("key set: %v", err)
	}
	return set
}

// wantCode fails unless err is a refusal with the code, or nil where the code
// is empty.
func wantCode(t testing.TB, label string, err error, want wire.Code) {
	t.Helper()
	if want == "" {
		if err != nil {
			t.Errorf("%s: refused: %v", label, err)
		}
		return
	}
	if got, ok := wire.CodeOf(err); !ok || got != want {
		t.Errorf("%s: %v, want %s", label, err, want)
	}
}

func TestPackageVectors(t *testing.T) {
	v := goldenVectors(t, "package")
	signers := v.signers(t)
	for _, c := range v.Valid {
		m, err := pkgrecord.Verify(unhex(t, c.Hex), signers)
		wantCode(t, c.Name, err, "")
		if m.Source == "" || m.CiphertextSize == 0 || len(m.Recipients) == 0 {
			t.Errorf("%s: manifest not filled in: %+v", c.Name, m)
		}
	}
	for _, c := range v.Invalid {
		m, err := pkgrecord.Verify(unhex(t, c.Hex), signers)
		wantCode(t, c.Name, err, wire.Code(c.Error))
		if m.Source != "" || m.Recipients != nil {
			t.Errorf("%s: a manifest came with a refusal", c.Name)
		}
	}
}

func TestManifestVectors(t *testing.T) {
	v := goldenVectors(t, "manifest")
	signers := v.signers(t)
	for _, c := range v.Valid {
		_, err := pkgrecord.VerifyManifest(unhex(t, c.Hex), signers)
		wantCode(t, c.Name, err, "")
	}
	for _, c := range v.Invalid {
		m, err := pkgrecord.VerifyManifest(unhex(t, c.Hex), signers)
		wantCode(t, c.Name, err, wire.Code(c.Error))
		if m.Source != "" || m.Recipients != nil {
			t.Errorf("%s: a manifest came with a refusal", c.Name)
		}
	}
}

func TestNoKeyTrustsNothing(t *testing.T) {
	v := goldenVectors(t, "package")
	_, err := pkgrecord.Verify(unhex(t, v.Valid[0].Hex), wire.KeySet{})
	wantCode(t, "empty key set", err, wire.UntrustedKey)
}

// maker makes signed packages with a key of its own.
type maker struct {
	key     crypto.SigningKey
	signers wire.KeySet
}

func newMaker(t testing.TB) maker {
	t.Helper()
	key, err := crypto.GenerateSigningKey(crypto.Random())
	if err != nil {
		t.Fatalf("key: %v", err)
	}
	set, err := wire.NewKeySet([]wire.TrustedKey{{ApplianceID: "source-01", Key: key.VerifyKey()}})
	if err != nil {
		t.Fatalf("key set: %v", err)
	}
	return maker{key: key, signers: set}
}

var ciphertext = []byte("synthetic ciphertext")

// manifest is a valid manifest payload for the ciphertext.
func manifest(t testing.TB) wire.Map {
	t.Helper()
	sum, err := crypto.Sum(ciphertext)
	if err != nil {
		t.Fatalf("sum: %v", err)
	}
	id := []byte{1, 2, 3, 4, 5, 6, 0x70, 8, 0x80, 10, 11, 12, 13, 14, 15, 16}
	return wire.Map{
		{Key: uint64(0), Value: uint64(3)}, {Key: uint64(1), Value: uint64(1)},
		{Key: uint64(2), Value: id}, {Key: uint64(3), Value: "source-01"},
		{Key: uint64(4), Value: "LOW"}, {Key: uint64(5), Value: make([]byte, 32)},
		{Key: uint64(6), Value: uint64(1700000000)}, {Key: uint64(7), Value: sum[:]},
		{Key: uint64(8), Value: uint64(len(ciphertext))}, {Key: uint64(9), Value: []any{"HIGH", "LOW"}},
	}
}

func encode(t testing.TB, item any) []byte {
	t.Helper()
	b, err := wire.Encode(item)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	return b
}

func (m maker) sign(t testing.TB, payload wire.Map) any {
	t.Helper()
	envelope, err := wire.Sign(encode(t, payload), m.key, 4096)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	item, err := wire.Decode(envelope, 4096)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	return item
}

func pack(manifest, body any) wire.Map {
	return wire.Map{
		{Key: uint64(0), Value: uint64(4)}, {Key: uint64(1), Value: uint64(1)},
		{Key: uint64(2), Value: manifest}, {Key: uint64(3), Value: body},
	}
}

// with returns the map with the value under the key replaced, or removed where
// the value is nil, or added in its place.
func with(m wire.Map, key uint64, value any) wire.Map {
	out := wire.Map{}
	done := value == nil
	for _, pair := range m {
		k, _ := pair.Key.(uint64)
		switch {
		case k == key:
			if value != nil {
				out = append(out, wire.Pair{Key: key, Value: value})
				done = true
			}
			continue
		case k > key && !done:
			out = append(out, wire.Pair{Key: key, Value: value})
			done = true
		}
		out = append(out, pair)
	}
	if !done {
		out = append(out, wire.Pair{Key: key, Value: value})
	}
	return out
}

func TestEveryFieldIsChecked(t *testing.T) {
	m := newMaker(t)
	good := manifest(t)
	got, err := pkgrecord.Verify(encode(t, pack(m.sign(t, good), ciphertext)), m.signers)
	wantCode(t, "the accepted case", err, "")
	want := []authorization.Route{authorization.High, authorization.Low}
	if got.Route != authorization.Low || got.Source != "source-01" || !slices.Equal(got.Recipients, want) ||
		got.CiphertextSize != uint64(len(ciphertext)) || got.ProcessedAt != 1700000000 ||
		got.TransferID.String() != "01020304-0506-7008-800a-0b0c0d0e0f10" {
		t.Errorf("manifest: %+v", got)
	}

	badVersion := bytes.Clone(good[2].Value.([]byte))
	badVersion[6] = 0x40
	badVariant := bytes.Clone(good[2].Value.([]byte))
	badVariant[8] = 0xc0
	manifestCases := []struct {
		name  string
		key   uint64
		value any
		code  wire.Code
	}{
		{"another record type", 0, uint64(4), wire.WrongRecord},
		{"another version", 1, uint64(2), wire.UnsupportedVersion},
		{"an unknown key", 10, uint64(1), wire.UnknownField},
		{"an id of version 4", 2, badVersion, wire.BadValue},
		{"an id of another variant", 2, badVariant, wire.BadValue},
		{"a short id", 2, make([]byte, 15), wire.BadValue},
		{"a source that is no appliance id", 3, "Source", wire.BadValue},
		{"another appliance's name", 3, "source-02", wire.IssuerMismatch},
		{"an unknown route", 4, "MEDIUM", wire.BadValue},
		{"a route in other capitals", 4, "low", wire.BadValue},
		{"a short authorization digest", 5, make([]byte, 31), wire.BadValue},
		{"a time past the largest", 6, uint64(wire.MaxTime + 1), wire.BadValue},
		{"a ciphertext digest that is text", 7, "digest", wire.BadValue},
		{"a size of zero", 8, uint64(0), wire.BadValue},
		{"a size over the ceiling", 8, uint64(wire.ParserCeiling + 1), wire.BadValue},
		{"another size", 8, uint64(len(ciphertext) + 1), wire.Inconsistent},
		{"another ciphertext digest", 7, make([]byte, 32), wire.Inconsistent},
		{"no recipients", 9, []any{}, wire.BadValue},
		{"recipients out of order", 9, []any{"LOW", "HIGH"}, wire.BadValue},
		{"a recipient twice", 9, []any{"LOW", "LOW"}, wire.BadValue},
		{"a recipient that is bytes", 9, []any{[]byte("LOW")}, wire.BadValue},
		{"recipients without the route", 9, []any{"HIGH"}, wire.Inconsistent},
	}
	for _, c := range manifestCases {
		data := encode(t, pack(m.sign(t, with(good, c.key, c.value)), ciphertext))
		_, err := pkgrecord.Verify(data, m.signers)
		wantCode(t, c.name, err, c.code)
	}
	for key := uint64(2); key <= 9; key++ {
		data := encode(t, pack(m.sign(t, with(good, key, nil)), ciphertext))
		_, err := pkgrecord.Verify(data, m.signers)
		wantCode(t, "a missing manifest key", err, wire.MissingField)
	}
	// A HIGH transfer is never encrypted to a LOW recipient.
	high := with(with(good, 4, "HIGH"), 9, []any{"HIGH", "LOW"})
	_, err = pkgrecord.Verify(encode(t, pack(m.sign(t, high), ciphertext)), m.signers)
	wantCode(t, "a HIGH transfer with a LOW recipient", err, wire.Inconsistent)
}

func TestEveryPackageFieldIsChecked(t *testing.T) {
	m := newMaker(t)
	signed := m.sign(t, manifest(t))
	good := pack(signed, ciphertext)
	envelope := encode(t, signed)
	other := newMaker(t).sign(t, manifest(t))
	for _, c := range []struct {
		name string
		data any
		code wire.Code
	}{
		{"the accepted case", good, ""},
		{"not a map", []any{good}, wire.WrongRecord},
		{"another record type", with(good, 0, uint64(3)), wire.WrongRecord},
		{"another version", with(good, 1, uint64(0)), wire.UnsupportedVersion},
		{"an unknown key", with(good, 4, uint64(1)), wire.UnknownField},
		{"no manifest", with(good, 2, nil), wire.MissingField},
		{"no ciphertext", with(good, 3, nil), wire.MissingField},
		{"a manifest as bytes", with(good, 2, envelope), wire.Envelope},
		{"a long manifest as bytes", with(good, 2, make([]byte, 2000)), wire.Envelope},
		{"a manifest over its limit", with(good, 2, wire.Tag{Number: 18, Content: []any{make([]byte, 1100)}}), wire.TooLarge},
		{"a manifest under another key", with(good, 2, other), wire.UntrustedKey},
		{"an empty ciphertext", with(good, 3, []byte{}), wire.BadValue},
		{"a ciphertext that is text", with(good, 3, string(ciphertext)), wire.BadValue},
		{"a shorter ciphertext", with(good, 3, ciphertext[1:]), wire.Inconsistent},
		{"a changed ciphertext", with(good, 3, bytes.ToUpper(ciphertext)), wire.Inconsistent},
		// The manifest is checked before the ciphertext's field.
		{"both faulty", with(with(good, 2, other), 3, []byte{}), wire.UntrustedKey},
	} {
		_, err := pkgrecord.Verify(encode(t, c.data), m.signers)
		wantCode(t, c.name, err, c.code)
	}
}

// TestNoChangedByteIsAccepted changes each byte of a package in turn.
func TestNoChangedByteIsAccepted(t *testing.T) {
	m := newMaker(t)
	data := encode(t, pack(m.sign(t, manifest(t)), ciphertext))
	for i := range data {
		changed := bytes.Clone(data)
		changed[i] ^= 1
		if _, err := pkgrecord.Verify(changed, m.signers); err == nil {
			t.Errorf("accepted with byte %d changed", i)
		}
	}
	for n := range data {
		if _, err := pkgrecord.Verify(data[:n], m.signers); err == nil {
			t.Errorf("accepted with %d bytes", n)
		}
	}
	if _, err := pkgrecord.Verify(append(bytes.Clone(data), 0), m.signers); err == nil {
		t.Error("accepted with a byte more")
	}
}

func FuzzVerify(f *testing.F) {
	v := goldenVectors(f, "package")
	signers := v.signers(f)
	for _, c := range v.Valid {
		f.Add(unhex(f, c.Hex))
	}
	for _, c := range v.Invalid {
		f.Add(unhex(f, c.Hex))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		m, err := pkgrecord.Verify(data, signers)
		if err != nil {
			if _, coded := wire.CodeOf(err); !coded {
				t.Errorf("a refusal without a code: %v", err)
			}
			if m.Source != "" || m.Recipients != nil {
				t.Error("a manifest came with a refusal")
			}
			return
		}
		if !slices.Contains(m.Recipients, m.Route) || m.CiphertextSize == 0 ||
			m.Route == authorization.High && len(m.Recipients) != 1 {
			t.Errorf("accepted: %+v", m)
		}
	})
}

func FuzzVerifyManifest(f *testing.F) {
	v := goldenVectors(f, "manifest")
	signers := v.signers(f)
	for _, c := range v.Valid {
		f.Add(unhex(f, c.Hex))
	}
	for _, c := range v.Invalid {
		f.Add(unhex(f, c.Hex))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		m, err := pkgrecord.VerifyManifest(data, signers)
		if err == nil {
			if len(data) > pkgrecord.ManifestLimit || !slices.Contains(m.Recipients, m.Route) {
				t.Errorf("accepted: %+v", m)
			}
			return
		}
		if _, coded := wire.CodeOf(err); !coded {
			t.Errorf("a refusal without a code: %v", err)
		}
	})
}
