package appliance_test

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"testing"

	"github.com/bearyjd/secure-transfer-platform/internal/authorization/appliance"
	"github.com/bearyjd/secure-transfer-platform/internal/authorization/internal/authztest"
	"github.com/bearyjd/secure-transfer-platform/internal/authorization/wire"
	"github.com/bearyjd/secure-transfer-platform/internal/crypto"
)

type vector struct {
	Name  string `json:"name"`
	Hex   string `json:"hex"`
	Error string `json:"error"`
}

func vectors(t testing.TB) (valid, invalid []vector) {
	t.Helper()
	raw, err := os.ReadFile("../../../tests/fixtures/vectors/appliance.json")
	if err != nil {
		t.Fatalf("read vectors: %v", err)
	}
	var file struct{ Valid, Invalid []vector }
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatalf("parse vectors: %v", err)
	}
	if len(file.Valid) < 3 || len(file.Invalid) < 3 {
		t.Fatalf("%d valid and %d invalid vectors", len(file.Valid), len(file.Invalid))
	}
	return file.Valid, file.Invalid
}

func unhex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("hex: %v", err)
	}
	return b
}

func public(t testing.TB, label string) []byte {
	t.Helper()
	return authztest.Key(t, label).VerifyKey().Bytes()
}

func parse(t testing.TB, label string, record wire.Map, want wire.Code) appliance.Config {
	t.Helper()
	c, err := appliance.Parse(authztest.Encode(t, record))
	if want == "" {
		if err != nil {
			t.Errorf("%s: %v", label, err)
		}
		return c
	}
	if code, ok := wire.CodeOf(err); !ok || code != want {
		t.Errorf("%s: %v, want %s", label, err, want)
	}
	if c.ApplianceID != "" || c.Role != "" || c.Keys != nil || c.Trusted != nil {
		t.Errorf("%s: a refused record returned %+v", label, c)
	}
	return c
}

func TestVectors(t *testing.T) {
	t.Parallel()
	valid, invalid := vectors(t)
	for _, v := range valid {
		if _, err := appliance.Parse(unhex(t, v.Hex)); err != nil {
			t.Errorf("%s: %v", v.Name, err)
		}
	}
	for _, v := range invalid {
		_, err := appliance.Parse(unhex(t, v.Hex))
		if code, ok := wire.CodeOf(err); !ok || code != wire.Code(v.Error) {
			t.Errorf("%s: %v, want %s", v.Name, err, v.Error)
		}
	}
}

func TestContent(t *testing.T) {
	t.Parallel()
	own, issuer, recipient := public(t, "own"), public(t, "issuer"), public(t, "recipient")
	record := authztest.With(authztest.With(authztest.Appliance("source-01", appliance.Source, appliance.Production,
		[]wire.Map{authztest.KeyEntry(t, appliance.ManifestSigning, own)},
		[]wire.Map{
			authztest.TrustEntry(t, "control-01", appliance.AuthorizationSigning, issuer),
			authztest.TrustEntry(t, "high-drop-01", appliance.RecipientHigh, recipient),
		}), 5, uint64(12345)), 8, uint64(67))
	got := parse(t, "a SOURCE", record, "")
	entry := func(purpose, algorithm string, key []byte) appliance.KeyEntry {
		e := appliance.KeyEntry{Purpose: purpose, Algorithm: algorithm}
		copy(e.KeyID[:], authztest.KID(t, key))
		copy(e.PublicKey[:], key)
		return e
	}
	want := appliance.Config{
		ApplianceID: "source-01", Role: "SOURCE", Environment: "production", MaxPackageSize: 12345, IssuedAt: 67,
		Keys: []appliance.KeyEntry{entry("manifest-signing", crypto.AlgEd25519, own)},
		Trusted: []appliance.TrustEntry{
			{ApplianceID: "control-01", KeyEntry: entry("authorization-signing", crypto.AlgEd25519, issuer)},
			{ApplianceID: "high-drop-01", KeyEntry: entry("recipient-high", crypto.AlgX25519, recipient)},
		},
	}
	if fmt.Sprintf("%+v", got) != fmt.Sprintf("%+v", want) {
		t.Errorf("parsed %+v, want %+v", got, want)
	}
}

// Each role holds and trusts only the purposes of the table in PROTOCOL.md
// section 10, which is written out again here.
func TestRolePurposes(t *testing.T) {
	t.Parallel()
	own := map[string][]string{
		"CONTROL": {"authorization-signing"}, "SOURCE": {"manifest-signing"}, "HIGH-GATEWAY": nil, "LOW-GATEWAY": nil,
		"HIGH-DROP": {"receipt-signing-high"}, "LOW-DROP": {"receipt-signing-low", "promotion-signing"},
	}
	trusted := map[string][]string{
		"CONTROL": {"receipt-signing-high", "receipt-signing-low"},
		"SOURCE":  {"authorization-signing", "recipient-high", "recipient-low"}, "HIGH-GATEWAY": {"manifest-signing"},
		"LOW-GATEWAY": {"manifest-signing"},
		"HIGH-DROP":   {"manifest-signing", "receipt-signing-low", "promotion-signing"},
		"LOW-DROP":    {"manifest-signing"},
	}
	purposes := []string{"authorization-signing", "manifest-signing", "receipt-signing-high", "receipt-signing-low",
		"promotion-signing", "recipient-high", "recipient-low"}
	key := public(t, "a key")
	code := func(allowed []string, purpose string) wire.Code {
		if slices.Contains(allowed, purpose) {
			return ""
		}
		return wire.Inconsistent
	}
	for role := range own {
		for _, purpose := range purposes {
			parse(t, role+" holds "+purpose, authztest.Appliance("appliance-01", role, "test",
				[]wire.Map{authztest.KeyEntry(t, purpose, key)}, nil), code(own[role], purpose))
			parse(t, role+" trusts "+purpose, authztest.Appliance("appliance-01", role, "test", nil,
				[]wire.Map{authztest.TrustEntry(t, "other-01", purpose, key)}), code(trusted[role], purpose))
		}
	}
}

func TestEntries(t *testing.T) {
	t.Parallel()
	a, b := public(t, "a"), public(t, "b")
	trusted := authztest.TrustEntry(t, "control-01", appliance.AuthorizationSigning, a)
	source := func(entries ...wire.Map) wire.Map {
		return authztest.Appliance("source-01", "SOURCE", "test", nil, entries)
	}
	parse(t, "two keys of one appliance",
		source(trusted, authztest.TrustEntry(t, "control-01", appliance.AuthorizationSigning, b)), "")
	parse(t, "one key for two purposes", source(trusted, authztest.TrustEntry(t, "r-01", "recipient-high", a)), "")
	parse(t, "an entry twice", source(trusted, trusted), wire.Inconsistent)
	parse(t, "one key for two appliances",
		source(trusted, authztest.TrustEntry(t, "control-02", appliance.AuthorizationSigning, a)), wire.Inconsistent)
	own := authztest.KeyEntry(t, appliance.ManifestSigning, a)
	parse(t, "an own key twice",
		authztest.Appliance("source-01", "SOURCE", "test", []wire.Map{own, own}, nil), wire.Inconsistent)
	for _, c := range []struct {
		label string
		entry wire.Map
		want  wire.Code
	}{
		{"unknown field", authztest.With(trusted, 6, "x"), wire.UnknownField},
		{"no appliance", authztest.Without(trusted, 1), wire.MissingField},
		{"no purpose", authztest.Without(trusted, 2), wire.MissingField},
		{"no algorithm", authztest.Without(trusted, 3), wire.MissingField},
		{"no kid", authztest.Without(trusted, 4), wire.MissingField},
		{"no public key", authztest.Without(trusted, 5), wire.MissingField},
		{"bad appliance", authztest.With(trusted, 1, "Control"), wire.BadValue},
		{"bad purpose", authztest.With(trusted, 2, "authorization"), wire.BadValue},
		{"empty purpose", authztest.With(trusted, 2, ""), wire.BadValue},
		{"bad algorithm", authztest.With(trusted, 3, "rsa"), wire.BadValue},
		{"short kid", authztest.With(trusted, 4, make([]byte, 15)), wire.BadValue},
		{"short key", authztest.With(trusted, 5, a[:31]), wire.BadValue},
		{"long key", authztest.With(trusted, 5, append(slices.Clone(a), 0)), wire.BadValue},
		{"another algorithm", authztest.With(trusted, 3, "x25519"), wire.Inconsistent},
		{"another key's kid", authztest.With(trusted, 4, authztest.KID(t, b)), wire.Inconsistent},
		// An entry is checked completely at its place.
		{"a bad value before an inconsistency",
			authztest.With(authztest.With(trusted, 3, "x25519"), 5, "x"), wire.BadValue},
	} {
		parse(t, c.label, source(c.entry), c.want)
	}
	parse(t, "an inconsistent entry before a later field that is bad",
		authztest.With(source(authztest.With(trusted, 3, "x25519")), 8, "now"), wire.Inconsistent)
	parse(t, "the first bad entry decides",
		source(authztest.Without(trusted, 5), authztest.With(trusted, 6, "x")), wire.MissingField)
	for label, list := range map[string]any{"not an array": wire.Map{}, "an entry that is no map": []any{"x"}} {
		parse(t, label, authztest.With(source(), 6, list), wire.BadValue)
		parse(t, label, authztest.With(source(), 7, list), wire.BadValue)
	}
}

func TestEntryCounts(t *testing.T) {
	t.Parallel()
	var own, trusted []wire.Map
	for i := range 65 {
		key := public(t, fmt.Sprintf("key %d", i))
		trusted = append(trusted, authztest.TrustEntry(t, "control-01", appliance.AuthorizationSigning, key))
		if i < 17 {
			own = append(own, authztest.KeyEntry(t, appliance.ManifestSigning, key))
		}
	}
	full := parse(t, "16 own and 64 trusted keys",
		authztest.Appliance("source-01", "SOURCE", "test", own[:16], trusted[:64]), "")
	if len(full.Keys) != 16 || len(full.Trusted) != 64 {
		t.Errorf("%d own and %d trusted keys", len(full.Keys), len(full.Trusted))
	}
	parse(t, "17 own keys", authztest.Appliance("source-01", "SOURCE", "test", own, nil), wire.BadValue)
	parse(t, "65 trusted keys", authztest.Appliance("source-01", "SOURCE", "test", nil, trusted), wire.BadValue)
}

func TestFields(t *testing.T) {
	t.Parallel()
	base := authztest.Appliance("source-01", "SOURCE", "test", nil, nil)
	parse(t, "no keys at all", base, "")
	for key := uint64(2); key <= 8; key++ {
		parse(t, fmt.Sprintf("without key %d", key), authztest.Without(base, key), wire.MissingField)
	}
	for _, c := range []struct {
		key   uint64
		value any
		want  wire.Code
	}{
		{0, uint64(1), wire.WrongRecord},
		{1, uint64(2), wire.UnsupportedVersion},
		{9, "x", wire.UnknownField},
		{2, "Source", wire.BadValue},
		{3, "source", wire.BadValue},
		{4, "prod", wire.BadValue},
		{5, uint64(0), wire.BadValue},
		{5, uint64(1), ""},
		{5, uint64(wire.ParserCeiling), ""},
		{5, uint64(wire.ParserCeiling + 1), wire.BadValue},
		{8, uint64(wire.MaxTime), ""},
		{8, uint64(wire.MaxTime + 1), wire.BadValue},
	} {
		parse(t, fmt.Sprintf("key %d = %v", c.key, c.value), authztest.With(base, c.key, c.value), c.want)
	}
	_, err := appliance.Parse(make([]byte, appliance.Limit+1))
	if code, _ := wire.CodeOf(err); code != wire.TooLarge {
		t.Errorf("over the limit: %v", err)
	}
}

// FuzzParse: whatever is accepted is within the limit, has its required parts,
// and its entries' identifiers are those of their keys.
func FuzzParse(f *testing.F) {
	valid, invalid := vectors(f)
	for _, v := range append(valid, invalid...) {
		f.Add(unhex(f, v.Hex))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		c, err := appliance.Parse(data)
		if err != nil {
			if _, ok := wire.CodeOf(err); !ok {
				t.Fatalf("%x: %v", data, err)
			}
			return
		}
		if len(data) > appliance.Limit || !wire.ValidApplianceID(c.ApplianceID) || c.MaxPackageSize < 1 ||
			c.MaxPackageSize > wire.ParserCeiling || len(c.Keys) > 16 || len(c.Trusted) > 64 {
			t.Fatalf("accepted %x as %+v", data, c)
		}
		all := slices.Clone(c.Keys)
		for _, e := range c.Trusted {
			all = append(all, e.KeyEntry)
		}
		for _, e := range all {
			kid, err := crypto.KeyIDOf(e.PublicKey[:])
			if err != nil || kid != e.KeyID {
				t.Fatalf("accepted a key identifier that is not the key's: %x", data)
			}
		}
	})
}
