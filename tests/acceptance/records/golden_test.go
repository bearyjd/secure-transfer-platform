package records_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/records"
)

// The golden vectors check this package's bytes: it is written without the
// code under test and without the vector generator, and must reproduce them
// exactly. Their keys are published and are used for nothing else.

type vectors struct {
	Valid []struct {
		Name string `json:"name"`
		Hex  string `json:"hex"`
	} `json:"valid"`
}

func golden(t testing.TB, file, name string) []byte {
	t.Helper()
	raw, err := os.ReadFile("../../fixtures/vectors/" + file + ".json") //nolint:gosec // The repository's own vectors.
	if err != nil {
		t.Fatal(err)
	}
	var v vectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	for _, valid := range v.Valid {
		if valid.Name == name {
			b, err := hex.DecodeString(valid.Hex)
			if err != nil {
				t.Fatal(err)
			}
			return b
		}
	}
	t.Fatalf("no valid vector %s in %s", name, file)
	return nil
}

func seed(name string) []byte {
	sum := sha256.Sum256([]byte("secure-transfer-platform golden vector test key: " + name))
	return sum[:]
}

func key(name string) records.SigningKey { return records.KeyFromSeed(seed(name)) }

func unhex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestAuthorizationsMatchTheGoldenVectors(t *testing.T) {
	t.Parallel()
	signer := key("control-01 authorization-signing")
	provenance := func(n string, when uint64) records.Provenance {
		return records.Provenance{
			Who: "Synthetic originator " + n, What: "Synthetic test package " + n, When: when,
			Where: "Test environment", Why: "Integration testing",
		}
	}
	id := func(s string) records.TransferID { return records.TransferID(unhex(t, s)) }
	for name, a := range map[string]records.Authorization{
		"high-with-operator": {
			TransferID: id("01a21e97e2017b1baa7e76cb5c5c64ab"), Issuer: "control-01", IssuedAt: 1795809600,
			ExpiresAt: 1795896000, Route: records.High, Provenance: provenance("1", 1795809600), Operator: "op-0042",
		},
		"low-promotable": {
			TransferID: id("01a21e9c75e271e785b8ef3e60cf1f3b"), Issuer: "control-01", IssuedAt: 1795809900,
			ExpiresAt: 1795896300, Route: records.Low, Provenance: provenance("2", 1795809900),
		},
		"low-with-operator": {
			TransferID: id("01a21ea109c3770491a4985ccc8c71a2"), Issuer: "control-01", IssuedAt: 1795810200,
			ExpiresAt: 1795896600, Route: records.Low, Provenance: provenance("3", 1795810200), Operator: "op-0007",
		},
		"max-length-provenance": {
			TransferID: id("01a21e97e2017b1baa7e76cb5c5c64ab"), Issuer: "control-01", IssuedAt: 1795809600,
			ExpiresAt: 1795896000, Route: records.High, Operator: "op-0042",
			Provenance: records.Provenance{
				Who: strings.Repeat("w", 128), What: strings.Repeat("x", 128), When: 1795806000,
				Where: strings.Repeat("y", 128), Why: strings.Repeat("é", 64),
			},
		},
	} {
		if got, want := a.Signed(signer), golden(t, "authorization", name); !bytes.Equal(got, want) {
			t.Errorf("%s:\n got %x\nwant %x", name, got, want)
		}
	}
}

func TestAppliancesMatchTheGoldenVectors(t *testing.T) {
	t.Parallel()
	control := key("control-01 authorization-signing").Public
	source := key("source-01 manifest-signing").Public
	high := key("high-drop-01 receipt-signing-high").Public
	low := key("low-drop-01 receipt-signing-low").Public
	promotion := key("low-drop-01 promotion-signing").Public
	recipientHigh := unhex(t, "70228f1730af39a4b5b3d5e065dc78e8a14caca63c96cfa3359658d26f58ec36")
	recipientLow := unhex(t, "bbc8c5702a2e6eecb22cb53e4c11b0043f688db7b53d8d15a10b91f7b1953659")
	appliance := func(id, role string, keys []records.KeyEntry, trusted ...records.TrustEntry) records.Appliance {
		return records.Appliance{
			ID: id, Role: role, Environment: records.Test, MaxPackageSize: records.ParserCeiling,
			Keys: keys, Trusted: trusted, IssuedAt: 1795737600,
		}
	}
	own := func(purpose string, public []byte) []records.KeyEntry {
		return []records.KeyEntry{records.OwnKey(purpose, public)}
	}
	for name, a := range map[string]records.Appliance{
		"source": appliance("source-01", records.Source, own(records.ManifestSigning, source),
			records.Trusted("control-01", records.AuthorizationSigning, control),
			records.Trusted("recipient-high-01", records.RecipientHigh, recipientHigh),
			records.Trusted("recipient-low-01", records.RecipientLow, recipientLow)),
		"control": appliance("control-01", records.Control, own(records.AuthorizationSigning, control),
			records.Trusted("high-drop-01", records.ReceiptSigningHigh, high),
			records.Trusted("low-drop-01", records.ReceiptSigningLow, low)),
		"high-gateway": appliance("gateway-high-01", records.HighGateway, nil,
			records.Trusted("source-01", records.ManifestSigning, source)),
		"high-drop": appliance("high-drop-01", records.HighDrop, own(records.ReceiptSigningHigh, high),
			records.Trusted("source-01", records.ManifestSigning, source),
			records.Trusted("low-drop-01", records.ReceiptSigningLow, low),
			records.Trusted("low-drop-01", records.PromotionSigning, promotion)),
		"low-drop": appliance("low-drop-01", records.LowDrop,
			append(own(records.ReceiptSigningLow, low), records.OwnKey(records.PromotionSigning, promotion)),
			records.Trusted("source-01", records.ManifestSigning, source)),
	} {
		if got, want := a.Bytes(), golden(t, "appliance", name); !bytes.Equal(got, want) {
			t.Errorf("%s:\n got %x\nwant %x", name, got, want)
		}
	}
}

func TestHeads(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		n    uint64
		want string
	}{
		{0, "00"}, {23, "17"}, {24, "1818"}, {255, "18ff"}, {256, "190100"}, {65535, "19ffff"},
		{65536, "1a00010000"}, {1<<32 - 1, "1affffffff"}, {1 << 32, "1b0000000100000000"},
		{^uint64(0), "1bffffffffffffffff"},
	} {
		if got := hex.EncodeToString(records.Encode(c.n)); got != c.want {
			t.Errorf("%d: %s, want %s", c.n, got, c.want)
		}
	}
	for _, c := range []struct {
		n    int
		want string
	}{{-1, "20"}, {-8, "27"}, {-24, "37"}, {-25, "3818"}, {-257, "390100"}} {
		if got := hex.EncodeToString(records.Encode(c.n)); got != c.want {
			t.Errorf("%d: %s, want %s", c.n, got, c.want)
		}
	}
	if got := hex.EncodeToString(records.WideHead(records.Unsigned, 1, 8)); got != "1b0000000000000001" {
		t.Errorf("wide head %s", got)
	}
}

func TestMaps(t *testing.T) {
	t.Parallel()
	m := records.Map{{"b", 2}, {10, "x"}, {1, []any{records.Raw{0xf6}}}}
	// Keys are ordered by their encoded bytes: 1, 10, then the text.
	if got := hex.EncodeToString(records.Encode(m)); got != "a30181f60a6178616202" {
		t.Errorf("canonical map %s", got)
	}
	unsorted := records.Unsorted{{10, 0}, {1, 0}}
	if got := hex.EncodeToString(records.Encode(unsorted)); got != "a20a000100" {
		t.Errorf("unsorted map %s", got)
	}
	changed := m.With(1, 5).With(2, 6).Without("b")
	if got := hex.EncodeToString(records.Encode(changed)); got != "a3010502060a6178" {
		t.Errorf("changed map %s", got)
	}
	if got := hex.EncodeToString(records.Encode(m)); got != "a30181f60a6178616202" {
		t.Errorf("With and Without changed the map itself: %s", got)
	}
	if m.Get(10) != "x" {
		t.Errorf("Get(10) = %v", m.Get(10))
	}
	for name, mistake := range map[string]func(){
		"another type":     func() { records.Encode(1.5) },
		"a missing member": func() { m.Without(99) },
		"a missing key":    func() { m.Get(99) },
		"a head width":     func() { records.WideHead(0, 0, 3) },
	} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("%s did not panic", name)
				}
			}()
			mistake()
		}()
	}
}

func TestTransferIDsAreVersionSevenAndRepeatable(t *testing.T) {
	t.Parallel()
	var seen []string
	for _, s := range []string{"a", "b", "c", "d", "e", "f", "g", "h"} {
		id := records.NewTransferID(s)
		if id != records.NewTransferID(s) {
			t.Fatalf("%s: two ids from one seed", s)
		}
		text := id.String()
		if len(text) != 36 || text[14] != '7' || !strings.ContainsRune("89ab", rune(text[19])) ||
			text != strings.ToLower(text) || strings.Count(text, "-") != 4 {
			t.Fatalf("%s: %s is not a UUIDv7 in text form", s, text)
		}
		if slices.Contains(seen, text) {
			t.Fatalf("%s: %s again", s, text)
		}
		seen = append(seen, text)
	}
}

func TestContent(t *testing.T) {
	t.Parallel()
	a := records.Content("a", 1000)
	if len(a) != 1000 || !bytes.Equal(a, records.Content("a", 1000)) {
		t.Fatal("content is not repeatable")
	}
	if bytes.Equal(a, records.Content("b", 1000)) || bytes.Equal(a[:999], records.Content("a", 999)) {
		t.Fatal("content does not depend on the seed and the length")
	}
	if bytes.Equal(a[:32], a[32:64]) || len(records.Content("a", 0)) != 0 {
		t.Fatal("content repeats itself")
	}
}

func TestNewKeys(t *testing.T) {
	t.Parallel()
	a, b := records.NewSigningKey(t), records.NewSigningKey(t)
	if bytes.Equal(a.Public, b.Public) || len(a.Public) != 32 || len(a.KID()) != 16 {
		t.Fatal("signing keys")
	}
	x, y := records.NewRecipientKey(t), records.NewRecipientKey(t)
	if bytes.Equal(x, y) || len(x) != 32 {
		t.Fatal("recipient keys")
	}
}
