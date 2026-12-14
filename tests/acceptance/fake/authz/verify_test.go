package main

// The correct fake is held to the golden vectors, so that a self-test passing it
// shows more than that the fake agrees with the tests.

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"testing"
)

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

type vector struct {
	Name  string `json:"name"`
	Hex   string `json:"hex"`
	Error string `json:"error"`
}

func vectors(t testing.TB, name string) vectorFile {
	t.Helper()
	raw, err := os.ReadFile("../../../fixtures/vectors/" + name + ".json") //nolint:gosec // The repository's own vectors.
	if err != nil {
		t.Fatal(err)
	}
	var f vectorFile
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	if len(f.Valid) < 3 || len(f.Invalid) < 3 {
		t.Fatalf("%s: %d valid and %d invalid vectors", name, len(f.Valid), len(f.Invalid))
	}
	return f
}

func unhex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// check runs every vector of a file through verify and compares its code.
func check(t *testing.T, name string, verify func(data []byte) string) {
	t.Helper()
	f := vectors(t, name)
	for _, v := range append(f.Valid, f.Invalid...) {
		if got := verify(unhex(t, v.Hex)); got != v.Error {
			t.Errorf("%s %s: code %q, want %q", name, v.Name, got, v.Error)
		}
	}
}

func TestAuthorizationVectors(t *testing.T) {
	t.Parallel()
	var trusted []entry
	for _, k := range vectors(t, "authorization").Trust {
		if k.Purpose == signing {
			trusted = append(trusted, entry{
				appliance: k.Appliance, purpose: k.Purpose, kid: unhex(t, k.KID), public: unhex(t, k.Public),
			})
		}
	}
	check(t, "authorization", func(data []byte) string {
		_, code := verifyAuthorization(data, trusted)
		return code
	})
}

func TestApplianceVectors(t *testing.T) {
	t.Parallel()
	check(t, "appliance", func(data []byte) string {
		_, code := verifyAppliance(data)
		return code
	})
}

func TestProvenanceVectors(t *testing.T) {
	t.Parallel()
	check(t, "provenance", func(data []byte) string {
		v, code := decode(data, 1024)
		if code != "" {
			return code
		}
		return provenance(v)
	})
}

func TestEncodingVectors(t *testing.T) {
	t.Parallel()
	check(t, "cbor-profile", func(data []byte) string {
		_, code := decode(data, 1024)
		return code
	})
}

func TestSmallOrder(t *testing.T) {
	t.Parallel()
	// Under a key of small order, R = the identity and S = 0 verify for a
	// share of all messages, with no private key. Every encoding the fake calls
	// small is shown to be so, and an ordinary key is not.
	forgeable := func(public []byte) bool {
		signature := append([]byte{1}, make([]byte, 63)...)
		for i := range 400 {
			if ed25519.Verify(public, fmt.Appendf(nil, "message %d", i), signature) {
				return true
			}
		}
		return false
	}
	for _, y := range []string{
		"0000000000000000000000000000000000000000000000000000000000000000",
		"0100000000000000000000000000000000000000000000000000000000000000",
		"26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
		"c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
		"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
		"edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
		"eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
	} {
		for _, sign := range []byte{0, 0x80} {
			public := unhex(t, y)
			public[31] |= sign
			if !smallOrder(public) || !forgeable(public) {
				t.Errorf("%x: small %v, forgeable %v", public, smallOrder(public), forgeable(public))
			}
		}
	}
	for _, k := range vectors(t, "authorization").Trust {
		if public := unhex(t, k.Public); smallOrder(public) || forgeable(public) {
			t.Errorf("%x is an ordinary key", public)
		}
	}
}

func TestParse(t *testing.T) {
	t.Parallel()
	good := [][]string{
		{"verify", "--appliance", "/a", "--authorization", "/b"},
		{"verify", "--now", "0", "--authorization", "/b", "--appliance", "/a"},
		{"verify", "--now", "253402300799", "--authorization", "/b", "--appliance", "/a"},
	}
	for _, args := range good {
		if _, ok := parse(args); !ok {
			t.Errorf("%q is a usage error", args)
		}
	}
	bad := [][]string{
		{}, {"check"}, {"verify"}, {"verify", "--appliance", "/a"},
		{"verify", "--appliance", "/a", "--authorization"},
		{"verify", "--appliance", "/a", "--authorization", "/b", "--now", "253402300800"},
		{"verify", "--appliance", "/a", "--authorization", "/b", "--now", "-1"},
		{"verify", "--appliance", "/a", "--authorization", "/b", "--now", "+1"},
		{"verify", "--appliance", "/a", "--authorization", "/b", "--appliance", "/a"},
		{"verify", "--appliance", "/a", "--authorization", "/b", "--other", "x"},
	}
	for _, args := range bad {
		if _, ok := parse(args); ok {
			t.Errorf("%q is accepted", args)
		}
	}
}

// FuzzVerify: no input makes the fake panic, and nothing is accepted without a
// trusted signature.
func FuzzVerify(f *testing.F) {
	for _, name := range []string{"authorization", "appliance", "cbor-profile"} {
		v := vectors(f, name)
		for _, c := range append(v.Valid, v.Invalid...) {
			f.Add(unhex(f, c.Hex))
		}
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		if _, code := verifyAuthorization(data, nil); code == "" {
			t.Fatalf("accepted %x with no trusted key", data)
		}
		config, code := verifyAppliance(data)
		if code == "" && (len(data) > applianceLimit || config.id == "") {
			t.Fatalf("accepted the appliance %x", data)
		}
	})
}
