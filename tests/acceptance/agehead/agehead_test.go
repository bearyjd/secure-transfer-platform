package agehead_test

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/agehead"
	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/judge"
)

// The age vectors of internal/crypto were written by the age command itself
// from the sealed contents of the golden vectors. Only data is read from them.
const (
	ageVectors    = "internal/crypto/testdata/age-vectors.json"
	sealedVectors = "tests/fixtures/vectors/sealed.json"
)

func read(t testing.TB, name string, into any) {
	t.Helper()
	root, err := judge.ModuleRoot()
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(root, name)) //nolint:gosec // The repository's own vectors.
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, into); err != nil {
		t.Fatal(err)
	}
}

type vector struct {
	Name       string   `json:"name"`
	Recipients []string `json:"recipients"`
	Ciphertext string   `json:"ciphertext"`
	Hex        string   `json:"hex"`
}

// TestWhatAgeWrites holds the reader and the length formula to files the age
// command wrote.
func TestWhatAgeWrites(t *testing.T) {
	t.Parallel()
	var encrypted, sealed struct {
		Valid []vector `json:"valid"`
	}
	read(t, ageVectors, &encrypted)
	read(t, sealedVectors, &sealed)
	plain := map[string]int{}
	for _, v := range sealed.Valid {
		plain[v.Name] = len(v.Hex) / 2
	}
	if len(encrypted.Valid) == 0 {
		t.Fatal("no vectors")
	}
	for _, v := range encrypted.Valid {
		ciphertext, err := hex.DecodeString(v.Ciphertext)
		if err != nil {
			t.Fatal(err)
		}
		header, err := agehead.Parse(ciphertext)
		if err != nil {
			t.Fatalf("%s: %v", v.Name, err)
		}
		n, ok := plain[v.Name]
		if !ok || n == 0 {
			t.Fatalf("%s: no plaintext", v.Name)
		}
		if header.Stanzas != len(v.Recipients) || header.Payload != agehead.PayloadLength(n) {
			t.Fatalf("%s: %d stanzas and %d bytes, want %d and %d",
				v.Name, header.Stanzas, header.Payload, len(v.Recipients), agehead.PayloadLength(n))
		}
	}
}

func TestPayloadLength(t *testing.T) {
	t.Parallel()
	for n, want := range map[int]int{
		0: 32, 1: 33, 65535: 16 + 65535 + 16, 65536: 16 + 65536 + 16, 65537: 16 + 65537 + 32,
		131072: 16 + 131072 + 32, 131073: 16 + 131073 + 48,
	} {
		if got := agehead.PayloadLength(n); got != want {
			t.Errorf("PayloadLength(%d) = %d, want %d", n, got, want)
		}
	}
}

// sample writes a header with the given stanzas, each made of one repeated byte
// for its share and another for its wrapped key.
func sample(stanzas ...[2]byte) string {
	encode := func(b byte) string { return base64.RawStdEncoding.EncodeToString(bytes.Repeat([]byte{b}, 32)) }
	var out strings.Builder
	out.WriteString("age-encryption.org/v1\n")
	for _, s := range stanzas {
		out.WriteString("-> X25519 " + encode(s[0]) + "\n" + encode(s[1]) + "\n")
	}
	out.WriteString("--- " + encode(9) + "\n")
	return out.String()
}

func many(n int) [][2]byte {
	var out [][2]byte
	for i := range n {
		out = append(out, [2]byte{byte(i), byte(i + 100)})
	}
	return out
}

func TestParse(t *testing.T) {
	t.Parallel()
	payload := strings.Repeat("p", 32)
	two := sample([2]byte{1, 2}, [2]byte{3, 4})
	for name, c := range map[string]struct {
		input   string
		stanzas int
		because string
	}{
		"one stanza":          {sample([2]byte{1, 2}) + payload, 1, ""},
		"two stanzas":         {two + payload, 2, ""},
		"the most stanzas":    {sample(many(64)...) + payload, 64, ""},
		"a stanza too many":   {sample(many(65)...) + payload, 0, "more than 64"},
		"no stanza":           {sample() + payload, 0, "no recipient stanza"},
		"nothing":             {"", 0, "not an age v1 file"},
		"armored":             {"-----BEGIN AGE ENCRYPTED FILE-----\n", 0, "not an age v1 file"},
		"another version":     {"age-encryption.org/v2\n" + payload, 0, "not an age v1 file"},
		"another stanza type": {strings.Replace(two, "X25519", "scrypt", 1) + payload, 0, "not an X25519 stanza"},
		"a second stanza of another type": {
			two[:len(two)-48] + "-> grease x\n\n" + two[len(two)-48:] + payload, 0, "stanza 3 is not an X25519",
		},
		"the same share twice": {sample([2]byte{1, 2}, [2]byte{1, 4}) + payload, 0, "repeats"},
		"the same key twice":   {sample([2]byte{1, 2}, [2]byte{3, 2}) + payload, 0, "repeats"},
		"a short body": {
			strings.Replace(sample([2]byte{1, 2}), "AgICAgIC", "AgIC", 1) + payload, 0, "the body of stanza 1",
		},
		"a padded share": {
			strings.Replace(sample([2]byte{1, 2}), "AQEBAQE", "AQEB=QE", 1) + payload, 0, "canonical base64",
		},
		"a carriage return": {
			strings.Replace(sample([2]byte{1, 2}), "AQEBAQE", "AQEB\rQE", 1) + payload, 0, "breaks early",
		},
		"no last line":     {"age-encryption.org/v1\n" + payload, 0, "not an X25519 stanza"},
		"a short payload":  {sample([2]byte{1, 2}) + payload[1:], 0, "too few"},
		"nothing after it": {sample([2]byte{1, 2}), 0, "too few"},
	} {
		header, err := agehead.Parse([]byte(c.input))
		switch {
		case c.because == "":
			if err != nil || header.Stanzas != c.stanzas || header.Payload != len(payload) {
				t.Errorf("%s: %+v, %v", name, header, err)
			}
		case err == nil || !strings.Contains(err.Error(), c.because):
			t.Errorf("%s: %+v, %v; want a failure saying %q", name, header, err, c.because)
		}
	}
}

func FuzzParse(f *testing.F) {
	f.Add([]byte(sample([2]byte{1, 2}) + strings.Repeat("p", 32)))
	f.Add([]byte(sample([2]byte{1, 2}, [2]byte{3, 4})))
	f.Add([]byte("age-encryption.org/v1\n-> X25519 "))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		header, err := agehead.Parse(data)
		if err != nil {
			if header != (agehead.Header{}) {
				t.Fatalf("a refused input has the header %+v", header)
			}
			return
		}
		if header.Stanzas < 1 || header.Stanzas > agehead.MaxStanzas ||
			header.Payload < agehead.PayloadLength(0) || header.Payload >= len(data) {
			t.Fatalf("header %+v of %d bytes", header, len(data))
		}
	})
}
