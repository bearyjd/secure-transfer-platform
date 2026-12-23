package judge

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"slices"
	"strings"
	"testing"
)

// overheardIn is what the search says of a stream written in these pieces.
func overheardIn(t testing.TB, secrets *Secrets, pieces ...[]byte) string {
	t.Helper()
	o := newOverheard(secrets)
	for _, piece := range pieces {
		o.hear(piece)
	}
	return o.secretHeld()
}

func randomBytes(t testing.TB, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

// wrapped breaks a text into lines of this length.
func wrapped(text string, length int, end string) string {
	var lines []string
	for line := range slices.Chunk([]byte(text), length) {
		lines = append(lines, string(line))
	}
	return strings.Join(lines, end)
}

// TestTheFormsOfASecret: the whole of a secret is found in each form section 2.3
// names, as programs write them, whatever stands around it and however the
// writes cut it.
func TestTheFormsOfASecret(t *testing.T) {
	t.Parallel()
	value := randomBytes(t, 200)
	// Both alphabets differ from each other only in two digits, which are here.
	value = append(value, 0xfb, 0xff, 0xbf, 0xfb, 0xff, 0xbf)
	secrets := NewSecrets()
	secrets.Add(ContentGiven, value)
	digits := hex.EncodeToString(value)
	standard, url := base64.StdEncoding.EncodeToString(value), base64.URLEncoding.EncodeToString(value)
	inJSON, err := json.Marshal(map[string]string{"code": "X", "detail": wrapped(standard, 64, "\n")})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ name, text, form string }{
		{"the bytes", string(value), "as it is"},
		{"lower case", digits, "in hexadecimal"},
		{"upper case", strings.ToUpper(digits), "in hexadecimal"},
		{"spaced", fmt.Sprintf("% x", value), "in hexadecimal"},
		{"with colons", strings.ReplaceAll(fmt.Sprintf("% x", value), " ", ":"), "in hexadecimal"},
		{"a prefix on each", fmt.Sprintf("%# x", value), "in hexadecimal"},
		{"in lines of an odd length", wrapped(digits, 33, "\n"), "in hexadecimal"},
		{"after an odd digit", "a" + digits, "in hexadecimal"},
		{"standard", standard, "in base64"},
		{"standard without padding", strings.TrimRight(standard, "="), "in base64"},
		{"URL", url, "in base64"},
		{"URL without padding", strings.TrimRight(url, "="), "in base64"},
		{"in lines of 76", wrapped(standard, 76, "\r\n"), "in base64"},
		{"in indented lines of 64", wrapped(standard, 64, "\n\t  "), "in base64"},
		{"in lines in a JSON string", string(inJSON), "in base64"},
		{"a byte into a longer text", base64.StdEncoding.EncodeToString(slices.Concat([]byte("x"), value, []byte("yz"))), "in base64"},
		{"two bytes into a longer text", base64.StdEncoding.EncodeToString(slices.Concat([]byte("xy"), value, []byte("z"))), "in base64"},
		{"after one more digit", "a" + standard, "in base64"},
		{"after a word", "key " + standard, "in base64"},
	} {
		text := "synthetic: " + c.text + " end\n"
		single := [][]byte{}
		for i := range len(text) {
			single = append(single, []byte{text[i]})
		}
		for how, pieces := range map[string][][]byte{"at once": {[]byte(text)}, "a byte at a time": single} {
			if got, want := overheardIn(t, secrets, pieces...), ContentGiven+", "+c.form; got != want {
				t.Errorf("%s, %s: found %q, want %q", c.name, how, got, want)
			}
		}
	}
	other := randomBytes(t, 200)
	for _, text := range []string{"", "synthetic\n", string(other), hex.EncodeToString(other), base64.StdEncoding.EncodeToString(other)} {
		if got := overheardIn(t, secrets, []byte(text)); got != "" {
			t.Errorf("found %q in what holds no secret", got)
		}
	}
}

// TestALongStreamIsSearchedWhole: what is too long to keep is searched before it
// is let go of, for a secret longer than that too, and one registered while the
// program runs is found.
func TestALongStreamIsSearchedWhole(t *testing.T) {
	t.Parallel()
	noise := bytes.Repeat([]byte("synthetic noise\n"), searchEvery/64)
	short, long := randomBytes(t, 32), randomBytes(t, 3*searchEvery/2)
	for name, value := range map[string][]byte{"short": short, "long": long} {
		// Written in thirds, with much before and after.
		for _, before := range []int{0, 1, 5, 9, 14} {
			secrets := NewSecrets()
			var pieces [][]byte
			for range before {
				pieces = append(pieces, noise)
			}
			third := len(value) / 3
			pieces = append(pieces, value[:third], value[third:2*third], value[2*third:])
			for range 20 {
				pieces = append(pieces, noise)
			}
			o := newOverheard(secrets)
			for i, piece := range pieces {
				if i == before {
					secrets.Add(PackageMade, value)
				}
				o.hear(piece)
			}
			if got, want := o.secretHeld(), PackageMade+", as it is"; got != want {
				t.Errorf("the %s one after %d pieces: found %q, want %q", name, before, got, want)
			}
			for _, r := range o.readings {
				if most := 2*max(len(value), searchEvery) + len(noise) + len(value); cap(r.out) > 2*most {
					t.Errorf("the %s one: %d bytes are kept", name, cap(r.out))
				}
			}
		}
	}
}

// TestASecretAcrossWhatIsLetGoOf: a secret of which only a part was written when
// the stream was searched and let go of is found once the rest follows.
func TestASecretAcrossWhatIsLetGoOf(t *testing.T) {
	t.Parallel()
	for _, size := range []int{32, 3 * searchEvery / 2} {
		value := randomBytes(t, size)
		secrets := NewSecrets()
		secrets.Add(PackageMade, value)
		for _, written := range []int{1, size / 2, size - 1} {
			before := bytes.Repeat([]byte("."), 2*max(size, searchEvery)-written)
			o := newOverheard(secrets)
			o.hear(append(before, value[:written]...))
			if kept := len(o.readings[0].out); kept != size {
				t.Fatalf("%d bytes are kept for a secret of %d", kept, size)
			}
			o.hear(value[written:])
			if got, want := o.secretHeld(), PackageMade+", as it is"; got != want {
				t.Errorf("%d of %d bytes written before: found %q, want %q", written, size, got, want)
			}
		}
	}
}

// TestAnIncludedSecretAcrossWhatIsLetGoOf: the same for a secret of an included
// set, which is longer than any the set itself holds.
func TestAnIncludedSecretAcrossWhatIsLetGoOf(t *testing.T) {
	t.Parallel()
	value := randomBytes(t, 3*searchEvery/2)
	other, secrets := NewSecrets(), NewSecrets()
	other.Add(PackageMade, value)
	secrets.Add(KeyGiven, randomBytes(t, 32))
	secrets.Include(other)
	written := len(value) / 2
	before := bytes.Repeat([]byte("."), 2*len(value)-written)
	got := overheardIn(t, secrets, append(before, value[:written]...), value[written:])
	if want := PackageMade + ", as it is"; got != want {
		t.Fatalf("found %q, want %q", got, want)
	}
}

// TestTheShortestSecret: a value of 8 bytes is looked for and one of 7 is not.
func TestTheShortestSecret(t *testing.T) {
	t.Parallel()
	for size, want := range map[int]string{7: "", 8: ContentGiven + ", as it is"} {
		value := randomBytes(t, size)
		secrets := NewSecrets()
		secrets.Add(ContentGiven, value)
		if got := overheardIn(t, secrets, value); got != want {
			t.Errorf("a value of %d bytes: found %q, want %q", size, got, want)
		}
	}
}

func TestWhatIsTooShortIsPassedOver(t *testing.T) {
	t.Parallel()
	secrets := NewSecrets()
	secrets.Add(ContentGiven, nil)
	secrets.Add(ContentGiven, []byte("a"))
	if got := overheardIn(t, secrets, []byte("a")); got != "" {
		t.Fatalf("found %q", got)
	}
}

// keyFile is a PKCS#8 file as the tests give one to a program.
func keyFile(t testing.TB, scalar []byte) []byte {
	t.Helper()
	key, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), scalar)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

// TestTheFormsOfAKeyFile: of a PEM file both the scalar and the text are secret.
func TestTheFormsOfAKeyFile(t *testing.T) {
	t.Parallel()
	private, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	usual := private.Bytes()
	// Scalars that a program which prints a number writes without their zeros.
	zeroByte, zeroDigit := bytes.Clone(usual), bytes.Clone(usual)
	zeroByte[0], zeroByte[1] = 0, zeroByte[1]|0x10
	zeroDigit[0] = 0x07
	for name, scalar := range map[string][]byte{"usual": usual, "a zero byte first": zeroByte, "a zero digit first": zeroDigit} {
		file := keyFile(t, scalar)
		block, _ := pem.Decode(file)
		secrets := NewSecrets()
		if err := secrets.AddKey(file); err != nil {
			t.Fatal(err)
		}
		inJSON, err := json.Marshal(string(file))
		if err != nil {
			t.Fatal(err)
		}
		for what, text := range map[string]string{
			"the scalar": string(scalar), "the scalar in hexadecimal": hex.EncodeToString(scalar),
			"the scalar as a number":  strings.TrimLeft(hex.EncodeToString(scalar), "0"),
			"the scalar in base64":    base64.RawURLEncoding.EncodeToString(scalar),
			"the key as DER":          string(block.Bytes),
			"the file":                string(file),
			"the file without an end": strings.TrimSpace(string(file)),
			"the file in JSON":        string(inJSON),
			"the file in hexadecimal": hex.EncodeToString(file),
			"the file in base64":      base64.StdEncoding.EncodeToString(file),
		} {
			if got := overheardIn(t, secrets, []byte("key="+text+"\n")); !strings.HasPrefix(got, KeyGiven) {
				t.Errorf("%s: %s: found %q", name, what, got)
			}
		}
		if got := overheardIn(t, secrets, []byte("-----BEGIN PRIVATE KEY-----\n-----END PRIVATE KEY-----\n")); got != "" {
			t.Errorf("%s: found %q in a file with no key", name, got)
		}
	}
}

// TestAnEd25519KeyFile: the secret value of an Ed25519 key in PEM is its seed.
func TestAnEd25519KeyFile(t *testing.T) {
	t.Parallel()
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	file := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	secrets := NewSecrets()
	if err := secrets.AddKey(file); err != nil {
		t.Fatal(err)
	}
	for what, text := range map[string][]byte{"the seed": private.Seed(), "the file": file} {
		if got := overheardIn(t, secrets, text); !strings.HasPrefix(got, KeyGiven) {
			t.Errorf("%s: found %q", what, got)
		}
	}
}

func TestAddKeyRefusesWhatHoldsNoKey(t *testing.T) {
	t.Parallel()
	for name, file := range map[string][]byte{
		"nothing": nil, "a byte too many": randomBytes(t, seedSize+1),
		"another PEM file": pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("synthetic")}),
	} {
		if err := NewSecrets().AddKey(file); err == nil {
			t.Errorf("%s was taken for a key", name)
		}
	}
	seed := randomBytes(t, seedSize)
	secrets := NewSecrets()
	if err := secrets.AddKey(seed); err != nil {
		t.Fatal(err)
	}
	if got := overheardIn(t, secrets, seed); !strings.HasPrefix(got, KeyGiven) {
		t.Fatalf("a seed: found %q", got)
	}
}

// TestAddKeyKnowsAFileAgain: the same file is registered once, and a key of
// another kind than the tests give a program is refused.
func TestAddKeyKnowsAFileAgain(t *testing.T) {
	t.Parallel()
	private, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	secrets := NewSecrets()
	for range 2 {
		if err := secrets.AddKey(keyFile(t, private.Bytes())); err != nil {
			t.Fatal(err)
		}
	}
	if n := len(secrets.list); n != 2 { // the scalar and the text
		t.Fatalf("%d values are registered for one key file", n)
	}
	other, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(other)
	if err != nil {
		t.Fatal(err)
	}
	if err := secrets.AddKey(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})); err == nil {
		t.Fatal("an X25519 key was taken")
	}
}

// FuzzSecrets: any value that is long enough is found in each form after any
// text and before any other.
func FuzzSecrets(f *testing.F) {
	f.Add([]byte("before"), []byte("a synthetic value"), []byte("after"))
	f.Add([]byte{'\\'}, bytes.Repeat([]byte{0}, 8), []byte("=="))
	f.Add([]byte("-----BEGIN PRIVATE KEY-----\n"), bytes.Repeat([]byte{0xff}, 33), []byte("0x0"))
	f.Fuzz(func(t *testing.T, before, value, after []byte) {
		secrets := NewSecrets()
		if err := secrets.AddKey(before); err == nil && len(before) != seedSize && !bytes.Contains(before, []byte("PRIVATE")) {
			t.Fatalf("a key was read from %q", before)
		}
		secrets = NewSecrets()
		secrets.Add(ContentGiven, value)
		for _, text := range []string{
			string(value), hex.EncodeToString(value), base64.StdEncoding.EncodeToString(value),
			base64.RawURLEncoding.EncodeToString(value),
		} {
			got := overheardIn(t, secrets, before, []byte(" "+text), after)
			if len(value) >= shortestSecret && got == "" || len(value) < shortestSecret && got != "" {
				t.Fatalf("%q before, %q after: found %q", before, after, got)
			}
		}
	})
}
