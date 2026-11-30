package crypto_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"testing"

	"filippo.io/age"
	"filippo.io/age/armor"

	"github.com/bearyjd/secure-transfer-platform/internal/crypto"
)

const chunk = 64 << 10 // age's payload chunk size

func newIdentity(t testing.TB) crypto.Identity {
	t.Helper()
	id, err := crypto.GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func recipient(t testing.TB, level crypto.Level, public []byte) crypto.Recipient {
	t.Helper()
	purpose := crypto.PurposeRecipientLow
	if level == crypto.LevelHigh {
		purpose = crypto.PurposeRecipientHigh
	}
	r, err := crypto.NewRecipient(purpose, crypto.AlgX25519, public)
	if err != nil {
		t.Fatal(err)
	}
	if r.Level() != level {
		t.Fatalf("recipient level %q, want %q", r.Level(), level)
	}
	return r
}

func encryptTo(t testing.TB, id crypto.Identity, plaintext []byte) []byte {
	t.Helper()
	out, err := crypto.Encrypt(crypto.LevelLow, plaintext,
		[]crypto.Recipient{recipient(t, crypto.LevelLow, id.PublicKey())})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// refused checks that Decrypt gives the error and no plaintext.
func refused(t testing.TB, ciphertext []byte, id crypto.Identity, want error, what string) {
	t.Helper()
	got, err := crypto.Decrypt(ciphertext, id)
	if got != nil {
		t.Errorf("%s: %d bytes of plaintext came with %v", what, len(got), err)
	}
	wantError(t, err, want, what)
}

type ageVector struct {
	Name       string   `json:"name"`
	Route      string   `json:"route"`
	Recipients []string `json:"recipients"`
	Ciphertext string   `json:"ciphertext"`
}

func readAgeVectors(t testing.TB) []ageVector {
	t.Helper()
	data, err := os.ReadFile("testdata/age-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Valid []ageVector `json:"valid"`
	}
	if err := json.Unmarshal(data, &f); err != nil {
		t.Fatal(err)
	}
	if len(f.Valid) != 3 {
		t.Fatalf("%d age vectors, want 3", len(f.Valid))
	}
	return f.Valid
}

// goldenPlaintext is the sealed contents vector of that name.
func goldenPlaintext(t testing.TB, name string) []byte {
	t.Helper()
	for _, v := range readVectors(t)["sealed.json"].Valid {
		if v.Name == name {
			return unhex(t, v.Hex)
		}
	}
	t.Fatalf("sealed.json: no valid vector %q", name)
	return nil
}

// goldenRecipient is the recipient trust entry of the golden SOURCE appliance
// held by that appliance id.
func goldenRecipient(t testing.TB, holder string) crypto.Recipient {
	t.Helper()
	for _, v := range readVectors(t)["appliance.json"].Valid {
		trusted, ok := decode(t, unhex(t, v.Hex)).field(7)
		if !ok {
			t.Fatalf("%s: no trust list", v.Name)
		}
		for _, entry := range trusted.kids {
			id, _ := entry.field(1)
			purpose, _ := entry.field(2)
			alg, _ := entry.field(3)
			public, _ := entry.field(5)
			if string(id.str) != holder {
				continue
			}
			r, err := crypto.NewRecipient(string(purpose.str), string(alg.str), public.str)
			if err != nil {
				t.Fatal(err)
			}
			return r
		}
	}
	t.Fatalf("appliance.json: no recipient %q", holder)
	return crypto.Recipient{}
}

// The committed age files open, with exactly their recipients' golden keys, to
// the sealed contents vectors; and the same plaintexts and golden recipients
// round trip through Encrypt.
func TestGoldenAge(t *testing.T) {
	holders := []string{"recipient-high-01", "recipient-low-01"}
	for _, v := range readAgeVectors(t) {
		t.Run(v.Name, func(t *testing.T) {
			plaintext := goldenPlaintext(t, v.Name)
			var list []crypto.Recipient
			for _, holder := range v.Recipients {
				list = append(list, goldenRecipient(t, holder))
			}
			fresh, err := crypto.Encrypt(crypto.Level(v.Route), plaintext, list)
			if err != nil {
				t.Fatal(err)
			}
			for what, ciphertext := range map[string][]byte{"committed": unhex(t, v.Ciphertext), "fresh": fresh} {
				for _, holder := range holders {
					id := goldenIdentity(t, holder)
					if !slices.Contains(v.Recipients, holder) {
						refused(t, ciphertext, id, crypto.ErrDecrypt, what+" "+holder)
						continue
					}
					got, err := crypto.Decrypt(ciphertext, id)
					if err != nil || !bytes.Equal(got, plaintext) {
						t.Errorf("%s: %s: Decrypt = %x, %v", what, holder, got, err)
					}
				}
			}
		})
	}
}

// The age vectors cover each recipient list the manifest vectors state.
func TestAgeVectorsMatchTheManifests(t *testing.T) {
	want := map[string][]string{}
	for _, v := range readVectors(t)["manifest.json"].Valid {
		payload := decode(t, envelopes(t, decode(t, unhex(t, v.Hex)))[0].payload)
		route, _ := payload.field(4)
		sets, _ := payload.field(9)
		list := []string{string(route.str)}
		for _, s := range sets.kids {
			list = append(list, "recipient-"+strings.ToLower(string(s.str))+"-01")
		}
		want[strings.Join(list, " ")] = list
	}
	for _, v := range readAgeVectors(t) {
		delete(want, strings.Join(append([]string{v.Route}, v.Recipients...), " "))
	}
	if len(want) != 0 {
		t.Errorf("manifest recipient lists without an age vector: %v", want)
	}
}

func TestRouteRules(t *testing.T) {
	ids := []crypto.Identity{newIdentity(t), newIdentity(t), newIdentity(t), newIdentity(t)}
	high := recipient(t, crypto.LevelHigh, ids[0].PublicKey())
	high2 := recipient(t, crypto.LevelHigh, ids[1].PublicKey())
	low := recipient(t, crypto.LevelLow, ids[2].PublicKey())
	low2 := recipient(t, crypto.LevelLow, ids[3].PublicKey())
	highAsLow := recipient(t, crypto.LevelLow, ids[0].PublicKey())

	for _, c := range []struct {
		name  string
		route crypto.Level
		list  []crypto.Recipient
		want  error
	}{
		{"HIGH to HIGH", crypto.LevelHigh, []crypto.Recipient{high}, nil},
		{"HIGH to two HIGH", crypto.LevelHigh, []crypto.Recipient{high, high2}, nil},
		{"LOW to LOW", crypto.LevelLow, []crypto.Recipient{low}, nil},
		{"LOW to two LOW", crypto.LevelLow, []crypto.Recipient{low, low2}, nil},
		{"LOW to HIGH and LOW", crypto.LevelLow, []crypto.Recipient{high, low}, nil},

		{"HIGH to LOW", crypto.LevelHigh, []crypto.Recipient{low}, crypto.ErrRoute},
		{"HIGH to HIGH then LOW", crypto.LevelHigh, []crypto.Recipient{high, low}, crypto.ErrRoute},
		{"HIGH to LOW then HIGH", crypto.LevelHigh, []crypto.Recipient{low, high}, crypto.ErrRoute},
		{"LOW without LOW", crypto.LevelLow, []crypto.Recipient{high}, crypto.ErrRoute},
		{"no route", "", []crypto.Recipient{high}, crypto.ErrRoute},
		{"route in lower case", "high", []crypto.Recipient{high}, crypto.ErrRoute},
		{"unknown route", "MEDIUM", []crypto.Recipient{low}, crypto.ErrRoute},

		{"no recipients", crypto.LevelLow, nil, crypto.ErrRecipient},
		{"empty list", crypto.LevelHigh, []crypto.Recipient{}, crypto.ErrRecipient},
		{"zero recipient", crypto.LevelHigh, []crypto.Recipient{{}}, crypto.ErrRecipient},
		{"zero after good", crypto.LevelLow, []crypto.Recipient{low, {}}, crypto.ErrRecipient},
		{"one key twice", crypto.LevelHigh, []crypto.Recipient{high, high}, crypto.ErrRecipient},
		{"one key at two levels", crypto.LevelLow, []crypto.Recipient{high, highAsLow}, crypto.ErrRecipient},
	} {
		t.Run(c.name, func(t *testing.T) {
			out, err := crypto.Encrypt(c.route, []byte("synthetic"), c.list)
			if c.want == nil {
				if err != nil {
					t.Fatal(err)
				}
				// Exactly the listed keys open it.
				for i, id := range ids {
					listed := slices.ContainsFunc(c.list, func(r crypto.Recipient) bool {
						return bytes.Equal(r.PublicKey(), id.PublicKey())
					})
					_, err := crypto.Decrypt(out, id)
					if listed != (err == nil) {
						t.Errorf("identity %d: listed %t, Decrypt error %v", i, listed, err)
					}
				}
				return
			}
			if out != nil {
				t.Errorf("%d bytes of ciphertext came with the error", len(out))
			}
			wantError(t, err, c.want, c.name)
		})
	}
}

func TestRecipientCount(t *testing.T) {
	var list []crypto.Recipient
	var last crypto.Identity
	for range crypto.MaxRecipients + 1 {
		last = newIdentity(t)
		list = append(list, recipient(t, crypto.LevelLow, last.PublicKey()))
	}
	_, err := crypto.Encrypt(crypto.LevelLow, []byte("synthetic"), list)
	wantError(t, err, crypto.ErrRecipient, "one too many")
	// The most allowed still decrypts.
	out, err := crypto.Encrypt(crypto.LevelLow, []byte("synthetic"), list[1:])
	if err != nil {
		t.Fatal(err)
	}
	if _, err := crypto.Decrypt(out, last); err != nil {
		t.Error(err)
	}
}

func TestRecipientForms(t *testing.T) {
	public := newIdentity(t).PublicKey()
	for _, purpose := range []string{
		"", "recipient", "recipient-HIGH", "Recipient-high", "recipient-high ", "HIGH",
		"authorization-signing", "manifest-signing", "receipt-signing-high", "promotion-signing",
	} {
		_, err := crypto.NewRecipient(purpose, crypto.AlgX25519, public)
		wantError(t, err, crypto.ErrRecipient, "purpose "+purpose)
	}
	for _, alg := range []string{"", "ed25519", "X25519", "x25519 ", "mlkem768x25519", "ssh-ed25519"} {
		_, err := crypto.NewRecipient(crypto.PurposeRecipientHigh, alg, public)
		wantError(t, err, crypto.ErrRecipient, "algorithm "+alg)
	}
	// Every value from p = 2^255 - 19 up to 2^255 - 1 has the top bit clear
	// and is another writing of a smaller one.
	for low := 0xed; low <= 0xff; low++ {
		unreduced := bytes.Repeat([]byte{0xff}, crypto.PublicKeySize)
		unreduced[0], unreduced[31] = byte(low), 0x7f
		r, err := crypto.NewRecipient(crypto.PurposeRecipientHigh, crypto.AlgX25519, unreduced)
		wantError(t, err, crypto.ErrKey, fmt.Sprintf("p + %d", low-0xed))
		if r.PublicKey() != nil {
			t.Errorf("p + %d: a recipient came with the error", low-0xed)
		}
	}
	// Values just below p are canonical: each differs from the refused ones in
	// one byte.
	for _, at := range []int{0, 1, 15, 30, 31} {
		below := bytes.Repeat([]byte{0xff}, crypto.PublicKeySize)
		below[31] = 0x7f
		if at == 0 {
			below[0] = 0xec
		} else {
			below[at]--
		}
		recipient(t, crypto.LevelLow, below)
	}
	topBit := bytes.Clone(public)
	topBit[crypto.PublicKeySize-1] |= 0x80
	for name, bad := range map[string][]byte{
		"nil":      nil,
		"short":    public[:crypto.PublicKeySize-1],
		"trailing": append(bytes.Clone(public), 0),
		"text":     []byte("age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p"),
		"top bit":  topBit,
	} {
		r, err := crypto.NewRecipient(crypto.PurposeRecipientHigh, crypto.AlgX25519, bad)
		wantError(t, err, crypto.ErrKey, name)
		if r.PublicKey() != nil || r.Level() != "" {
			t.Errorf("%s: a recipient came with the error", name)
		}
	}
}

// A low-order point gives the same shared secret whatever the sender's key, so
// nothing is encrypted to one, even beside a good recipient.
func TestLowOrderRecipients(t *testing.T) {
	good := recipient(t, crypto.LevelLow, newIdentity(t).PublicKey())
	zero := make([]byte, crypto.PublicKeySize)
	one := make([]byte, crypto.PublicKeySize)
	one[0] = 1
	// p - 1, where p = 2^255 - 19.
	minusOne := bytes.Repeat([]byte{0xff}, crypto.PublicKeySize)
	minusOne[0], minusOne[31] = 0xec, 0x7f
	for name, point := range map[string][]byte{"zero": zero, "one": one, "minus one": minusOne} {
		bad := recipient(t, crypto.LevelLow, point)
		out, err := crypto.Encrypt(crypto.LevelLow, []byte("synthetic"), []crypto.Recipient{good, bad})
		wantError(t, err, crypto.ErrRecipient, name)
		if out != nil {
			t.Errorf("%s: ciphertext came with the error", name)
		}
	}
}

// A caller changing its slices afterwards does not change a key.
func TestRecipientsCopyTheirBytes(t *testing.T) {
	id := newIdentity(t)
	public := id.PublicKey()
	given := bytes.Clone(public)
	r := recipient(t, crypto.LevelLow, given)
	clear(given)
	clear(r.PublicKey())
	clear(id.PublicKey())
	if !bytes.Equal(r.PublicKey(), public) || !bytes.Equal(id.PublicKey(), public) {
		t.Fatal("a key changed")
	}
	out, err := crypto.Encrypt(crypto.LevelLow, []byte("synthetic"), []crypto.Recipient{r})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := crypto.Decrypt(out, id); err != nil {
		t.Error(err)
	}
}

func TestRoundTripSizes(t *testing.T) {
	id := newIdentity(t)
	for _, n := range []int{1, chunk - 1, chunk, chunk + 1, 3 * chunk} {
		plaintext := bytes.Repeat([]byte{'s'}, n)
		out := encryptTo(t, id, plaintext)
		if bytes.Equal(out, encryptTo(t, id, plaintext)) {
			t.Errorf("%d bytes: two encryptions are the same", n)
		}
		got, err := crypto.Decrypt(out, id)
		if err != nil || !bytes.Equal(got, plaintext) {
			t.Errorf("%d bytes: got %d bytes, %v", n, len(got), err)
		}
	}
}

func TestCeiling(t *testing.T) {
	id := newIdentity(t)
	list := []crypto.Recipient{recipient(t, crypto.LevelLow, id.PublicKey())}
	over := make([]byte, crypto.ParserCeiling+1)
	for name, c := range map[string]struct {
		plaintext []byte
		want      error
	}{
		"empty":         {nil, crypto.ErrEmpty},
		"empty non-nil": {[]byte{}, crypto.ErrEmpty},
		"above":         {over, crypto.ErrTooLarge},
		// The plaintext fits and the ciphertext does not.
		"at": {over[:crypto.ParserCeiling], crypto.ErrTooLarge},
	} {
		out, err := crypto.Encrypt(crypto.LevelLow, c.plaintext, list)
		wantError(t, err, c.want, name)
		if out != nil {
			t.Errorf("%s: ciphertext came with the error", name)
		}
	}
	refused(t, over, id, crypto.ErrTooLarge, "ciphertext above the ceiling")
	refused(t, over[:crypto.ParserCeiling], id, crypto.ErrDecrypt, "zeros at the ceiling")

	// The largest plaintexts that fit do round trip: age adds a header, a
	// nonce and 16 bytes a chunk.
	big := over[:crypto.ParserCeiling-32<<10]
	out := encryptTo(t, id, big)
	got, err := crypto.Decrypt(out, id)
	if err != nil || !bytes.Equal(got, big) {
		t.Errorf("near the ceiling: got %d bytes, %v", len(got), err)
	}
}

func TestDecryptRefusesDamage(t *testing.T) {
	id := newIdentity(t)
	short := encryptTo(t, id, []byte("synthetic"))

	refused(t, nil, id, crypto.ErrEmpty, "nil")
	refused(t, []byte{}, id, crypto.ErrEmpty, "empty non-nil")
	refused(t, short, crypto.Identity{}, crypto.ErrKey, "zero identity")
	refused(t, short, newIdentity(t), crypto.ErrDecrypt, "another identity")
	// A change in a stanza's type is refused as a recipient form, any other
	// change as a file that does not decrypt.
	for i := range short {
		got, err := crypto.Decrypt(flip(short, i), id)
		if got != nil || (!errors.Is(err, crypto.ErrDecrypt) && !errors.Is(err, crypto.ErrRecipient)) {
			t.Errorf("bit changed in byte %d: %d bytes of plaintext, error %v", i, len(got), err)
		}
	}
	for n := 1; n < len(short); n++ {
		refused(t, short[:n], id, crypto.ErrDecrypt, fmt.Sprintf("first %d bytes", n))
	}
	// Trailing data after a short last chunk, a full one, and a second full
	// one: nothing is returned, not even the chunks that did authenticate.
	for _, n := range []int{9, chunk, 2 * chunk} {
		out := encryptTo(t, id, make([]byte, n))
		for _, extra := range [][]byte{{0}, []byte("\n"), out} {
			refused(t, append(bytes.Clone(out), extra...), id, crypto.ErrDecrypt,
				fmt.Sprintf("%d bytes trailing a %d byte plaintext", len(extra), n))
		}
	}
	// Cut at a chunk boundary: the first chunk is whole but is not the last.
	two := encryptTo(t, id, make([]byte, chunk+1))
	refused(t, two[:len(two)-17], id, crypto.ErrDecrypt, "last chunk removed")
}

// ageEncrypt makes a file with age directly, to give Decrypt what Encrypt
// cannot write.
func ageEncrypt(t testing.TB, dst io.Writer, plaintext []byte, recipients ...age.Recipient) {
	t.Helper()
	w, err := age.Encrypt(dst, recipients...)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(plaintext); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
}

// extraStanza adds a recipient stanza of another type to a file.
type extraStanza struct{ kind string }

func (e extraStanza) Wrap([]byte) ([]*age.Stanza, error) {
	return []*age.Stanza{{Type: e.kind, Body: []byte("synthetic")}}, nil
}

func TestDecryptRefusesOtherForms(t *testing.T) {
	id := newIdentity(t)
	own, err := age.ParseX25519Identity(id.SecretText())
	if err != nil {
		t.Fatal(err)
	}
	x25519 := own.Recipient()
	file := func(plaintext string, recipients ...age.Recipient) []byte {
		var out bytes.Buffer
		ageEncrypt(t, &out, []byte(plaintext), recipients...)
		return out.Bytes()
	}

	passphrase, err := age.NewScryptRecipient("synthetic passphrase")
	if err != nil {
		t.Fatal(err)
	}
	passphrase.SetWorkFactor(1)
	refused(t, file("synthetic", passphrase), id, crypto.ErrRecipient, "passphrase")

	hybrid, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	refused(t, file("synthetic", hybrid.Recipient()), id, crypto.ErrRecipient, "post-quantum")

	// The identity could open these, and does not.
	for _, kind := range []string{"synthetic", "x25519", "ssh-ed25519", "X25519-grease"} {
		refused(t, file("synthetic", x25519, extraStanza{kind}), id, crypto.ErrRecipient, "after: "+kind)
		refused(t, file("synthetic", extraStanza{kind}, x25519), id, crypto.ErrRecipient, "before: "+kind)
	}

	many := slices.Repeat([]age.Recipient{x25519}, crypto.MaxRecipients+1)
	refused(t, file("synthetic", many...), id, crypto.ErrRecipient, "too many stanzas")
	if _, err := crypto.Decrypt(file("synthetic", many[1:]...), id); err != nil {
		t.Errorf("the most stanzas allowed: %v", err)
	}

	refused(t, file("", x25519), id, crypto.ErrEmpty, "empty plaintext")

	var armored bytes.Buffer
	w := armor.NewWriter(&armored)
	ageEncrypt(t, w, []byte("synthetic"), x25519)
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	refused(t, armored.Bytes(), id, crypto.ErrDecrypt, "armored")
	refused(t, []byte("synthetic, not an age file"), id, crypto.ErrDecrypt, "not age")
}

// No error repeats the bytes of the file.
func TestDecryptErrorsQuoteNothing(t *testing.T) {
	id := newIdentity(t)
	const header = "decrypt: header: cannot decrypt"
	for bad, want := range map[string]string{
		"MARKER\n":                        header,
		"age-encryption.org/v1\nMARKER\n": header,
		"age-encryption.org/v1\n-> X25519 MARKER\nMARKER\n--- MARKER\n":                         header,
		"age-encryption.org/v1\n-> MARKER\n\n--- AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n": "decrypt: recipient stanza that is not X25519: invalid recipient",
	} {
		_, err := crypto.Decrypt([]byte(bad), id)
		if err == nil || err.Error() != want {
			t.Errorf("%q: error %v", bad, err)
		}
	}
}

// A file whose payload is damaged after chunks that did authenticate gives the
// same fixed message: nothing of the plaintext is in it.
func TestDecryptErrorsCarryNoPlaintext(t *testing.T) {
	id := newIdentity(t)
	plaintext := bytes.Repeat([]byte("MARKER"), chunk/3)
	out := encryptTo(t, id, plaintext)
	for name, bad := range map[string][]byte{
		"last chunk damaged": flip(out, len(out)-1),
		"last chunk cut":     out[:len(out)-1],
		"trailing byte":      append(bytes.Clone(out), 0),
	} {
		got, err := crypto.Decrypt(bad, id)
		if got != nil || err == nil || err.Error() != "decrypt: payload: cannot decrypt" {
			t.Errorf("%s: %d bytes of plaintext, error %.200q", name, len(got), fmt.Sprint(err))
		}
	}
}

func TestIdentityText(t *testing.T) {
	id := newIdentity(t)
	if bytes.Equal(id.PublicKey(), newIdentity(t).PublicKey()) {
		t.Fatal("two generated identities are the same")
	}
	text := id.SecretText()
	again, err := crypto.ParseIdentity(text)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(again.PublicKey(), id.PublicKey()) || again.SecretText() != text {
		t.Error("the identity did not round trip")
	}

	hybrid, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	own, err := age.ParseX25519Identity(text)
	if err != nil {
		t.Fatal(err)
	}
	last := "Q"
	if strings.HasSuffix(text, last) {
		last = "P"
	}
	for name, bad := range map[string]string{
		"empty":          "",
		"prefix only":    "AGE-SECRET-KEY-1",
		"short":          text[:len(text)-1],
		"trailing line":  text + "\n",
		"trailing byte":  text + "Q",
		"leading space":  " " + text,
		"space for last": text[:len(text)-1] + " ",
		"lower case":     strings.ToLower(text),
		"mixed case":     text[:16] + strings.ToLower(text[16:]),
		"checksum":       text[:len(text)-1] + last,
		"two keys":       text + "\n" + text,
		"comment":        "# synthetic\n" + text,
		"recipient":      own.Recipient().String(),
		"post-quantum":   hybrid.String(),
		"plugin":         "AGE-PLUGIN-SYNTHETIC-1" + strings.Repeat("Q", 52),
		"other type":     bech32Text("AGE-SECRET-KEZ-", make([]byte, crypto.SeedSize)),
		"all one letter": "AGE-SECRET-KEY-1" + strings.Repeat("Q", 58),
		"huge":           "AGE-SECRET-KEY-1" + strings.Repeat("Q", 1<<20),
	} {
		got, err := crypto.ParseIdentity(bad)
		wantError(t, err, crypto.ErrKey, name)
		if got.PublicKey() != nil || got.SecretText() != "" {
			t.Errorf("%s: an identity came with the error", name)
		}
		// The message is one of two fixed ones, so it quotes no input.
		if err != nil && err.Error() != "parse identity: invalid key" &&
			err.Error() != "parse identity: not one X25519 identity: invalid key" {
			t.Errorf("%s: unexpected message: %v", name, err)
		}
	}
}

func TestIdentityIsNotPrinted(t *testing.T) {
	// A golden identity, whose private bytes the test knows.
	const name = "recipient-high-01"
	id := goldenIdentity(t, name)
	// Where package fmt can call the identity's Format method, it says what it
	// is.
	for _, value := range []any{id, &id, []crypto.Identity{id}, struct{ I crypto.Identity }{id}} {
		for _, format := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X", "%d"} {
			if text := fmt.Sprintf(format, value); !strings.Contains(text, "Identity(private)") {
				t.Errorf("%s: formatted as %q", format, text)
			}
		}
	}
	// It cannot in an unexported field, or under %p: neither the private bytes
	// nor their text form is shown.
	type holder struct {
		id      crypto.Identity
		pointer *crypto.Identity
		list    []crypto.Identity
		held    any
	}
	full := holder{id, &id, []crypto.Identity{id}, id}
	values := []any{
		id, &id, []crypto.Identity{id}, [1]crypto.Identity{id},
		map[string]crypto.Identity{"i": id}, struct{ I crypto.Identity }{id},
		struct{ i crypto.Identity }{id}, &struct{ i crypto.Identity }{id},
		full, &full, []holder{full}, struct{ h holder }{full},
	}
	neverShows(t, goldenSeed(t, name), values...)
	text := strings.ToLower(strings.TrimPrefix(id.SecretText(), "AGE-SECRET-KEY-1"))
	for i, value := range values {
		for _, out := range written(value) {
			if strings.Contains(strings.ToLower(out), text[:16]) {
				t.Errorf("value %d shows the key text in %q", i, out)
				break
			}
		}
	}
}
