package crypto_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/bearyjd/secure-transfer-platform/internal/crypto"
)

func newSigningKey(t testing.TB) crypto.SigningKey {
	t.Helper()
	k, err := crypto.GenerateSigningKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestGenerateSigningKeyUsesTheGivenRandomness(t *testing.T) {
	seed := newSigningKey(t).Seed()
	// More than a seed: only the first SeedSize bytes are read.
	source := bytes.NewReader(append(bytes.Clone(seed), 1, 2, 3))
	got, err := crypto.GenerateSigningKey(source)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got.Seed(), seed) || source.Len() != 3 {
		t.Errorf("seed %x with %d bytes unread, want %x with 3", got.Seed(), source.Len(), seed)
	}
	if bytes.Equal(newSigningKey(t).Seed(), newSigningKey(t).Seed()) {
		t.Error("two generated keys are the same")
	}

	for name, source := range map[string]io.Reader{
		"empty":   bytes.NewReader(nil),
		"short":   bytes.NewReader(seed[:crypto.SeedSize-1]),
		"failing": iotest.ErrReader(io.ErrClosedPipe),
	} {
		k, err := crypto.GenerateSigningKey(source)
		if err == nil || k.Seed() != nil {
			t.Errorf("%s randomness: key %x, error %v", name, k.Seed(), err)
		}
	}
	_, err = crypto.GenerateSigningKey(nil)
	wantError(t, err, crypto.ErrKey, "no randomness")
}

func TestSigningKeySizes(t *testing.T) {
	for _, n := range []int{0, 16, crypto.SeedSize - 1, crypto.SeedSize + 1, 64} {
		k, err := crypto.NewSigningKey(make([]byte, n))
		wantError(t, err, crypto.ErrKey, fmt.Sprintf("seed of %d bytes", n))
		if k.Seed() != nil {
			t.Errorf("seed of %d bytes: a key came with the error", n)
		}
	}
}

func TestVerifyKeyForms(t *testing.T) {
	public := newSigningKey(t).VerifyKey().Bytes()
	for _, alg := range []string{"", "x25519", "Ed25519", "ed25519 ", "ed448"} {
		_, err := crypto.NewVerifyKey(alg, public)
		wantError(t, err, crypto.ErrKey, "algorithm "+alg)
	}
	for name, bad := range map[string][]byte{
		"nil":      nil,
		"short":    public[:crypto.PublicKeySize-1],
		"trailing": append(bytes.Clone(public), 0),
		"private":  make([]byte, 64),
	} {
		k, err := crypto.NewVerifyKey(crypto.AlgEd25519, bad)
		wantError(t, err, crypto.ErrKey, name)
		if k.Bytes() != nil {
			t.Errorf("%s: a key came with the error", name)
		}
	}
}

func TestZeroKeysDoNothing(t *testing.T) {
	var private crypto.SigningKey
	signature, err := private.Sign([]byte("synthetic"))
	wantError(t, err, crypto.ErrKey, "sign")
	if signature != nil || private.Seed() != nil {
		t.Error("the zero signing key gave a signature or a seed")
	}
	public := private.VerifyKey()
	if public.Bytes() != nil {
		t.Error("the zero signing key has a public key")
	}
	wantError(t, public.Verify([]byte("synthetic"), make([]byte, crypto.SignatureSize)), crypto.ErrKey, "verify")
	_, err = public.KeyID()
	wantError(t, err, crypto.ErrKey, "key id")
}

func TestVerifyRefusals(t *testing.T) {
	key := newSigningKey(t)
	message := []byte("synthetic message")
	signature, err := key.Sign(message)
	if err != nil {
		t.Fatal(err)
	}
	public := key.VerifyKey()
	if err := public.Verify(message, signature); err != nil {
		t.Fatal(err)
	}
	for name, bad := range map[string][]byte{
		"nil":      nil,
		"short":    signature[:crypto.SignatureSize-1],
		"trailing": append(bytes.Clone(signature), 0),
		"zero":     make([]byte, crypto.SignatureSize),
	} {
		wantError(t, public.Verify(message, bad), crypto.ErrSignature, name)
	}
	for i := range signature {
		wantError(t, public.Verify(message, flip(signature, i)), crypto.ErrSignature, fmt.Sprintf("byte %d", i))
	}
	wantError(t, public.Verify(message[:len(message)-1], signature), crypto.ErrSignature, "shorter message")
	wantError(t, public.Verify(append(bytes.Clone(message), 0), signature), crypto.ErrSignature, "longer message")
	wantError(t, newSigningKey(t).VerifyKey().Verify(message, signature), crypto.ErrSignature, "another key")

	over := make([]byte, crypto.ParserCeiling+1)
	got, err := key.Sign(over)
	wantError(t, err, crypto.ErrTooLarge, "sign above the ceiling")
	if got != nil {
		t.Error("a signature came with the error")
	}
	wantError(t, public.Verify(over, signature), crypto.ErrTooLarge, "verify above the ceiling")

	// The ceiling itself is allowed.
	atCeiling := over[:crypto.ParserCeiling]
	got, err = key.Sign(atCeiling)
	if err != nil {
		t.Fatalf("sign at the ceiling: %v", err)
	}
	if err := public.Verify(atCeiling, got); err != nil {
		t.Errorf("verify at the ceiling: %v", err)
	}

	// An empty message needs its own signature like any other.
	wantError(t, public.Verify(nil, make([]byte, crypto.SignatureSize)), crypto.ErrSignature, "empty message, zeros")
	wantError(t, public.Verify([]byte{}, signature), crypto.ErrSignature, "empty message, another's signature")
	empty, err := key.Sign(nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := public.Verify([]byte{}, empty); err != nil {
		t.Errorf("empty message: %v", err)
	}
}

// smallOrderKeys is every encoding that crypto/ed25519 reads as a point of
// order 1, 2, 4 or 8: the eight points, the two with x = 0 again with the sign
// bit set, and the three with y = 0 or 1 again as y + p, where p = 2^255 - 19.
// Each is given with its sign bit clear here and returned with both.
func smallOrderKeys(t testing.TB) [][]byte {
	t.Helper()
	var keys [][]byte
	for _, y := range []string{
		"0000000000000000000000000000000000000000000000000000000000000000", // 0
		"0100000000000000000000000000000000000000000000000000000000000000", // 1
		"26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05", // order 8
		"c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a", // order 8
		"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", // p - 1
		"edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", // p
		"eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", // p + 1
	} {
		clearBit := unhex(t, y)
		setBit := bytes.Clone(clearBit)
		setBit[crypto.PublicKeySize-1] |= 0x80
		keys = append(keys, clearBit, setBit)
	}
	return keys
}

// Under a point of small order, a signature made with no private key verifies,
// so a zeroed or placeholder trust entry would accept forgeries.
func TestSmallOrderVerifyKeys(t *testing.T) {
	// R is the identity point and s is zero.
	forged := make([]byte, crypto.SignatureSize)
	forged[0] = 1
	seen := map[string]bool{}
	for _, public := range smallOrderKeys(t) {
		seen[string(public)] = true
		// The control: the library itself accepts the forgery.
		accepted := false
		for i := 0; i < 256 && !accepted; i++ {
			accepted = ed25519.Verify(public, []byte(fmt.Sprintf("synthetic %d", i)), forged)
		}
		if !accepted {
			t.Errorf("%x: crypto/ed25519 accepts no forgery: not a weak key", public)
		}
		key, err := crypto.NewVerifyKey(crypto.AlgEd25519, public)
		wantError(t, err, crypto.ErrKey, hex.EncodeToString(public))
		if key.Bytes() != nil {
			t.Errorf("%x: a key came with the error", public)
		}
		// Only these encodings are refused, not ones that resemble them.
		for _, i := range []int{1, 15, 30} {
			if _, err := crypto.NewVerifyKey(crypto.AlgEd25519, flip(public, i)); err != nil {
				t.Errorf("%x with byte %d changed: %v", public, i, err)
			}
		}
	}
	// Eight points and six further encodings of them.
	if len(seen) != 14 {
		t.Errorf("%d distinct weak encodings, want 14", len(seen))
	}
}

// A caller changing its slices afterwards does not change a key.
func TestSigningKeysCopyTheirBytes(t *testing.T) {
	seed := newSigningKey(t).Seed()
	key, err := crypto.NewSigningKey(seed)
	if err != nil {
		t.Fatal(err)
	}
	public := key.VerifyKey().Bytes()
	given := bytes.Clone(public)
	verify, err := crypto.NewVerifyKey(crypto.AlgEd25519, given)
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range [][]byte{seed, given, key.Seed(), key.VerifyKey().Bytes(), verify.Bytes()} {
		clear(b)
	}
	message := []byte("synthetic")
	signature, err := key.Sign(message)
	if err != nil {
		t.Fatal(err)
	}
	if err := verify.Verify(message, signature); err != nil {
		t.Error(err)
	}
	if !bytes.Equal(verify.Bytes(), public) {
		t.Error("the verify key changed")
	}
}

func TestSigningKeyIsNotPrinted(t *testing.T) {
	key := newSigningKey(t)
	seed := key.Seed()
	// Where package fmt can call the key's Format method, it says what it is.
	for _, value := range []any{key, &key, []crypto.SigningKey{key}, struct{ K crypto.SigningKey }{key}} {
		for _, format := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X", "%d"} {
			if text := fmt.Sprintf(format, value); !strings.Contains(text, "SigningKey(private)") {
				t.Errorf("%s: formatted as %q", format, text)
			}
		}
	}
	// It cannot in an unexported field, or under %p: the key is still not
	// shown.
	type holder struct {
		key     crypto.SigningKey
		pointer *crypto.SigningKey
		list    []crypto.SigningKey
		held    any
	}
	full := holder{key, &key, []crypto.SigningKey{key}, key}
	neverShows(t, seed,
		key, &key, []crypto.SigningKey{key}, [1]crypto.SigningKey{key},
		map[string]crypto.SigningKey{"k": key}, struct{ K crypto.SigningKey }{key},
		struct{ k crypto.SigningKey }{key}, &struct{ k crypto.SigningKey }{key},
		full, &full, []holder{full}, struct{ h holder }{full})
}
