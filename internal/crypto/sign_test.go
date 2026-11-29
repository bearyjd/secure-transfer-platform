package crypto_test

import (
	"bytes"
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

// formatted is value under each verb that could show its fields.
func formatted(value any) []string {
	var out []string
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X", "%d"} {
		out = append(out, fmt.Sprintf(verb, value))
	}
	return out
}

func TestSigningKeyIsNotPrinted(t *testing.T) {
	key := newSigningKey(t)
	secret := hex.EncodeToString(key.Seed())
	for _, value := range []any{key, &key, []crypto.SigningKey{key}, struct{ K crypto.SigningKey }{key}} {
		for _, text := range formatted(value) {
			if !strings.Contains(text, "SigningKey(private)") || strings.Contains(strings.ToLower(text), secret) {
				t.Errorf("formatted as %q", text)
			}
		}
	}
}
