package crypto_test

import (
	"bytes"
	"crypto/rand"
	"io"
	"testing"

	"github.com/bearyjd/secure-transfer-platform/internal/crypto"
)

func TestRandomIsTheSystemSource(t *testing.T) {
	// The value, not only its behaviour: a stand-in that also returned
	// differing bytes would pass any test of the output.
	if got := crypto.Random(); got != rand.Reader {
		t.Fatalf("Random() = %T, want crypto/rand.Reader", got)
	}
}

func TestRandomFillsAndDiffers(t *testing.T) {
	first, second := make([]byte, 32), make([]byte, 32)
	for _, b := range [][]byte{first, second} {
		if _, err := io.ReadFull(crypto.Random(), b); err != nil {
			t.Fatalf("read: %v", err)
		}
	}
	if bytes.Equal(first, second) || bytes.Equal(first, make([]byte, 32)) {
		t.Fatalf("two reads of 32 bytes gave %x and %x", first, second)
	}
}

func TestRandomMakesASigningKey(t *testing.T) {
	first, err := crypto.GenerateSigningKey(crypto.Random())
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	second, err := crypto.GenerateSigningKey(crypto.Random())
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	a, b := first.VerifyKey(), second.VerifyKey()
	if len(a.Bytes()) == 0 || bytes.Equal(a.Bytes(), b.Bytes()) {
		t.Fatal("two generated keys are the same")
	}
}
