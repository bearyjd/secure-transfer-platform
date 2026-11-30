package crypto_test

import (
	"bytes"
	"errors"
	"os"
	"regexp"
	"strconv"
	"testing"

	"github.com/bearyjd/secure-transfer-platform/internal/crypto"
)

func wantError(t testing.TB, err, want error, what string) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Errorf("%s: error %v, want %v", what, err, want)
	}
}

// flip returns a copy of data with one bit changed at index i.
func flip(data []byte, i int) []byte {
	out := bytes.Clone(data)
	out[i] ^= 1
	return out
}

func TestParserCeilingIsTheContracts(t *testing.T) {
	schema, err := os.ReadFile("../../schemas/common.cddl")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?m)^parser-ceiling\s*=\s*([0-9]+)`).FindSubmatch(schema)
	if m == nil {
		t.Fatal("common.cddl: no parser-ceiling")
	}
	want, err := strconv.Atoi(string(m[1]))
	if err != nil || want != crypto.ParserCeiling {
		t.Fatalf("ParserCeiling = %d, common.cddl says %d (%v)", crypto.ParserCeiling, want, err)
	}
}

func TestDigestRefusals(t *testing.T) {
	data := []byte("synthetic")
	want := sum(t, data)
	for name, bad := range map[string][]byte{
		"nil":       nil,
		"empty":     {},
		"short":     want[:crypto.DigestSize-1],
		"prefix":    want[:16],
		"trailing":  append(bytes.Clone(want[:]), 0),
		"different": flip(want[:], crypto.DigestSize-1),
	} {
		wantError(t, crypto.CheckDigest(data, bad), crypto.ErrDigest, name)
	}

	over := make([]byte, crypto.ParserCeiling+1)
	if d, err := crypto.Sum(over); d != (crypto.Digest{}) || !errors.Is(err, crypto.ErrTooLarge) {
		t.Errorf("Sum above the ceiling = %x, %v", d, err)
	}
	wantError(t, crypto.CheckDigest(over, want[:]), crypto.ErrTooLarge, "check above the ceiling")
	if _, err := crypto.Sum(over[:crypto.ParserCeiling]); err != nil {
		t.Errorf("Sum at the ceiling: %v", err)
	}
}

func TestKeyIDSizes(t *testing.T) {
	for _, n := range []int{0, 16, 31, 33, 64} {
		id, err := crypto.KeyIDOf(make([]byte, n))
		if id != (crypto.KeyID{}) {
			t.Errorf("%d bytes: identifier %x with an error", n, id)
		}
		wantError(t, err, crypto.ErrKey, strconv.Itoa(n)+" bytes")
	}
}
