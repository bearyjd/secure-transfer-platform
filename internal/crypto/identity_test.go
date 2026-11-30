package crypto_test

// The golden recipient keys are raw bytes, and age reads private keys only as
// Bech32 text, so the tests write that text. Bech32 is an encoding with an
// error-detecting checksum, not cryptography. age verifies the checksum, and
// the golden public keys verify the result.

import (
	"strings"
	"testing"

	"github.com/bearyjd/secure-transfer-platform/internal/crypto"
)

const bech32Alphabet = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"

// bech32Text encodes data under the human-readable part hrp (BIP 173).
func bech32Text(hrp string, data []byte) string {
	var groups []byte
	var acc, bits uint32
	for _, b := range data {
		acc = acc<<8 | uint32(b)
		for bits += 8; bits >= 5; bits -= 5 {
			groups = append(groups, byte(acc>>(bits-5)&31))
		}
	}
	if bits > 0 {
		groups = append(groups, byte(acc<<(5-bits)&31))
	}
	check := uint32(1)
	step := func(v byte) {
		top := check >> 25
		check = (check&0x1ffffff)<<5 ^ uint32(v)
		for i, g := range []uint32{0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3} {
			if top>>i&1 == 1 {
				check ^= g
			}
		}
	}
	lower := strings.ToLower(hrp)
	for _, c := range []byte(lower) {
		step(c >> 5)
	}
	step(0)
	for _, c := range []byte(lower) {
		step(c & 31)
	}
	for _, g := range groups {
		step(g)
	}
	for range 6 {
		step(0)
	}
	check ^= 1
	out := lower + "1"
	for _, g := range groups {
		out += string(bech32Alphabet[g])
	}
	for i := range 6 {
		out += string(bech32Alphabet[check>>(5*(5-i))&31])
	}
	return strings.ToUpper(out)
}

// goldenIdentity is the decryption key behind the golden recipient key of that
// name.
func goldenIdentity(t testing.TB, name string) crypto.Identity {
	t.Helper()
	id, err := crypto.ParseIdentity(bech32Text("AGE-SECRET-KEY-", goldenSeed(t, name)))
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return id
}
