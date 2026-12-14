// Package ageopen opens the ciphertext of a package with a recipient key the
// test made, and makes such ciphertexts for the fake programs of the
// self-tests (docs/ACCEPTANCE.md section 1). It uses filippo.io/age, which does
// all the cryptography. The judge shares that library with a program that uses
// it, but no code of the program under test.
//
// What is here is cryptographic and needs a person.
package ageopen

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"

	"filippo.io/age"
)

// ErrNotForThisKey says that no stanza of a ciphertext is for the key.
var ErrNotForThisKey = errors.New("no recipient stanza is for this key")

// Key is a recipient key pair a test made.
type Key struct {
	// Public is the X25519 public key, as a trust entry holds it.
	Public   []byte
	identity *age.X25519Identity
}

// NewKey makes a key pair with the standard library (docs/ACCEPTANCE.md section
// 2.6) and hands it to filippo.io/age, which takes a key only in its text form.
func NewKey(t testing.TB) Key {
	t.Helper()
	private, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("make a recipient key: %v", err)
	}
	key, err := keyOf(private)
	if err != nil {
		t.Fatalf("make a recipient key: %v", err)
	}
	return key
}

func keyOf(private *ecdh.PrivateKey) (Key, error) {
	public := private.PublicKey().Bytes()
	identity, err := age.ParseX25519Identity(strings.ToUpper(bech32("age-secret-key-", private.Bytes())))
	if err != nil {
		return Key{}, fmt.Errorf("age does not take the private key: %w", err)
	}
	// The public key the library derives must be the one the standard library
	// derived, or the test would judge with another key than it configures.
	if got, want := identity.Recipient().String(), bech32("age", public); got != want {
		return Key{}, fmt.Errorf("age derives the recipient %s, not %s", got, want)
	}
	return Key{Public: public, identity: identity}, nil
}

// Identity is the private key in age's text form, which is what an identity
// file of docs/ACCEPTANCE.md section 13.5 holds, with nothing before or after
// it. A test writes it only to a file of its own for a program under test.
func (k Key) Identity() string {
	if k.identity == nil {
		return ""
	}
	return k.identity.String()
}

// Open decrypts the whole ciphertext with this key alone. The error is
// ErrNotForThisKey if no stanza is for the key.
func (k Key) Open(ciphertext []byte) ([]byte, error) {
	if k.identity == nil {
		return nil, errors.New("no private key")
	}
	r, err := age.Decrypt(bytes.NewReader(ciphertext), k.identity)
	var none *age.NoIdentityMatchError
	switch {
	case errors.As(err, &none):
		return nil, ErrNotForThisKey
	case err != nil:
		return nil, fmt.Errorf("decrypting: %w", err)
	}
	// The whole payload is read: a ciphertext that fails further on does not
	// open.
	plaintext, err := io.ReadAll(r)
	if err != nil {
		return nil, fmt.Errorf("decrypting the payload: %w", err)
	}
	return plaintext, nil
}

// Seal encrypts the plaintext to the recipients with these public keys, one
// stanza for each.
func Seal(plaintext []byte, publics ...[]byte) ([]byte, error) {
	var recipients []age.Recipient
	for _, public := range publics {
		r, err := age.ParseX25519Recipient(bech32("age", public)) //nolint:staticcheck // Deprecated as not post-quantum; the keys stay X25519 until D-19 is decided.
		if err != nil {
			return nil, fmt.Errorf("age does not take a public key: %w", err)
		}
		recipients = append(recipients, r)
	}
	var out bytes.Buffer
	w, err := age.Encrypt(&out, recipients...)
	if err != nil {
		return nil, fmt.Errorf("encrypting: %w", err)
	}
	if _, err := w.Write(plaintext); err != nil {
		return nil, fmt.Errorf("encrypting: %w", err)
	}
	if err := w.Close(); err != nil {
		return nil, fmt.Errorf("encrypting: %w", err)
	}
	return out.Bytes(), nil
}

// bech32 writes data as a Bech32 string (BIP 173) with the human-readable part,
// which is how age writes keys. It is an encoding with a checksum, not
// cryptography.
func bech32(hrp string, data []byte) string {
	const alphabet = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
	// The data in groups of five bits, the last padded with zeros.
	var groups []byte
	var held, bits uint
	for _, b := range data {
		held, bits = held<<8|uint(b), bits+8
		for bits >= 5 {
			bits -= 5
			groups = append(groups, byte(held>>bits&31))
		}
		held &= 1<<bits - 1
	}
	if bits > 0 {
		groups = append(groups, byte(held<<(5-bits)&31))
	}
	checked := make([]byte, 0, 2*len(hrp)+1+len(groups)+6)
	for _, c := range []byte(hrp) {
		checked = append(checked, c>>5)
	}
	checked = append(checked, 0)
	for _, c := range []byte(hrp) {
		checked = append(checked, c&31)
	}
	checked = append(append(checked, groups...), 0, 0, 0, 0, 0, 0)
	sum := uint32(1)
	for _, v := range checked {
		top := sum >> 25
		sum = (sum&0x1ffffff)<<5 ^ uint32(v)
		for i, g := range []uint32{0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3} {
			if top>>i&1 == 1 {
				sum ^= g
			}
		}
	}
	sum ^= 1
	for i := range 6 {
		groups = append(groups, byte(sum>>(5*(5-i))&31))
	}
	out := []byte(hrp + "1")
	for _, g := range groups {
		out = append(out, alphabet[g])
	}
	return string(out)
}
