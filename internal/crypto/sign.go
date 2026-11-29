package crypto

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"fmt"
	"io"
)

const (
	// AlgEd25519 is the contract's name for the signing algorithm.
	AlgEd25519 = "ed25519"
	// SeedSize is the length of an Ed25519 private key seed (RFC 8032).
	SeedSize = ed25519.SeedSize
	// SignatureSize is the length of an Ed25519 signature.
	SignatureSize = ed25519.SignatureSize
)

// SigningKey is an Ed25519 private key. The zero value signs nothing. Package
// fmt does not print the private key, under any verb, however the value is
// held.
type SigningKey struct {
	// A function, because fmt can print only its address. Format alone is not
	// enough: fmt does not call it for a value in an unexported field or under
	// %p, but walks the struct, and under a verb that does not fit a pointer it
	// prints what the pointer points to.
	private func() ed25519.PrivateKey
}

// key returns the private key, nil for the zero value.
func (k SigningKey) key() ed25519.PrivateKey {
	if k.private == nil {
		return nil
	}
	return k.private()
}

// NewSigningKey returns the key with the given seed, which must be exactly
// SeedSize bytes. A 64-byte expanded private key is refused. The seed is
// copied.
func NewSigningKey(seed []byte) (SigningKey, error) {
	if len(seed) != SeedSize {
		return SigningKey{}, fmt.Errorf("signing key: seed of %d bytes, want %d: %w", len(seed), SeedSize, ErrKey)
	}
	private := ed25519.NewKeyFromSeed(seed)
	return SigningKey{private: func() ed25519.PrivateKey { return private }}, nil
}

// GenerateSigningKey makes a new key from SeedSize bytes read from random,
// which is crypto/rand.Reader outside tests. The seed is read here, not by
// ed25519.GenerateKey, so that the given reader is certainly the one used.
func GenerateSigningKey(random io.Reader) (SigningKey, error) {
	if random == nil {
		return SigningKey{}, fmt.Errorf("generate signing key: no source of randomness: %w", ErrKey)
	}
	seed := make([]byte, SeedSize)
	if _, err := io.ReadFull(random, seed); err != nil {
		return SigningKey{}, fmt.Errorf("generate signing key: read randomness: %w", err)
	}
	return NewSigningKey(seed)
}

// Sign returns the Ed25519 signature over message. Ed25519 signing is
// deterministic and uses no randomness.
func (k SigningKey) Sign(message []byte) ([]byte, error) {
	private := k.key()
	if len(private) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("sign: %w", ErrKey)
	}
	if len(message) > ParserCeiling {
		return nil, fmt.Errorf("sign: %w", ErrTooLarge)
	}
	return ed25519.Sign(private, message), nil
}

// Seed returns a copy of the private seed, for the code that stores keys. It
// is secret. It is nil for the zero value.
func (k SigningKey) Seed() []byte {
	private := k.key()
	if len(private) != ed25519.PrivateKeySize {
		return nil
	}
	return private.Seed()
}

// VerifyKey returns the public half of k. It is the zero value if k is.
func (k SigningKey) VerifyKey() VerifyKey {
	private := k.key()
	if len(private) != ed25519.PrivateKeySize {
		return VerifyKey{}
	}
	// The second half of a Go Ed25519 private key is the public key.
	return VerifyKey{public: ed25519.PublicKey(bytes.Clone(private[SeedSize:]))}
}

// Format says what the value is where fmt calls it, in place of the address of
// a function.
func (k SigningKey) Format(f fmt.State, _ rune) {
	_, _ = io.WriteString(f, "SigningKey(private)")
}

// VerifyKey is an Ed25519 public key. The zero value verifies nothing.
//
// NewVerifyKey checks the algorithm and size and refuses the points of small
// order. Nothing says who holds the matching private key, so a VerifyKey must
// come only from trusted configuration, never from the data being verified.
type VerifyKey struct {
	public ed25519.PublicKey
}

// NewVerifyKey returns the key with the given algorithm and raw bytes, as a
// trust entry holds them. The algorithm must be AlgEd25519 and the key exactly
// PublicKeySize bytes. Every encoding of a point of small order is refused, the
// all-zero key included: under one, a signature made with no private key
// verifies, and crypto/ed25519 accepts it. The bytes are copied.
func NewVerifyKey(alg string, publicKey []byte) (VerifyKey, error) {
	if alg != AlgEd25519 {
		return VerifyKey{}, fmt.Errorf("verify key: algorithm is not %s: %w", AlgEd25519, ErrKey)
	}
	if len(publicKey) != PublicKeySize {
		return VerifyKey{}, fmt.Errorf("verify key: %d bytes, want %d: %w", len(publicKey), PublicKeySize, ErrKey)
	}
	if smallOrder([PublicKeySize]byte(publicKey)) {
		return VerifyKey{}, fmt.Errorf("verify key: point of small order: %w", ErrKey)
	}
	return VerifyKey{public: ed25519.PublicKey(bytes.Clone(publicKey))}, nil
}

// smallOrder reports whether publicKey is an encoding that crypto/ed25519 reads
// as a point of order 1, 2, 4 or 8. It only compares bytes with the published
// values. Those points have five y coordinates, 0, 1, p - 1 and two of order 8,
// where p = 2^255 - 19, and 0 and 1 can also be written as p and p + 1. The top
// bit, the sign of x, is ignored.
func smallOrder(publicKey [PublicKeySize]byte) bool {
	publicKey[PublicKeySize-1] &= 0x7f
	switch hex.EncodeToString(publicKey[:]) {
	case "0000000000000000000000000000000000000000000000000000000000000000",
		"0100000000000000000000000000000000000000000000000000000000000000",
		"26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
		"c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
		"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
		"edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
		"eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f":
		return true
	}
	return false
}

// Verify returns nil only if signature is a valid Ed25519 signature of message
// under k.
func (k VerifyKey) Verify(message, signature []byte) error {
	// ed25519.Verify panics on a public key of the wrong size.
	if len(k.public) != ed25519.PublicKeySize {
		return fmt.Errorf("verify: %w", ErrKey)
	}
	if len(message) > ParserCeiling {
		return fmt.Errorf("verify: %w", ErrTooLarge)
	}
	if len(signature) != SignatureSize {
		return fmt.Errorf("verify: signature of %d bytes, want %d: %w", len(signature), SignatureSize, ErrSignature)
	}
	if !ed25519.Verify(k.public, message, signature) {
		return fmt.Errorf("verify: %w", ErrSignature)
	}
	return nil
}

// Bytes returns a copy of the raw public key, nil for the zero value.
func (k VerifyKey) Bytes() []byte {
	return bytes.Clone(k.public)
}

// KeyID returns the key's identifier.
func (k VerifyKey) KeyID() (KeyID, error) {
	return KeyIDOf(k.public)
}
