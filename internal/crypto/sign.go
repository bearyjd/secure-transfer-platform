package crypto

import (
	"bytes"
	"crypto/ed25519"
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

// SigningKey is an Ed25519 private key. The zero value signs nothing.
// Formatting one with package fmt does not print it.
type SigningKey struct {
	private ed25519.PrivateKey
}

// NewSigningKey returns the key with the given seed, which must be exactly
// SeedSize bytes. A 64-byte expanded private key is refused. The seed is
// copied.
func NewSigningKey(seed []byte) (SigningKey, error) {
	if len(seed) != SeedSize {
		return SigningKey{}, fmt.Errorf("signing key: seed of %d bytes, want %d: %w", len(seed), SeedSize, ErrKey)
	}
	return SigningKey{private: ed25519.NewKeyFromSeed(seed)}, nil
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
	if len(k.private) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("sign: %w", ErrKey)
	}
	if len(message) > ParserCeiling {
		return nil, fmt.Errorf("sign: %w", ErrTooLarge)
	}
	return ed25519.Sign(k.private, message), nil
}

// Seed returns a copy of the private seed, for the code that stores keys. It
// is secret. It is nil for the zero value.
func (k SigningKey) Seed() []byte {
	if len(k.private) != ed25519.PrivateKeySize {
		return nil
	}
	return k.private.Seed()
}

// VerifyKey returns the public half of k. It is the zero value if k is.
func (k SigningKey) VerifyKey() VerifyKey {
	if len(k.private) != ed25519.PrivateKeySize {
		return VerifyKey{}
	}
	// The second half of a Go Ed25519 private key is the public key.
	return VerifyKey{public: ed25519.PublicKey(bytes.Clone(k.private[SeedSize:]))}
}

// Format keeps the private key out of formatted output, whatever the verb.
func (k SigningKey) Format(f fmt.State, _ rune) {
	_, _ = io.WriteString(f, "SigningKey(private)")
}

// VerifyKey is an Ed25519 public key. The zero value verifies nothing.
//
// The key is not checked beyond its algorithm and size: crypto/ed25519 offers
// no such check and also accepts low-order points, under which signatures can
// be made without any private key. A VerifyKey must therefore come only from
// trusted configuration, never from the data being verified.
type VerifyKey struct {
	public ed25519.PublicKey
}

// NewVerifyKey returns the key with the given algorithm and raw bytes, as a
// trust entry holds them. The algorithm must be AlgEd25519 and the key exactly
// PublicKeySize bytes. The bytes are copied.
func NewVerifyKey(alg string, publicKey []byte) (VerifyKey, error) {
	if alg != AlgEd25519 {
		return VerifyKey{}, fmt.Errorf("verify key: algorithm is not %s: %w", AlgEd25519, ErrKey)
	}
	if len(publicKey) != PublicKeySize {
		return VerifyKey{}, fmt.Errorf("verify key: %d bytes, want %d: %w", len(publicKey), PublicKeySize, ErrKey)
	}
	return VerifyKey{public: ed25519.PublicKey(bytes.Clone(publicKey))}, nil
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
