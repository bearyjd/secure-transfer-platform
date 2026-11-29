package crypto

import (
	"crypto/sha256"
	"crypto/subtle"
	"fmt"
)

const (
	// DigestSize is the length of a digest in bytes.
	DigestSize = sha256.Size
	// KeyIDSize is the length of a key identifier in bytes.
	KeyIDSize = 16
	// PublicKeySize is the length of a raw Ed25519 or X25519 public key.
	PublicKeySize = 32
)

// Digest is a SHA-256 digest.
type Digest [DigestSize]byte

// KeyID is the contract's kid: the first 16 bytes of SHA-256 over a raw
// public key.
type KeyID [KeyIDSize]byte

// Sum returns the SHA-256 digest of data.
func Sum(data []byte) (Digest, error) {
	if len(data) > ParserCeiling {
		return Digest{}, fmt.Errorf("digest: %w", ErrTooLarge)
	}
	return sha256.Sum256(data), nil
}

// CheckDigest returns nil only if want is exactly DigestSize bytes and is the
// SHA-256 digest of data.
func CheckDigest(data, want []byte) error {
	if len(want) != DigestSize {
		return fmt.Errorf("check digest: %d bytes, want %d: %w", len(want), DigestSize, ErrDigest)
	}
	got, err := Sum(data)
	if err != nil {
		return fmt.Errorf("check digest: %w", err)
	}
	if subtle.ConstantTimeCompare(got[:], want) != 1 {
		return fmt.Errorf("check digest: %w", ErrDigest)
	}
	return nil
}

// KeyIDOf returns the identifier of a raw Ed25519 or X25519 public key.
func KeyIDOf(publicKey []byte) (KeyID, error) {
	if len(publicKey) != PublicKeySize {
		return KeyID{}, fmt.Errorf("key id: %d bytes, want %d: %w", len(publicKey), PublicKeySize, ErrKey)
	}
	sum := sha256.Sum256(publicKey)
	return KeyID(sum[:KeyIDSize]), nil
}
