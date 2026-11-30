package manifest

import (
	"errors"
	"fmt"

	"github.com/bearyjd/secure-transfer-platform/internal/authorization/wire"
	"github.com/bearyjd/secure-transfer-platform/internal/crypto"
)

const (
	// PackageType is key 0 of record 4.
	PackageType = 4
	// PackageLimit is the parser's limit for a whole package: the parser
	// ceiling.
	PackageLimit = wire.ParserCeiling
)

// Keys of record 4.
const (
	keyManifest uint64 = iota + 2
	keyCiphertext
)

// ErrTooLarge reports that a record cannot be made because it, or a part of it,
// would be larger than the parser ceiling.
var ErrTooLarge = errors.New("larger than the parser ceiling")

// Package is a record 4 that has passed the contract's verification: its
// manifest's signature verified, and the ciphertext is the one the manifest
// binds by size and digest. This says nothing about the plaintext.
type Package struct {
	Manifest Signed
	// Ciphertext is age encryption of a record 11.
	Ciphertext []byte
}

// Build returns the package of the ciphertext: its manifest, with the
// ciphertext's digest and size filled in whatever m held there, signed with the
// key. The result is at most PackageLimit bytes; one that would be longer is
// ErrTooLarge.
func Build(m Manifest, ciphertext []byte, key crypto.SigningKey) ([]byte, error) {
	if len(ciphertext) == 0 {
		return nil, errors.New("build package: no ciphertext")
	}
	if len(ciphertext) > PackageLimit {
		return nil, fmt.Errorf("build package: the ciphertext: %w", ErrTooLarge)
	}
	sum, err := crypto.Sum(ciphertext)
	if err != nil {
		return nil, fmt.Errorf("build package: %w", err)
	}
	m.CiphertextDigest, m.CiphertextSize = sum, uint64(len(ciphertext))
	envelope, err := Sign(m, key)
	if err != nil {
		return nil, fmt.Errorf("build package: %w", err)
	}
	// The manifest is embedded as the item itself, not wrapped in a byte
	// string. Its encoding is deterministic, so it goes in byte for byte.
	embedded, err := wire.Decode(envelope, Limit)
	if err != nil {
		return nil, fmt.Errorf("build package: the signed manifest: %w", err)
	}
	data, err := wire.Encode(wire.Map{
		{Key: uint64(0), Value: uint64(PackageType)},
		{Key: uint64(1), Value: uint64(wire.SchemaVersion)},
		{Key: keyManifest, Value: embedded},
		{Key: keyCiphertext, Value: ciphertext},
	})
	if err != nil {
		return nil, fmt.Errorf("build package: %w", err)
	}
	if len(data) > PackageLimit {
		return nil, fmt.Errorf("build package: %d bytes: %w", len(data), ErrTooLarge)
	}
	return data, nil
}

// Open runs the contract's verification on a package: steps 1 to 3 and 8 to 13
// of record 4, with its embedded manifest verified completely at its place
// against the trusted keys of the purpose manifest-signing. A refusal carries
// the code of the first step that fails.
//
// It applies no configured limit, route or file name check: those are the
// caller's.
func Open(data []byte, sources wire.KeySet) (Package, error) {
	item, err := wire.Decode(data, PackageLimit)
	if err != nil {
		return Package{}, fmt.Errorf("package: %w", err)
	}
	var p Package
	err = wire.CheckRecord(item, PackageType, []wire.Field{
		{Key: keyManifest, Required: true, Check: func(value any) error {
			envelope, err := embeddedRecord(value)
			if err != nil {
				return err
			}
			p.Manifest, err = Verify(envelope, sources)
			return err
		}},
		{Key: keyCiphertext, Required: true, Check: func(value any) (err error) {
			p.Ciphertext, err = byteString(value)
			return err
		}},
	})
	if err != nil {
		return Package{}, fmt.Errorf("package: %w", err)
	}
	if uint64(len(p.Ciphertext)) != p.Manifest.CiphertextSize {
		return Package{}, fmt.Errorf("package: %w",
			wire.Refusef(wire.Inconsistent, "the ciphertext is not ciphertext_size bytes"))
	}
	if err := crypto.CheckDigest(p.Ciphertext, p.Manifest.CiphertextDigest[:]); err != nil {
		return Package{}, fmt.Errorf("package: %w",
			wire.Refusef(wire.Inconsistent, "the ciphertext does not have the manifest's digest: %w", err))
	}
	return p, nil
}

// embeddedRecord returns the bytes of a signed record embedded in another one.
// Anything but a tagged item in its place is ENVELOPE.
func embeddedRecord(value any) ([]byte, error) {
	if _, ok := value.(wire.Tag); !ok {
		return nil, wire.Refusef(wire.Envelope, "not an embedded signed record")
	}
	envelope, err := wire.Encode(value)
	if err != nil {
		return nil, wire.Refusef(wire.Envelope, "the embedded record: %w", err)
	}
	return envelope, nil
}

// byteString reads a byte string of 1 byte to the parser ceiling.
func byteString(value any) ([]byte, error) {
	b, ok := value.([]byte)
	if !ok || len(b) == 0 || len(b) > wire.ParserCeiling {
		return nil, wire.Refusef(wire.BadValue, "not a byte string of 1 byte to the parser ceiling")
	}
	return b, nil
}
