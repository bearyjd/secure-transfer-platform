package receipts

import (
	"errors"
	"fmt"
	"slices"

	"github.com/bearyjd/secure-transfer-platform/internal/authorization/wire"
	"github.com/bearyjd/secure-transfer-platform/internal/crypto"
)

// The record types of this file, and the limit of a signed manifest.
const (
	manifestType = 3
	packageType  = 4
	// ManifestLimit is the limit of record 3, the whole envelope.
	ManifestLimit = 1024
)

// Manifest is record 3, as a signature that verified says it.
type Manifest struct {
	TransferID          ID
	Source              string
	Route               string
	AuthorizationDigest crypto.Digest
	ProcessedAt         uint64
	CiphertextDigest    crypto.Digest
	CiphertextSize      uint64
	Recipients          []string
	// Digest is the digest of the signed manifest, the manifest_digest of
	// other records.
	Digest crypto.Digest
}

// Package is a record 4 that passed every step of the verification order. Its
// ciphertext is the one its signed manifest names. Nothing here says anything
// about the plaintext.
type Package struct {
	Manifest Manifest
}

// CiphertextMismatch is the one failure of record 4's own rules: every other
// step passed, the signed manifest included, and the ciphertext is not of the
// length or the digest the manifest names. It carries the manifest so that a
// receiver can quarantine the package. It is the cause of an INCONSISTENT
// refusal, found with errors.As.
type CiphertextMismatch struct {
	Manifest Manifest
}

func (*CiphertextMismatch) Error() string {
	return "the ciphertext is not the one the signed manifest names"
}

// OpenPackage runs the contract's steps for record 4 on data, with the keys
// trusted for manifest-signing. It applies the parser ceiling and not the
// configured transfer limit, which is the caller's check.
func OpenPackage(data []byte, manifestKeys wire.KeySet) (Package, error) {
	if len(data) <= wire.ParserCeiling {
		if err := wire.BoundItems(data); err != nil {
			return Package{}, fmt.Errorf("package: %w", err)
		}
	}
	item, err := wire.Decode(data, wire.ParserCeiling)
	if err != nil {
		return Package{}, fmt.Errorf("package: %w", err)
	}
	var (
		manifest   Manifest
		ciphertext []byte
	)
	err = wire.CheckRecord(item, packageType, []wire.Field{
		{Key: 2, Required: true, Check: func(value any) error {
			envelope, err := embedded(value)
			if err != nil {
				return err
			}
			manifest, err = OpenManifest(envelope, manifestKeys)
			return err
		}},
		{Key: 3, Required: true, Check: func(value any) error {
			b, ok := value.([]byte)
			if !ok || len(b) < 1 || len(b) > wire.ParserCeiling {
				return wire.Refusef(wire.BadValue, "not a byte string of 1 to %d bytes", wire.ParserCeiling)
			}
			ciphertext = b
			return nil
		}},
	})
	if err != nil {
		return Package{}, fmt.Errorf("package: %w", err)
	}
	digest, err := crypto.Sum(ciphertext)
	if err != nil {
		return Package{}, fmt.Errorf("package: %w", wire.Refusef(wire.BadValue, "%w", err))
	}
	if uint64(len(ciphertext)) != manifest.CiphertextSize || digest != manifest.CiphertextDigest {
		return Package{}, fmt.Errorf("package: %w",
			wire.Refusef(wire.Inconsistent, "%w", &CiphertextMismatch{Manifest: manifest}))
	}
	return Package{Manifest: manifest}, nil
}

// embedded returns the bytes of a signed record that stands inside another
// record. The outer record passed the encoding checks, so encoding the item
// again gives the bytes that stood there.
func embedded(value any) ([]byte, error) {
	if _, ok := value.(wire.Tag); !ok {
		return nil, wire.Refusef(wire.Envelope, "not a signed record")
	}
	envelope, err := wire.Encode(value)
	if err != nil {
		return nil, wire.Refusef(wire.Envelope, "%w", err)
	}
	return envelope, nil
}

// OpenManifest runs the contract's steps for record 3, the signed envelope,
// with the keys trusted for manifest-signing.
func OpenManifest(envelope []byte, keys wire.KeySet) (Manifest, error) {
	signed, err := wire.OpenSigned(envelope, ManifestLimit, keys)
	if err != nil {
		return Manifest{}, fmt.Errorf("manifest: %w", err)
	}
	var m Manifest
	err = wire.CheckRecord(signed.Payload, manifestType, []wire.Field{
		idField(2, &m.TransferID),
		applianceField(3, &m.Source),
		enumField(4, &m.Route, High, Low),
		digestField(5, &m.AuthorizationDigest),
		timeField(6, &m.ProcessedAt),
		digestField(7, &m.CiphertextDigest),
		{Key: 8, Required: true, Check: func(value any) (err error) {
			m.CiphertextSize, err = wire.Uint(value, 1, wire.ParserCeiling)
			return err
		}},
		{Key: 9, Required: true, Check: func(value any) (err error) {
			m.Recipients, err = recipients(value)
			return err
		}},
	})
	if err != nil {
		return Manifest{}, fmt.Errorf("manifest: %w", err)
	}
	if !slices.Contains(m.Recipients, m.Route) || (m.Route == High && len(m.Recipients) != 1) {
		return Manifest{}, fmt.Errorf("manifest: %w",
			wire.Refusef(wire.Inconsistent, "the recipients do not fit the route"))
	}
	if m.Source != signed.Signer.ApplianceID {
		return Manifest{}, fmt.Errorf("manifest: %w",
			wire.Refusef(wire.IssuerMismatch, "the source is not the signer's appliance"))
	}
	if m.Digest, err = crypto.Sum(envelope); err != nil {
		return Manifest{}, fmt.Errorf("manifest: %w", err)
	}
	return m, nil
}

// recipients reads ["HIGH"], ["LOW"] or ["HIGH", "LOW"].
func recipients(value any) ([]string, error) {
	list, ok := value.([]any)
	if ok {
		var names []string
		for _, item := range list {
			name, isText := item.(string)
			if !isText {
				break
			}
			names = append(names, name)
		}
		for _, allowed := range [][]string{{High}, {Low}, {High, Low}} {
			if len(names) == len(list) && slices.Equal(names, allowed) {
				return names, nil
			}
		}
	}
	return nil, wire.Refusef(wire.BadValue, "not a recipient list")
}

// MismatchOf returns the ciphertext mismatch that is the cause of a refusal.
func MismatchOf(err error) (*CiphertextMismatch, bool) {
	var mismatch *CiphertextMismatch
	ok := errors.As(err, &mismatch)
	return mismatch, ok
}
