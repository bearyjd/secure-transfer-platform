// Package pkgrecord reads records 3 and 4 of docs/PROTOCOL.md: the source
// processing manifest and the encrypted package descriptor that is the whole of
// a <transfer id>.pkg file.
//
// Verify answers whether a package is the one a trusted SOURCE key signed a
// manifest for. It says nothing about the plaintext, and nothing about whether
// the transfer id is the one of a file's name, whether the route is the
// caller's own or whether the package is within a configured limit (D-08):
// those are the caller's checks.
//
// No primitive is implemented here. The profile, the signed envelope and the
// reason codes are those of internal/authorization/wire, and signatures and
// digests those of internal/crypto. Errors name what was wrong, never the
// content of a record.
package pkgrecord

import (
	"fmt"
	"slices"

	"github.com/bearyjd/secure-transfer-platform/internal/authorization"
	"github.com/bearyjd/secure-transfer-platform/internal/authorization/wire"
	"github.com/bearyjd/secure-transfer-platform/internal/crypto"
)

const (
	// Limit is the parser's limit for a whole record 4.
	Limit = wire.ParserCeiling
	// ManifestLimit is the parser's limit for a whole signed record 3.
	ManifestLimit = 1024

	manifestType = 3
	packageType  = 4
)

// Keys of record 3.
const (
	keyTransferID uint64 = iota + 2
	keySource
	keyRoute
	keyAuthorizationDigest
	keyProcessedAt
	keyCiphertextDigest
	keyCiphertextSize
	keyRecipients
)

// Keys of record 4.
const (
	keyManifest   uint64 = 2
	keyCiphertext uint64 = 3
)

// Manifest is what a record 3 says.
type Manifest struct {
	TransferID authorization.TransferID
	// Source is the appliance the signing key belongs to.
	Source string
	// Route is covered by the signature.
	Route               authorization.Route
	AuthorizationDigest crypto.Digest
	// ProcessedAt is seconds since 1970-01-01T00:00:00Z. Nothing here compares
	// it with a clock.
	ProcessedAt      uint64
	CiphertextDigest crypto.Digest
	CiphertextSize   uint64
	// Recipients is HIGH, LOW, or HIGH and LOW.
	Recipients []authorization.Route
}

// VerifyManifest runs steps 1 to 14 of the verification order on a signed
// record 3, with the keys trusted for the purpose manifest-signing. A refusal
// carries the code of the first step that fails, and no manifest is returned
// with it.
func VerifyManifest(envelope []byte, signers wire.KeySet) (Manifest, error) {
	signed, err := wire.OpenSigned(envelope, ManifestLimit, signers)
	if err != nil {
		return Manifest{}, fmt.Errorf("manifest: %w", err)
	}
	m, err := manifestFrom(signed.Payload)
	if err != nil {
		return Manifest{}, fmt.Errorf("manifest: %w", err)
	}
	if m.Source != signed.Signer.ApplianceID {
		return Manifest{}, fmt.Errorf("manifest: %w",
			wire.Refusef(wire.IssuerMismatch, "the signer's key belongs to another appliance than the source"))
	}
	return m, nil
}

// Verify runs the verification order on a whole record 4, its manifest
// included, with the keys trusted for the purpose manifest-signing. It returns
// the manifest only if every step passes: the signature verifies, and the
// ciphertext has the length and the digest the manifest signs. A refusal carries
// the code of the first step that fails, with one exception: a package of more
// data items than any record 4 comes near is refused as TOO_LARGE before it is
// decoded, which would cost many times its length in memory, before any
// signature is looked at. The ciphertext is not decrypted and is not returned.
func Verify(data []byte, signers wire.KeySet) (Manifest, error) {
	if moreItemsThan(data, maxItems) {
		return Manifest{}, fmt.Errorf("package: %w",
			wire.Refusef(wire.TooLarge, "more than %d data items", maxItems))
	}
	item, err := wire.Decode(data, Limit)
	if err != nil {
		return Manifest{}, fmt.Errorf("package: %w", err)
	}
	var (
		manifest   Manifest
		ciphertext []byte
	)
	err = wire.CheckRecord(item, packageType, []wire.Field{
		{Key: keyManifest, Required: true, Check: func(value any) (err error) {
			manifest, err = embeddedManifest(value, signers)
			return err
		}},
		{Key: keyCiphertext, Required: true, Check: func(value any) error {
			b, ok := value.([]byte)
			if !ok || len(b) < 1 || len(b) > wire.ParserCeiling {
				return wire.Refusef(wire.BadValue, "not a byte string of 1 byte to the parser ceiling")
			}
			ciphertext = b
			return nil
		}},
	})
	if err != nil {
		return Manifest{}, fmt.Errorf("package: %w", err)
	}
	if uint64(len(ciphertext)) != manifest.CiphertextSize {
		return Manifest{}, fmt.Errorf("package: %w",
			wire.Refusef(wire.Inconsistent, "the ciphertext does not have the signed length"))
	}
	if err := crypto.CheckDigest(ciphertext, manifest.CiphertextDigest[:]); err != nil {
		return Manifest{}, fmt.Errorf("package: %w",
			wire.Refusef(wire.Inconsistent, "the ciphertext does not have the signed digest: %w", err))
	}
	return manifest, nil
}

// embeddedManifest checks a signed record 3 that stands as an item inside
// another record. The whole of that record has passed steps 2 and 3, so
// encoding the item again gives the very bytes it had there.
func embeddedManifest(value any, signers wire.KeySet) (Manifest, error) {
	if _, ok := value.(wire.Tag); !ok {
		return Manifest{}, wire.Refusef(wire.Envelope, "not a signed record")
	}
	envelope, err := wire.Encode(value)
	if err != nil {
		return Manifest{}, wire.Refusef(wire.NonCanonical, "the embedded record cannot be encoded: %w", err)
	}
	return VerifyManifest(envelope, signers)
}

// manifestFrom runs steps 8 to 13 on the decoded payload of a record 3.
func manifestFrom(item any) (Manifest, error) {
	var m Manifest
	digest := func(into *crypto.Digest) func(any) error {
		return func(value any) error {
			b, err := wire.FixedBytes(value, crypto.DigestSize)
			copy(into[:], b)
			return err
		}
	}
	err := wire.CheckRecord(item, manifestType, []wire.Field{
		{Key: keyTransferID, Required: true, Check: func(value any) error {
			b, err := wire.FixedBytes(value, len(m.TransferID))
			if err != nil {
				return err
			}
			copy(m.TransferID[:], b)
			// A UUIDv7 of RFC 9562: version 7, variant bits 10.
			if m.TransferID[6]>>4 != 7 || m.TransferID[8]>>6 != 0b10 {
				return wire.Refusef(wire.BadValue, "not a UUIDv7")
			}
			return nil
		}},
		{Key: keySource, Required: true, Check: func(value any) (err error) {
			m.Source, err = wire.Text(value, wire.ValidApplianceID)
			return err
		}},
		{Key: keyRoute, Required: true, Check: func(value any) error {
			route, err := wire.Enum(value, string(authorization.High), string(authorization.Low))
			m.Route = authorization.Route(route)
			return err
		}},
		{Key: keyAuthorizationDigest, Required: true, Check: digest(&m.AuthorizationDigest)},
		{Key: keyProcessedAt, Required: true, Check: func(value any) (err error) {
			m.ProcessedAt, err = wire.Time(value)
			return err
		}},
		{Key: keyCiphertextDigest, Required: true, Check: digest(&m.CiphertextDigest)},
		{Key: keyCiphertextSize, Required: true, Check: func(value any) (err error) {
			m.CiphertextSize, err = wire.Uint(value, 1, wire.ParserCeiling)
			return err
		}},
		{Key: keyRecipients, Required: true, Check: func(value any) (err error) {
			m.Recipients, err = recipients(value)
			return err
		}},
	})
	if err != nil {
		return Manifest{}, err
	}
	if !slices.Contains(m.Recipients, m.Route) {
		return Manifest{}, wire.Refusef(wire.Inconsistent, "recipients does not contain the route")
	}
	if m.Route == authorization.High && slices.Contains(m.Recipients, authorization.Low) {
		return Manifest{}, wire.Refusef(wire.Inconsistent, "a HIGH transfer with a LOW recipient")
	}
	return m, nil
}

// recipients is ["HIGH"], ["LOW"] or ["HIGH", "LOW"], in that order.
func recipients(value any) ([]authorization.Route, error) {
	high, low := authorization.High, authorization.Low
	if list, ok := value.([]any); ok {
		for _, allowed := range [][]authorization.Route{{high}, {low}, {high, low}} {
			if slices.EqualFunc(list, allowed, func(item any, route authorization.Route) bool {
				text, isText := item.(string)
				return isText && text == string(route)
			}) {
				return allowed, nil
			}
		}
	}
	return nil, wire.Refusef(wire.BadValue, "not one of the three lists of recipients")
}
