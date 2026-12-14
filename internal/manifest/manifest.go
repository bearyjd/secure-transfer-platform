// Package manifest holds the records a SOURCE makes for a package, from
// docs/PROTOCOL.md: record 3, the processing manifest that SOURCE signs;
// record 4, the package that carries it with the ciphertext; and record 11, the
// sealed contents that are the ciphertext's plaintext.
//
// Making and verifying are both here. A verifier runs the contract's steps in
// order and refuses with the code of the first that fails, and no part of a
// refused record is returned.
//
// What this package does not decide, and whose job it is:
//
//   - Which keys a package is encrypted to, and whether a LOW package is also
//     encrypted to HIGH (D-16, provisional): internal/routing and the release
//     policy. A manifest only says which sets were used.
//   - The configured transfer limit (D-08, provisional): the caller's. Only the
//     parser ceiling is applied here.
//   - Whether a transfer may be sent at all, replay and retry: SOURCE.
//   - What a verified record says about delivery: nothing. Only a signed
//     collection receipt (record 7) shows that.
//
// Errors name what was wrong, never the content of a record.
package manifest

import (
	"fmt"
	"slices"

	"github.com/bearyjd/secure-transfer-platform/internal/authorization"
	"github.com/bearyjd/secure-transfer-platform/internal/authorization/wire"
	"github.com/bearyjd/secure-transfer-platform/internal/crypto"
)

const (
	// RecordType is key 0 of record 3.
	RecordType = 3
	// Limit is the parser's limit for a whole signed manifest.
	Limit = 1024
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

// Manifest is what a record 3 says.
type Manifest struct {
	TransferID authorization.TransferID
	// Source is the appliance the signing key belongs to.
	Source string
	// Route is the signed route every gateway and receiver checks.
	Route               authorization.Route
	AuthorizationDigest crypto.Digest
	// ProcessedAt is in seconds since 1970-01-01T00:00:00Z.
	ProcessedAt      uint64
	CiphertextDigest crypto.Digest
	CiphertextSize   uint64
	// Recipients are the recipient sets the ciphertext was encrypted to:
	// HIGH, LOW, or HIGH and LOW in that order.
	Recipients []authorization.Route
}

// Signed is a manifest whose signed record has passed the contract's
// verification.
type Signed struct {
	Manifest
	// Digest is SHA-256 of the whole signed record: the manifest_digest of the
	// records that follow.
	Digest crypto.Digest
	// KeyID names the trusted key that signed.
	KeyID crypto.KeyID
}

// value returns the record as an item, refusing one that is not valid with the
// code a verifier would give.
func (m Manifest) value() (wire.Map, error) {
	recipients := make([]any, len(m.Recipients))
	for i, r := range m.Recipients {
		recipients[i] = string(r)
	}
	item := wire.Map{
		{Key: uint64(0), Value: uint64(RecordType)},
		{Key: uint64(1), Value: uint64(wire.SchemaVersion)},
		{Key: keyTransferID, Value: m.TransferID[:]},
		{Key: keySource, Value: m.Source},
		{Key: keyRoute, Value: string(m.Route)},
		{Key: keyAuthorizationDigest, Value: m.AuthorizationDigest[:]},
		{Key: keyProcessedAt, Value: m.ProcessedAt},
		{Key: keyCiphertextDigest, Value: m.CiphertextDigest[:]},
		{Key: keyCiphertextSize, Value: m.CiphertextSize},
		{Key: keyRecipients, Value: recipients},
	}
	if _, err := fromValue(item); err != nil {
		return nil, err
	}
	return item, nil
}

// Sign returns the signed record of the manifest. It refuses a manifest that is
// not a valid record, with the code a verifier would give: a HIGH transfer
// encrypted to anything but HIGH among them. It cannot tell whether the key
// belongs to the appliance the manifest names as source; a verifier does.
func Sign(m Manifest, key crypto.SigningKey) ([]byte, error) {
	item, err := m.value()
	if err != nil {
		return nil, fmt.Errorf("sign manifest: %w", err)
	}
	payload, err := wire.Encode(item)
	if err != nil {
		return nil, fmt.Errorf("sign manifest: %w", err)
	}
	envelope, err := wire.Sign(payload, key, Limit)
	if err != nil {
		return nil, fmt.Errorf("sign manifest: %w", err)
	}
	return envelope, nil
}

// Verify runs steps 1 to 14 of the verification order on a signed manifest,
// with the trusted keys of the purpose manifest-signing. A refusal carries the
// code of the first step that fails.
func Verify(envelope []byte, sources wire.KeySet) (Signed, error) {
	signed, err := wire.OpenSigned(envelope, Limit, sources)
	if err != nil {
		return Signed{}, fmt.Errorf("manifest: %w", err)
	}
	m, err := fromValue(signed.Payload)
	if err != nil {
		return Signed{}, err
	}
	if m.Source != signed.Signer.ApplianceID {
		return Signed{}, fmt.Errorf("manifest: %w",
			wire.Refusef(wire.IssuerMismatch, "the signer's key belongs to another appliance than the source"))
	}
	digest, err := crypto.Sum(envelope)
	if err != nil {
		return Signed{}, fmt.Errorf("manifest: %w", err)
	}
	return Signed{Manifest: m, Digest: digest, KeyID: signed.KeyID}, nil
}

// fromValue runs steps 8 to 13 on the decoded payload of a record 3.
func fromValue(item any) (Manifest, error) {
	var m Manifest
	err := wire.CheckRecord(item, RecordType, []wire.Field{
		{Key: keyTransferID, Required: true, Check: func(value any) (err error) {
			m.TransferID, err = transferID(value)
			return err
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
			m.Recipients, err = recipientSets(value)
			return err
		}},
	})
	if err != nil {
		return Manifest{}, fmt.Errorf("manifest: %w", err)
	}
	if err := consistentRecipients(m.Route, m.Recipients); err != nil {
		return Manifest{}, fmt.Errorf("manifest: %w", err)
	}
	return m, nil
}

// transferID reads a uuid7.
func transferID(value any) (authorization.TransferID, error) {
	var id authorization.TransferID
	b, err := wire.FixedBytes(value, len(id))
	if err != nil {
		return id, err
	}
	copy(id[:], b)
	// The version is 7 and the variant that of RFC 9562.
	if id[6]>>4 != 7 || id[8]>>6 != 0b10 {
		return authorization.TransferID{}, wire.Refusef(wire.BadValue, "not a UUIDv7")
	}
	return id, nil
}

// digest reads a digest into into.
func digest(into *crypto.Digest) func(any) error {
	return func(value any) error {
		b, err := wire.FixedBytes(value, crypto.DigestSize)
		copy(into[:], b)
		return err
	}
}

// recipientSets reads one of the three arrays the schema allows.
func recipientSets(value any) ([]authorization.Route, error) {
	list, ok := value.([]any)
	if ok {
		var sets []authorization.Route
		for _, item := range list {
			text, isText := item.(string)
			if !isText {
				return nil, wire.Refusef(wire.BadValue, "recipients holds something that is not text")
			}
			sets = append(sets, authorization.Route(text))
		}
		for _, allowed := range [][]authorization.Route{
			{authorization.High}, {authorization.Low}, {authorization.High, authorization.Low},
		} {
			if slices.Equal(sets, allowed) {
				return sets, nil
			}
		}
	}
	return nil, wire.Refusef(wire.BadValue, "recipients is not one of the allowed arrays")
}

// consistentRecipients is step 13: the recipients contain the route, and a HIGH
// transfer is encrypted to HIGH only.
func consistentRecipients(route authorization.Route, recipients []authorization.Route) error {
	if !slices.Contains(recipients, route) {
		return wire.Refusef(wire.Inconsistent, "the recipients do not contain the route")
	}
	if route == authorization.High && len(recipients) != 1 {
		return wire.Refusef(wire.Inconsistent, "a HIGH transfer is encrypted to HIGH only")
	}
	return nil
}
