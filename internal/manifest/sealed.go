package manifest

import (
	"errors"
	"fmt"

	"github.com/bearyjd/secure-transfer-platform/internal/authorization"
	"github.com/bearyjd/secure-transfer-platform/internal/authorization/wire"
	"github.com/bearyjd/secure-transfer-platform/internal/crypto"
)

const (
	// SealedType is key 0 of record 11.
	SealedType = 11
	// SealedLimit is the parser's limit for a record 11: the parser ceiling.
	SealedLimit = wire.ParserCeiling
)

// Keys of record 11.
const (
	keyAuthorization uint64 = iota + 2
	keyContentDigest
	keyContent
)

// Sealed is a record 11 that has passed the contract's verification.
type Sealed struct {
	// Authorization is the embedded authorization, verified, and Envelope its
	// bytes, which are what the manifest's authorization_digest is of.
	Authorization authorization.Record
	Envelope      []byte
	ContentDigest crypto.Digest
	// Content is the collected file: opaque bytes, never executed or rendered.
	Content []byte
}

// Seal returns record 11 holding the signed authorization, byte for byte, the
// content and the content's digest. The digest and the content in the result
// come from the one slice given.
//
// It does not verify the authorization: the caller has. It must be one item of
// the contract's encoding. A result that would be longer than SealedLimit is
// ErrTooLarge.
func Seal(envelope, content []byte) ([]byte, error) {
	embedded, err := wire.Decode(envelope, authorization.Limit)
	if err != nil {
		return nil, fmt.Errorf("seal: the authorization: %w", err)
	}
	if _, ok := embedded.(wire.Tag); !ok {
		return nil, errors.New("seal: the authorization is not a signed record")
	}
	if len(content) == 0 {
		return nil, errors.New("seal: no content")
	}
	if len(content) > SealedLimit {
		return nil, fmt.Errorf("seal: the content: %w", ErrTooLarge)
	}
	sum, err := crypto.Sum(content)
	if err != nil {
		return nil, fmt.Errorf("seal: %w", err)
	}
	data, err := wire.Encode(wire.Map{
		{Key: uint64(0), Value: uint64(SealedType)},
		{Key: uint64(1), Value: uint64(wire.SchemaVersion)},
		{Key: keyAuthorization, Value: embedded},
		{Key: keyContentDigest, Value: sum[:]},
		{Key: keyContent, Value: content},
	})
	if err != nil {
		return nil, fmt.Errorf("seal: %w", err)
	}
	if len(data) > SealedLimit {
		return nil, fmt.Errorf("seal: %d bytes: %w", len(data), ErrTooLarge)
	}
	return data, nil
}

// Unseal runs the contract's verification on the plaintext of a package's
// ciphertext: steps 1 to 3 and 8 to 13 of record 11, with its embedded
// authorization verified completely at its place against the trusted keys of
// the purpose authorization-signing. A refusal carries the code of the first
// step that fails.
//
// It does not compare the authorization with a manifest, look at the time or
// detect replay: those are the caller's.
func Unseal(plaintext []byte, issuers wire.KeySet) (Sealed, error) {
	// Whoever encrypted this chose it, so its items are counted before the
	// decoder allocates for them. What is over the limit is Decode's to refuse.
	if len(plaintext) <= SealedLimit {
		if err := wire.BoundItems(plaintext); err != nil {
			return Sealed{}, fmt.Errorf("sealed contents: %w", err)
		}
	}
	item, err := wire.Decode(plaintext, SealedLimit)
	if err != nil {
		return Sealed{}, fmt.Errorf("sealed contents: %w", err)
	}
	var s Sealed
	err = wire.CheckRecord(item, SealedType, []wire.Field{
		{Key: keyAuthorization, Required: true, Check: func(value any) (err error) {
			s.Envelope, err = embeddedRecord(value)
			if err != nil {
				return err
			}
			s.Authorization, err = authorization.VerifyRecord(s.Envelope, issuers)
			return err
		}},
		{Key: keyContentDigest, Required: true, Check: digest(&s.ContentDigest)},
		{Key: keyContent, Required: true, Check: func(value any) (err error) {
			s.Content, err = byteString(value)
			return err
		}},
	})
	if err != nil {
		return Sealed{}, fmt.Errorf("sealed contents: %w", err)
	}
	if err := crypto.CheckDigest(s.Content, s.ContentDigest[:]); err != nil {
		return Sealed{}, fmt.Errorf("sealed contents: %w",
			wire.Refusef(wire.Inconsistent, "the content does not have content_digest: %w", err))
	}
	return s, nil
}
