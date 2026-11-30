// Package authorization holds record 1 of docs/PROTOCOL.md, the transfer
// authorization that CONTROL signs and SOURCE verifies: making it, signing it,
// verifying it, the window of time in which it is valid, and the text a label's
// QR symbol carries.
//
// SOURCE uses a Verifier, which applies the whole of docs/ACCEPTANCE.md
// section 3.1: the appliance's configuration, the clock it may be given, the
// contract's verification order and the window. VerifyRecord alone says only
// who signed a record, not that it may be acted on now.
//
// What this package does not decide, and whose job it is:
//
//   - Replay and retry: nothing here remembers an authorization. SOURCE does.
//   - Release and route policy (D-13, D-14): the route is the one the signer
//     asked for. SOURCE's own policy decides whether to release it.
//   - How long an authorization may be valid: SOURCE policy. Nothing here has a
//     default or a largest window.
//   - How keys are made, stored, rotated and revoked (D-19, open).
//
// The provenance of a record is not encrypted. Contract version 1 defines the
// label that shows it for synthetic data only (D-13, open).
//
// Errors name what was wrong, never the content of a record. Nothing here reads
// a clock or a random source of its own: both are given by the caller.
package authorization

import (
	"encoding/hex"
	"fmt"

	"github.com/bearyjd/secure-transfer-platform/internal/authorization/wire"
	"github.com/bearyjd/secure-transfer-platform/internal/provenance"
)

const (
	// RecordType is key 0 of record 1.
	RecordType = 1
	// Limit is the parser's limit for a whole signed authorization.
	Limit = 1024
)

// Keys of record 1.
const (
	keyTransferID uint64 = iota + 2
	keyIssuer
	keyIssuedAt
	keyExpiresAt
	keyRoute
	keyProvenance
	keyOperator
)

// Route is the destination an authorization asks for.
type Route string

// The routes of the contract.
const (
	High Route = "HIGH"
	Low  Route = "LOW"
)

// TransferID is a UUIDv7 (RFC 9562), the authoritative identifier of a
// transfer. Nothing about the route is read from it.
type TransferID [16]byte

// String returns the 36-character lowercase form.
func (id TransferID) String() string {
	h := hex.EncodeToString(id[:])
	return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}

// valid reports whether the version is 7 and the variant that of RFC 9562.
func (id TransferID) valid() bool { return id[6]>>4 == 7 && id[8]>>6 == 0b10 }

// Authorization is what a record 1 says.
type Authorization struct {
	TransferID TransferID
	// Issuer is the appliance the signing key belongs to.
	Issuer string
	// IssuedAt and ExpiresAt are seconds since 1970-01-01T00:00:00Z. The
	// authorization is valid when IssuedAt <= now < ExpiresAt.
	IssuedAt, ExpiresAt uint64
	// Route is covered by the signature.
	Route      Route
	Provenance provenance.Provenance
	// Operator is empty where the record has none.
	Operator string
}

// value returns the record as an item, refusing one that is not valid with the
// code a verifier would give.
func (a Authorization) value() (wire.Map, error) {
	embedded, err := a.Provenance.Value()
	if err != nil {
		return nil, err
	}
	m := wire.Map{
		{Key: uint64(0), Value: uint64(RecordType)},
		{Key: uint64(1), Value: uint64(wire.SchemaVersion)},
		{Key: keyTransferID, Value: a.TransferID[:]},
		{Key: keyIssuer, Value: a.Issuer},
		{Key: keyIssuedAt, Value: a.IssuedAt},
		{Key: keyExpiresAt, Value: a.ExpiresAt},
		{Key: keyRoute, Value: string(a.Route)},
		{Key: keyProvenance, Value: embedded},
	}
	if a.Operator != "" {
		m = append(m, wire.Pair{Key: keyOperator, Value: a.Operator})
	}
	if _, err := fromValue(m); err != nil {
		return nil, err
	}
	return m, nil
}

// fromValue runs steps 8 to 13 on the decoded payload of a record 1.
func fromValue(item any) (Authorization, error) {
	var a Authorization
	err := wire.CheckRecord(item, RecordType, []wire.Field{
		{Key: keyTransferID, Required: true, Check: func(value any) error {
			b, err := wire.FixedBytes(value, len(a.TransferID))
			if err != nil {
				return err
			}
			copy(a.TransferID[:], b)
			if !a.TransferID.valid() {
				return wire.Refusef(wire.BadValue, "not a UUIDv7")
			}
			return nil
		}},
		{Key: keyIssuer, Required: true, Check: func(value any) (err error) {
			a.Issuer, err = wire.Text(value, wire.ValidApplianceID)
			return err
		}},
		{Key: keyIssuedAt, Required: true, Check: func(value any) (err error) {
			a.IssuedAt, err = wire.Time(value)
			return err
		}},
		{Key: keyExpiresAt, Required: true, Check: func(value any) (err error) {
			a.ExpiresAt, err = wire.Time(value)
			return err
		}},
		{Key: keyRoute, Required: true, Check: func(value any) error {
			route, err := wire.Enum(value, string(High), string(Low))
			a.Route = Route(route)
			return err
		}},
		{Key: keyProvenance, Required: true, Check: func(value any) (err error) {
			a.Provenance, err = provenance.FromValue(value)
			return err
		}},
		{Key: keyOperator, Required: false, Check: func(value any) (err error) {
			a.Operator, err = wire.Text(value, wire.ValidOperatorID)
			return err
		}},
	})
	if err != nil {
		return Authorization{}, fmt.Errorf("authorization: %w", err)
	}
	if a.ExpiresAt <= a.IssuedAt {
		return Authorization{}, fmt.Errorf("authorization: %w",
			wire.Refusef(wire.Inconsistent, "expires_at is not after issued_at"))
	}
	return a, nil
}
