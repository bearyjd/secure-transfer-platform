package receipts

import (
	"encoding/hex"
	"errors"
	"regexp"

	"github.com/bearyjd/secure-transfer-platform/internal/authorization/wire"
	"github.com/bearyjd/secure-transfer-platform/internal/crypto"
)

// The routes of the contract.
const (
	High = "HIGH"
	Low  = "LOW"
)

// idTextSize is the length of a uuid7 in text.
const idTextSize = 36

// ID is a uuid7, the identifier of a transfer or of an event.
type ID [16]byte

var errID = errors.New("not a UUIDv7 in its 36-character lowercase form")

// valid reports whether the version and the variant are those of a UUIDv7.
func (id ID) valid() bool { return id[6]>>4 == 7 && id[8]>>6 == 2 }

// String returns the 36-character lowercase form.
func (id ID) String() string {
	var out [idTextSize]byte
	hex.Encode(out[:8], id[:4])
	out[8] = '-'
	hex.Encode(out[9:13], id[4:6])
	out[13] = '-'
	hex.Encode(out[14:18], id[6:8])
	out[18] = '-'
	hex.Encode(out[19:23], id[8:10])
	out[23] = '-'
	hex.Encode(out[24:], id[10:])
	return string(out[:])
}

// ParseID reads the 36-character lowercase form of a UUIDv7, and no other
// form.
func ParseID(s string) (ID, error) {
	if len(s) != idTextSize || s[8] != '-' || s[13] != '-' || s[18] != '-' || s[23] != '-' {
		return ID{}, errID
	}
	var id ID
	digits := s[:8] + s[9:13] + s[14:18] + s[19:23] + s[24:]
	if _, err := hex.Decode(id[:], []byte(digits)); err != nil {
		return ID{}, errID
	}
	// hex.Decode takes capitals too: the form is the one String writes.
	if !id.valid() || id.String() != s {
		return ID{}, errID
	}
	return id, nil
}

var reasonCode = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,47}$`)

// The checks of one field each. They store what they accept.

func idField(key uint64, into *ID) wire.Field {
	return wire.Field{Key: key, Required: true, Check: func(value any) error {
		b, err := wire.FixedBytes(value, len(into))
		if err != nil {
			return err
		}
		copy(into[:], b)
		if !into.valid() {
			return wire.Refusef(wire.BadValue, "not a UUIDv7")
		}
		return nil
	}}
}

func applianceField(key uint64, into *string) wire.Field {
	return wire.Field{Key: key, Required: true, Check: func(value any) (err error) {
		*into, err = wire.Text(value, wire.ValidApplianceID)
		return err
	}}
}

func enumField(key uint64, into *string, allowed ...string) wire.Field {
	return wire.Field{Key: key, Required: true, Check: func(value any) (err error) {
		*into, err = wire.Enum(value, allowed...)
		return err
	}}
}

func digestField(key uint64, into *crypto.Digest) wire.Field {
	return wire.Field{Key: key, Required: true, Check: func(value any) error {
		b, err := wire.FixedBytes(value, crypto.DigestSize)
		copy(into[:], b)
		return err
	}}
}

// optionalDigestField leaves *into nil when the key is absent.
func optionalDigestField(key uint64, into **crypto.Digest) wire.Field {
	return wire.Field{Key: key, Check: func(value any) error {
		b, err := wire.FixedBytes(value, crypto.DigestSize)
		if err != nil {
			return err
		}
		d := crypto.Digest(b)
		*into = &d
		return nil
	}}
}

func timeField(key uint64, into *uint64) wire.Field {
	return wire.Field{Key: key, Required: true, Check: func(value any) (err error) {
		*into, err = wire.Time(value)
		return err
	}}
}

// sign encodes a record and signs it. The caller opens the result again, so
// that nothing is returned that a verifier would refuse.
func sign(record wire.Map, key crypto.SigningKey, limit int) ([]byte, error) {
	payload, err := wire.Encode(record)
	if err != nil {
		return nil, err
	}
	return wire.Sign(payload, key, limit)
}
