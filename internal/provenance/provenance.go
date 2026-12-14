// Package provenance holds record 2 of docs/PROTOCOL.md, the five Ws of a
// transfer: who, what, when, where and why. On the wire the record is embedded
// in a transfer authorization and covered by that signature; it is not signed
// by itself, so nothing parsed here is authentic until the record around it has
// been verified.
//
// The five Ws are not encrypted. Contract version 1 shows them in clear on the
// label and defines that for synthetic data only (D-13 is open).
//
// Errors name the field that is wrong, never what it holds.
package provenance

import (
	"fmt"

	"github.com/bearyjd/secure-transfer-platform/internal/authorization/wire"
)

const (
	// RecordType is key 0 of record 2.
	RecordType = 2
	// Limit is the parser's limit for a record 2 on its own.
	Limit = 1024
)

// Keys of record 2.
const (
	keyWho uint64 = iota + 2
	keyWhat
	keyWhen
	keyWhere
	keyWhy
)

// Provenance is record 2.
type Provenance struct {
	// Who, What, Where and Why are text-128: 1 to 128 bytes of UTF-8 with no
	// control character, kept byte for byte.
	Who, What string
	// When is the time of collection in seconds since 1970-01-01T00:00:00Z.
	When       uint64
	Where, Why string
}

// Value returns the record as the item that is embedded in another record. It
// refuses, with the code a verifier would give, a record that is not valid.
func (p Provenance) Value() (wire.Map, error) {
	m := wire.Map{
		{Key: uint64(0), Value: uint64(RecordType)},
		{Key: uint64(1), Value: uint64(wire.SchemaVersion)},
		{Key: keyWho, Value: p.Who},
		{Key: keyWhat, Value: p.What},
		{Key: keyWhen, Value: p.When},
		{Key: keyWhere, Value: p.Where},
		{Key: keyWhy, Value: p.Why},
	}
	if _, err := FromValue(m); err != nil {
		return nil, err
	}
	return m, nil
}

// Marshal returns the encoding of the record on its own.
func (p Provenance) Marshal() ([]byte, error) {
	m, err := p.Value()
	if err != nil {
		return nil, err
	}
	data, err := wire.Encode(m)
	if err != nil {
		return nil, fmt.Errorf("provenance: %w", err)
	}
	return data, nil
}

// Parse reads a record 2 that stands on its own: steps 1 to 3 and 8 to 13 of
// the verification order.
func Parse(data []byte) (Provenance, error) {
	item, err := wire.Decode(data, Limit)
	if err != nil {
		return Provenance{}, fmt.Errorf("provenance: %w", err)
	}
	return FromValue(item)
}

// FromValue reads a record 2 from a decoded item, such as one embedded in
// another record: steps 8 to 12. A refusal carries the code of the step that
// fails.
func FromValue(item any) (Provenance, error) {
	var p Provenance
	err := wire.CheckRecord(item, RecordType, []wire.Field{
		{Key: keyWho, Required: true, Check: text(&p.Who)},
		{Key: keyWhat, Required: true, Check: text(&p.What)},
		{Key: keyWhen, Required: true, Check: func(value any) (err error) {
			p.When, err = wire.Time(value)
			return err
		}},
		{Key: keyWhere, Required: true, Check: text(&p.Where)},
		{Key: keyWhy, Required: true, Check: text(&p.Why)},
	})
	if err != nil {
		return Provenance{}, fmt.Errorf("provenance: %w", err)
	}
	return p, nil
}

func text(into *string) func(any) error {
	return func(value any) (err error) {
		*into, err = wire.Text(value, wire.ValidText128)
		return err
	}
}
