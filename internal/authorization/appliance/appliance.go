// Package appliance reads record 10 of docs/PROTOCOL.md: an appliance's
// identity and configuration, installed with its image.
//
// The record is not signed. It says what an appliance trusts, so it must come
// from the appliance's own installed configuration, never from anything that is
// being verified. How it is protected there is not part of the contract.
package appliance

import (
	"fmt"
	"slices"

	"github.com/bearyjd/secure-transfer-platform/internal/authorization/wire"
	"github.com/bearyjd/secure-transfer-platform/internal/crypto"
)

const (
	// RecordType is key 0 of record 10.
	RecordType = 10
	// Limit is the parser's limit for a record 10.
	Limit = 65536

	maxOwnKeys     = 16
	maxTrustedKeys = 64
)

// The roles of the contract.
const (
	Control     = "CONTROL"
	Source      = "SOURCE"
	HighGateway = "HIGH-GATEWAY"
	LowGateway  = "LOW-GATEWAY"
	HighDrop    = "HIGH-DROP"
	LowDrop     = "LOW-DROP"
)

// The environments of the contract.
const (
	Development = "development"
	Test        = "test"
	Production  = "production"
)

// The key purposes of the contract.
const (
	AuthorizationSigning = "authorization-signing"
	ManifestSigning      = "manifest-signing"
	ReceiptSigningHigh   = "receipt-signing-high"
	ReceiptSigningLow    = "receipt-signing-low"
	PromotionSigning     = "promotion-signing"
	RecipientHigh        = "recipient-high"
	RecipientLow         = "recipient-low"
)

// algorithms gives the one algorithm of each purpose.
func algorithms() map[string]string {
	return map[string]string{
		AuthorizationSigning: crypto.AlgEd25519,
		ManifestSigning:      crypto.AlgEd25519,
		ReceiptSigningHigh:   crypto.AlgEd25519,
		ReceiptSigningLow:    crypto.AlgEd25519,
		PromotionSigning:     crypto.AlgEd25519,
		RecipientHigh:        crypto.AlgX25519,
		RecipientLow:         crypto.AlgX25519,
	}
}

// rolePurposes are the purposes a role holds a key of, and those it trusts.
type rolePurposes struct{ own, trusted []string }

func roles() map[string]rolePurposes {
	return map[string]rolePurposes{
		Control:     {[]string{AuthorizationSigning}, []string{ReceiptSigningHigh, ReceiptSigningLow}},
		Source:      {[]string{ManifestSigning}, []string{AuthorizationSigning, RecipientHigh, RecipientLow}},
		HighGateway: {nil, []string{ManifestSigning}},
		LowGateway:  {nil, []string{ManifestSigning}},
		HighDrop: {[]string{ReceiptSigningHigh},
			[]string{ManifestSigning, ReceiptSigningLow, PromotionSigning}},
		LowDrop: {[]string{ReceiptSigningLow, PromotionSigning}, []string{ManifestSigning}},
	}
}

// Config is record 10.
type Config struct {
	ApplianceID string
	Role        string
	Environment string
	// MaxPackageSize is the appliance's configured transfer limit (D-08).
	MaxPackageSize uint64
	// Keys are the appliance's own public keys.
	Keys []KeyEntry
	// Trusted are the keys it accepts from others.
	Trusted  []TrustEntry
	IssuedAt uint64
}

// KeyEntry is a public key as record 10 writes it down. That the record is
// valid says that KeyID belongs to PublicKey and Algorithm to Purpose, not that
// the key is usable: internal/crypto decides that when the key is used.
type KeyEntry struct {
	Purpose   string
	Algorithm string
	KeyID     crypto.KeyID
	PublicKey [crypto.PublicKeySize]byte
}

// TrustEntry is a key of another appliance, or key holder.
type TrustEntry struct {
	// ApplianceID names the appliance the key belongs to.
	ApplianceID string
	KeyEntry
}

// Parse reads a record 10: steps 1 to 3 and 8 to 13 of the verification order,
// with a limit of 65536 bytes. A refusal carries the code of the step that
// fails.
func Parse(data []byte) (Config, error) {
	item, err := wire.Decode(data, Limit)
	if err != nil {
		return Config{}, fmt.Errorf("appliance record: %w", err)
	}
	var c Config
	err = wire.CheckRecord(item, RecordType, []wire.Field{
		{Key: 2, Required: true, Check: func(value any) (err error) {
			c.ApplianceID, err = wire.Text(value, wire.ValidApplianceID)
			return err
		}},
		{Key: 3, Required: true, Check: func(value any) (err error) {
			c.Role, err = wire.Enum(value, Control, Source, HighGateway, LowGateway, HighDrop, LowDrop)
			return err
		}},
		{Key: 4, Required: true, Check: func(value any) (err error) {
			c.Environment, err = wire.Enum(value, Development, Test, Production)
			return err
		}},
		{Key: 5, Required: true, Check: func(value any) (err error) {
			c.MaxPackageSize, err = wire.Uint(value, 1, wire.ParserCeiling)
			return err
		}},
		{Key: 6, Required: true, Check: entries(maxOwnKeys, func(item any) error {
			entry, err := keyEntry(item)
			c.Keys = append(c.Keys, entry)
			return err
		})},
		{Key: 7, Required: true, Check: entries(maxTrustedKeys, func(item any) error {
			entry, err := trustEntry(item)
			c.Trusted = append(c.Trusted, entry)
			return err
		})},
		{Key: 8, Required: true, Check: func(value any) (err error) {
			c.IssuedAt, err = wire.Time(value)
			return err
		}},
	})
	if err != nil {
		return Config{}, fmt.Errorf("appliance record: %w", err)
	}
	if err := c.consistent(); err != nil {
		return Config{}, fmt.Errorf("appliance record: %w", err)
	}
	return c, nil
}

// entries checks an array of at most most entries, each completely and in the
// order they stand in.
func entries(most int, check func(any) error) func(any) error {
	return func(value any) error {
		list, ok := value.([]any)
		if !ok || len(list) > most {
			return wire.Refusef(wire.BadValue, "not an array of at most %d entries", most)
		}
		for i, item := range list {
			if err := check(item); err != nil {
				return fmt.Errorf("entry %d: %w", i, err)
			}
		}
		return nil
	}
}

// keyFields are the four keys a key entry and a trust entry share, numbered
// from first.
func keyFields(first uint64, into *KeyEntry) []wire.Field {
	return []wire.Field{
		{Key: first, Required: true, Check: func(value any) (err error) {
			into.Purpose, err = wire.Text(value, func(s string) bool { return algorithms()[s] != "" })
			return err
		}},
		{Key: first + 1, Required: true, Check: func(value any) (err error) {
			into.Algorithm, err = wire.Enum(value, crypto.AlgEd25519, crypto.AlgX25519)
			return err
		}},
		{Key: first + 2, Required: true, Check: func(value any) error {
			b, err := wire.FixedBytes(value, crypto.KeyIDSize)
			copy(into.KeyID[:], b)
			return err
		}},
		{Key: first + 3, Required: true, Check: func(value any) error {
			b, err := wire.FixedBytes(value, crypto.PublicKeySize)
			copy(into.PublicKey[:], b)
			return err
		}},
	}
}

func keyEntry(item any) (KeyEntry, error) {
	var e KeyEntry
	if err := checkEntry(item, keyFields(1, &e), &e); err != nil {
		return KeyEntry{}, err
	}
	return e, nil
}

func trustEntry(item any) (TrustEntry, error) {
	var e TrustEntry
	appliance := wire.Field{Key: 1, Required: true, Check: func(value any) (err error) {
		e.ApplianceID, err = wire.Text(value, wire.ValidApplianceID)
		return err
	}}
	fields := append([]wire.Field{appliance}, keyFields(2, &e.KeyEntry)...)
	if err := checkEntry(item, fields, &e.KeyEntry); err != nil {
		return TrustEntry{}, err
	}
	return e, nil
}

// checkEntry checks an entry completely at its place: its keys and values, and
// then that its algorithm and key identifier belong to it.
func checkEntry(item any, fields []wire.Field, e *KeyEntry) error {
	m, ok := item.(wire.Map)
	if !ok {
		return wire.Refusef(wire.BadValue, "an entry is not a map")
	}
	if err := wire.CheckFields(m, fields); err != nil {
		return err
	}
	if algorithms()[e.Purpose] != e.Algorithm {
		return wire.Refusef(wire.Inconsistent, "the algorithm does not match the purpose")
	}
	kid, err := crypto.KeyIDOf(e.PublicKey[:])
	if err != nil || kid != e.KeyID {
		return wire.Refusef(wire.Inconsistent, "the key identifier is not that of the public key")
	}
	return nil
}

// consistent is the record's own part of step 13: each role holds and trusts
// only its purposes, and no list names one (purpose, kid) twice.
func (c Config) consistent() error {
	allowed := roles()[c.Role]
	trusted := make([]KeyEntry, len(c.Trusted))
	for i, e := range c.Trusted {
		trusted[i] = e.KeyEntry
	}
	for _, list := range []struct {
		name    string
		entries []KeyEntry
		allowed []string
	}{{"own", c.Keys, allowed.own}, {"trusted", trusted, allowed.trusted}} {
		type id struct {
			purpose string
			kid     crypto.KeyID
		}
		seen := map[id]bool{}
		for _, e := range list.entries {
			if !slices.Contains(list.allowed, e.Purpose) {
				return wire.Refusef(wire.Inconsistent, "%s key: a purpose this role may not have", list.name)
			}
			if seen[id{e.Purpose, e.KeyID}] {
				return wire.Refusef(wire.Inconsistent, "%s key given twice", list.name)
			}
			seen[id{e.Purpose, e.KeyID}] = true
		}
	}
	return nil
}
