package main

import (
	"bytes"
	"slices"
	"time"

	"github.com/bearyjd/secure-transfer-platform/internal/authorization"
	"github.com/bearyjd/secure-transfer-platform/internal/authorization/appliance"
	"github.com/bearyjd/secure-transfer-platform/internal/authorization/wire"
	"github.com/bearyjd/secure-transfer-platform/internal/crypto"
	"github.com/bearyjd/secure-transfer-platform/internal/fileio"
	"github.com/bearyjd/secure-transfer-platform/internal/receipts"
)

// controlConfig is what this program takes from its record 10.
type controlConfig struct {
	applianceID string
	environment string
	// issuers are this appliance's own authorization-signing keys: the keys
	// under which a record this CONTROL issued verifies.
	issuers wire.KeySet
	// ownKeys are the public halves of the same keys.
	ownKeys [][]byte
	// receiptKeys are the trusted receipt keys, each for the one collection its
	// purpose names.
	receiptKeys receipts.ReceiptKeys
}

// loadConfig reads the appliance file (docs/ACCEPTANCE.md section 5.4). It must
// be a valid record 10 of a CONTROL, and internal/crypto must accept every key
// this program verifies signatures with: the trusted receipt keys and its own
// authorization-signing keys (provisional, and a cryptographic choice a person
// has to confirm: docs/requests/T-005.md item 4). Every failure is
// CONFIG_INVALID.
func loadConfig(path string) (controlConfig, error) {
	var none controlConfig
	data, err := fileio.ReadCut(path, appliance.Limit)
	if err != nil {
		return none, invalidConfig("the appliance file cannot be read: %v", err)
	}
	record, err := appliance.Parse(data)
	if err != nil {
		return none, invalidConfig("%v", err)
	}
	if record.Role != appliance.Control {
		return none, invalidConfig("the appliance is not a CONTROL")
	}
	var high, low []wire.TrustedKey
	for _, entry := range record.Trusted {
		if entry.Purpose != appliance.ReceiptSigningHigh && entry.Purpose != appliance.ReceiptSigningLow {
			continue
		}
		key, err := crypto.NewVerifyKey(entry.Algorithm, entry.PublicKey[:])
		if err != nil {
			return none, invalidConfig("a trusted key of %s: %v", entry.ApplianceID, err)
		}
		trusted := wire.TrustedKey{ApplianceID: entry.ApplianceID, Key: key}
		if entry.Purpose == appliance.ReceiptSigningHigh {
			high = append(high, trusted)
		} else {
			low = append(low, trusted)
		}
	}
	config := controlConfig{applianceID: record.ApplianceID, environment: record.Environment}
	config.receiptKeys, err = receipts.NewReceiptKeys(high, low)
	if err != nil {
		return none, invalidConfig("%v", err)
	}
	var own []wire.TrustedKey
	for _, entry := range record.Keys {
		if entry.Purpose != appliance.AuthorizationSigning {
			continue
		}
		key, err := crypto.NewVerifyKey(entry.Algorithm, entry.PublicKey[:])
		if err != nil {
			return none, invalidConfig("an own key: %v", err)
		}
		own = append(own, wire.TrustedKey{ApplianceID: record.ApplianceID, Key: key})
		config.ownKeys = append(config.ownKeys, key.Bytes())
	}
	config.issuers, err = wire.NewKeySet(own)
	if err != nil {
		return none, invalidConfig("%v", err)
	}
	return config, nil
}

// loadSigningKey reads the signing key file, which holds exactly the 32 bytes
// of an Ed25519 seed (section 5.3), and requires the key to be one of the
// appliance's own authorization-signing keys. Every failure is CONFIG_INVALID.
// No error holds a byte of the file.
func loadSigningKey(path string, config controlConfig) (crypto.SigningKey, error) {
	var none crypto.SigningKey
	seed, err := fileio.ReadCut(path, crypto.SeedSize)
	if err != nil {
		return none, invalidConfig("the signing key file cannot be read: %v", err)
	}
	key, err := crypto.NewSigningKey(seed)
	if err != nil {
		return none, invalidConfig("the signing key file does not hold a seed: %v", err)
	}
	public := key.VerifyKey().Bytes()
	if !slices.ContainsFunc(config.ownKeys, func(own []byte) bool { return bytes.Equal(own, public) }) {
		return none, invalidConfig("the signing key is not an own authorization-signing key of the appliance")
	}
	return key, nil
}

func invalidConfig(format string, args ...any) error {
	return refuse(authorization.ConfigInvalid, format, args...)
}

// clock returns the clock of the run: the time of --now, or the system clock. A
// production appliance refuses --now.
func (c controlConfig) clock(chosen *time.Time, system func() time.Time) (func() time.Time, error) {
	if chosen == nil {
		return system, nil
	}
	if c.environment == appliance.Production {
		return nil, refuse(authorization.TestClockRefused, "a production appliance reads the system clock only")
	}
	now := *chosen
	return func() time.Time { return now }, nil
}
