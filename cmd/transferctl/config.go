package main

import (
	"bytes"
	"encoding/hex"
	"slices"

	"github.com/bearyjd/secure-transfer-platform/internal/authorization/appliance"
	"github.com/bearyjd/secure-transfer-platform/internal/authorization/wire"
	"github.com/bearyjd/secure-transfer-platform/internal/crypto"
	"github.com/bearyjd/secure-transfer-platform/internal/fileio"
	"github.com/bearyjd/secure-transfer-platform/internal/policy"
)

// loadAppliance reads an appliance file, record 10. It returns the bytes too,
// for a reader that parses them itself. Every failure is CONFIG_INVALID.
func loadAppliance(path string) (appliance.Config, []byte, error) {
	var none appliance.Config
	data, err := fileio.ReadCut(path, appliance.Limit)
	if err != nil {
		return none, nil, refuse(configInvalid, "the appliance file cannot be read: %v", err)
	}
	config, err := appliance.Parse(data)
	if err != nil {
		// The code of the failed contract step is not the answer.
		return none, nil, refuse(configInvalid, "%v", err)
	}
	if err := onePurposePerKey(config); err != nil {
		return none, nil, err
	}
	return config, data, nil
}

// onePurposePerKey refuses a record in which one public key is listed for two
// purposes, among its own keys and the ones it trusts together: a key that signs
// for one purpose, or is a recipient of one level, is then taken for another.
// The same key twice for one purpose is not refused here (PROVISIONAL,
// docs/requests/T-110.md).
func onePurposePerKey(config appliance.Config) error {
	entries := slices.Clone(config.Keys)
	for _, t := range config.Trusted {
		entries = append(entries, t.KeyEntry)
	}
	purposes := map[[crypto.PublicKeySize]byte]string{}
	for _, entry := range entries {
		if other, seen := purposes[entry.PublicKey]; seen && other != entry.Purpose {
			return refuse(configInvalid, "one public key is listed for two purposes: %s and %s", other, entry.Purpose)
		}
		purposes[entry.PublicKey] = entry.Purpose
	}
	return nil
}

// trustedKeys are the record's trusted entries of one purpose, as verification
// keys. A key internal/crypto does not accept refuses the whole record.
func trustedKeys(config appliance.Config, purpose string) ([]wire.TrustedKey, error) {
	var keys []wire.TrustedKey
	for _, entry := range config.Trusted {
		if entry.Purpose != purpose {
			continue
		}
		key, err := crypto.NewVerifyKey(entry.Algorithm, entry.PublicKey[:])
		if err != nil {
			return nil, refuse(configInvalid, "a trusted key of %s: %v", entry.ApplianceID, err)
		}
		keys = append(keys, wire.TrustedKey{ApplianceID: entry.ApplianceID, Key: key})
	}
	return keys, nil
}

// loadSigningKey reads a signing key file, which holds exactly the 32 bytes of
// an Ed25519 seed (docs/ACCEPTANCE.md section 5.3), and returns the key with the
// purpose under which the record names it as its own. With a purpose given, only
// a key of that purpose will do. No error holds a byte of the file.
func loadSigningKey(path string, config appliance.Config, purpose string) (crypto.SigningKey, string, error) {
	var none crypto.SigningKey
	seed, err := fileio.ReadCut(path, crypto.SeedSize)
	if err != nil {
		return none, "", refuse(configInvalid, "the signing key file cannot be read: %v", err)
	}
	key, err := crypto.NewSigningKey(seed)
	if err != nil {
		return none, "", refuse(configInvalid, "the signing key file does not hold a seed: %v", err)
	}
	public := key.VerifyKey().Bytes()
	for _, own := range config.Keys {
		// A recipient key is never a signing key, whatever its bytes.
		if own.Algorithm == crypto.AlgEd25519 && (purpose == "" || own.Purpose == purpose) &&
			bytes.Equal(own.PublicKey[:], public) {
			return key, own.Purpose, nil
		}
	}
	return none, "", refuse(configInvalid, "the signing key is not an own key of the appliance for this use")
}

type keyLine struct {
	ApplianceID string `json:"appliance_id,omitempty"`
	Purpose     string `json:"purpose"`
	KeyID       string `json:"kid"`
}

type checked struct {
	ApplianceID    string    `json:"appliance_id"`
	Role           string    `json:"role"`
	Environment    string    `json:"environment"`
	MaxPackageSize uint64    `json:"max_package_size"`
	Keys           []keyLine `json:"keys"`
	Trusted        []keyLine `json:"trusted"`
	// SigningKey is the purpose of the key in --signing-key.
	SigningKey string `json:"signing_key,omitempty"`
	// Policy is "synthetic-test" where --policy was read and is in that form.
	Policy string `json:"policy,omitempty"`
}

// configCheck says whether an appliance file, and with it a signing key file and
// SOURCE's release policy file, can be read as the programs read them. It looks
// at no certificate, no directory and no other appliance, so a configuration
// that passes may still be refused by a program.
func configCheck(values map[string]string, _ environment) (any, error) {
	config, _, err := loadAppliance(values[flagAppliance])
	if err != nil {
		return nil, err
	}
	if err := usableKeys(config); err != nil {
		return nil, err
	}
	answer := checked{
		ApplianceID: config.ApplianceID, Role: config.Role, Environment: config.Environment,
		MaxPackageSize: config.MaxPackageSize, Keys: []keyLine{}, Trusted: []keyLine{},
	}
	for _, k := range config.Keys {
		answer.Keys = append(answer.Keys, keyLine{Purpose: k.Purpose, KeyID: hex.EncodeToString(k.KeyID[:])})
	}
	for _, k := range config.Trusted {
		answer.Trusted = append(answer.Trusted,
			keyLine{ApplianceID: k.ApplianceID, Purpose: k.Purpose, KeyID: hex.EncodeToString(k.KeyID[:])})
	}
	if path, given := values["--signing-key"]; given {
		if _, answer.SigningKey, err = loadSigningKey(path, config, ""); err != nil {
			return nil, err
		}
	}
	if path, given := values["--policy"]; given {
		if err := checkPolicy(path, config); err != nil {
			return nil, err
		}
		answer.Policy = "synthetic-test"
	}
	return answer, nil
}

// usableKeys requires internal/crypto to accept every key of the record for the
// use its purpose names.
func usableKeys(config appliance.Config) error {
	entries := slices.Clone(config.Keys)
	for _, t := range config.Trusted {
		entries = append(entries, t.KeyEntry)
	}
	for _, entry := range entries {
		switch entry.Purpose {
		case appliance.RecipientHigh, appliance.RecipientLow:
			recipient, err := crypto.NewRecipient(entry.Purpose, entry.Algorithm, entry.PublicKey[:])
			if err != nil {
				return refuse(configInvalid, "a %s key: %v", entry.Purpose, err)
			}
			// Some keys are refused only when something is encrypted to them.
			if _, err := crypto.Encrypt(recipient.Level(), []byte{0}, []crypto.Recipient{recipient}); err != nil {
				return refuse(configInvalid, "a %s key: %v", entry.Purpose, err)
			}
		default:
			if _, err := crypto.NewVerifyKey(entry.Algorithm, entry.PublicKey[:]); err != nil {
				return refuse(configInvalid, "a %s key: %v", entry.Purpose, err)
			}
		}
	}
	return nil
}

// checkPolicy reads a release policy file, which only a SOURCE has and which
// has only a synthetic test form (docs/ACCEPTANCE.md section 10.3).
func checkPolicy(path string, config appliance.Config) error {
	if config.Role != appliance.Source {
		return refuse(configInvalid, "only a SOURCE has a release policy")
	}
	data, err := fileio.ReadCut(path, policy.Limit)
	if err != nil {
		return refuse(policy.Invalid, "the policy file cannot be read: %v", err)
	}
	if _, err := policy.Parse(data); err != nil {
		return err
	}
	if config.Environment == appliance.Production {
		return refuse(testPolicyRefused, "the only policy form is a test form (D-13 is open)")
	}
	return nil
}
