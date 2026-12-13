package retrieval

import (
	"errors"
	"fmt"

	"github.com/bearyjd/secure-transfer-platform/internal/authorization/appliance"
	"github.com/bearyjd/secure-transfer-platform/internal/authorization/wire"
	"github.com/bearyjd/secure-transfer-platform/internal/crypto"
	"github.com/bearyjd/secure-transfer-platform/internal/receipts"
)

// Trust is what the opener's configuration makes: who it believes, and the key
// it opens with.
type Trust struct {
	Receipts ReceiptVerifier
	Packages PackageOpener
}

// Configure runs steps 1 and 2 of docs/ACCEPTANCE.md section 13.1 on the bytes
// of the three files: the record 10 of the drop that signed the receipt,
// CONTROL's record 10, and one recipient identity with nothing before or after
// it.
//
// The records must be the operator's own, never anything that came with an
// export: whoever chooses them chooses what is trusted. They are read as lists
// of public keys. Taken from them are the drop's own receipt keys of its role's
// purpose, its trusted manifest-signing keys and size limit, and CONTROL's own
// authorization-signing keys. The refusals are CONFIG_INVALID and then
// PRODUCTION_REFUSED.
func Configure(dropRecord, controlRecord, identity []byte) (Trust, error) {
	drop, err := readDrop(dropRecord)
	if err != nil {
		return Trust{}, wire.Refusef(ConfigInvalid, "the drop appliance: %v", err)
	}
	control, issuers, err := readControl(controlRecord)
	if err != nil {
		return Trust{}, wire.Refusef(ConfigInvalid, "the control appliance: %v", err)
	}
	// The error never quotes the input.
	key, err := crypto.ParseIdentity(string(identity))
	if err != nil {
		return Trust{}, wire.Refusef(ConfigInvalid, "the identity: %v", err)
	}
	if drop.environment == appliance.Production || control == appliance.Production {
		return Trust{}, wire.Refusef(ProductionRefused, "a production appliance record")
	}
	return Trust{
		Receipts: &dropReceipts{keys: drop.receipts},
		Packages: &sealedPackages{
			manifest: drop.manifest, maxPackageSize: drop.maxPackageSize, identity: key, issuers: issuers,
		},
	}, nil
}

// dropTrust is what is taken from the drop's record.
type dropTrust struct {
	environment    string
	maxPackageSize uint64
	receipts       receipts.ReceiptKeys
	manifest       wire.KeySet
}

func readDrop(record []byte) (dropTrust, error) {
	config, err := appliance.Parse(record)
	if err != nil {
		return dropTrust{}, err
	}
	var purpose string
	switch config.Role {
	case appliance.HighDrop:
		purpose = appliance.ReceiptSigningHigh
	case appliance.LowDrop:
		purpose = appliance.ReceiptSigningLow
	default:
		return dropTrust{}, errors.New("the appliance is not a drop")
	}
	own, err := ownKeys(config, purpose)
	if err != nil {
		return dropTrust{}, err
	}
	var sources []wire.TrustedKey
	for _, e := range config.Trusted {
		if e.Purpose != appliance.ManifestSigning {
			continue
		}
		key, err := crypto.NewVerifyKey(e.Algorithm, e.PublicKey[:])
		if err != nil {
			return dropTrust{}, fmt.Errorf("a trusted %s key: %w", e.Purpose, err)
		}
		sources = append(sources, wire.TrustedKey{ApplianceID: e.ApplianceID, Key: key})
	}
	drop := dropTrust{environment: config.Environment, maxPackageSize: config.MaxPackageSize}
	if config.Role == appliance.HighDrop {
		drop.receipts, err = receipts.NewReceiptKeys(own, nil)
	} else {
		drop.receipts, err = receipts.NewReceiptKeys(nil, own)
	}
	if err != nil {
		return dropTrust{}, err
	}
	if drop.manifest, err = wire.NewKeySet(sources); err != nil {
		return dropTrust{}, fmt.Errorf("the manifest-signing keys: %w", err)
	}
	return drop, nil
}

// readControl returns the environment of CONTROL's record and its own
// authorization-signing keys.
func readControl(record []byte) (string, wire.KeySet, error) {
	config, err := appliance.Parse(record)
	if err != nil {
		return "", wire.KeySet{}, err
	}
	if config.Role != appliance.Control {
		return "", wire.KeySet{}, errors.New("the appliance is not CONTROL")
	}
	own, err := ownKeys(config, appliance.AuthorizationSigning)
	if err != nil {
		return "", wire.KeySet{}, err
	}
	issuers, err := wire.NewKeySet(own)
	if err != nil {
		return "", wire.KeySet{}, err
	}
	return config.Environment, issuers, nil
}

// ownKeys are the record's own keys of the purpose, under its own appliance id.
func ownKeys(config appliance.Config, purpose string) ([]wire.TrustedKey, error) {
	var keys []wire.TrustedKey
	for _, e := range config.Keys {
		if e.Purpose != purpose {
			continue
		}
		key, err := crypto.NewVerifyKey(e.Algorithm, e.PublicKey[:])
		if err != nil {
			return nil, fmt.Errorf("an own %s key: %w", purpose, err)
		}
		keys = append(keys, wire.TrustedKey{ApplianceID: config.ApplianceID, Key: key})
	}
	return keys, nil
}
