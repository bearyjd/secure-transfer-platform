package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/bearyjd/secure-transfer-platform/internal/authorization/appliance"
	"github.com/bearyjd/secure-transfer-platform/internal/authorization/wire"
	"github.com/bearyjd/secure-transfer-platform/internal/crypto"
	"github.com/bearyjd/secure-transfer-platform/internal/policy"
)

// The appliances of a development configuration, and the names that stand for
// the holders of the two recipient keys.
const (
	devControl     = "control-01"
	devSource      = "source-01"
	devHighGateway = "high-gateway-01"
	devLowGateway  = "low-gateway-01"
	devHighDrop    = "high-drop-01"
	devLowDrop     = "low-drop-01"
	devHighHolder  = "high-recipient-01"
	devLowHolder   = "low-recipient-01"

	// recipientsDir holds the two recipient private keys and nothing else
	// (docs/ACCEPTANCE.md section 13.5). No appliance file or key of an
	// appliance is in it.
	recipientsDir  = "recipients"
	identitySuffix = ".identity"

	// policyFile is the name of SOURCE's release policy.
	policyFile = "source-policy.json"
	// devValidity and devAttempts are the policy's synthetic limits.
	devValidity = 86400
	devAttempts = 2
)

// publicKey is a public key as record 10 writes it, and who holds it.
type publicKey struct {
	holder, purpose, algorithm string
	public                     []byte
}

func (k publicKey) pairs(first uint64) (wire.Map, error) {
	kid, err := crypto.KeyIDOf(k.public)
	if err != nil {
		return nil, fmt.Errorf("a %s key: %w", k.purpose, err)
	}
	return wire.Map{
		{Key: first, Value: k.purpose},
		{Key: first + 1, Value: k.algorithm},
		{Key: first + 2, Value: kid[:]},
		{Key: first + 3, Value: k.public},
	}, nil
}

// devFile is one file of a development configuration.
type devFile struct {
	name    string
	content []byte
}

type devAppliance struct {
	ApplianceID string `json:"appliance_id"`
	Role        string `json:"role"`
}

type initialized struct {
	Appliances []devAppliance `json:"appliances"`
	Files      []string       `json:"files"`
}

// devInit makes a new directory holding a synthetic development configuration:
// the appliance file of each of the six appliances, their signing key seeds,
// SOURCE's release policy and, in a directory of their own, the two recipient
// private keys. Every key is new, and every record says "development".
//
// The recipient private keys are written unencrypted, for synthetic data only
// (docs/ACCEPTANCE.md section 13.5, provisional; D-19 is open). They belong to
// no appliance. It makes no TLS certificate.
func devInit(values map[string]string, env environment) (any, error) {
	now, _, err := clockOf(values, env)
	if err != nil {
		return nil, err
	}
	limit, ok := decimal(values["--max-package-size"], 1, wire.ParserCeiling)
	if !ok {
		return nil, refuse(configInvalid, "--max-package-size is from 1 to %d, in plain decimal", wire.ParserCeiling)
	}
	issued := now().Unix()
	if issued < 0 || issued > wire.MaxTime {
		return nil, fmt.Errorf("the clock is outside the contract's range")
	}
	out := values["--out"]
	if err := checkNewPath(out); err != nil {
		return nil, err
	}
	files, answer, err := devConfiguration(env, limit, uint64(issued))
	if err != nil {
		return nil, fmt.Errorf("dev init: %w", err)
	}
	// Mkdir fails on anything that is there, so nothing is written into a
	// directory that this run did not make.
	if err := os.Mkdir(out, 0o700); errors.Is(err, fs.ErrExist) {
		return nil, refuse(outputExists, "--out names something already")
	} else if err != nil {
		return nil, fmt.Errorf("dev init: %w", err)
	}
	if err := os.Mkdir(filepath.Join(out, recipientsDir), 0o700); err != nil {
		return nil, fmt.Errorf("dev init: the directory is incomplete: %v", err) //nolint:errorlint // A fault, whatever its cause.
	}
	for _, file := range files {
		if err := writeNewFile(filepath.Join(out, file.name), file.content); err != nil {
			return nil, fmt.Errorf("dev init: the directory is incomplete: %v", err) //nolint:errorlint // A fault, whatever its cause.
		}
		answer.Files = append(answer.Files, file.name)
	}
	return answer, nil
}

// devConfiguration makes the files in memory, and reads each one back as the
// programs will, so that nothing unreadable is written.
func devConfiguration(env environment, limit, issued uint64) ([]devFile, initialized, error) {
	var (
		files  []devFile
		answer initialized
		none   initialized
	)
	if env.random == nil {
		return nil, none, errors.New("no source of randomness")
	}
	signing := func(holder, purpose string) (publicKey, error) {
		key, err := crypto.GenerateSigningKey(env.random)
		if err != nil {
			return publicKey{}, fmt.Errorf("a %s key: %w", purpose, err)
		}
		files = append(files, devFile{name: holder + "." + purpose + ".seed", content: key.Seed()})
		return publicKey{holder: holder, purpose: purpose, algorithm: crypto.AlgEd25519, public: key.VerifyKey().Bytes()}, nil
	}
	recipient := func(holder, purpose string) (publicKey, error) {
		identity, err := crypto.GenerateIdentity()
		if err != nil {
			return publicKey{}, fmt.Errorf("a %s key: %w", purpose, err)
		}
		// The file is the key's text alone, with no line end.
		text := identity.SecretText()
		read, err := crypto.ParseIdentity(text)
		if err != nil {
			return publicKey{}, fmt.Errorf("a %s key: read back: %w", purpose, err)
		}
		if !bytes.Equal(read.PublicKey(), identity.PublicKey()) {
			return publicKey{}, fmt.Errorf("a %s key: read back: another key", purpose)
		}
		files = append(files, devFile{name: recipientsDir + "/" + holder + identitySuffix, content: []byte(text)})
		return publicKey{holder: holder, purpose: purpose, algorithm: crypto.AlgX25519, public: read.PublicKey()}, nil
	}

	authorizing, err1 := signing(devControl, appliance.AuthorizationSigning)
	manifests, err2 := signing(devSource, appliance.ManifestSigning)
	highReceipts, err3 := signing(devHighDrop, appliance.ReceiptSigningHigh)
	lowReceipts, err4 := signing(devLowDrop, appliance.ReceiptSigningLow)
	promoting, err5 := signing(devLowDrop, appliance.PromotionSigning)
	toHigh, err6 := recipient(devHighHolder, appliance.RecipientHigh)
	toLow, err7 := recipient(devLowHolder, appliance.RecipientLow)
	if err := errors.Join(err1, err2, err3, err4, err5, err6, err7); err != nil {
		return nil, none, err
	}

	for _, a := range []struct {
		id, role     string
		own, trusted []publicKey
	}{
		{devControl, appliance.Control, []publicKey{authorizing}, []publicKey{highReceipts, lowReceipts}},
		{devSource, appliance.Source, []publicKey{manifests}, []publicKey{authorizing, toHigh, toLow}},
		{devHighGateway, appliance.HighGateway, nil, []publicKey{manifests}},
		{devLowGateway, appliance.LowGateway, nil, []publicKey{manifests}},
		{devHighDrop, appliance.HighDrop, []publicKey{highReceipts}, []publicKey{manifests, lowReceipts, promoting}},
		{devLowDrop, appliance.LowDrop, []publicKey{lowReceipts, promoting}, []publicKey{manifests}},
	} {
		record, err := applianceRecord(a.id, a.role, limit, issued, a.own, a.trusted)
		if err != nil {
			return nil, none, fmt.Errorf("the record of %s: %w", a.id, err)
		}
		files = append(files, devFile{name: a.id + ".appliance", content: record})
		answer.Appliances = append(answer.Appliances, devAppliance{ApplianceID: a.id, Role: a.role})
	}

	release, err := releasePolicy()
	if err != nil {
		return nil, none, err
	}
	return append(files, devFile{name: policyFile, content: release}), answer, nil
}

// applianceRecord encodes a record 10 of the development environment.
func applianceRecord(id, role string, limit, issued uint64, own, trusted []publicKey) ([]byte, error) {
	ownEntries := []any{}
	for _, k := range own {
		entry, err := k.pairs(1)
		if err != nil {
			return nil, err
		}
		ownEntries = append(ownEntries, entry)
	}
	trustEntries := []any{}
	for _, k := range trusted {
		entry, err := k.pairs(2)
		if err != nil {
			return nil, err
		}
		trustEntries = append(trustEntries, append(wire.Map{{Key: uint64(1), Value: k.holder}}, entry...))
	}
	data, err := wire.Encode(wire.Map{
		{Key: uint64(0), Value: uint64(appliance.RecordType)},
		{Key: uint64(1), Value: uint64(wire.SchemaVersion)},
		{Key: uint64(2), Value: id},
		{Key: uint64(3), Value: role},
		{Key: uint64(4), Value: appliance.Development},
		{Key: uint64(5), Value: limit},
		{Key: uint64(6), Value: ownEntries},
		{Key: uint64(7), Value: trustEntries},
		{Key: uint64(8), Value: issued},
	})
	if err != nil {
		return nil, fmt.Errorf("encode: %v", err) //nolint:errorlint // A fault, not a refusal.
	}
	config, err := appliance.Parse(data)
	if err != nil {
		return nil, fmt.Errorf("read back: %v", err) //nolint:errorlint // A fault, not a refusal.
	}
	if err := errors.Join(onePurposePerKey(config), usableKeys(config)); err != nil {
		return nil, fmt.Errorf("read back: %v", err) //nolint:errorlint // A fault, not a refusal.
	}
	return data, nil
}

// releasePolicy is a synthetic test policy: it releases both routes for the
// development CONTROL, and marks LOW transfers for promotion (D-16,
// provisional). It decides no handling rule: D-13 is open.
func releasePolicy() ([]byte, error) {
	type rule struct {
		Issuers     []string `json:"issuers"`
		MaxValidity int      `json:"max_validity_seconds"`
		MaxAttempts int      `json:"max_attempts"`
		Promotable  *bool    `json:"promotable,omitempty"`
	}
	promotable := true
	data, err := json.MarshalIndent(struct {
		Version int             `json:"policy_version"`
		Purpose string          `json:"purpose"`
		Routes  map[string]rule `json:"routes"`
	}{1, "synthetic-test", map[string]rule{
		"HIGH": {Issuers: []string{devControl}, MaxValidity: devValidity, MaxAttempts: devAttempts},
		"LOW":  {Issuers: []string{devControl}, MaxValidity: devValidity, MaxAttempts: devAttempts, Promotable: &promotable},
	}}, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("the release policy: %w", err)
	}
	if _, err := policy.Parse(data); err != nil {
		return nil, fmt.Errorf("the release policy does not read back: %v", err) //nolint:errorlint // A fault, not a refusal.
	}
	return append(data, '\n'), nil
}
