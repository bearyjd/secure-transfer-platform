package main

import (
	"encoding/hex"
	"fmt"

	"github.com/bearyjd/secure-transfer-platform/internal/authorization"
	"github.com/bearyjd/secure-transfer-platform/internal/authorization/appliance"
	"github.com/bearyjd/secure-transfer-platform/internal/authorization/wire"
	"github.com/bearyjd/secure-transfer-platform/internal/crypto"
	"github.com/bearyjd/secure-transfer-platform/internal/fileio"
	"github.com/bearyjd/secure-transfer-platform/internal/receipts"
)

func digestText(d crypto.Digest) string { return hex.EncodeToString(d[:]) }

// verifiedAuthorization is what a signed authorization says. The provenance and
// the operator are left out: no output carries them.
type verifiedAuthorization struct {
	TransferID          string `json:"transfer_id"`
	Route               string `json:"route"`
	Issuer              string `json:"issuer"`
	IssuedAt            uint64 `json:"issued_at"`
	ExpiresAt           uint64 `json:"expires_at"`
	AuthorizationDigest string `json:"authorization_digest"`
	KeyID               string `json:"kid"`
}

func authorizationLine(r authorization.Record) verifiedAuthorization {
	return verifiedAuthorization{
		TransferID: r.TransferID.String(), Route: string(r.Route), Issuer: r.Issuer,
		IssuedAt: r.IssuedAt, ExpiresAt: r.ExpiresAt,
		AuthorizationDigest: digestText(r.Digest), KeyID: hex.EncodeToString(r.KeyID[:]),
	}
}

// authorizationVerify checks a signed authorization as SOURCE checks one before
// anything else: signature, issuer and time window, under the keys of a SOURCE's
// appliance file. It does not detect replay and applies no release policy, so it
// does not say that SOURCE would send the transfer.
func authorizationVerify(values map[string]string, env environment) (any, error) {
	now, chosen, err := clockOf(values, env)
	if err != nil {
		return nil, err
	}
	_, data, err := loadAppliance(values[flagAppliance])
	if err != nil {
		return nil, err
	}
	verifier, err := authorization.NewVerifier(data, authorization.Clock{Now: now, Test: chosen})
	if err != nil {
		return nil, err
	}
	envelope, err := fileio.ReadCut(values["--authorization"], authorization.Limit)
	if err != nil {
		return nil, fmt.Errorf("the authorization file: %w", err)
	}
	record, err := verifier.Verify(envelope)
	if err != nil {
		return nil, err
	}
	return authorizationLine(record), nil
}

type inspected struct {
	TransferID          string   `json:"transfer_id"`
	Source              string   `json:"source"`
	Route               string   `json:"route"`
	Recipients          []string `json:"recipients"`
	ProcessedAt         uint64   `json:"processed_at"`
	AuthorizationDigest string   `json:"authorization_digest"`
	ManifestDigest      string   `json:"manifest_digest"`
	CiphertextDigest    string   `json:"ciphertext_digest"`
	CiphertextSize      uint64   `json:"ciphertext_size"`
	PackageDigest       string   `json:"package_digest"`
	PackageSize         int      `json:"package_size"`
}

// packageInspect verifies a package, record 4, under the manifest-signing keys
// the appliance file trusts and within its size limit, and prints what the
// signed manifest says. It decrypts nothing.
func packageInspect(values map[string]string, _ environment) (any, error) {
	config, _, err := loadAppliance(values[flagAppliance])
	if err != nil {
		return nil, err
	}
	trusted, err := trustedKeys(config, appliance.ManifestSigning)
	if err != nil {
		return nil, err
	}
	keys, err := wire.NewKeySet(trusted)
	if err != nil {
		return nil, refuse(configInvalid, "%v", err)
	}
	data, err := fileio.ReadCut(values["--package"], wire.ParserCeiling)
	if err != nil {
		return nil, fmt.Errorf("the package file: %w", err)
	}
	// Over the parser ceiling, the contract's own refusal follows.
	if len(data) <= wire.ParserCeiling && uint64(len(data)) > config.MaxPackageSize {
		return nil, refuse(packageOverLimit, "the package is over the appliance's limit")
	}
	opened, err := receipts.OpenPackage(data, keys)
	if err != nil {
		return nil, err
	}
	digest, err := crypto.Sum(data)
	if err != nil {
		return nil, fmt.Errorf("the package: %w", err)
	}
	m := opened.Manifest
	return inspected{
		TransferID: m.TransferID.String(), Source: m.Source, Route: m.Route, Recipients: m.Recipients,
		ProcessedAt: m.ProcessedAt, AuthorizationDigest: digestText(m.AuthorizationDigest),
		ManifestDigest: digestText(m.Digest), CiphertextDigest: digestText(m.CiphertextDigest),
		CiphertextSize: m.CiphertextSize, PackageDigest: digestText(digest), PackageSize: len(data),
	}, nil
}

type verifiedReceipt struct {
	TransferID          string `json:"transfer_id"`
	Receiver            string `json:"receiver"`
	Collection          string `json:"collection"`
	Ingest              string `json:"ingest"`
	OriginalRoute       string `json:"original_route"`
	Outcome             string `json:"outcome"`
	Reason              string `json:"reason,omitempty"`
	ReceivedAt          uint64 `json:"received_at"`
	AuthorizationDigest string `json:"authorization_digest"`
	ManifestDigest      string `json:"manifest_digest"`
	CiphertextDigest    string `json:"ciphertext_digest"`
	PromotionDigest     string `json:"promotion_digest,omitempty"`
}

// receiptVerify verifies a signed collection receipt, record 7, under the
// receipt keys the appliance file trusts. It compares it with no authorization
// and records nothing: it reconciles no transfer.
func receiptVerify(values map[string]string, _ environment) (any, error) {
	config, _, err := loadAppliance(values[flagAppliance])
	if err != nil {
		return nil, err
	}
	high, err := trustedKeys(config, appliance.ReceiptSigningHigh)
	if err != nil {
		return nil, err
	}
	low, err := trustedKeys(config, appliance.ReceiptSigningLow)
	if err != nil {
		return nil, err
	}
	keys, err := receipts.NewReceiptKeys(high, low)
	if err != nil {
		return nil, refuse(configInvalid, "%v", err)
	}
	envelope, err := fileio.ReadCut(values["--receipt"], receipts.ReceiptLimit)
	if err != nil {
		return nil, fmt.Errorf("the receipt file: %w", err)
	}
	r, err := receipts.OpenReceipt(envelope, keys)
	if err != nil {
		return nil, err
	}
	answer := verifiedReceipt{
		TransferID: r.TransferID.String(), Receiver: r.Receiver, Collection: r.Collection, Ingest: r.Ingest,
		OriginalRoute: r.OriginalRoute, Outcome: r.Outcome, Reason: r.Reason, ReceivedAt: r.ReceivedAt,
		AuthorizationDigest: digestText(r.AuthorizationDigest), ManifestDigest: digestText(r.ManifestDigest),
		CiphertextDigest: digestText(r.CiphertextDigest),
	}
	if r.PromotionDigest != nil {
		answer.PromotionDigest = digestText(*r.PromotionDigest)
	}
	return answer, nil
}
