// Package receiptstest makes synthetic packages and keys for tests. The keys
// are generated when a test runs.
package receiptstest

import (
	"testing"

	"github.com/bearyjd/secure-transfer-platform/internal/authorization/wire"
	"github.com/bearyjd/secure-transfer-platform/internal/crypto"
	"github.com/bearyjd/secure-transfer-platform/internal/receipts"
)

// The synthetic appliances.
const (
	Source   = "source-01"
	HighDrop = "high-drop-01"
	LowDrop  = "low-drop-01"
	// Now is the time the tests check at.
	Now = uint64(1_800_000_000)
)

// Key returns a new signing key.
func Key(t testing.TB) crypto.SigningKey {
	t.Helper()
	key, err := crypto.GenerateSigningKey(crypto.Random())
	if err != nil {
		t.Fatalf("generate a key: %v", err)
	}
	return key
}

// Trust returns the key as one an appliance trusts.
func Trust(appliance string, key crypto.SigningKey) []wire.TrustedKey {
	return []wire.TrustedKey{{ApplianceID: appliance, Key: key.VerifyKey()}}
}

// KeySet returns the set that holds the one key of the appliance.
func KeySet(t testing.TB, appliance string, key crypto.SigningKey) wire.KeySet {
	t.Helper()
	set, err := wire.NewKeySet(Trust(appliance, key))
	if err != nil {
		t.Fatalf("key set: %v", err)
	}
	return set
}

// ID returns a synthetic transfer id that differs for every n.
func ID(n byte) receipts.ID {
	return receipts.ID{0: 1, 6: 0x70, 8: 0x80, 15: n}
}

// Package returns a record 4 whose manifest, signed by the key, names the
// route, the recipients and exactly this ciphertext.
func Package(t testing.TB, key crypto.SigningKey, id receipts.ID, route string, recipients []string,
	ciphertext []byte) []byte {
	t.Helper()
	return PackageOfSize(t, key, id, route, recipients, ciphertext, uint64(len(ciphertext)))
}

// PackageOfSize is Package with a manifest that names this ciphertext_size,
// which need not be the length of the ciphertext.
func PackageOfSize(t testing.TB, key crypto.SigningKey, id receipts.ID, route string, recipients []string,
	ciphertext []byte, size uint64) []byte {
	t.Helper()
	digest, err := crypto.Sum(ciphertext)
	if err != nil {
		t.Fatalf("digest: %v", err)
	}
	list := []any{}
	for _, r := range recipients {
		list = append(list, r)
	}
	authorization := make([]byte, crypto.DigestSize)
	authorization[0] = id[15]
	payload := encode(t, wire.Map{
		{Key: uint64(0), Value: uint64(3)},
		{Key: uint64(1), Value: uint64(1)},
		{Key: uint64(2), Value: id[:]},
		{Key: uint64(3), Value: Source},
		{Key: uint64(4), Value: route},
		{Key: uint64(5), Value: authorization},
		{Key: uint64(6), Value: Now - 100},
		{Key: uint64(7), Value: digest[:]},
		{Key: uint64(8), Value: size},
		{Key: uint64(9), Value: list},
	})
	envelope, err := wire.Sign(payload, key, receipts.ManifestLimit)
	if err != nil {
		t.Fatalf("sign the manifest: %v", err)
	}
	manifest, err := wire.Decode(envelope, receipts.ManifestLimit)
	if err != nil {
		t.Fatalf("decode the manifest: %v", err)
	}
	return encode(t, wire.Map{
		{Key: uint64(0), Value: uint64(4)},
		{Key: uint64(1), Value: uint64(1)},
		{Key: uint64(2), Value: manifest},
		{Key: uint64(3), Value: ciphertext},
	})
}

// Bundle returns the bundle LOW-DROP, with these keys, would send HIGH-DROP for
// a LOW package, and the package opened.
func Bundle(t testing.TB, manifestKey, receiptKey, promotionKey crypto.SigningKey, pkg []byte) receipts.Bundle {
	t.Helper()
	opened, err := receipts.OpenPackage(pkg, KeySet(t, Source, manifestKey))
	if err != nil {
		t.Fatalf("open the package: %v", err)
	}
	m := opened.Manifest
	receipt, err := receipts.SignReceipt(receipts.Receipt{
		TransferID: m.TransferID, Receiver: LowDrop, Collection: receipts.Low, Ingest: receipts.Direct,
		OriginalRoute: receipts.Low, AuthorizationDigest: m.AuthorizationDigest, ManifestDigest: m.Digest,
		CiphertextDigest: m.CiphertextDigest, ReceivedAt: Now - 30, Outcome: receipts.Collected,
	}, receiptKey)
	if err != nil {
		t.Fatalf("sign the receipt: %v", err)
	}
	digest, err := crypto.Sum(receipt)
	if err != nil {
		t.Fatalf("digest: %v", err)
	}
	promotion, err := receipts.SignPromotion(receipts.Promotion{
		TransferID: m.TransferID, Promoter: LowDrop, Destination: HighDrop, Mode: receipts.Automatic,
		PromotedAt: Now - 20, AuthorizationDigest: m.AuthorizationDigest, ManifestDigest: m.Digest,
		LowReceiptDigest: digest,
	}, promotionKey)
	if err != nil {
		t.Fatalf("sign the promotion: %v", err)
	}
	return receipts.Bundle{Package: pkg, Receipt: receipt, Promotion: promotion}
}

func encode(t testing.TB, item any) []byte {
	t.Helper()
	out, err := wire.Encode(item)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	return out
}
