package receipts

import (
	"fmt"

	"github.com/bearyjd/secure-transfer-platform/internal/authorization/wire"
	"github.com/bearyjd/secure-transfer-platform/internal/crypto"
)

const (
	receiptType = 7
	// ReceiptLimit is the limit of record 7, the whole envelope.
	ReceiptLimit = 1024
)

// The values of a receipt's ingest and outcome.
const (
	Direct   = "DIRECT"
	Promoted = "PROMOTED"

	Collected   = "COLLECTED"
	Duplicate   = "DUPLICATE"
	Quarantined = "QUARANTINED"
)

// Receipt is record 7, the cloud collection receipt.
type Receipt struct {
	TransferID          ID
	Receiver            string
	Collection          string
	Ingest              string
	OriginalRoute       string
	AuthorizationDigest crypto.Digest
	ManifestDigest      crypto.Digest
	CiphertextDigest    crypto.Digest
	ReceivedAt          uint64
	Outcome             string
	// PromotionDigest is there exactly when Ingest is PROMOTED.
	PromotionDigest *crypto.Digest
	// Reason is empty when absent. Only a QUARANTINED receipt has one.
	Reason string
}

// ReceiptKeys are the keys trusted to sign collection receipts, each for the
// one collection its purpose names. The zero value trusts nobody.
type ReceiptKeys struct {
	all        wire.KeySet
	collection map[crypto.KeyID]string
}

// NewReceiptKeys returns the keys trusted as receipt-signing-high and as
// receipt-signing-low. Either list may be empty. It refuses what
// wire.NewKeySet refuses, one key in both lists among it.
func NewReceiptKeys(high, low []wire.TrustedKey) (ReceiptKeys, error) {
	keys := ReceiptKeys{collection: map[crypto.KeyID]string{}}
	var all []wire.TrustedKey
	for _, list := range []struct {
		collection string
		keys       []wire.TrustedKey
	}{{High, high}, {Low, low}} {
		for _, k := range list.keys {
			kid, err := k.Key.KeyID()
			if err != nil {
				return ReceiptKeys{}, fmt.Errorf("receipt keys: %w", err)
			}
			keys.collection[kid] = list.collection
			all = append(all, k)
		}
	}
	var err error
	if keys.all, err = wire.NewKeySet(all); err != nil {
		return ReceiptKeys{}, fmt.Errorf("receipt keys: %w", err)
	}
	return keys, nil
}

// OpenReceipt runs the contract's steps for record 7, the signed envelope, with
// the trusted receipt keys.
func OpenReceipt(envelope []byte, keys ReceiptKeys) (Receipt, error) {
	signed, err := wire.OpenSigned(envelope, ReceiptLimit, keys.all)
	if err != nil {
		return Receipt{}, fmt.Errorf("receipt: %w", err)
	}
	var r Receipt
	err = wire.CheckRecord(signed.Payload, receiptType, []wire.Field{
		idField(2, &r.TransferID),
		applianceField(3, &r.Receiver),
		enumField(4, &r.Collection, High, Low),
		enumField(5, &r.Ingest, Direct, Promoted),
		enumField(6, &r.OriginalRoute, High, Low),
		digestField(7, &r.AuthorizationDigest),
		digestField(8, &r.ManifestDigest),
		digestField(9, &r.CiphertextDigest),
		timeField(10, &r.ReceivedAt),
		enumField(11, &r.Outcome, Collected, Duplicate, Quarantined),
		optionalDigestField(12, &r.PromotionDigest),
		{Key: 13, Check: func(value any) (err error) {
			r.Reason, err = wire.Text(value, reasonCode.MatchString)
			return err
		}},
	})
	if err != nil {
		return Receipt{}, fmt.Errorf("receipt: %w", err)
	}
	if err := r.consistent(); err != nil {
		return Receipt{}, fmt.Errorf("receipt: %w", err)
	}
	if r.Receiver != signed.Signer.ApplianceID || r.Collection != keys.collection[signed.KeyID] {
		return Receipt{}, fmt.Errorf("receipt: %w",
			wire.Refusef(wire.IssuerMismatch, "the receiver or the collection is not the signing key's"))
	}
	return r, nil
}

// consistent is step 13.
func (r Receipt) consistent() error {
	wrong := func(why string) error { return wire.Refusef(wire.Inconsistent, "%s", why) }
	switch {
	case r.Collection == Low && (r.Ingest != Direct || r.OriginalRoute != Low):
		return wrong("a LOW collection is direct and of a LOW transfer")
	case r.Ingest == Direct && r.OriginalRoute != r.Collection:
		return wrong("a direct collection is of its own route")
	case r.Ingest == Promoted && r.OriginalRoute != Low:
		return wrong("only a LOW transfer is promoted")
	case (r.Ingest == Promoted) != (r.PromotionDigest != nil):
		return wrong("a promotion digest goes with a promoted collection and no other")
	case r.Reason != "" && r.Outcome != Quarantined:
		return wrong("a reason goes with a quarantine only")
	}
	return nil
}

// SignReceipt returns the signed record 7 that says r. The key must be the
// receipt key of the collection and of the appliance that r names: a receipt
// that would not verify under it is an error and is not returned.
func SignReceipt(r Receipt, key crypto.SigningKey) ([]byte, error) {
	record := wire.Map{
		{Key: uint64(0), Value: uint64(receiptType)},
		{Key: uint64(1), Value: uint64(wire.SchemaVersion)},
		{Key: uint64(2), Value: r.TransferID[:]},
		{Key: uint64(3), Value: r.Receiver},
		{Key: uint64(4), Value: r.Collection},
		{Key: uint64(5), Value: r.Ingest},
		{Key: uint64(6), Value: r.OriginalRoute},
		{Key: uint64(7), Value: r.AuthorizationDigest[:]},
		{Key: uint64(8), Value: r.ManifestDigest[:]},
		{Key: uint64(9), Value: r.CiphertextDigest[:]},
		{Key: uint64(10), Value: r.ReceivedAt},
		{Key: uint64(11), Value: r.Outcome},
	}
	if r.PromotionDigest != nil {
		record = append(record, wire.Pair{Key: uint64(12), Value: r.PromotionDigest[:]})
	}
	if r.Reason != "" {
		record = append(record, wire.Pair{Key: uint64(13), Value: r.Reason})
	}
	envelope, err := sign(record, key, ReceiptLimit)
	if err != nil {
		return nil, fmt.Errorf("sign receipt: %w", err)
	}
	own := []wire.TrustedKey{{ApplianceID: r.Receiver, Key: key.VerifyKey()}}
	var keys ReceiptKeys
	if r.Collection == High {
		keys, err = NewReceiptKeys(own, nil)
	} else {
		keys, err = NewReceiptKeys(nil, own)
	}
	if err == nil {
		_, err = OpenReceipt(envelope, keys)
	}
	if err != nil {
		return nil, fmt.Errorf("sign receipt: %w", err)
	}
	return envelope, nil
}
