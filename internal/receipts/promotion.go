package receipts

import (
	"fmt"

	"github.com/bearyjd/secure-transfer-platform/internal/authorization/wire"
	"github.com/bearyjd/secure-transfer-platform/internal/crypto"
)

const (
	promotionType = 8
	// PromotionLimit is the limit of record 8, the whole envelope.
	PromotionLimit = 1024
)

// The modes of a promotion record (D-17, which is provisional).
const (
	Automatic = "AUTOMATIC"
	Manual    = "MANUAL"
	Selective = "SELECTIVE"
)

// Promotion is record 8.
type Promotion struct {
	TransferID          ID
	Promoter            string
	Destination         string
	Mode                string
	PromotedAt          uint64
	AuthorizationDigest crypto.Digest
	ManifestDigest      crypto.Digest
	LowReceiptDigest    crypto.Digest
	// Approver is empty when absent.
	Approver string
}

// OpenPromotion runs the contract's steps for record 8, the signed envelope,
// with the keys trusted for promotion-signing.
func OpenPromotion(envelope []byte, keys wire.KeySet) (Promotion, error) {
	signed, err := wire.OpenSigned(envelope, PromotionLimit, keys)
	if err != nil {
		return Promotion{}, fmt.Errorf("promotion: %w", err)
	}
	var p Promotion
	err = wire.CheckRecord(signed.Payload, promotionType, []wire.Field{
		idField(2, &p.TransferID),
		applianceField(3, &p.Promoter),
		applianceField(4, &p.Destination),
		enumField(5, &p.Mode, Automatic, Manual, Selective),
		timeField(6, &p.PromotedAt),
		digestField(7, &p.AuthorizationDigest),
		digestField(8, &p.ManifestDigest),
		digestField(9, &p.LowReceiptDigest),
		{Key: 10, Check: func(value any) (err error) {
			p.Approver, err = wire.Text(value, wire.ValidOperatorID)
			return err
		}},
	})
	if err != nil {
		return Promotion{}, fmt.Errorf("promotion: %w", err)
	}
	switch {
	case p.Promoter == p.Destination:
		err = wire.Refusef(wire.Inconsistent, "an appliance does not promote to itself")
	case p.Mode == Manual && p.Approver == "":
		err = wire.Refusef(wire.Inconsistent, "a manual promotion has an approver")
	case p.Mode == Automatic && p.Approver != "":
		err = wire.Refusef(wire.Inconsistent, "an automatic promotion has no approver")
	case p.Promoter != signed.Signer.ApplianceID:
		err = wire.Refusef(wire.IssuerMismatch, "the promoter is not the signer's appliance")
	}
	if err != nil {
		return Promotion{}, fmt.Errorf("promotion: %w", err)
	}
	return p, nil
}

// SignPromotion returns the signed record 8 that says p. The key must be the
// promotion key of the promoter: a record that would not verify under it is an
// error and is not returned.
func SignPromotion(p Promotion, key crypto.SigningKey) ([]byte, error) {
	record := wire.Map{
		{Key: uint64(0), Value: uint64(promotionType)},
		{Key: uint64(1), Value: uint64(wire.SchemaVersion)},
		{Key: uint64(2), Value: p.TransferID[:]},
		{Key: uint64(3), Value: p.Promoter},
		{Key: uint64(4), Value: p.Destination},
		{Key: uint64(5), Value: p.Mode},
		{Key: uint64(6), Value: p.PromotedAt},
		{Key: uint64(7), Value: p.AuthorizationDigest[:]},
		{Key: uint64(8), Value: p.ManifestDigest[:]},
		{Key: uint64(9), Value: p.LowReceiptDigest[:]},
	}
	if p.Approver != "" {
		record = append(record, wire.Pair{Key: uint64(10), Value: p.Approver})
	}
	envelope, err := sign(record, key, PromotionLimit)
	if err != nil {
		return nil, fmt.Errorf("sign promotion: %w", err)
	}
	keys, err := wire.NewKeySet([]wire.TrustedKey{{ApplianceID: p.Promoter, Key: key.VerifyKey()}})
	if err == nil {
		_, err = OpenPromotion(envelope, keys)
	}
	if err != nil {
		return nil, fmt.Errorf("sign promotion: %w", err)
	}
	return envelope, nil
}
