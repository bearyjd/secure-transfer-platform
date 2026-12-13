package retrieval

import (
	"github.com/bearyjd/secure-transfer-platform/internal/authorization/wire"
	"github.com/bearyjd/secure-transfer-platform/internal/receipts"
)

// ReceiptVerifier decides whether a receipt shows that the drop collected a
// package.
type ReceiptVerifier interface {
	// VerifyReceipt returns the receipt of the signed record, only if it
	// verifies and its outcome is COLLECTED.
	VerifyReceipt(envelope []byte) (receipts.Receipt, error)
}

// dropReceipts verifies with the drop's own receipt keys and no other.
type dropReceipts struct{ keys receipts.ReceiptKeys }

// VerifyReceipt runs steps 6 and 7 of docs/ACCEPTANCE.md section 13.1.
func (v *dropReceipts) VerifyReceipt(envelope []byte) (receipts.Receipt, error) {
	r, err := receipts.OpenReceipt(envelope, v.keys)
	if err != nil {
		return receipts.Receipt{}, err
	}
	if r.Outcome != receipts.Collected {
		return receipts.Receipt{}, wire.Refusef(NotCollected, "the receipt's outcome is not COLLECTED")
	}
	return r, nil
}
