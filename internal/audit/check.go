package audit

import (
	"fmt"

	"github.com/bearyjd/secure-transfer-platform/internal/authorization/wire"
	"github.com/bearyjd/secure-transfer-platform/internal/crypto"
	"github.com/bearyjd/secure-transfer-platform/internal/receipts"
)

// The codes of a receipt that verifies and that no authorization accounts for
// (docs/ACCEPTANCE.md section 9.2; provisional, docs/requests/T-005.md item
// 15).
const (
	UnknownTransfer       wire.Code = "UNKNOWN_TRANSFER"
	AuthorizationMismatch wire.Code = "AUTHORIZATION_MISMATCH"
	RouteMismatch         wire.Code = "ROUTE_MISMATCH"
)

// Authorization is what a receipt is held against: an authorization this
// CONTROL issued.
type Authorization struct {
	// Route is receipts.High or receipts.Low.
	Route string
	// Digest is SHA-256 of the whole signed authorization.
	Digest crypto.Digest
}

// Issued holds the authorizations CONTROL issued, by transfer id. The caller
// has verified each under CONTROL's own keys: nothing here does.
type Issued map[receipts.ID]Authorization

// Check judges one receipt, in this order: it passes the contract's steps for
// record 7 under the trusted receipt keys; its transfer id is one of issued;
// its authorization digest is that authorization's; and its original route is
// that authorization's route. The error of a refusal carries the code of the
// first check that fails (wire.CodeOf), and no receipt comes with an error.
//
// It does not look at any time: CONTROL has no window to hold received_at to.
func Check(envelope []byte, keys receipts.ReceiptKeys, issued Issued) (receipts.Receipt, error) {
	none := receipts.Receipt{}
	r, err := receipts.OpenReceipt(envelope, keys)
	if err != nil {
		return none, err
	}
	refuse := func(code wire.Code, why string) (receipts.Receipt, error) {
		return none, fmt.Errorf("receipt: %w", wire.Refusef(code, "%s", why))
	}
	authorization, ok := issued[r.TransferID]
	switch {
	case !ok:
		return refuse(UnknownTransfer, "no authorization was issued for the transfer id")
	case r.AuthorizationDigest != authorization.Digest:
		return refuse(AuthorizationMismatch, "the receipt names another authorization")
	case r.OriginalRoute != authorization.Route:
		return refuse(RouteMismatch, "the original route is not the authorized one")
	}
	return r, nil
}
