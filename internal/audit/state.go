package audit

import "github.com/bearyjd/secure-transfer-platform/internal/receipts"

// State is what the recorded receipts show of a transfer
// (docs/ACCEPTANCE.md section 9.3; provisional, docs/requests/T-005.md item
// 16).
type State string

// The states, in the order of the table: a transfer is in the first that holds.
const (
	// Conflict: two HIGH receipts with outcome COLLECTED differ in the
	// manifest digest or the ciphertext digest.
	Conflict State = "CONFLICT"
	// Reconciled: a HIGH receipt with outcome COLLECTED.
	Reconciled State = "RECONCILED"
	// Quarantined: a receipt with outcome QUARANTINED.
	Quarantined State = "QUARANTINED"
	// LowCollected: a LOW receipt with outcome COLLECTED.
	LowCollected State = "LOW_COLLECTED"
	// AwaitingReceipt: none of the above.
	AwaitingReceipt State = "AWAITING_RECEIPT"
)

// stateOf reads the state from the receipts of one transfer, all of which
// passed Check. The order of the receipts does not matter. It is not exported,
// so that no state is read from receipts nobody checked.
func stateOf(recorded []receipts.Receipt) State {
	var high *receipts.Receipt
	quarantined, low := false, false
	for i, r := range recorded {
		switch {
		case r.Outcome == receipts.Quarantined:
			quarantined = true
		case r.Outcome != receipts.Collected:
			// A DUPLICATE receipt changes nothing.
		case r.Collection == receipts.Low:
			low = true
		case r.Collection != receipts.High:
			// No receipt that passed Check is of another collection.
		case high == nil:
			high = &recorded[i]
		case r.ManifestDigest != high.ManifestDigest || r.CiphertextDigest != high.CiphertextDigest:
			return Conflict
		}
	}
	switch {
	case high != nil:
		return Reconciled
	case quarantined:
		return Quarantined
	case low:
		return LowCollected
	}
	return AwaitingReceipt
}
