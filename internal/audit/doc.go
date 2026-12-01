// Package audit is CONTROL's accountability: it reads the list of receipts a
// drop serves, judges each receipt against the authorizations CONTROL issued,
// keeps those that pass and says what they show of a transfer
// (docs/ACCEPTANCE.md sections 9.2 and 9.3).
//
// A transfer is RECONCILED only where a collection receipt of HIGH, signed
// under a trusted receipt-signing-high key, names its id, the digest of its
// authorization and its route, and says COLLECTED. Nothing else reconciles:
// not time, not a submission record, not a gateway's receipt and not what any
// peer says without such a signature. No state says delivered.
//
// Everything fails closed. A receipt that fails a check is not kept. A ledger
// that holds anything this package cannot verify again, under the keys trusted
// now, is not opened: leaving a receipt out could hide a conflict.
//
// It writes no audit event (record 9): see docs/requests/T-100.md.
//
// No primitive is implemented here. Digests and signature verification are
// those of internal/crypto, through internal/receipts.
package audit
