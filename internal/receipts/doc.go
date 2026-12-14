// Package receipts reads and writes the records of docs/PROTOCOL.md that the
// cloud side works with: the package (record 4) with its signed manifest
// (record 3), the collection receipt (record 7), the promotion record (record
// 8) with the bundle that carries it and the checks of section 8a, and the
// audit event (record 9).
//
// Everything that parses input fails closed: an input that breaks a rule is
// refused with the code of the first step of the contract's verification order
// that it fails, and no record is returned with the error.
//
// A receipt says that a drop collected, saw again or held apart a package.
// Only a receipt that OpenReceipt accepts under a trusted key shows anything,
// and nothing here calls a package delivered.
//
// No primitive is implemented here. Digests, signing and verification are those
// of internal/crypto.
package receipts
