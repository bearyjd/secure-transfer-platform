// Package retrieval opens an export of a drop offline: it reads the two files,
// verifies the receipt, verifies the package, decrypts it and verifies the
// sealed contents (docs/ACCEPTANCE.md sections 12.2 and 13, provisional,
// docs/requests/T-150.md). Which keys it trusts and what it decrypts with are
// cryptographic choices that a person has to review.
//
// The three parts are behind small interfaces, so each can be replaced alone:
// ExportReader, ReceiptVerifier and PackageOpener. The caller runs them in that
// order, which is that of section 13.1, and writes nothing unless all of them
// accept. Nothing here writes a file, opens a connection or reads a clock, and
// nothing here says that a transfer was delivered.
//
// A refusal carries a code (wire.CodeOf). Errors name what was wrong, never the
// content of a record, a plaintext or a key.
package retrieval

import "github.com/bearyjd/secure-transfer-platform/internal/authorization/wire"

// The codes of the opener that are not those of the contract's verification
// order.
const (
	ConfigInvalid         wire.Code = "CONFIG_INVALID"
	ProductionRefused     wire.Code = "PRODUCTION_REFUSED"
	ExportInvalid         wire.Code = "EXPORT_INVALID"
	NotCollected          wire.Code = "NOT_COLLECTED"
	PackageOverLimit      wire.Code = "PACKAGE_OVER_LIMIT"
	ReceiptMismatch       wire.Code = "RECEIPT_MISMATCH"
	CannotDecrypt         wire.Code = "CANNOT_DECRYPT"
	AuthorizationMismatch wire.Code = "AUTHORIZATION_MISMATCH"
)
