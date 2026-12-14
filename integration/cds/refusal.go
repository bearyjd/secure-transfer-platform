package cds

import "fmt"

// Code is why something was refused. It is a code, never a sentence, a path or
// content.
type Code string

// The codes of docs/ACCEPTANCE.md section 4.
const (
	CodeConfigInvalid         Code = "CONFIG_INVALID"
	CodeBadRoute              Code = "BAD_ROUTE"
	CodeBadTransferID         Code = "BAD_TRANSFER_ID"
	CodeFlowUnavailable       Code = "FLOW_UNAVAILABLE"
	CodeAlreadyPending        Code = "ALREADY_PENDING"
	CodeNotRegular            Code = "NOT_REGULAR"
	CodePackageEmpty          Code = "PACKAGE_EMPTY"
	CodePackageOverLimit      Code = "PACKAGE_OVER_LIMIT"
	CodeSizeMismatch          Code = "SIZE_MISMATCH"
	CodeSpoolUnavailable      Code = "SPOOL_UNAVAILABLE"
	CodeDestUnavailable       Code = "DEST_UNAVAILABLE"
	CodeQuarantineUnavailable Code = "QUARANTINE_UNAVAILABLE"
	CodeBadName               Code = "BAD_NAME"
	CodeConflict              Code = "CONFLICT"
)

// Codes that docs/ACCEPTANCE.md does not fix. Submit gives them when the flow's
// rejected/ or sent/ directory already holds the transfer and the Submission
// does not allow that directory. Refusing by default is PROVISIONAL
// (docs/requests/T-030.md).
const (
	CodeAlreadyRejected  Code = "ALREADY_REJECTED"
	CodeAlreadySubmitted Code = "ALREADY_SUBMITTED"
)

// Refusal is the error of a request that was refused, as opposed to one that
// could not be carried out. Find it with errors.As.
type Refusal struct {
	// Code is the first check that failed.
	Code Code
	// detail says more, for people. It is not part of any interface.
	detail string
}

func (r *Refusal) Error() string {
	if r.detail == "" {
		return "refused: " + string(r.Code)
	}
	return "refused: " + string(r.Code) + ": " + r.detail
}

func refuse(code Code, format string, a ...any) *Refusal {
	return &Refusal{Code: code, detail: fmt.Sprintf(format, a...)}
}
