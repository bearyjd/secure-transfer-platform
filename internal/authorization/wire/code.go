// Package wire applies the rules of docs/PROTOCOL.md that every shared record
// has in common: the deterministic CBOR profile, the checks of a record's
// fields, the signed envelope, and the reason codes of the verification order.
// The packages that hold one record each are built on it.
//
// Everything here fails closed: an input that breaks a rule is refused with
// the code of the first step of the verification order that it fails, and no
// partial result is returned with the error. Errors name what was wrong, never
// the content of a record.
//
// No primitive is implemented here. Digests, key identifiers, signing and
// verification are those of internal/crypto.
package wire

import (
	"errors"
	"fmt"
)

// Code is a reason code (the contract's reason-code).
type Code string

// The codes of PROTOCOL.md's verification order, in the order of its steps.
const (
	TooLarge           Code = "TOO_LARGE"
	Malformed          Code = "MALFORMED"
	NonCanonical       Code = "NON_CANONICAL"
	Envelope           Code = "ENVELOPE"
	UntrustedKey       Code = "UNTRUSTED_KEY"
	BadSignature       Code = "BAD_SIGNATURE"
	WrongRecord        Code = "WRONG_RECORD"
	UnsupportedVersion Code = "UNSUPPORTED_VERSION"
	UnknownField       Code = "UNKNOWN_FIELD"
	MissingField       Code = "MISSING_FIELD"
	BadValue           Code = "BAD_VALUE"
	Inconsistent       Code = "INCONSISTENT"
	IssuerMismatch     Code = "ISSUER_MISMATCH"
)

// Error is a refusal: a reason code and what was wrong.
type Error struct {
	Code  Code
	cause error
}

// Refusef returns a refusal with the code. The message must not hold any
// content of the refused input. A %w verb keeps the wrapped error reachable.
func Refusef(code Code, format string, a ...any) error {
	return &Error{Code: code, cause: fmt.Errorf(format, a...)}
}

// Error returns the code and what was wrong.
func (e *Error) Error() string {
	if e.cause == nil {
		return string(e.Code)
	}
	return string(e.Code) + ": " + e.cause.Error()
}

// Unwrap returns what was wrong.
func (e *Error) Unwrap() error { return e.cause }

// CodeOf returns the code of the outermost refusal in err's chain, and false
// if there is none.
func CodeOf(err error) (Code, bool) {
	var refusal *Error
	if !errors.As(err, &refusal) {
		return "", false
	}
	return refusal.Code, true
}
