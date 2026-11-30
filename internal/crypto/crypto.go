// Package crypto is the only place the services reach cryptography: Ed25519
// signatures, age encryption to X25519 recipients, and SHA-256. It calls the
// Go standard library and filippo.io/age. No primitive is implemented here.
//
// Every function fails closed: an input of the wrong size, kind or form is an
// error, and no partial result is returned with it. Errors name what was
// wrong, never the bytes of a key, a ciphertext or a plaintext. Inputs larger
// than ParserCeiling are refused.
//
// What this package does not decide, and whose job it is:
//
//   - The configured transfer limit (D-08) is policy, checked by SOURCE and
//     the receivers (docs/PROTOCOL.md, "Parser ceiling and configured limit").
//   - Which key may sign which record, and that the record names the key's
//     appliance (verification steps 5 and 14), belongs to the code that
//     verifies records. Building the COSE_Sign1 bytes that are signed belongs
//     to the code that encodes records.
//   - Which transfer is HIGH or LOW, whether a LOW package is also encrypted
//     to HIGH (D-16), and that a key configured as a HIGH recipient really is
//     held by HIGH, belong to SOURCE and its configuration. Encrypt only
//     refuses recipient lists that contradict the route it is given.
//   - How keys are made, stored, rotated and revoked is D-19, which is open.
//
// Nothing here reads a clock. GenerateSigningKey takes its randomness from the
// caller. GenerateIdentity and Encrypt cannot: see their comments.
package crypto

import "errors"

// ParserCeiling is the contract's parser-ceiling (schemas/common.cddl): the
// largest message, data, plaintext or ciphertext any function here accepts.
const ParserCeiling = 64 << 20

// The reasons an operation fails. Test for them with errors.Is.
var (
	// ErrTooLarge reports an input or result above ParserCeiling.
	ErrTooLarge = errors.New("larger than the parser ceiling")
	// ErrEmpty reports an empty plaintext or ciphertext.
	ErrEmpty = errors.New("empty input")
	// ErrKey reports a key of the wrong size, algorithm or encoding, or a key
	// value that was never constructed.
	ErrKey = errors.New("invalid key")
	// ErrSignature reports a signature that does not verify.
	ErrSignature = errors.New("signature does not verify")
	// ErrDigest reports a digest that is malformed or does not match.
	ErrDigest = errors.New("digest does not match")
	// ErrRecipient reports a recipient, or a ciphertext recipient stanza, of
	// an unknown or unusable form, or an unacceptable number of them.
	ErrRecipient = errors.New("invalid recipient")
	// ErrRoute reports a route and a list of recipients that contradict each
	// other.
	ErrRoute = errors.New("recipients do not fit the route")
	// ErrDecrypt reports a ciphertext that cannot be decrypted and
	// authenticated in full with the given identity.
	ErrDecrypt = errors.New("cannot decrypt")
)
