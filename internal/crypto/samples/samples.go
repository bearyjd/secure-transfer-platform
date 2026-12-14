// Package samples holds EXAMPLE cryptographic modules behind two small
// interfaces, Cipher (seal to recipients, open with an identity) and Signer
// (sign, verify). PROVISIONAL. It needs a person's cryptographic review.
//
// What this package is not: no program imports it (only its own tests do); no
// person has reviewed it; nothing selects it; it changes no wire format, key
// size, schema or golden vector; it is not for production use. It exists so
// that a module can be compared and replaced without touching a caller. The
// recommendation behind it is D-19: X25519 age recipients for synthetic data
// now, hybrid post-quantum later, after a person's review.
//
// No primitive is written here. Every module calls internal/crypto or one
// library function of filippo.io/age or the Go standard library.
//
// # The contract of a module
//
// A module is a value of Cipher or Signer. Whoever writes a replacement must
// keep this contract, and samplestest.CheckCipher and samplestest.CheckSigner
// test it; a replacement is accepted for review only if one call of each
// passes.
//
// Cipher:
//
//   - Name is non-empty and the same on every call. It tags every Recipient
//     and Identity the module makes. Info().Name equals it, Foundations is
//     not empty and StrengthBits is above zero.
//   - NewIdentity returns a fresh Identity whose Module is Name and whose
//     Recipient has Module equal to Name.
//   - Seal returns a ciphertext that Open returns the plaintext of when given
//     the identity of any one of the recipients. Plaintext of 0 bytes, or of
//     more than crypto.ParserCeiling, is refused (ErrEmpty, ErrTooLarge), as
//     are no recipients, more than crypto.MaxRecipients and the same
//     recipient twice (ErrRecipient). A Recipient of another module is refused
//     with ErrWrongModule, a zero Recipient with ErrKey. A text that does not
//     parse is ErrRecipient.
//   - Open returns the whole plaintext, or an error and a nil result: never
//     part of a plaintext. An Identity of another module is ErrWrongModule, a
//     nil or zero one ErrKey, an empty ciphertext ErrEmpty, one over the
//     ceiling ErrTooLarge, and anything that does not decrypt and authenticate
//     in full (wrong identity, truncated, changed, extended, made by another
//     module) ErrDecrypt or ErrRecipient. Success says the data is intact and
//     was made for this identity; it says nothing about who made it.
//
// Signer:
//
//   - Name, NewKey and the Module tags follow the same rule as for Cipher.
//   - Sign returns a signature that Verify accepts under the key's VerifyKey
//     and for the same message. An empty message is allowed; one over the
//     ceiling is ErrTooLarge. A key of another module is ErrWrongModule, a
//     nil one ErrKey.
//   - Verify returns nil only for a valid signature. A bad one is ErrSignature
//     (ErrTooLarge for a message over the ceiling), a VerifyKey of another
//     module ErrWrongModule, a malformed or zero one ErrKey.
//
// Every module, for both:
//
//   - fails closed: any doubt is an error, with no partial result;
//   - never puts a key, a plaintext or a ciphertext in an error or in what fmt
//     prints of an Identity or SigningKey (they print only a fixed word);
//   - never changes or keeps its arguments, and returns slices that share no
//     memory with them;
//   - reads no clock, and takes randomness only from an io.Reader given at
//     construction where its library allows it. The age modules cannot: age
//     reads crypto/rand itself;
//   - never refuses to fail on a recipient or key it does not understand by
//     falling back to another algorithm. A module has exactly one algorithm;
//   - keeps no global state.
//
// Routes (HIGH and LOW) are not modeled. The X25519 module calls
// crypto.Encrypt on route LOW with LOW recipients, so these samples are for
// synthetic data only and must not be used to carry a HIGH transfer.
package samples

import (
	"errors"

	"github.com/bearyjd/secure-transfer-platform/internal/crypto"
)

// The reasons a module fails. These are the ones of internal/crypto, which
// modules wrap, plus ErrWrongModule. Test with errors.Is.
var (
	ErrTooLarge  = crypto.ErrTooLarge
	ErrEmpty     = crypto.ErrEmpty
	ErrKey       = crypto.ErrKey
	ErrSignature = crypto.ErrSignature
	ErrRecipient = crypto.ErrRecipient
	ErrDecrypt   = crypto.ErrDecrypt
	// ErrWrongModule reports a key, recipient or identity made by another
	// module. A module never tries to use it.
	ErrWrongModule = errors.New("made by another module")
	// ErrBelowPolicy reports a module whose Info is below the Policy asked
	// for, or a name nobody registered. Nothing falls back to another module.
	ErrBelowPolicy = errors.New("module does not meet the policy")
)

// Info is what a module claims about itself, for a person to check and for
// Policy to test. Every field is a CLAIM taken from the documentation of the
// library behind the module. Nothing here was verified, and no field says an
// algorithm is safe or broken.
type Info struct {
	// Name is the module's name; the same as Name().
	Name string
	// Foundations lists the mathematical problems the module's security
	// rests on, so that modules of different foundations can be told apart,
	// for example "elliptic-curve" or "module-lattice". A hybrid lists all.
	Foundations []string
	// StrengthBits is the classical security strength the library documents
	// for the module, in bits, the lowest of its parts for a hybrid.
	StrengthBits int
	// PostQuantum is whether the library documents the module as meant to
	// resist a quantum computer. A hybrid is true only if every part that
	// must be broken to read the data is.
	PostQuantum bool
}

// Policy is a minimum a module must meet to be selected. The zero value
// accepts any module.
type Policy struct {
	MinStrengthBits    int
	RequirePostQuantum bool
}

// Allows reports whether info meets the policy.
func (p Policy) Allows(info Info) bool {
	return info.StrengthBits >= p.MinStrengthBits && (!p.RequirePostQuantum || info.PostQuantum)
}

// Recipient is the public half of an identity, as text a configuration can
// hold. Module says which module reads Text.
type Recipient struct {
	Module string
	Text   string
}

// Identity is a private key that can open. Its Format method must print only
// a fixed word. A module accepts only identities it made.
type Identity interface {
	Module() string
	Recipient() Recipient
}

// Cipher is a module that seals to recipients and opens with an identity.
type Cipher interface {
	Name() string
	Info() Info
	NewIdentity() (Identity, error)
	Seal(plaintext []byte, recipients []Recipient) ([]byte, error)
	Open(ciphertext []byte, identity Identity) ([]byte, error)
}

// VerifyKey is a public signature key. Module says which module reads Bytes.
type VerifyKey struct {
	Module string
	Bytes  []byte
}

// SigningKey is a private signature key. Its Format method must print only a
// fixed word. A module accepts only keys it made.
type SigningKey interface {
	Module() string
	VerifyKey() VerifyKey
}

// Signer is a module that signs and verifies.
type Signer interface {
	Name() string
	Info() Info
	NewKey() (SigningKey, error)
	Sign(key SigningKey, message []byte) ([]byte, error)
	Verify(key VerifyKey, message, signature []byte) error
}

// checkModule says how a value tagged with got is refused by module want.
func checkModule(want, got string) error {
	switch got {
	case want:
		return nil
	case "":
		return ErrKey
	}
	return ErrWrongModule
}
