package crypto

import (
	"bytes"
	"crypto/ecdh"
	"encoding/base32"
	"errors"
	"fmt"
	"io"
	"strings"

	"filippo.io/age"
	"filippo.io/age/plugin"
)

const (
	// AlgX25519 is the contract's name for the recipient algorithm.
	AlgX25519 = "x25519"
	// PurposeRecipientHigh is the trust entry purpose of a HIGH recipient.
	PurposeRecipientHigh = "recipient-high"
	// PurposeRecipientLow is the trust entry purpose of a LOW recipient.
	PurposeRecipientLow = "recipient-low"
	// MaxRecipients bounds the recipients of one ciphertext, on both sides. It
	// is the number of trust entries one appliance record can hold.
	MaxRecipients = 64
)

const (
	// stanzaX25519 is the only age recipient stanza type accepted.
	stanzaX25519 = "X25519"
	// identityLength is the length of "AGE-SECRET-KEY-1", 52 characters of
	// key and 6 of checksum.
	identityLength = 74
	identityPrefix = "AGE-SECRET-KEY-1"
	// recipientPrefix starts a native age recipient; recipientKeyLength
	// characters of key and recipientCheckLength of checksum follow.
	recipientPrefix      = "age1"
	recipientKeyLength   = 52
	recipientCheckLength = 6
)

// Level is a protection level, written as the contract writes a route.
type Level string

// The two levels.
const (
	LevelHigh Level = "HIGH"
	LevelLow  Level = "LOW"
)

// Recipient is an X25519 public key that packages can be encrypted to,
// together with the level it was configured for. The zero value is refused.
type Recipient struct {
	level  Level
	public [PublicKeySize]byte
	age    *age.X25519Recipient
}

// NewRecipient returns the recipient described by a trust entry: purpose
// PurposeRecipientHigh or PurposeRecipientLow, algorithm AlgX25519 and a raw
// public key of PublicKeySize bytes. Any other form is refused, including age
// text encodings, SSH, plugin, passphrase and post-quantum recipients.
//
// The purpose is taken on trust: nothing in a public key says who holds it.
// Low-order points are refused by Encrypt.
func NewRecipient(purpose, alg string, publicKey []byte) (Recipient, error) {
	var level Level
	switch purpose {
	case PurposeRecipientHigh:
		level = LevelHigh
	case PurposeRecipientLow:
		level = LevelLow
	default:
		return Recipient{}, fmt.Errorf("recipient: unknown purpose: %w", ErrRecipient)
	}
	if alg != AlgX25519 {
		return Recipient{}, fmt.Errorf("recipient: algorithm is not %s: %w", AlgX25519, ErrRecipient)
	}
	if len(publicKey) != PublicKeySize {
		return Recipient{}, fmt.Errorf("recipient: key of %d bytes, want %d: %w", len(publicKey), PublicKeySize, ErrKey)
	}
	// X25519 ignores the top bit and reduces the rest modulo p = 2^255 - 19,
	// but age binds the bytes as written, so a file encrypted to a second
	// writing of a key could not be opened. Key generation writes only values
	// below p.
	if !belowP([PublicKeySize]byte(publicKey)) {
		return Recipient{}, fmt.Errorf("recipient: key is not canonically encoded: %w", ErrKey)
	}
	point, err := ecdh.X25519().NewPublicKey(publicKey)
	if err != nil {
		return Recipient{}, fmt.Errorf("recipient: %w: %w", ErrKey, err)
	}
	// age offers no constructor from raw bytes. Its own encoder and parser
	// make one, with no encoding written here.
	text, err := plugin.EncodeX25519Recipient(point) //nolint:staticcheck // Deprecated as not post-quantum; the keys stay X25519 until D-19 is decided.
	if err != nil {
		return Recipient{}, fmt.Errorf("recipient: encode: %w: %w", ErrKey, err)
	}
	parsed, err := age.ParseX25519Recipient(text) //nolint:staticcheck // Deprecated as not post-quantum; the keys stay X25519 until D-19 is decided.
	if err != nil {
		return Recipient{}, fmt.Errorf("recipient: parse: %w: %w", ErrKey, err)
	}
	return Recipient{level: level, public: [PublicKeySize]byte(publicKey), age: parsed}, nil
}

// belowP reports whether key, read as a little-endian number, is below
// p = 2^255 - 19, whose bytes are 0xed, thirty of 0xff and 0x7f.
func belowP(key [PublicKeySize]byte) bool {
	if top := key[PublicKeySize-1]; top != 0x7f {
		return top < 0x7f
	}
	for _, b := range key[1 : PublicKeySize-1] {
		if b != 0xff {
			return true
		}
	}
	return key[0] < 0xed
}

// Level returns the level the recipient was configured for.
func (r Recipient) Level() Level { return r.level }

// PublicKey returns a copy of the raw public key, nil for the zero value.
func (r Recipient) PublicKey() []byte {
	if r.age == nil {
		return nil
	}
	return bytes.Clone(r.public[:])
}

// Identity is an X25519 private key that can decrypt. The zero value decrypts
// nothing. Package fmt does not print the private key, under any verb, however
// the value is held.
type Identity struct {
	// A function for the reason given in SigningKey.
	secret func() *age.X25519Identity
	public [PublicKeySize]byte
}

// GenerateIdentity makes a new identity. Its randomness cannot be injected:
// filippo.io/age reads crypto/rand itself and offers no constructor from
// caller-chosen bytes.
func GenerateIdentity() (Identity, error) {
	generated, err := age.GenerateX25519Identity() //nolint:staticcheck // Deprecated as not post-quantum; the keys stay X25519 until D-19 is decided.
	if err != nil {
		return Identity{}, fmt.Errorf("generate identity: %w", err)
	}
	return newIdentity(generated)
}

// ParseIdentity parses one native age X25519 private key, exactly as
// "AGE-SECRET-KEY-1..." with nothing before or after it. Comments, line ends,
// several keys and every other kind of identity are refused. The error never
// quotes the input.
func ParseIdentity(text string) (Identity, error) {
	if len(text) != identityLength || !strings.HasPrefix(text, identityPrefix) {
		return Identity{}, fmt.Errorf("parse identity: not one X25519 identity: %w", ErrKey)
	}
	parsed, err := age.ParseX25519Identity(text)
	if err != nil {
		// age's error can quote characters of the key, so it is dropped.
		return Identity{}, fmt.Errorf("parse identity: %w", ErrKey)
	}
	return newIdentity(parsed)
}

// newIdentity reads the raw public key out of age's text form of it, which is
// the only form age gives. The 5-bit groups of that form are decoded by
// encoding/base32; the result is accepted only if age encodes it back to the
// same text, checksum included.
func newIdentity(id *age.X25519Identity) (Identity, error) {
	text := id.Recipient().String()
	data, ok := strings.CutPrefix(text, recipientPrefix)
	if !ok || len(data) != recipientKeyLength+recipientCheckLength {
		return Identity{}, fmt.Errorf("identity: unexpected public key form: %w", ErrKey)
	}
	groups := base32.NewEncoding("qpzry9x8gf2tvdw0s3jn54khce6mua7l").WithPadding(base32.NoPadding)
	public, err := groups.DecodeString(data[:recipientKeyLength])
	if err != nil {
		return Identity{}, fmt.Errorf("identity: public key: %w: %w", ErrKey, err)
	}
	check, err := NewRecipient(PurposeRecipientLow, AlgX25519, public)
	if err != nil {
		return Identity{}, fmt.Errorf("identity: public key: %w", err)
	}
	if check.age.String() != text {
		return Identity{}, fmt.Errorf("identity: public key does not encode back: %w", ErrKey)
	}
	return Identity{secret: func() *age.X25519Identity { return id }, public: check.public}, nil
}

// PublicKey returns a copy of the raw public key, nil for the zero value.
func (i Identity) PublicKey() []byte {
	if i.secret == nil {
		return nil
	}
	return bytes.Clone(i.public[:])
}

// SecretText returns the private key in age's text form, which ParseIdentity
// reads, for the code that stores keys. It is secret. It is empty for the zero
// value.
func (i Identity) SecretText() string {
	if i.secret == nil {
		return ""
	}
	return i.secret().String()
}

// Format says what the value is where fmt calls it, in place of the address of
// a function.
func (i Identity) Format(f fmt.State, _ rune) {
	_, _ = io.WriteString(f, "Identity(private)")
}

// Encrypt returns the age encryption of plaintext to every one of recipients,
// for a transfer on route. Like the manifest's rule (docs/PROTOCOL.md,
// section 3) it requires a recipient of the route's own level, and allows
// nothing but HIGH recipients on route HIGH, so route HIGH never produces a
// file a LOW recipient can open. A LOW route may add HIGH recipients or not:
// that is D-16, which this function does not decide. One key may appear only
// once, at one level.
//
// These checks rest on the route the caller gives and the level each recipient
// was constructed with. They cannot notice a HIGH transfer presented as LOW,
// or a LOW key configured as HIGH.
//
// The randomness cannot be injected: filippo.io/age reads crypto/rand itself.
// The same input therefore gives a different ciphertext each time.
//
// Neither plaintext nor the result is empty or larger than ParserCeiling.
func Encrypt(route Level, plaintext []byte, recipients []Recipient) ([]byte, error) {
	list, err := recipientsFor(route, recipients)
	if err != nil {
		return nil, fmt.Errorf("encrypt: %w", err)
	}
	if len(plaintext) == 0 {
		return nil, fmt.Errorf("encrypt: plaintext: %w", ErrEmpty)
	}
	if len(plaintext) > ParserCeiling {
		return nil, fmt.Errorf("encrypt: plaintext: %w", ErrTooLarge)
	}
	var out bytes.Buffer
	w, err := age.Encrypt(&out, list...)
	if err != nil {
		return nil, fmt.Errorf("encrypt: %w: %w", ErrRecipient, err)
	}
	if _, err := w.Write(plaintext); err != nil {
		return nil, fmt.Errorf("encrypt: write: %w", err)
	}
	if err := w.Close(); err != nil {
		return nil, fmt.Errorf("encrypt: close: %w", err)
	}
	if out.Len() > ParserCeiling {
		return nil, fmt.Errorf("encrypt: ciphertext: %w", ErrTooLarge)
	}
	return out.Bytes(), nil
}

// recipientsFor applies Encrypt's rules about the route and the recipients.
func recipientsFor(route Level, recipients []Recipient) ([]age.Recipient, error) {
	if route != LevelHigh && route != LevelLow {
		return nil, fmt.Errorf("unknown route: %w", ErrRoute)
	}
	if len(recipients) == 0 || len(recipients) > MaxRecipients {
		return nil, fmt.Errorf("%d recipients, want 1 to %d: %w", len(recipients), MaxRecipients, ErrRecipient)
	}
	list := make([]age.Recipient, 0, len(recipients))
	seen := make(map[[PublicKeySize]byte]bool, len(recipients))
	own := false
	for _, r := range recipients {
		if r.age == nil {
			return nil, fmt.Errorf("recipient was not constructed: %w", ErrRecipient)
		}
		if route == LevelHigh && r.level != LevelHigh {
			return nil, fmt.Errorf("route HIGH with a recipient that is not HIGH: %w", ErrRoute)
		}
		if seen[r.public] {
			return nil, fmt.Errorf("one key given twice: %w", ErrRecipient)
		}
		seen[r.public] = true
		own = own || r.level == route
		list = append(list, r.age)
	}
	if !own {
		return nil, fmt.Errorf("no recipient of the route's level: %w", ErrRoute)
	}
	return list, nil
}

// Decrypt returns the whole plaintext of an age file encrypted to identity, or
// an error and no plaintext. The file must be in age's binary form (not
// armored), no larger than ParserCeiling, with 1 to MaxRecipients recipient
// stanzas, all of them X25519, and nothing after its last chunk. An empty
// plaintext is refused.
//
// Success says the file is intact and was made for this identity. It says
// nothing about who made it: anyone with the public key can encrypt to it.
func Decrypt(ciphertext []byte, identity Identity) ([]byte, error) {
	if identity.secret == nil {
		return nil, fmt.Errorf("decrypt: %w", ErrKey)
	}
	if len(ciphertext) == 0 {
		return nil, fmt.Errorf("decrypt: ciphertext: %w", ErrEmpty)
	}
	if len(ciphertext) > ParserCeiling {
		return nil, fmt.Errorf("decrypt: ciphertext: %w", ErrTooLarge)
	}
	r, err := age.Decrypt(bytes.NewReader(ciphertext), x25519Only{identity.secret()})
	// ErrRecipient can only come from x25519Only, which age returns as is.
	if errors.Is(err, ErrRecipient) {
		return nil, fmt.Errorf("decrypt: %w", err)
	}
	if err != nil {
		// age's errors can quote header lines, so they are dropped.
		return nil, fmt.Errorf("decrypt: header: %w", ErrDecrypt)
	}
	// The plaintext is always shorter than the ciphertext, which bounds it.
	var out bytes.Buffer
	out.Grow(len(ciphertext) + bytes.MinRead)
	if _, err := out.ReadFrom(r); err != nil {
		return nil, fmt.Errorf("decrypt: payload: %w", ErrDecrypt)
	}
	if out.Len() == 0 {
		return nil, fmt.Errorf("decrypt: plaintext: %w", ErrEmpty)
	}
	return out.Bytes(), nil
}

// x25519Only is an age identity that refuses a whole file if any recipient
// stanza is of another type, or if there are too many, before using the key.
type x25519Only struct {
	identity *age.X25519Identity
}

// Unwrap implements age.Identity.
func (x x25519Only) Unwrap(stanzas []*age.Stanza) ([]byte, error) {
	if len(stanzas) > MaxRecipients {
		return nil, fmt.Errorf("%d recipient stanzas, at most %d: %w", len(stanzas), MaxRecipients, ErrRecipient)
	}
	for _, s := range stanzas {
		if s.Type != stanzaX25519 {
			return nil, fmt.Errorf("recipient stanza that is not %s: %w", stanzaX25519, ErrRecipient)
		}
	}
	return x.identity.Unwrap(stanzas)
}
