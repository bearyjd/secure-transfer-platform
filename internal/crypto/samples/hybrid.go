package samples

import (
	"bytes"
	"fmt"
	"io"

	"filippo.io/age"

	"github.com/bearyjd/secure-transfer-platform/internal/crypto"
)

// NameHybrid is the name of the hybrid post-quantum module.
const NameHybrid = "age-hybrid-mlkem768x25519"

// stanzaHybrid is the one recipient stanza type this module opens.
const stanzaHybrid = "mlkem768x25519"

// NewHybrid returns the module that uses age v1.4.0's own hybrid recipients
// (ML-KEM-768 with X25519): age.GenerateHybridIdentity and
// age.ParseHybridRecipient. A Recipient's Text is age's "age1pq1..." form.
// PROVISIONAL: D-19 says hybrid post-quantum only after a person's review.
func NewHybrid() Cipher { return hybrid{} }

type hybrid struct{}

type hybridIdentity struct{ id func() *age.HybridIdentity }

func (hybridIdentity) Module() string { return NameHybrid }
func (i hybridIdentity) Recipient() Recipient {
	return Recipient{Module: NameHybrid, Text: i.id().Recipient().String()}
}
func (hybridIdentity) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, "Identity(private)") }

func (hybrid) Info() Info {
	return Info{Name: NameHybrid, Foundations: []string{"module-lattice", "elliptic-curve"}, StrengthBits: 128, PostQuantum: true}
}

func (hybrid) Name() string { return NameHybrid }

func (hybrid) NewIdentity() (Identity, error) {
	id, err := age.GenerateHybridIdentity()
	if err != nil {
		return nil, fmt.Errorf("%s: generate identity: %w", NameHybrid, err)
	}
	return &hybridIdentity{id: func() *age.HybridIdentity { return id }}, nil
}

func (hybrid) Seal(plaintext []byte, recipients []Recipient) ([]byte, error) {
	if len(recipients) == 0 || len(recipients) > crypto.MaxRecipients {
		return nil, fmt.Errorf("%s: seal: %d recipients, want 1 to %d: %w", NameHybrid, len(recipients), crypto.MaxRecipients, ErrRecipient)
	}
	list := make([]age.Recipient, 0, len(recipients))
	seen := make(map[string]bool, len(recipients))
	for _, r := range recipients {
		if err := checkModule(NameHybrid, r.Module); err != nil {
			return nil, fmt.Errorf("%s: seal: recipient: %w", NameHybrid, err)
		}
		// age's error can quote the text, so it is dropped.
		parsed, err := age.ParseHybridRecipient(r.Text)
		if err != nil {
			return nil, fmt.Errorf("%s: seal: recipient does not parse: %w", NameHybrid, ErrRecipient)
		}
		if seen[parsed.String()] {
			return nil, fmt.Errorf("%s: seal: one recipient given twice: %w", NameHybrid, ErrRecipient)
		}
		seen[parsed.String()] = true
		list = append(list, parsed)
	}
	if len(plaintext) == 0 {
		return nil, fmt.Errorf("%s: seal: plaintext: %w", NameHybrid, ErrEmpty)
	}
	if len(plaintext) > crypto.ParserCeiling {
		return nil, fmt.Errorf("%s: seal: plaintext: %w", NameHybrid, ErrTooLarge)
	}
	var out bytes.Buffer
	w, err := age.Encrypt(&out, list...)
	if err != nil {
		return nil, fmt.Errorf("%s: seal: %w", NameHybrid, ErrRecipient)
	}
	if _, err := w.Write(plaintext); err != nil {
		return nil, fmt.Errorf("%s: seal: write: %w", NameHybrid, err)
	}
	if err := w.Close(); err != nil {
		return nil, fmt.Errorf("%s: seal: close: %w", NameHybrid, err)
	}
	if out.Len() > crypto.ParserCeiling {
		return nil, fmt.Errorf("%s: seal: ciphertext: %w", NameHybrid, ErrTooLarge)
	}
	return out.Bytes(), nil
}

func (hybrid) Open(ciphertext []byte, identity Identity) ([]byte, error) {
	id, ok := identity.(*hybridIdentity)
	if !ok || id == nil {
		return nil, fmt.Errorf("%s: open: identity: %w", NameHybrid, identityError(NameHybrid, identity))
	}
	if len(ciphertext) == 0 {
		return nil, fmt.Errorf("%s: open: ciphertext: %w", NameHybrid, ErrEmpty)
	}
	if len(ciphertext) > crypto.ParserCeiling {
		return nil, fmt.Errorf("%s: open: ciphertext: %w", NameHybrid, ErrTooLarge)
	}
	r, err := age.Decrypt(bytes.NewReader(ciphertext), hybridOnly{id.id()})
	if err != nil {
		// age's errors can quote header lines, so they are dropped.
		return nil, fmt.Errorf("%s: open: header: %w", NameHybrid, ErrDecrypt)
	}
	// The plaintext is shorter than the ciphertext, which bounds it.
	var out bytes.Buffer
	out.Grow(len(ciphertext) + bytes.MinRead)
	if _, err := out.ReadFrom(r); err != nil {
		return nil, fmt.Errorf("%s: open: payload: %w", NameHybrid, ErrDecrypt)
	}
	if out.Len() == 0 {
		return nil, fmt.Errorf("%s: open: plaintext: %w", NameHybrid, ErrEmpty)
	}
	return out.Bytes(), nil
}

// hybridOnly refuses a whole file with too many recipient stanzas, or any of
// another type, before the key is used.
type hybridOnly struct{ identity *age.HybridIdentity }

// Unwrap implements age.Identity.
func (h hybridOnly) Unwrap(stanzas []*age.Stanza) ([]byte, error) {
	if len(stanzas) > crypto.MaxRecipients {
		return nil, ErrRecipient
	}
	for _, s := range stanzas {
		if s.Type != stanzaHybrid {
			return nil, ErrRecipient
		}
	}
	return h.identity.Unwrap(stanzas)
}
