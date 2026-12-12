package samples

import (
	"encoding/hex"
	"fmt"
	"io"

	"github.com/bearyjd/secure-transfer-platform/internal/crypto"
)

// NameX25519 is the name of the classic module.
const NameX25519 = "age-x25519"

// NewX25519 returns the module that wraps what internal/crypto does today:
// age X25519 recipients. A Recipient's Text is the 64 hex digits of the raw
// public key, the form of a trust entry, not age's text form.
func NewX25519() Cipher { return x25519{} }

type x25519 struct{}

type x25519Identity struct{ id func() crypto.Identity }

func (x25519Identity) Module() string { return NameX25519 }
func (i x25519Identity) Recipient() Recipient {
	return Recipient{Module: NameX25519, Text: hex.EncodeToString(i.id().PublicKey())}
}
func (x25519Identity) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, "Identity(private)") }

func (x25519) Info() Info {
	return Info{Name: NameX25519, Foundations: []string{"elliptic-curve"}, StrengthBits: 128, PostQuantum: false}
}

func (x25519) Name() string { return NameX25519 }

func (x25519) NewIdentity() (Identity, error) {
	id, err := crypto.GenerateIdentity()
	if err != nil {
		return nil, fmt.Errorf("%s: %w", NameX25519, err)
	}
	return &x25519Identity{id: func() crypto.Identity { return id }}, nil
}

func (x25519) Seal(plaintext []byte, recipients []Recipient) ([]byte, error) {
	list := make([]crypto.Recipient, 0, len(recipients))
	for _, r := range recipients {
		if err := checkModule(NameX25519, r.Module); err != nil {
			return nil, fmt.Errorf("%s: seal: recipient: %w", NameX25519, err)
		}
		raw, err := hex.DecodeString(r.Text)
		if err != nil {
			return nil, fmt.Errorf("%s: seal: recipient is not hex: %w", NameX25519, ErrRecipient)
		}
		rec, err := crypto.NewRecipient(crypto.PurposeRecipientLow, crypto.AlgX25519, raw)
		if err != nil {
			return nil, fmt.Errorf("%s: seal: %w", NameX25519, err)
		}
		list = append(list, rec)
	}
	out, err := crypto.Encrypt(crypto.LevelLow, plaintext, list)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", NameX25519, err)
	}
	return out, nil
}

func (x25519) Open(ciphertext []byte, identity Identity) ([]byte, error) {
	id, ok := identity.(*x25519Identity)
	if !ok || id == nil {
		return nil, fmt.Errorf("%s: open: identity: %w", NameX25519, identityError(NameX25519, identity))
	}
	out, err := crypto.Decrypt(ciphertext, id.id())
	if err != nil {
		return nil, fmt.Errorf("%s: %w", NameX25519, err)
	}
	return out, nil
}

// identityError says why identity is not one of module name's: another
// module's, or nil or of no known kind.
func identityError(name string, identity Identity) error {
	if identity == nil {
		return ErrKey
	}
	return checkModuleOrWrong(name, identity.Module())
}

// checkModuleOrWrong is checkModule for a value known to be of the wrong Go
// type: even a matching tag does not make it this module's.
func checkModuleOrWrong(name, got string) error {
	if err := checkModule(name, got); err != nil {
		return err
	}
	return ErrKey
}
