package samples

import (
	"fmt"
	"io"

	"github.com/bearyjd/secure-transfer-platform/internal/crypto"
)

// NameEd25519 is the name of the classic signature module.
const NameEd25519 = "ed25519"

// NewEd25519 returns the module that wraps what internal/crypto signs with
// today. Randomness for NewKey is read from random.
func NewEd25519(random io.Reader) Signer { return ed25519Signer{random: random} }

type ed25519Signer struct{ random io.Reader }

type ed25519Key struct{ key func() crypto.SigningKey }

func (ed25519Key) Module() string { return NameEd25519 }
func (k ed25519Key) VerifyKey() VerifyKey {
	return VerifyKey{Module: NameEd25519, Bytes: k.key().VerifyKey().Bytes()}
}
func (ed25519Key) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, "SigningKey(private)") }

func (ed25519Signer) Name() string { return NameEd25519 }

func (ed25519Signer) Info() Info {
	return Info{Name: NameEd25519, Foundations: []string{"elliptic-curve"}, StrengthBits: 128, PostQuantum: false}
}

func (s ed25519Signer) NewKey() (SigningKey, error) {
	k, err := crypto.GenerateSigningKey(s.random)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", NameEd25519, err)
	}
	return &ed25519Key{key: func() crypto.SigningKey { return k }}, nil
}

func (ed25519Signer) Sign(key SigningKey, message []byte) ([]byte, error) {
	k, ok := key.(*ed25519Key)
	if !ok || k == nil {
		return nil, fmt.Errorf("%s: sign: key: %w", NameEd25519, identityKeyError(NameEd25519, key))
	}
	sig, err := k.key().Sign(message)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", NameEd25519, err)
	}
	return sig, nil
}

func (ed25519Signer) Verify(key VerifyKey, message, signature []byte) error {
	if err := checkModule(NameEd25519, key.Module); err != nil {
		return fmt.Errorf("%s: verify: key: %w", NameEd25519, err)
	}
	vk, err := crypto.NewVerifyKey(crypto.AlgEd25519, key.Bytes)
	if err != nil {
		return fmt.Errorf("%s: %w", NameEd25519, err)
	}
	if err := vk.Verify(message, signature); err != nil {
		return fmt.Errorf("%s: %w", NameEd25519, err)
	}
	return nil
}

// identityKeyError is identityError for a signing key.
func identityKeyError(name string, key SigningKey) error {
	if key == nil {
		return ErrKey
	}
	return checkModuleOrWrong(name, key.Module())
}
