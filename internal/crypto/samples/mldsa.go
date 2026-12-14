package samples

import (
	"crypto/mldsa"
	"fmt"
	"io"

	"github.com/bearyjd/secure-transfer-platform/internal/crypto"
)

// NameMLDSA65 is the name of the ML-DSA-65 signature module.
const NameMLDSA65 = "ml-dsa-65"

// mldsaContext separates these sample signatures from any other use of a key.
const mldsaContext = "stp-samples-v0"

// NewMLDSA65 returns a sample signature module on the Go standard library's
// crypto/mldsa (FIPS 204), parameter set ML-DSA-65. The private key is made
// from a 32-byte seed read from random. A SAMPLE for later substitution only:
// the project signs with Ed25519, and no decision selects this. It rests on
// module lattices, as the hybrid cipher's ML-KEM part does, so it is not a
// second foundation.
func NewMLDSA65(random io.Reader) Signer { return mldsaSigner{random: random} }

type mldsaSigner struct{ random io.Reader }

type mldsaKey struct{ key func() *mldsa.PrivateKey }

func (mldsaKey) Module() string { return NameMLDSA65 }
func (k mldsaKey) VerifyKey() VerifyKey {
	return VerifyKey{Module: NameMLDSA65, Bytes: k.key().PublicKey().Bytes()}
}
func (mldsaKey) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, "SigningKey(private)") }

func (mldsaSigner) Name() string { return NameMLDSA65 }

func (mldsaSigner) Info() Info {
	// FIPS 204 gives ML-DSA-65 security category 3; 192 bits is the usual
	// reading of it and is a claim, not a measurement.
	return Info{Name: NameMLDSA65, Foundations: []string{"module-lattice"}, StrengthBits: 192, PostQuantum: true}
}

func (s mldsaSigner) NewKey() (SigningKey, error) {
	if s.random == nil {
		return nil, fmt.Errorf("%s: new key: no source of randomness: %w", NameMLDSA65, ErrKey)
	}
	seed := make([]byte, mldsa.PrivateKeySize)
	if _, err := io.ReadFull(s.random, seed); err != nil {
		return nil, fmt.Errorf("%s: new key: read randomness: %w", NameMLDSA65, err)
	}
	k, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed)
	if err != nil {
		return nil, fmt.Errorf("%s: new key: %w", NameMLDSA65, ErrKey)
	}
	return &mldsaKey{key: func() *mldsa.PrivateKey { return k }}, nil
}

func (mldsaSigner) Sign(key SigningKey, message []byte) ([]byte, error) {
	k, ok := key.(*mldsaKey)
	if !ok || k == nil {
		return nil, fmt.Errorf("%s: sign: key: %w", NameMLDSA65, identityKeyError(NameMLDSA65, key))
	}
	if len(message) > crypto.ParserCeiling {
		return nil, fmt.Errorf("%s: sign: %w", NameMLDSA65, ErrTooLarge)
	}
	sig, err := k.key().SignDeterministic(message, &mldsa.Options{Context: mldsaContext})
	if err != nil {
		return nil, fmt.Errorf("%s: sign: %w", NameMLDSA65, ErrKey)
	}
	return sig, nil
}

func (mldsaSigner) Verify(key VerifyKey, message, signature []byte) error {
	if err := checkModule(NameMLDSA65, key.Module); err != nil {
		return fmt.Errorf("%s: verify: key: %w", NameMLDSA65, err)
	}
	params := mldsa.MLDSA65()
	if len(key.Bytes) != params.PublicKeySize() {
		return fmt.Errorf("%s: verify: key of %d bytes: %w", NameMLDSA65, len(key.Bytes), ErrKey)
	}
	pk, err := mldsa.NewPublicKey(params, key.Bytes)
	if err != nil {
		return fmt.Errorf("%s: verify: key: %w", NameMLDSA65, ErrKey)
	}
	if len(message) > crypto.ParserCeiling {
		return fmt.Errorf("%s: verify: %w", NameMLDSA65, ErrTooLarge)
	}
	if len(signature) != params.SignatureSize() {
		return fmt.Errorf("%s: verify: signature of %d bytes: %w", NameMLDSA65, len(signature), ErrSignature)
	}
	if err := mldsa.Verify(pk, message, signature, &mldsa.Options{Context: mldsaContext}); err != nil {
		return fmt.Errorf("%s: verify: %w", NameMLDSA65, ErrSignature)
	}
	return nil
}
