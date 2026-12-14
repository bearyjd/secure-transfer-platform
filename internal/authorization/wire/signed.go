package wire

import (
	"bytes"
	"errors"
	"fmt"

	"github.com/bearyjd/secure-transfer-platform/internal/crypto"
)

const (
	// algEdDSA is the COSE algorithm EdDSA, -8, as a Negative.
	algEdDSA = Negative(7)
	// Keys of the protected header.
	headerAlg = uint64(1)
	headerKID = uint64(4)
	// context is the first item of what a signature covers (RFC 9052).
	context = "Signature1"
	// envelopeItems is the length of a COSE_Sign1 array.
	envelopeItems = 4
)

// TrustedKey is a key whose signatures count, and the appliance it belongs to.
type TrustedKey struct {
	ApplianceID string
	Key         crypto.VerifyKey
}

// KeySet holds the keys trusted for one purpose, found by their identifiers.
// The zero value trusts nobody. A KeySet is not changed after it is made.
type KeySet struct {
	keys map[crypto.KeyID]TrustedKey
}

// NewKeySet returns the set of the keys, which are the trusted keys of one
// purpose. It refuses an entry without a usable key or with a bad appliance id,
// and two entries with one identifier. The identifier is derived from the key.
// Where the keys come from, and that they are trusted for the purpose, is the
// caller's business: it must be trusted configuration, never the data that is
// being verified.
func NewKeySet(keys []TrustedKey) (KeySet, error) {
	set := KeySet{keys: make(map[crypto.KeyID]TrustedKey, len(keys))}
	for i, k := range keys {
		if !ValidApplianceID(k.ApplianceID) {
			return KeySet{}, fmt.Errorf("trusted key %d: bad appliance id", i)
		}
		kid, err := k.Key.KeyID()
		if err != nil {
			return KeySet{}, fmt.Errorf("trusted key %d: %w", i, err)
		}
		if _, twice := set.keys[kid]; twice {
			return KeySet{}, fmt.Errorf("trusted key %d: %w", i, errors.New("key identifier given twice"))
		}
		set.keys[kid] = k
	}
	return set, nil
}

// Signed is a signed record whose signature verified under a trusted key. Its
// payload has passed steps 2 and 3 and nothing more: what it says has not been
// checked.
type Signed struct {
	// Payload is the decoded payload.
	Payload any
	// Signer is the trusted key that signed, and KeyID its identifier.
	Signer TrustedKey
	KeyID  crypto.KeyID
}

// OpenSigned runs steps 1 to 7 of the verification order on a signed record of
// at most limit bytes: the envelope is a COSE_Sign1_Tagged with exactly the
// protected header {1: -8, 4: kid}, the kid is in trusted, the signature
// verifies, and only then is the payload decoded. The caller runs the later
// steps on the payload, step 14 (the record names the signer's appliance)
// included.
func OpenSigned(data []byte, limit int, trusted KeySet) (Signed, error) {
	item, err := Decode(data, limit)
	if err != nil {
		return Signed{}, err
	}
	protected, payload, signature, kid, err := openEnvelope(item)
	if err != nil {
		return Signed{}, err
	}
	signer, ok := trusted.keys[kid]
	if !ok {
		return Signed{}, Refusef(UntrustedKey, "the signer's key is not trusted for this record")
	}
	message, err := signedMessage(protected, payload)
	if err != nil {
		return Signed{}, Refusef(BadSignature, "%w", err)
	}
	if err := signer.Key.Verify(message, signature); err != nil {
		return Signed{}, Refusef(BadSignature, "%w", err)
	}
	content, err := Decode(payload, limit)
	if err != nil {
		return Signed{}, fmt.Errorf("payload: %w", err)
	}
	return Signed{Payload: content, Signer: signer, KeyID: kid}, nil
}

// openEnvelope is step 4.
func openEnvelope(item any) (protected, payload, signature []byte, kid crypto.KeyID, err error) {
	refuse := func(why string) ([]byte, []byte, []byte, crypto.KeyID, error) {
		return nil, nil, nil, crypto.KeyID{}, Refusef(Envelope, "%s", why)
	}
	tag, ok := item.(Tag)
	if !ok || tag.Number != signedTag {
		return refuse("not a tagged signed record")
	}
	parts, ok := tag.Content.([]any)
	if !ok || len(parts) != envelopeItems {
		return refuse("not an array of four items")
	}
	protected, ok1 := parts[0].([]byte)
	unprotected, ok2 := parts[1].(Map)
	payload, ok3 := parts[2].([]byte)
	signature, ok4 := parts[3].([]byte)
	if !ok1 || !ok3 || !ok4 {
		return refuse("protected header, payload and signature are not all byte strings")
	}
	if !ok2 || len(unprotected) != 0 {
		return refuse("the unprotected header is not an empty map")
	}
	if len(signature) != crypto.SignatureSize {
		return refuse("the signature has the wrong length")
	}
	// The protected header must be the one encoding of {1: -8, 4: kid}: take
	// the identifier from where that encoding has it, and compare the whole.
	if len(protected) < crypto.KeyIDSize {
		return refuse("the protected header is not the expected one")
	}
	copy(kid[:], protected[len(protected)-crypto.KeyIDSize:])
	want, err := protectedHeader(kid)
	if err != nil || !bytes.Equal(protected, want) {
		return refuse("the protected header is not the expected one")
	}
	return protected, payload, signature, kid, nil
}

func protectedHeader(kid crypto.KeyID) ([]byte, error) {
	return Encode(Map{{Key: headerAlg, Value: algEdDSA}, {Key: headerKID, Value: kid[:]}})
}

// signedMessage is what a signature covers: the Sig_structure with no external
// data.
func signedMessage(protected, payload []byte) ([]byte, error) {
	return Encode([]any{context, protected, []byte{}, payload})
}

// Sign returns the signed record that holds the payload, which must be one item
// of the profile, signed by the key. It checks nothing about what the payload
// says. The result is at most limit bytes.
func Sign(payload []byte, key crypto.SigningKey, limit int) ([]byte, error) {
	if _, err := Decode(payload, limit); err != nil {
		return nil, fmt.Errorf("sign: payload: %w", err)
	}
	kid, err := key.VerifyKey().KeyID()
	if err != nil {
		return nil, fmt.Errorf("sign: %w", err)
	}
	protected, err := protectedHeader(kid)
	if err != nil {
		return nil, fmt.Errorf("sign: %w", err)
	}
	message, err := signedMessage(protected, payload)
	if err != nil {
		return nil, fmt.Errorf("sign: %w", err)
	}
	signature, err := key.Sign(message)
	if err != nil {
		return nil, fmt.Errorf("sign: %w", err)
	}
	envelope, err := Encode(Tag{Number: signedTag, Content: []any{protected, Map{}, payload, signature}})
	if err != nil {
		return nil, fmt.Errorf("sign: %w", err)
	}
	if len(envelope) > limit {
		return nil, fmt.Errorf("sign: %w", Refusef(TooLarge, "%d bytes, limit %d", len(envelope), limit))
	}
	return envelope, nil
}
