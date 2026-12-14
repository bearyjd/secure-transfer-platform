package records

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	mathrand "math/rand/v2"
	"slices"
	"testing"
)

// Record types, key purposes, roles, environments and routes of the contract.
const (
	AuthorizationType = 1
	ProvenanceType    = 2
	ManifestType      = 3
	ApplianceType     = 10

	// AuthorizationLimit and ApplianceLimit are the parser's limits for a
	// whole record 1 envelope and a record 10.
	AuthorizationLimit = 1024
	ApplianceLimit     = 65536
	// ParserCeiling is the largest size the contract allows anywhere.
	ParserCeiling = 67108864
	// MaxTime is the largest time the contract allows.
	MaxTime = 253402300799

	AuthorizationSigning = "authorization-signing"
	ManifestSigning      = "manifest-signing"
	ReceiptSigningHigh   = "receipt-signing-high"
	ReceiptSigningLow    = "receipt-signing-low"
	PromotionSigning     = "promotion-signing"
	RecipientHigh        = "recipient-high"
	RecipientLow         = "recipient-low"

	Ed25519 = "ed25519"
	X25519  = "x25519"

	Control     = "CONTROL"
	Source      = "SOURCE"
	HighGateway = "HIGH-GATEWAY"
	LowGateway  = "LOW-GATEWAY"
	HighDrop    = "HIGH-DROP"
	LowDrop     = "LOW-DROP"

	Development = "development"
	Test        = "test"
	Production  = "production"

	High = "HIGH"
	Low  = "LOW"
)

// Algorithm is the algorithm the contract gives a key purpose.
func Algorithm(purpose string) string {
	if purpose == RecipientHigh || purpose == RecipientLow {
		return X25519
	}
	return Ed25519
}

// KID is the contract's key identifier: the first 16 bytes of SHA-256 over the
// raw public key.
func KID(public []byte) []byte {
	sum := sha256.Sum256(public)
	return slices.Clone(sum[:16])
}

// SigningKey is an Ed25519 key a test made.
type SigningKey struct {
	// Public is the raw 32-byte public key.
	Public  []byte
	private ed25519.PrivateKey
}

// NewSigningKey makes a key from the system's random source. Its private half
// stays in the test process.
func NewSigningKey(t testing.TB) SigningKey {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("make a signing key: %v", err)
	}
	return SigningKey{Public: public, private: private}
}

// KeyFromSeed returns the key with a seed. It serves to check this package
// against the golden vectors, whose seeds are published; such a key is never
// configured into a program under test.
func KeyFromSeed(seed []byte) SigningKey {
	private := ed25519.NewKeyFromSeed(seed)
	return SigningKey{Public: slices.Clone(private[ed25519.SeedSize:]), private: private}
}

// KID is the key's identifier.
func (k SigningKey) KID() []byte { return KID(k.Public) }

// Sign signs a message as it stands.
func (k SigningKey) Sign(message []byte) []byte { return ed25519.Sign(k.private, message) }

// NewRecipientKey returns the public half of a new X25519 key, for a case that
// opens nothing: the private half is dropped. A test that opens packages makes
// its keys with package ageopen.
func NewRecipientKey(t testing.TB) []byte {
	t.Helper()
	private, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("make a recipient key: %v", err)
	}
	return private.PublicKey().Bytes()
}

// Protected is the protected header of a signed record: {1: -8, 4: kid}.
func Protected(kid []byte) []byte { return Encode(Map{{1, -8}, {4, kid}}) }

// SigStructure is what the signature of a signed record covers.
func SigStructure(protected, payload []byte) []byte {
	return Encode([]any{"Signature1", protected, []byte{}, payload})
}

// Parts is a signed record taken apart. Each field is an item as Encode takes
// it, so that a test can put anything in any place.
type Parts struct {
	Protected, Unprotected, Payload, Signature any
}

// Envelope encodes the parts as a tagged COSE_Sign1.
func (p Parts) Envelope() []byte {
	return Encode(Tag{18, []any{p.Protected, p.Unprotected, p.Payload, p.Signature}})
}

// SignParts signs payload as the key, under the kid given, which need not be
// the key's.
func (k SigningKey) SignParts(kid, payload []byte) Parts {
	protected := Protected(kid)
	return Parts{
		Protected: protected, Unprotected: Map{}, Payload: payload,
		Signature: k.Sign(SigStructure(protected, payload)),
	}
}

// SignPayload returns the signed record holding these payload bytes, as the key.
func (k SigningKey) SignPayload(payload []byte) []byte {
	return k.SignParts(k.KID(), payload).Envelope()
}

// TransferID is a UUIDv7.
type TransferID [16]byte

// NewTransferID returns a UUIDv7 that depends only on the seed, so that a test
// makes the same ids in every run.
func NewTransferID(seed string) TransferID {
	sum := sha256.Sum256([]byte("transfer id: " + seed))
	var id TransferID
	// A plausible time in milliseconds, then the version and the variant.
	binary.BigEndian.PutUint64(id[:8], 0x019f0000_00000000|uint64(binary.BigEndian.Uint32(sum[12:])))
	copy(id[6:], sum[:10])
	id[6] = 0x70 | id[6]&0x0f
	id[8] = 0x80 | id[8]&0x3f
	return id
}

// String is the 36-character lowercase text form.
func (id TransferID) String() string {
	h := hex.EncodeToString(id[:])
	return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}

// Content returns n bytes that depend only on the seed and n, different from
// one place to the next so that a part, or a change anywhere, shows.
func Content(seed string, n int) []byte {
	// A generator with a fixed seed: nothing here is a secret or a key.
	source := mathrand.NewChaCha8(sha256.Sum256(fmt.Appendf(nil, "content %d %s", n, seed)))
	out := make([]byte, n+8)
	for i := 0; i < n; i += 8 {
		binary.LittleEndian.PutUint64(out[i:], source.Uint64())
	}
	return out[:n]
}

// Provenance is record 2, the five Ws.
type Provenance struct {
	Who, What string
	When      uint64
	Where     string
	Why       string
}

// Payload is the record as a map.
func (p Provenance) Payload() Map {
	return Map{{0, ProvenanceType}, {1, 1}, {2, p.Who}, {3, p.What}, {4, p.When}, {5, p.Where}, {6, p.Why}}
}

// Authorization is record 1.
type Authorization struct {
	TransferID TransferID
	Issuer     string
	IssuedAt   uint64
	ExpiresAt  uint64
	Route      string
	Provenance Provenance
	// Operator is left out when empty.
	Operator string
}

// Payload is the record as a map, which a test may change before signing it.
func (a Authorization) Payload() Map {
	m := Map{
		{0, AuthorizationType}, {1, 1}, {2, a.TransferID[:]}, {3, a.Issuer}, {4, a.IssuedAt},
		{5, a.ExpiresAt}, {6, a.Route}, {7, a.Provenance.Payload()},
	}
	if a.Operator != "" {
		m = append(m, Pair{8, a.Operator})
	}
	return m
}

// Signed returns the record signed by the key: what a label carries.
func (a Authorization) Signed(k SigningKey) []byte { return k.SignPayload(Encode(a.Payload())) }

// KeyEntry is one of an appliance's own public keys.
type KeyEntry struct {
	Purpose, Alg string
	KID, Public  []byte
}

// OwnKey is the entry for a public key with the algorithm and kid the contract
// gives it.
func OwnKey(purpose string, public []byte) KeyEntry {
	return KeyEntry{Purpose: purpose, Alg: Algorithm(purpose), KID: KID(public), Public: public}
}

// Payload is the entry as a map.
func (e KeyEntry) Payload() Map {
	return Map{{1, e.Purpose}, {2, e.Alg}, {3, e.KID}, {4, e.Public}}
}

// TrustEntry is one key an appliance accepts from another.
type TrustEntry struct {
	Appliance, Purpose, Alg string
	KID, Public             []byte
}

// Trusted is the entry for a public key of an appliance, with the algorithm and
// kid the contract gives it.
func Trusted(appliance, purpose string, public []byte) TrustEntry {
	return TrustEntry{
		Appliance: appliance, Purpose: purpose, Alg: Algorithm(purpose), KID: KID(public), Public: public,
	}
}

// Payload is the entry as a map.
func (e TrustEntry) Payload() Map {
	return Map{{1, e.Appliance}, {2, e.Purpose}, {3, e.Alg}, {4, e.KID}, {5, e.Public}}
}

// Appliance is record 10.
type Appliance struct {
	ID, Role, Environment string
	MaxPackageSize        uint64
	Keys                  []KeyEntry
	Trusted               []TrustEntry
	IssuedAt              uint64
}

// Payload is the record as a map.
func (a Appliance) Payload() Map {
	keys, trusted := []any{}, []any{}
	for _, e := range a.Keys {
		keys = append(keys, e.Payload())
	}
	for _, e := range a.Trusted {
		trusted = append(trusted, e.Payload())
	}
	return Map{
		{0, ApplianceType}, {1, 1}, {2, a.ID}, {3, a.Role}, {4, a.Environment},
		{5, a.MaxPackageSize}, {6, keys}, {7, trusted}, {8, a.IssuedAt},
	}
}

// Bytes is the record as it is installed on an appliance.
func (a Appliance) Bytes() []byte { return Encode(a.Payload()) }
