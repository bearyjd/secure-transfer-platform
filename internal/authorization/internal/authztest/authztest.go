// Package authztest builds what the tests of internal/authorization and the
// packages under it share: development keys made at test time, record 10 and
// authorizations to sign. It is imported by tests only.
//
// The keys come from a fixed seed, so a test does the same thing in every run.
// Anyone can compute them: they are never configured on an appliance.
package authztest

import (
	"math/rand/v2"
	"testing"

	"github.com/bearyjd/secure-transfer-platform/internal/authorization"
	"github.com/bearyjd/secure-transfer-platform/internal/authorization/wire"
	"github.com/bearyjd/secure-transfer-platform/internal/crypto"
	"github.com/bearyjd/secure-transfer-platform/internal/provenance"
)

// Random returns a reader of bytes that depend only on the label.
func Random(t testing.TB, label string) *rand.ChaCha8 {
	t.Helper()
	seed, err := crypto.Sum([]byte("authztest: " + label))
	if err != nil {
		t.Fatalf("seed: %v", err)
	}
	return rand.NewChaCha8(seed)
}

// Key makes the signing key of the label.
func Key(t testing.TB, label string) crypto.SigningKey {
	t.Helper()
	key, err := crypto.GenerateSigningKey(Random(t, "key: "+label))
	if err != nil {
		t.Fatalf("make a signing key: %v", err)
	}
	return key
}

// KID is the identifier of a raw public key.
func KID(t testing.TB, public []byte) []byte {
	t.Helper()
	kid, err := crypto.KeyIDOf(public)
	if err != nil {
		t.Fatalf("key identifier: %v", err)
	}
	return kid[:]
}

// Encode encodes an item of the profile.
func Encode(t testing.TB, item any) []byte {
	t.Helper()
	data, err := wire.Encode(item)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	return data
}

// With returns a copy of m in which the unsigned key has the value, added if
// it was not there.
func With(m wire.Map, key uint64, value any) wire.Map {
	out := append(wire.Map{}, m...)
	for i := range out {
		if out[i].Key == any(key) {
			out[i].Value = value
			return out
		}
	}
	return append(out, wire.Pair{Key: key, Value: value})
}

// Without returns a copy of m without the unsigned key.
func Without(m wire.Map, key uint64) wire.Map {
	out := wire.Map{}
	for _, pair := range m {
		if pair.Key != any(key) {
			out = append(out, pair)
		}
	}
	return out
}

// TrustEntry is a trust entry of record 10 for the public key, with the
// algorithm and identifier given by the contract for the purpose.
func TrustEntry(t testing.TB, appliance, purpose string, public []byte) wire.Map {
	t.Helper()
	return append(wire.Map{{Key: uint64(1), Value: appliance}}, entry(t, 2, purpose, public)...)
}

// KeyEntry is a key entry of record 10.
func KeyEntry(t testing.TB, purpose string, public []byte) wire.Map {
	t.Helper()
	return entry(t, 1, purpose, public)
}

func entry(t testing.TB, first uint64, purpose string, public []byte) wire.Map {
	t.Helper()
	algorithm := crypto.AlgEd25519
	if purpose == "recipient-high" || purpose == "recipient-low" {
		algorithm = crypto.AlgX25519
	}
	return wire.Map{
		{Key: first, Value: purpose},
		{Key: first + 1, Value: algorithm},
		{Key: first + 2, Value: KID(t, public)},
		{Key: first + 3, Value: public},
	}
}

// Appliance is record 10 as a map, with the entries given.
func Appliance(id, role, environment string, keys, trusted []wire.Map) wire.Map {
	list := func(entries []wire.Map) []any {
		out := []any{}
		for _, e := range entries {
			out = append(out, e)
		}
		return out
	}
	return wire.Map{
		{Key: uint64(0), Value: uint64(10)},
		{Key: uint64(1), Value: uint64(1)},
		{Key: uint64(2), Value: id},
		{Key: uint64(3), Value: role},
		{Key: uint64(4), Value: environment},
		{Key: uint64(5), Value: uint64(wire.ParserCeiling)},
		{Key: uint64(6), Value: list(keys)},
		{Key: uint64(7), Value: list(trusted)},
		{Key: uint64(8), Value: uint64(0)},
	}
}

// Source is the record of a SOURCE in the environment that trusts the key as
// the authorization-signing key of the issuer.
func Source(t testing.TB, environment, issuer string, key crypto.SigningKey) []byte {
	t.Helper()
	return Encode(t, Appliance("source-01", "SOURCE", environment, nil,
		[]wire.Map{TrustEntry(t, issuer, "authorization-signing", key.VerifyKey().Bytes())}))
}

// Authorization is a valid HIGH authorization of control-01 for the window.
func Authorization(issued, expires uint64) authorization.Authorization {
	return authorization.Authorization{
		TransferID: authorization.TransferID{0: 0x01, 6: 0x70, 8: 0x80, 15: 0x2a},
		Issuer:     "control-01",
		IssuedAt:   issued, ExpiresAt: expires,
		Route: authorization.High,
		Provenance: provenance.Provenance{
			Who: "Synthetic originator", What: "Synthetic test package", When: 1,
			Where: "Test environment", Why: "Unit testing",
		},
		Operator: "op-0001",
	}
}

// Sign signs the authorization.
func Sign(t testing.TB, a authorization.Authorization, key crypto.SigningKey) []byte {
	t.Helper()
	envelope, err := authorization.Sign(a, key)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	return envelope
}
