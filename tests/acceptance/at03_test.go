package acceptance

import (
	"encoding/binary"
	"fmt"
	"math/bits"
	"slices"
	"testing"

	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/judge"
	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/records"
)

// Test_AT_03: an authorization with an invalid signature is rejected
// (docs/ACCEPTANCE.md section 3).
func Test_AT_03(t *testing.T) { at03(t, judge.Build(t, authorizationPackage)) }

func at03(t testing.TB, prog judge.Program) {
	b := newAuthzBench(t, prog)
	b.showAccepted()

	record := b.record("signed wrongly")
	payload := records.Encode(record.Payload())
	protected := records.Protected(b.control.key.KID())
	parts := b.control.key.SignParts(b.control.key.KID(), payload)
	signature := b.control.key.Sign(records.SigStructure(protected, payload))
	b.accepts("the authorization with its right signature", b.ordinary(parts.Envelope()), record)

	// with sends the authorization under another signature item.
	with := func(label, code string, item any) {
		t.Helper()
		p := parts
		p.Signature = item
		b.refuses(label, b.ordinary(p.Envelope()), code)
	}
	for _, p := range []int{0, 1, 15, 16, 31, 32, 33, 47, 62, 63} {
		with(fmt.Sprintf("signature byte %d changed", p), "BAD_SIGNATURE", flipped(signature, p, 0x01))
	}
	with("the top bit of the signature changed", "BAD_SIGNATURE", flipped(signature, 63, 0x80))
	with("a signature of zeros", "BAD_SIGNATURE", make([]byte, 64))
	with("a signature of ones", "BAD_SIGNATURE", slices.Repeat([]byte{0xff}, 64))
	with("the two halves of the signature swapped", "BAD_SIGNATURE", joined(signature[32:], signature[:32]))
	other := b.record("another authorization")
	with("the signature of another authorization", "BAD_SIGNATURE",
		b.control.key.Sign(records.SigStructure(protected, records.Encode(other.Payload()))))
	// S plus the order of the group satisfies the verification equation but is
	// not a valid signature (RFC 8032 section 5.1.7).
	with("the same signature with the group order added to S", "BAD_SIGNATURE", addOrder(signature))

	with("an empty signature", "ENVELOPE", []byte{})
	with("a signature of 63 bytes", "ENVELOPE", signature[:63])
	with("a signature of 65 bytes", "ENVELOPE", append(slices.Clone(signature), 0))
	with("a signature that is text", "ENVELOPE", string(make([]byte, 64)))
	with("a signature that is a map", "ENVELOPE", records.Map{})

	// Signatures over anything but the Sig_structure of this record.
	over := func(label string, message []byte) {
		t.Helper()
		with("a signature over "+label, "BAD_SIGNATURE", b.control.key.Sign(message))
	}
	structure := func(items ...any) []byte { return records.Encode(items) }
	over("the payload alone", payload)
	over("the whole record but the signature",
		records.Encode(records.Tag{Number: 18, Content: []any{protected, records.Map{}, payload}}))
	over("another context", structure("Signature", protected, []byte{}, payload))
	over("external data", structure("Signature1", protected, []byte("x"), payload))
	over("a structure without external data", structure("Signature1", protected, payload))
	over("another protected header", records.SigStructure(
		records.Encode(records.Map{{Key: 1, Value: -8}, {Key: 4, Value: b.control.key.KID()}, {Key: 5, Value: 0}}),
		payload))
	over("an empty protected header", records.SigStructure([]byte{}, payload))

	// Signed by a key other than the one the header names.
	claims := func(label string, signer records.SigningKey, record records.Authorization) {
		t.Helper()
		forged := signer.SignParts(b.control.key.KID(), records.Encode(record.Payload()))
		b.refuses(label, b.ordinary(forged.Envelope()), "BAD_SIGNATURE")
	}
	stranger := records.NewSigningKey(t)
	claims("signed by an unknown key under a trusted kid", stranger, record)
	claims("signed by the other trusted issuer under the first one's kid", b.second.key, record)
	asSecond := record
	asSecond.Issuer = b.second.id
	claims("signed by the other trusted issuer, naming it, under the first one's kid", b.second.key, asSecond)
	claims("signed by the appliance's own key under a trusted kid", b.source, record)

	// The signature is checked before anything the payload says: step 6 comes
	// before steps 7 to 14 and before the clock.
	forged := func(label string, m records.Map) {
		t.Helper()
		p := parts
		p.Payload = records.Encode(m)
		p.Signature = stranger.Sign(records.SigStructure(protected, records.Encode(m)))
		b.refuses("a bad signature and "+label, b.ordinary(p.Envelope()), "BAD_SIGNATURE")
	}
	forged("another record type", record.Payload().With(0, records.ManifestType))
	forged("an unknown field", record.Payload().With(9, 0))
	forged("a missing field", record.Payload().Without(6))
	forged("a bad value", record.Payload().With(6, "high"))
	forged("an impossible window", record.Payload().With(5, record.IssuedAt))
	forged("an expired window", record.Payload().With(5, testNow-1))
	forged("a window not yet open", record.Payload().With(4, testNow+1))
	forged("another issuer", record.Payload().With(3, b.second.id))
}

// addOrder returns the signature with L, the order of Ed25519's base point,
// added to its second half S, little-endian.
func addOrder(signature []byte) []byte {
	order := [4]uint64{0x5812631a5cf5d3ed, 0x14def9dea2f79cd6, 0, 0x1000000000000000}
	out := slices.Clone(signature)
	var carry uint64
	for i, limb := range order {
		var sum uint64
		sum, carry = bits.Add64(binary.LittleEndian.Uint64(out[32+8*i:]), limb, carry)
		binary.LittleEndian.PutUint64(out[32+8*i:], sum)
	}
	return out
}
