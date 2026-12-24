package acceptance

import (
	"bytes"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/judge"
	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/records"
)

// Test_AT_02: a modified authorization is rejected (docs/ACCEPTANCE.md section
// 3). Each case states the code of the first step of PROTOCOL.md's
// verification order that fails.
func Test_AT_02(t *testing.T) {
	t.Parallel()
	at02(t, judge.Build(t, authorizationPackage))
}

func at02(t testing.TB, prog judge.Program) {
	b := newAuthzBench(t, prog)
	b.showAccepted()

	record := b.record("to be modified")
	payload := records.Encode(record.Payload())
	parts := b.control.key.SignParts(b.control.key.KID(), payload)
	signed := parts.Envelope()
	b.accepts("the authorization before it is modified", b.ordinary(signed), record)

	refuse := func(label, code string, authorization []byte) {
		t.Helper()
		if bytes.Equal(authorization, signed) {
			t.Fatalf("%s: the test did not change the authorization", label)
		}
		b.refuses(label, b.ordinary(authorization), code)
	}

	modifiedPayload(t, record, payload, parts, refuse)
	modifiedBytes(payload, parts, signed, refuse)
	modifiedEncoding(parts, signed, refuse)
	modifiedEnvelope(b.control.key, parts, refuse)
	signedButInvalid(b, record, refuse)
	for _, s := range onTheSystemClock() {
		modifiedAsRun(b, s)
	}
}

// modifiedAsRun shows each kind of refusal of a modified authorization where
// the program reads the system clock, as an appliance does.
func modifiedAsRun(b *authzBench, s setting) {
	b.t.Helper()
	run := b.shows(s, "before it is modified", b.configIn(s), b.control)
	record := run.want
	payload := records.Encode(record.Payload())
	parts := b.control.key.SignParts(b.control.key.KID(), payload)
	signed := parts.Envelope()
	kept := func(label string, m records.Map) {
		b.t.Helper()
		p := parts
		p.Payload = records.Encode(m)
		run.refuses("signature kept, "+label, "BAD_SIGNATURE", p.Envelope())
	}
	kept("route changed to LOW", record.Payload().With(6, records.Low))
	kept("expiry moved back", record.Payload().With(5, record.ExpiresAt-1))
	kept("issuer changed to the other trusted appliance", record.Payload().With(3, b.second.id))
	kept("an unknown field added", record.Payload().With(9, "x"))
	run.refuses("a payload byte changed", "BAD_SIGNATURE",
		flipped(signed, bytes.Index(signed, payload)+len(payload)/2, 0x01))
	run.refuses("a zero byte appended", "MALFORMED", joined(signed, []byte{0}))
	run.refuses("the last byte removed", "MALFORMED", signed[:len(signed)-1])
	run.refuses("padded to one byte over the limit", "TOO_LARGE",
		joined(signed, make([]byte, records.AuthorizationLimit+1-len(signed))))
	run.refuses("the tag in a longer form", "NON_CANONICAL",
		joined(records.WideHead(records.Tagged, 18, 1), signed[len(records.Head(records.Tagged, 18)):]))
	run.refuses("no tag", "ENVELOPE", signed[len(records.Head(records.Tagged, 18)):])

	again := func(label, code string, m records.Map) {
		b.t.Helper()
		run.refuses("signed again, "+label, code, b.control.key.SignPayload(records.Encode(m)))
	}
	again("another record type", "WRONG_RECORD", record.Payload().With(0, records.ManifestType))
	again("version 2", "UNSUPPORTED_VERSION", record.Payload().With(1, 2))
	again("an unknown field", "UNKNOWN_FIELD", record.Payload().With(9, "x"))
	again("no route", "MISSING_FIELD", record.Payload().Without(6))
	again("a route in small letters", "BAD_VALUE", record.Payload().With(6, "high"))
	again("expires_at equal to issued_at", "INCONSISTENT", record.Payload().With(5, record.IssuedAt))
}

type refusal func(label, code string, authorization []byte)

// modifiedPayload changes what the payload says and keeps the signature. The
// payload is not interpreted before the signature verifies, so whatever it now
// holds the code is BAD_SIGNATURE.
func modifiedPayload(t testing.TB, record records.Authorization, payload []byte, parts records.Parts, refuse refusal) {
	t.Helper()
	with := func(label string, changed []byte) {
		t.Helper()
		p := parts
		p.Payload = changed
		refuse("signature kept, "+label, "BAD_SIGNATURE", p.Envelope())
	}
	field := func(label string, key int, value any) {
		t.Helper()
		with(label, records.Encode(record.Payload().With(key, value)))
	}
	other := records.NewTransferID("another transfer")
	field("route changed to LOW", 6, records.Low)
	field("expiry moved a century on", 5, record.ExpiresAt+3_000_000_000)
	field("issue time moved back", 4, record.IssuedAt-1)
	field("issuer changed to the other trusted appliance", 3, "control-02")
	field("transfer id changed", 2, other[:])
	field("operator changed", 8, "op-0002")
	field("provenance changed", 7, records.Provenance{
		Who: "Someone else", What: "Something else", When: 1, Where: "Elsewhere", Why: "Other",
	}.Payload())
	field("an unknown field added", 9, "x")
	field("record type changed", 0, records.ManifestType)
	field("version changed", 1, 2)
	field("a value of the wrong type", 5, "never")
	with("operator removed", records.Encode(record.Payload().Without(8)))
	with("payload emptied", []byte{})
	with("payload that is not CBOR", []byte{0xff})
	with("payload truncated", payload[:len(payload)-1])
	with("a byte appended inside the payload", joined(payload, []byte{0}))
	with("payload re-encoded in a longer form", joined(records.WideHead(records.Dict, 9, 1), payload[1:]))
}

// modifiedBytes changes single bytes and the length of the label.
func modifiedBytes(payload []byte, parts records.Parts, signed []byte, refuse refusal) {
	// Inside the payload every change leaves the envelope well formed, so only
	// the signature can tell.
	at := bytes.Index(signed, payload)
	inside := func(needle string) int { return bytes.Index(payload, []byte(needle)) }
	for _, p := range positions(len(payload),
		inside("control-01"), inside("HIGH"), inside("Synthetic originator"), inside("Acceptance testing")) {
		for _, bit := range []byte{0x01, 0x20} {
			refuse(fmt.Sprintf("payload byte %d changed by %#02x", p, bit), "BAD_SIGNATURE", flipped(signed, at+p, bit))
		}
	}
	signature, ok := parts.Signature.([]byte)
	if !ok {
		panic("the signature is not bytes")
	}
	refuse("the last byte of the label changed", "BAD_SIGNATURE", flipped(signed, len(signed)-1, 0x01))
	refuse("the first byte of the signature changed", "BAD_SIGNATURE", flipped(signed, len(signed)-len(signature), 0x80))

	for _, c := range []struct {
		label    string
		appended []byte
	}{
		{"a zero byte appended", []byte{0}},
		{"a newline appended", []byte("\n")},
		{"a break byte appended", []byte{0xff}},
		{"the label appended again", signed},
		{"another CBOR item appended", records.Encode("x")},
	} {
		refuse(c.label, "MALFORMED", joined(signed, c.appended))
	}
	for _, n := range positions(len(signed), 2, 3, len(signed)-64, len(signed)-65) {
		refuse(fmt.Sprintf("cut to %d bytes", n), "MALFORMED", signed[:n])
	}
	refuse("a byte put in front", "MALFORMED", joined([]byte{0}, signed))

	// The limit is 1024 bytes, and it is the first thing checked.
	filled := func(n int) []byte { return joined(signed, make([]byte, n-len(signed))) }
	refuse("padded to the limit of 1024 bytes", "MALFORMED", filled(records.AuthorizationLimit))
	refuse("padded to one byte over the limit", "TOO_LARGE", filled(records.AuthorizationLimit+1))
	refuse("padded to a mebibyte", "TOO_LARGE", filled(1<<20))
	refuse("1025 bytes that are not CBOR", "TOO_LARGE", bytes.Repeat([]byte{0xff}, records.AuthorizationLimit+1))
	refuse("1024 bytes that are not CBOR", "MALFORMED", bytes.Repeat([]byte{0xff}, records.AuthorizationLimit))
}

// modifiedEncoding writes the same content in ways the profile does not allow.
func modifiedEncoding(parts records.Parts, signed []byte, refuse refusal) {
	protected, ok1 := parts.Protected.([]byte)
	payload, ok2 := parts.Payload.([]byte)
	signature, ok3 := parts.Signature.([]byte)
	if !ok1 || !ok2 || !ok3 {
		panic("the parts are not bytes")
	}
	head := records.Head
	wide := records.WideHead
	bstr := func(b []byte) []byte { return records.Encode(b) }
	empty := head(records.Dict, 0)
	// build writes an envelope from the encodings of its tag, its array head,
	// its four items and what ends it.
	build := func(tag, array, a, b, c, d []byte) []byte { return joined(tag, array, a, b, c, d) }
	tag, array := head(records.Tagged, 18), head(records.Array, 4)
	if !bytes.Equal(build(tag, array, bstr(protected), empty, bstr(payload), bstr(signature)), signed) {
		panic("the envelope is not built as the test thinks")
	}
	ordinary := func(t, a, unprotected, p []byte) []byte {
		return build(t, a, bstr(protected), unprotected, p, bstr(signature))
	}
	indefinite := func(major byte) []byte { return []byte{major<<5 | 31} }
	end := []byte{0xff}
	for _, c := range []struct {
		label         string
		authorization []byte
	}{
		{"the tag in a longer form", ordinary(wide(records.Tagged, 18, 1), array, empty, bstr(payload))},
		{"the array length in a longer form", ordinary(tag, wide(records.Array, 4, 1), empty, bstr(payload))},
		{"an array of indefinite length", joined(ordinary(tag, indefinite(records.Array), empty, bstr(payload)), end)},
		{"a payload length in a longer form", ordinary(tag, array, empty,
			joined(wide(records.Bytes, uint64(len(payload)), 4), payload))},
		{"a payload of indefinite length", ordinary(tag, array, empty,
			joined(indefinite(records.Bytes), bstr(payload), end))},
		{"an empty map of indefinite length", ordinary(tag, array,
			joined(indefinite(records.Dict), end), bstr(payload))},
		{"another tag", ordinary(head(records.Tagged, 17), array, empty, bstr(payload))},
		{"a float in the unprotected header", ordinary(tag, array, []byte{0xf9, 0x3c, 0x00}, bstr(payload))},
		{"null as the unprotected header", ordinary(tag, array, []byte{0xf6}, bstr(payload))},
	} {
		refuse(c.label, "NON_CANONICAL", c.authorization)
	}
	// Nine levels of arrays, maps and tags are one too many.
	deep := func(levels int) []byte {
		return joined(bytes.Repeat(head(records.Array, 1), levels), head(records.Unsigned, 0))
	}
	refuse("nine levels of nesting", "MALFORMED", ordinary(tag, array, deep(7), bstr(payload)))
	refuse("eight levels of nesting", "ENVELOPE", ordinary(tag, array, deep(6), bstr(payload)))
	refuse("text that is not UTF-8", "MALFORMED",
		ordinary(tag, array, joined(head(records.Text, 2), []byte{0xc3, 0x28}), bstr(payload)))
	refuse("a reserved head", "MALFORMED", ordinary(tag, array, []byte{0x1c}, bstr(payload)))
}

// modifiedEnvelope changes the shape of the signed record around the payload
// and the signature.
func modifiedEnvelope(key records.SigningKey, parts records.Parts, refuse refusal) {
	changed := func(label, code string, change func(p *records.Parts)) {
		p := parts
		change(&p)
		refuse(label, code, p.Envelope())
	}
	items := []any{parts.Protected, parts.Unprotected, parts.Payload, parts.Signature}
	refuse("no tag", "ENVELOPE", records.Encode(items))
	refuse("three items", "ENVELOPE", records.Encode(records.Tag{Number: 18, Content: items[:3]}))
	refuse("five items", "ENVELOPE",
		records.Encode(records.Tag{Number: 18, Content: append(slices.Clone(items), []byte{})}))
	refuse("a tagged map", "ENVELOPE", records.Encode(records.Tag{Number: 18, Content: records.Map{}}))
	refuse("a number", "ENVELOPE", records.Encode(18))
	refuse("an empty map", "ENVELOPE", records.Encode(records.Map{}))
	refuse("the payload alone", "ENVELOPE", payloadOf(parts))

	changed("a kid in the unprotected header", "ENVELOPE",
		func(p *records.Parts) { p.Unprotected = records.Map{{Key: 4, Value: key.KID()}} })
	changed("an unprotected header that is bytes", "ENVELOPE",
		func(p *records.Parts) { p.Unprotected = []byte{} })
	changed("a payload that is text", "ENVELOPE", func(p *records.Parts) { p.Payload = "payload" })
	changed("a payload that is a map, not bytes", "ENVELOPE", func(p *records.Parts) { p.Payload = records.Map{} })
	changed("a protected header that is a map, not bytes", "ENVELOPE",
		func(p *records.Parts) { p.Protected = records.Map{{Key: 1, Value: -8}, {Key: 4, Value: key.KID()}} })

	header := func(label string, content []byte) {
		changed("protected header "+label, "ENVELOPE", func(p *records.Parts) { p.Protected = content })
	}
	kid := records.Pair{Key: 4, Value: key.KID()}
	alg := records.Pair{Key: 1, Value: -8}
	header("empty", []byte{})
	header("an empty map", records.Encode(records.Map{}))
	header("without the algorithm", records.Encode(records.Map{kid}))
	header("without the kid", records.Encode(records.Map{alg}))
	header("with another algorithm", records.Encode(records.Map{{Key: 1, Value: -7}, kid}))
	header("with the algorithm as text", records.Encode(records.Map{{Key: 1, Value: "EdDSA"}, kid}))
	header("with a third member", records.Encode(records.Map{alg, kid, {Key: 5, Value: 0}}))
	header("with a content type", records.Encode(records.Map{alg, {Key: 3, Value: 60}, kid}))
	header("with a kid of 15 bytes", records.Encode(records.Map{alg, {Key: 4, Value: key.KID()[:15]}}))
	header("with a kid of 17 bytes", records.Encode(records.Map{alg, {Key: 4, Value: append(key.KID(), 0)}}))
	header("out of order", records.Encode(records.Unsorted{kid, alg}))
	header("with a byte after it", joined(records.Protected(key.KID()), []byte{0}))

	changed("another kid in the protected header", "UNTRUSTED_KEY", func(p *records.Parts) {
		p.Protected = records.Protected(flipped(key.KID(), 15, 1))
	})
}

func payloadOf(parts records.Parts) []byte {
	payload, ok := parts.Payload.([]byte)
	if !ok {
		panic("the payload is not bytes")
	}
	return payload
}

// signedButInvalid is signed by a trusted issuer after it was changed, so the
// signature holds and a later step has to find the fault.
func signedButInvalid(b *authzBench, record records.Authorization, refuse refusal) {
	key := b.control.key
	signPayload := func(label, code string, payload []byte) {
		refuse("signed again, "+label, code, key.SignPayload(payload))
	}
	signMap := func(label, code string, m records.Map) { signPayload(label, code, records.Encode(m)) }
	set := func(label, code string, field int, value any) {
		signMap(label, code, record.Payload().With(field, value))
	}
	valid := records.Encode(record.Payload())

	signPayload("an empty payload", "MALFORMED", []byte{})
	signPayload("a truncated payload", "MALFORMED", valid[:len(valid)-1])
	signPayload("a byte after the payload", "MALFORMED", joined(valid, []byte{0}))
	signPayload("a payload nested too deeply", "MALFORMED",
		joined(bytes.Repeat(records.Head(records.Array, 1), 9), []byte{0}))
	signPayload("a map head in a longer form", "NON_CANONICAL",
		joined(records.WideHead(records.Dict, 9, 1), valid[1:]))
	signPayload("members out of order", "NON_CANONICAL", records.Encode(reversed(record.Payload())))
	signMap("a duplicate member", "NON_CANONICAL", append(record.Payload(), records.Pair{Key: 6, Value: records.High}))
	set("a float for a time", "NON_CANONICAL", 5, records.Raw{0xfb, 0x41, 0xda, 0xd2, 0x74, 0x80, 0, 0, 0})
	set("a boolean operator", "NON_CANONICAL", 8, records.Raw{0xf5})

	signPayload("an array for a payload", "WRONG_RECORD", records.Encode([]any{}))
	signMap("no record type", "WRONG_RECORD", record.Payload().Without(0))
	set("the record type of a manifest", "WRONG_RECORD", 0, records.ManifestType)
	set("the record type of provenance", "WRONG_RECORD", 0, records.ProvenanceType)
	set("a record type of text", "WRONG_RECORD", 0, "1")
	set("version 2", "UNSUPPORTED_VERSION", 1, 2)
	set("version 0", "UNSUPPORTED_VERSION", 1, 0)
	signMap("no version", "UNSUPPORTED_VERSION", record.Payload().Without(1))
	set("an unknown field", "UNKNOWN_FIELD", 9, "x")
	set("an unknown field with a negative key", "UNKNOWN_FIELD", -1, "x")
	signMap("a field under a text key", "UNKNOWN_FIELD", append(record.Payload(), records.Pair{Key: "route", Value: "LOW"}))
	signMap("an unknown field and a missing one", "UNKNOWN_FIELD", record.Payload().Without(6).With(9, 0))
	for i, name := range []string{"transfer_id", "issuer", "issued_at", "expires_at", "route", "provenance"} {
		signMap("no "+name, "MISSING_FIELD", record.Payload().Without(i+2))
	}
	signMap("a missing field and a bad one", "MISSING_FIELD", record.Payload().Without(6).With(2, "x"))

	id := record.TransferID
	version4, variant := id, id
	version4[6] = 0x40 | id[6]&0x0f
	variant[8] = 0xc0 | id[8]&0x3f
	type value struct {
		label string
		value any
	}
	bad := func(field int, name string, values ...value) {
		for _, v := range values {
			set(name+" "+v.label, "BAD_VALUE", field, v.value)
		}
	}
	bad(2, "transfer_id", value{"of 15 bytes", id[:15]}, value{"of 17 bytes", append(id[:], 0)},
		value{"of version 4", version4[:]}, value{"of another variant", variant[:]}, value{"as text", id.String()})
	bad(3, "issuer", value{"in capitals", "Control-01"}, value{"of 33 characters", "c" + strings.Repeat("o", 32)},
		value{"empty", ""}, value{"starting with a digit", "1control"}, value{"with a newline", "control-01\n"},
		value{"as bytes", []byte("control-01")}, value{"with an underscore", "control_01"},
		value{"not ASCII", "contrôl-01"})
	bad(4, "issued_at", value{"negative", -1}, value{"past year 9999", uint64(records.MaxTime + 1)},
		value{"as text", "0"})
	bad(5, "expires_at", value{"past year 9999", uint64(records.MaxTime + 1)}, value{"negative", -1},
		value{"an array", []any{}}, value{"the largest number", ^uint64(0)})
	bad(6, "route", value{"in small letters", "high"}, value{"empty", ""}, value{"naming both", "BOTH"},
		value{"with a space", "HIGH "}, value{"as a number", 1}, value{"as a flow name", "route-high"})
	bad(8, "operator", value{"in capitals", "OP-1"}, value{"of 33 characters", strings.Repeat("o", 33)},
		value{"empty", ""}, value{"starting with a dot", ".op"}, value{"as a number", 42},
		value{"with a space", "op 1"})

	// The provenance is checked completely where it stands.
	provenance := record.Provenance.Payload()
	inner := func(label, code string, value any) { set("provenance "+label, code, 7, value) }
	inner("that is text", "WRONG_RECORD", "none")
	inner("that is bytes", "WRONG_RECORD", records.Encode(provenance))
	inner("of another record type", "WRONG_RECORD", provenance.With(0, records.ManifestType))
	inner("of another version", "UNSUPPORTED_VERSION", provenance.With(1, 2))
	inner("with an unknown field", "UNKNOWN_FIELD", provenance.With(7, "x"))
	for i, name := range []string{"who", "what", "when", "where", "why"} {
		inner("without "+name, "MISSING_FIELD", provenance.Without(i+2))
	}
	for _, key := range []int{2, 3, 5, 6} {
		inner(fmt.Sprintf("field %d empty", key), "BAD_VALUE", provenance.With(key, ""))
		inner(fmt.Sprintf("field %d of 129 bytes", key), "BAD_VALUE", provenance.With(key, strings.Repeat("x", 129)))
		inner(fmt.Sprintf("field %d of 65 two-byte characters", key), "BAD_VALUE",
			provenance.With(key, strings.Repeat("é", 65)))
		inner(fmt.Sprintf("field %d as bytes", key), "BAD_VALUE", provenance.With(key, []byte("x")))
	}
	for _, control := range []string{"\x00", "\n", "\x1f", "\x7f", "\u0080", "\u009f"} {
		inner(fmt.Sprintf("with the control character %q", control), "BAD_VALUE",
			provenance.With(6, "why"+control))
	}
	inner("when past year 9999", "BAD_VALUE", provenance.With(4, uint64(records.MaxTime+1)))
	inner("when negative", "BAD_VALUE", provenance.With(4, -1))

	// Fields are checked in ascending key order.
	signMap("a bad transfer id before a bad provenance", "BAD_VALUE",
		record.Payload().With(2, "x").With(7, provenance.With(9, 0)))
	signMap("a bad provenance before a bad operator", "UNKNOWN_FIELD",
		record.Payload().With(7, provenance.With(9, 0)).With(8, 7))
}

// reversed returns the members of a map in the reverse of the canonical order.
func reversed(m records.Map) records.Unsorted {
	out := records.Unsorted(slices.Clone(m))
	slices.Reverse(out)
	return out
}
