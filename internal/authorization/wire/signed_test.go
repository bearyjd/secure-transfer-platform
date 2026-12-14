package wire_test

import (
	"bytes"
	"math/rand/v2"
	"slices"
	"testing"

	"github.com/bearyjd/secure-transfer-platform/internal/authorization/wire"
	"github.com/bearyjd/secure-transfer-platform/internal/crypto"
)

// key makes a development key at test time, from a fixed seed.
func key(t testing.TB, n byte) crypto.SigningKey {
	t.Helper()
	k, err := crypto.GenerateSigningKey(rand.NewChaCha8([32]byte{n}))
	if err != nil {
		t.Fatalf("make a key: %v", err)
	}
	return k
}

func keySet(t testing.TB, keys ...crypto.SigningKey) wire.KeySet {
	t.Helper()
	var trusted []wire.TrustedKey
	for i, k := range keys {
		trusted = append(trusted, wire.TrustedKey{ApplianceID: "signer-" + string(rune('a'+i)), Key: k.VerifyKey()})
	}
	set, err := wire.NewKeySet(trusted)
	if err != nil {
		t.Fatalf("key set: %v", err)
	}
	return set
}

func encode(t testing.TB, item any) []byte {
	t.Helper()
	data, err := wire.Encode(item)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	return data
}

// envelope writes a signed record from parts, whatever they are.
func envelope(t testing.TB, parts ...any) []byte {
	t.Helper()
	return encode(t, wire.Tag{Number: 18, Content: parts})
}

// signature signs the Sig_structure of the parts, whatever they hold.
func signature(t testing.TB, k crypto.SigningKey, protected, payload []byte) []byte {
	t.Helper()
	s, err := k.Sign(encode(t, []any{"Signature1", protected, []byte{}, payload}))
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	return s
}

func header(t testing.TB, k crypto.SigningKey) []byte {
	t.Helper()
	kid, err := k.VerifyKey().KeyID()
	if err != nil {
		t.Fatalf("kid: %v", err)
	}
	return encode(t, wire.Map{{Key: uint64(1), Value: wire.Negative(7)}, {Key: uint64(4), Value: kid[:]}})
}

func TestSignAndOpen(t *testing.T) {
	t.Parallel()
	first, second := key(t, 1), key(t, 2)
	payload := encode(t, wire.Map{{Key: uint64(0), Value: "synthetic"}})
	signed, err := wire.Sign(payload, second, 1024)
	if err != nil {
		t.Fatal(err)
	}
	protected := header(t, second)
	if want := envelope(t, protected, wire.Map{}, payload, signature(t, second, protected, payload)); !bytes.Equal(signed, want) {
		t.Fatalf("signed record %x, want %x", signed, want)
	}
	got, err := wire.OpenSigned(signed, len(signed), keySet(t, first, second))
	if err != nil {
		t.Fatal(err)
	}
	kid, err := second.VerifyKey().KeyID()
	if err != nil {
		t.Fatal(err)
	}
	if got.Signer.ApplianceID != "signer-b" || got.KeyID != kid || !bytes.Equal(encode(t, got.Payload), payload) {
		t.Errorf("opened as %+v", got)
	}
	_, err = wire.OpenSigned(signed, len(signed)-1, keySet(t, second))
	wantCode(t, "over the limit", err, wire.TooLarge)
	_, err = wire.OpenSigned(signed, 1024, keySet(t, first))
	wantCode(t, "another key set", err, wire.UntrustedKey)
	_, err = wire.OpenSigned(signed, 1024, wire.KeySet{})
	wantCode(t, "the zero key set", err, wire.UntrustedKey)
}

// Every single changed bit, every truncation and every appended byte of a
// signed record is refused.
func TestEveryChangeIsRefused(t *testing.T) {
	t.Parallel()
	k := key(t, 1)
	signed, err := wire.Sign(encode(t, []any{uint64(1), "synthetic"}), k, 1024)
	if err != nil {
		t.Fatal(err)
	}
	trusted := keySet(t, k, key(t, 2))
	refused := func(label string, data []byte) {
		t.Helper()
		if got, err := wire.OpenSigned(data, 1024, trusted); err == nil {
			t.Errorf("%s: accepted as %+v", label, got)
		} else if _, ok := wire.CodeOf(err); !ok {
			t.Errorf("%s: no code: %v", label, err)
		}
	}
	for i := range signed {
		for bit := range 8 {
			changed := slices.Clone(signed)
			changed[i] ^= 1 << bit
			refused("a changed bit", changed)
		}
		refused("truncated", signed[:i])
	}
	for _, b := range []byte{0, '\n', 0xff} {
		refused("appended", append(slices.Clone(signed), b))
	}
}

func TestEnvelopeShapes(t *testing.T) {
	t.Parallel()
	k, other := key(t, 1), key(t, 2)
	trusted := keySet(t, k)
	protected := header(t, k)
	payload := encode(t, uint64(1))
	sig := signature(t, k, protected, payload)
	kid := protected[len(protected)-crypto.KeyIDSize:]
	good := []any{protected, wire.Map{}, payload, sig}
	with := func(i int, value any) []any {
		out := slices.Clone(good)
		out[i] = value
		return out
	}
	// headed signs under another protected header, so only the header is wrong.
	headed := func(h []byte) []byte { return envelope(t, h, wire.Map{}, payload, signature(t, k, h, payload)) }
	headerOf := func(pairs ...wire.Pair) []byte { return headed(encode(t, wire.Map(pairs))) }
	alg := wire.Pair{Key: uint64(1), Value: wire.Negative(7)}
	id := wire.Pair{Key: uint64(4), Value: kid}
	for _, c := range []struct {
		label string
		data  []byte
		want  wire.Code
	}{
		{"the record", envelope(t, good...), ""},
		{"no tag", encode(t, good), wire.Envelope},
		{"a number", encode(t, uint64(18)), wire.Envelope},
		{"a tagged map", encode(t, wire.Tag{Number: 18, Content: wire.Map{}}), wire.Envelope},
		{"three items", envelope(t, good[:3]...), wire.Envelope},
		{"five items", envelope(t, append(slices.Clone(good), []byte{})...), wire.Envelope},
		{"a protected header that is a map", envelope(t, with(0, wire.Map{alg, id})...), wire.Envelope},
		{"an unprotected header that is bytes", envelope(t, with(1, []byte{})...), wire.Envelope},
		{"a kid in the unprotected header", envelope(t, with(1, wire.Map{id})...), wire.Envelope},
		{"a payload that is text", envelope(t, with(2, "x")...), wire.Envelope},
		{"a signature that is text", envelope(t, with(3, string(make([]byte, 64)))...), wire.Envelope},
		{"a signature of 63 bytes", envelope(t, with(3, sig[:63])...), wire.Envelope},
		{"a signature of 65 bytes", envelope(t, with(3, append(slices.Clone(sig), 0))...), wire.Envelope},
		{"an empty protected header", headed([]byte{}), wire.Envelope},
		{"a protected header of the kid alone", headed(kid), wire.Envelope},
		{"no algorithm", headerOf(id), wire.Envelope},
		{"no kid", headerOf(alg), wire.Envelope},
		{"another algorithm", headerOf(wire.Pair{Key: uint64(1), Value: wire.Negative(6)}, id), wire.Envelope},
		{"a third member", headerOf(alg, id, wire.Pair{Key: uint64(5), Value: uint64(0)}), wire.Envelope},
		{"a kid of 17 bytes", headerOf(alg, wire.Pair{Key: uint64(4), Value: append([]byte{0}, kid...)}), wire.Envelope},
		{"a kid of 15 bytes", headerOf(alg, wire.Pair{Key: uint64(4), Value: kid[1:]}), wire.Envelope},
		{"a header with a byte after it", headed(append(slices.Clone(protected), 0)), wire.Envelope},
		{"a header with a byte before it", headed(append([]byte{0}, protected...)), wire.Envelope},
		{"signed by another key under the kid",
			envelope(t, with(3, signature(t, other, protected, payload))...), wire.BadSignature},
		{"an unknown signer", envelope(t, header(t, other), wire.Map{}, payload,
			signature(t, other, header(t, other), payload)), wire.UntrustedKey},
		// The payload is looked at only once the signature holds.
		{"a bad signature over a broken payload",
			envelope(t, protected, wire.Map{}, []byte{0xff}, make([]byte, 64)), wire.BadSignature},
		{"a malformed payload",
			envelope(t, protected, wire.Map{}, []byte{0xff}, signature(t, k, protected, []byte{0xff})), wire.Malformed},
		{"an empty payload",
			envelope(t, protected, wire.Map{}, []byte{}, signature(t, k, protected, []byte{})), wire.Malformed},
		{"a payload that is not canonical", envelope(t, protected, wire.Map{}, []byte{0x18, 0},
			signature(t, k, protected, []byte{0x18, 0})), wire.NonCanonical},
	} {
		_, err := wire.OpenSigned(c.data, 1024, trusted)
		wantCode(t, c.label, err, c.want)
	}
}

func TestSignRefusals(t *testing.T) {
	t.Parallel()
	k := key(t, 1)
	payload := encode(t, uint64(1))
	if _, err := wire.Sign(payload, crypto.SigningKey{}, 1024); err == nil {
		t.Error("signed with the zero key")
	}
	for label, bad := range map[string][]byte{"nothing": nil, "malformed": {0xff}, "not canonical": {0x18, 0},
		"two items": {0, 0}} {
		if _, err := wire.Sign(bad, k, 1024); err == nil {
			t.Errorf("signed a payload that is %s", label)
		}
	}
	signed, err := wire.Sign(payload, k, 1024)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := wire.Sign(payload, k, len(signed)); err != nil {
		t.Errorf("at the limit: %v", err)
	}
	_, err = wire.Sign(payload, k, len(signed)-1)
	wantCode(t, "over the limit", err, wire.TooLarge)
}

func TestNewKeySet(t *testing.T) {
	t.Parallel()
	good := wire.TrustedKey{ApplianceID: "control-01", Key: key(t, 1).VerifyKey()}
	for label, keys := range map[string][]wire.TrustedKey{
		"the zero key":              {good, {ApplianceID: "control-02"}},
		"no appliance id":           {{Key: good.Key}},
		"a bad appliance id":        {{ApplianceID: "Control", Key: good.Key}},
		"a key twice":               {good, good},
		"one key of two appliances": {good, {ApplianceID: "control-02", Key: good.Key}},
	} {
		if _, err := wire.NewKeySet(keys); err == nil {
			t.Errorf("%s: accepted", label)
		}
	}
	// A set keeps what it was made of.
	keys := []wire.TrustedKey{good}
	set, err := wire.NewKeySet(keys)
	if err != nil {
		t.Fatal(err)
	}
	keys[0] = wire.TrustedKey{}
	signed, err := wire.Sign(encode(t, uint64(1)), key(t, 1), 1024)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := wire.OpenSigned(signed, 1024, set); err != nil || got.Signer.ApplianceID != "control-01" {
		t.Errorf("after the list changed: %+v, %v", got, err)
	}
}

// FuzzOpenSigned: whatever opens is, byte for byte, the record the trusted key
// signs for that payload.
func FuzzOpenSigned(f *testing.F) {
	k := key(f, 1)
	trusted := keySet(f, k)
	for _, payload := range [][]byte{{0}, {0x80}, encode(f, wire.Map{{Key: uint64(0), Value: "synthetic"}})} {
		signed, err := wire.Sign(payload, k, 1024)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(signed)
		f.Add(signed[:len(signed)-1])
	}
	v := goldenVectors(f, "authorization")
	for _, c := range append(v.Valid, v.Invalid...) {
		f.Add(unhex(f, c.Hex))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		got, err := wire.OpenSigned(data, 1024, trusted)
		if err != nil {
			if _, ok := wire.CodeOf(err); !ok {
				t.Fatalf("%x: %v", data, err)
			}
			return
		}
		again, err := wire.Sign(encode(t, got.Payload), k, 1024)
		if err != nil || !bytes.Equal(again, data) {
			t.Fatalf("accepted %x, which was not signed so: %x, %v", data, again, err)
		}
	})
}

// FuzzSign: what is signed opens again with the same payload.
func FuzzSign(f *testing.F) {
	f.Add([]byte{0})
	f.Add([]byte{0x18, 0})
	f.Add([]byte(nil))
	k := key(f, 1)
	trusted := keySet(f, k)
	f.Fuzz(func(t *testing.T, payload []byte) {
		signed, err := wire.Sign(payload, k, 1024)
		if err != nil {
			return
		}
		got, err := wire.OpenSigned(signed, 1024, trusted)
		if err != nil || !bytes.Equal(encode(t, got.Payload), payload) {
			t.Fatalf("%x: %+v, %v", payload, got, err)
		}
	})
}
