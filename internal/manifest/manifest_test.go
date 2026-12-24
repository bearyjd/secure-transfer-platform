package manifest_test

import (
	"bytes"
	"errors"
	"math/rand/v2"
	"slices"
	"testing"
	"time"

	"github.com/bearyjd/secure-transfer-platform/internal/authorization"
	"github.com/bearyjd/secure-transfer-platform/internal/authorization/wire"
	"github.com/bearyjd/secure-transfer-platform/internal/crypto"
	"github.com/bearyjd/secure-transfer-platform/internal/manifest"
	"github.com/bearyjd/secure-transfer-platform/internal/provenance"
)

const (
	sourceID  = "source-01"
	controlID = "control-01"
)

// random reads bytes that depend only on the label.
func random(t testing.TB, label string) *rand.ChaCha8 {
	t.Helper()
	seed, err := crypto.Sum([]byte("manifest test: " + label))
	if err != nil {
		t.Fatalf("seed: %v", err)
	}
	return rand.NewChaCha8(seed)
}

func newKey(t testing.TB, label string) crypto.SigningKey {
	t.Helper()
	key, err := crypto.GenerateSigningKey(random(t, label))
	if err != nil {
		t.Fatalf("key: %v", err)
	}
	return key
}

func keySet(t testing.TB, appliance string, key crypto.SigningKey) wire.KeySet {
	t.Helper()
	set, err := wire.NewKeySet([]wire.TrustedKey{{ApplianceID: appliance, Key: key.VerifyKey()}})
	if err != nil {
		t.Fatalf("key set: %v", err)
	}
	return set
}

// signedAuthorization makes an authorization of the route and signs it.
func signedAuthorization(t testing.TB, route authorization.Route, key crypto.SigningKey) (authorization.Authorization, []byte) {
	t.Helper()
	a, err := authorization.New(authorization.Request{
		Issuer: controlID, Route: route,
		Provenance: provenance.Provenance{Who: "who", What: "what", When: 1, Where: "where", Why: "why"},
		Lifetime:   time.Hour,
	}, time.Unix(1_000_000, 0), random(t, "authorization"))
	if err != nil {
		t.Fatalf("authorization: %v", err)
	}
	envelope, err := authorization.Sign(a, key)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	return a, envelope
}

// ordinary is a manifest of a transfer of the route, without its ciphertext.
func ordinary(t testing.TB, route authorization.Route) manifest.Manifest {
	t.Helper()
	a, envelope := signedAuthorization(t, route, newKey(t, "control"))
	digest, err := crypto.Sum(envelope)
	if err != nil {
		t.Fatalf("digest: %v", err)
	}
	return manifest.Manifest{
		TransferID: a.TransferID, Source: sourceID, Route: route, AuthorizationDigest: digest,
		ProcessedAt: 1_000_001, Recipients: []authorization.Route{route},
	}
}

func TestBuildFillsTheCiphertextIn(t *testing.T) {
	signer := newKey(t, "source")
	for _, route := range []authorization.Route{authorization.High, authorization.Low} {
		m := ordinary(t, route)
		// Whatever stands there is replaced.
		m.CiphertextDigest, m.CiphertextSize = crypto.Digest{1}, 99
		ciphertext := []byte("not really ciphertext, opaque to a package")
		data, err := manifest.Build(m, ciphertext, signer)
		if err != nil {
			t.Fatalf("%s: %v", route, err)
		}
		got, err := manifest.Open(data, keySet(t, sourceID, signer))
		if err != nil {
			t.Fatalf("%s: open: %v", route, err)
		}
		sum, err := crypto.Sum(ciphertext)
		if err != nil {
			t.Fatalf("digest: %v", err)
		}
		if !bytes.Equal(got.Ciphertext, ciphertext) || got.Manifest.CiphertextDigest != sum ||
			got.Manifest.CiphertextSize != uint64(len(ciphertext)) {
			t.Errorf("%s: %+v", route, got.Manifest)
		}
		want := m
		want.CiphertextDigest, want.CiphertextSize = sum, uint64(len(ciphertext))
		if got.Manifest.TransferID != want.TransferID || got.Manifest.Route != route ||
			got.Manifest.Source != sourceID || got.Manifest.ProcessedAt != want.ProcessedAt ||
			got.Manifest.AuthorizationDigest != want.AuthorizationDigest ||
			!slices.Equal(got.Manifest.Recipients, want.Recipients) {
			t.Errorf("%s: read %+v, want %+v", route, got.Manifest.Manifest, want)
		}
	}
}

// A HIGH transfer cannot be signed as encrypted to anything but HIGH, whatever
// else is the same.
func TestSignKeepsHighToHigh(t *testing.T) {
	signer := newKey(t, "source")
	const high, low = authorization.High, authorization.Low
	for _, c := range []struct {
		route      authorization.Route
		recipients []authorization.Route
		code       wire.Code
	}{
		{high, []authorization.Route{high}, ""},
		{high, []authorization.Route{high, low}, wire.Inconsistent},
		{high, []authorization.Route{low}, wire.Inconsistent},
		{high, []authorization.Route{low, high}, wire.BadValue},
		{high, nil, wire.BadValue},
		{high, []authorization.Route{high, high}, wire.BadValue},
		{low, []authorization.Route{low}, ""},
		{low, []authorization.Route{high, low}, ""},
		{low, []authorization.Route{high}, wire.Inconsistent},
		{low, []authorization.Route{"MEDIUM"}, wire.BadValue},
		{"MEDIUM", []authorization.Route{low}, wire.BadValue},
		{"", []authorization.Route{low}, wire.BadValue},
		{"high", []authorization.Route{high}, wire.BadValue},
	} {
		m := ordinary(t, authorization.Low)
		m.Route, m.Recipients = c.route, c.recipients
		m.CiphertextSize = 1
		envelope, err := manifest.Sign(m, signer)
		got, _ := wire.CodeOf(err)
		if got != c.code || (c.code == "") != (err == nil) {
			t.Errorf("route %q to %q: code %q, error %v; want %q", c.route, c.recipients, got, err, c.code)
		}
		if err != nil && envelope != nil {
			t.Errorf("route %q to %q: a refused manifest was returned", c.route, c.recipients)
		}
	}
}

func TestSignRefusesBadValues(t *testing.T) {
	signer := newKey(t, "source")
	for _, c := range []struct {
		label  string
		change func(m *manifest.Manifest)
	}{
		{"no transfer id", func(m *manifest.Manifest) { m.TransferID = authorization.TransferID{} }},
		{"a version 4 id", func(m *manifest.Manifest) { m.TransferID[6] = 0x40 }},
		{"another variant", func(m *manifest.Manifest) { m.TransferID[8] = 0xc0 }},
		{"no source", func(m *manifest.Manifest) { m.Source = "" }},
		{"a source with capitals", func(m *manifest.Manifest) { m.Source = "Source-01" }},
		{"a time past the last", func(m *manifest.Manifest) { m.ProcessedAt = wire.MaxTime + 1 }},
		{"no ciphertext size", func(m *manifest.Manifest) { m.CiphertextSize = 0 }},
		{"a size over the ceiling", func(m *manifest.Manifest) { m.CiphertextSize = wire.ParserCeiling + 1 }},
	} {
		m := ordinary(t, authorization.High)
		m.CiphertextSize = 1
		if _, err := manifest.Sign(m, signer); err != nil {
			t.Fatalf("%s: the manifest before the change: %v", c.label, err)
		}
		c.change(&m)
		_, err := manifest.Sign(m, signer)
		expectCode(t, err, string(wire.BadValue))
	}
	if _, err := manifest.Sign(ordinary(t, authorization.High), crypto.SigningKey{}); err == nil {
		t.Error("signed with no key")
	}
}

func TestVerifyChecksWhoSigned(t *testing.T) {
	signer, other := newKey(t, "source"), newKey(t, "another")
	data, err := manifest.Build(ordinary(t, authorization.High), []byte("c"), signer)
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	if _, err := manifest.Open(data, keySet(t, sourceID, signer)); err != nil {
		t.Fatalf("the accepted case: %v", err)
	}
	_, err = manifest.Open(data, keySet(t, sourceID, other))
	expectCode(t, err, string(wire.UntrustedKey))
	_, err = manifest.Open(data, wire.KeySet{})
	expectCode(t, err, string(wire.UntrustedKey))
	_, err = manifest.Open(data, keySet(t, "source-02", signer))
	expectCode(t, err, string(wire.IssuerMismatch))
}

// Every change of one byte of a package is refused.
func TestOpenRefusesEveryChangedByte(t *testing.T) {
	signer := newKey(t, "source")
	data, err := manifest.Build(ordinary(t, authorization.Low), []byte("ciphertext bytes"), signer)
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	trust := keySet(t, sourceID, signer)
	for i := range data {
		for _, bit := range []byte{0x01, 0x80} {
			changed := bytes.Clone(data)
			changed[i] ^= bit
			if _, err := manifest.Open(changed, trust); err == nil {
				t.Errorf("byte %d changed by %#x: accepted", i, bit)
			}
		}
	}
	for _, n := range []int{0, 1, len(data) / 2, len(data) - 1} {
		_, err := manifest.Open(data[:n], trust)
		expectCode(t, err, string(wire.Malformed))
	}
	_, err = manifest.Open(append(bytes.Clone(data), 0), trust)
	expectCode(t, err, string(wire.Malformed))
}

func TestBuildRefusesSizes(t *testing.T) {
	signer := newKey(t, "source")
	m := ordinary(t, authorization.High)
	if _, err := manifest.Build(m, nil, signer); err == nil {
		t.Error("built a package of no ciphertext")
	}
	if _, err := manifest.Build(m, make([]byte, manifest.PackageLimit+1), signer); !errors.Is(err, manifest.ErrTooLarge) {
		t.Errorf("a ciphertext over the ceiling: %v", err)
	}
	// A ciphertext of the ceiling's length leaves no room for the rest.
	if _, err := manifest.Build(m, make([]byte, manifest.PackageLimit), signer); !errors.Is(err, manifest.ErrTooLarge) {
		t.Errorf("a package over the ceiling: %v", err)
	}
	if _, err := manifest.Build(m, []byte("c"), crypto.SigningKey{}); err == nil {
		t.Error("built with no key")
	}
}

func TestSealAndUnseal(t *testing.T) {
	control := newKey(t, "control")
	_, envelope := signedAuthorization(t, authorization.High, control)
	content := []byte("#!/bin/sh\necho collected, never run\n")
	sealed, err := manifest.Seal(envelope, content)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	if !bytes.Contains(sealed, envelope) || !bytes.Contains(sealed, content) {
		t.Error("the envelope and the content are not in it byte for byte")
	}
	got, err := manifest.Unseal(sealed, keySet(t, controlID, control))
	if err != nil {
		t.Fatalf("unseal: %v", err)
	}
	sum, err := crypto.Sum(content)
	if err != nil {
		t.Fatalf("digest: %v", err)
	}
	if !bytes.Equal(got.Envelope, envelope) || !bytes.Equal(got.Content, content) || got.ContentDigest != sum {
		t.Errorf("unsealed %q, %x, %x", got.Content, got.ContentDigest, got.Envelope)
	}
	_, err = manifest.Unseal(sealed, keySet(t, controlID, newKey(t, "another")))
	expectCode(t, err, string(wire.UntrustedKey))

	// The content changed, the digest kept.
	changed := bytes.Clone(sealed)
	changed[len(changed)-1] ^= 1
	_, err = manifest.Unseal(changed, keySet(t, controlID, control))
	expectCode(t, err, string(wire.Inconsistent))
}

// Contents of very many items are refused before they are decoded: decoded, they
// would be refused as another record. A length over the limit comes first.
func TestUnsealBoundsTheItems(t *testing.T) {
	trust := keySet(t, controlID, newKey(t, "control"))
	many := append([]byte{0x9a, 0x00, 0x10, 0x00, 0x00}, make([]byte, 1<<20)...)
	_, err := manifest.Unseal(many, trust)
	expectCode(t, err, string(wire.Malformed))
	_, err = manifest.Unseal(make([]byte, manifest.SealedLimit+1), trust)
	expectCode(t, err, string(wire.TooLarge))
}

func TestSealRefuses(t *testing.T) {
	control := newKey(t, "control")
	_, envelope := signedAuthorization(t, authorization.High, control)
	for label, c := range map[string]struct{ envelope, content []byte }{
		"no authorization":          {nil, []byte("c")},
		"not CBOR":                  {[]byte{0xff}, []byte("c")},
		"not a signed record":       {[]byte{0x01}, []byte("c")},
		"an envelope with more":     {append(bytes.Clone(envelope), 0), []byte("c")},
		"an authorization too long": {make([]byte, authorization.Limit+1), []byte("c")},
		"no content":                {envelope, nil},
		"an empty content":          {envelope, []byte{}},
	} {
		if sealed, err := manifest.Seal(c.envelope, c.content); err == nil || sealed != nil {
			t.Errorf("%s: sealed %d bytes, error %v", label, len(sealed), err)
		}
	}
	for _, n := range []int{manifest.SealedLimit, manifest.SealedLimit + 1} {
		if _, err := manifest.Seal(envelope, make([]byte, n)); !errors.Is(err, manifest.ErrTooLarge) {
			t.Errorf("a content of %d bytes: %v", n, err)
		}
	}
}

func FuzzVerify(f *testing.F) {
	signer := newKey(f, "source")
	for _, v := range readVectors(f, "manifest.json").Valid {
		f.Add(unhex(f, v.Hex))
	}
	envelope, err := manifest.Sign(func() manifest.Manifest {
		m := ordinary(f, authorization.High)
		m.CiphertextSize = 1
		return m
	}(), signer)
	if err != nil {
		f.Fatalf("sign: %v", err)
	}
	f.Add(envelope)
	trust := keySet(f, sourceID, signer)
	f.Fuzz(func(t *testing.T, data []byte) {
		got, err := manifest.Verify(data, trust)
		if err != nil {
			if _, ok := wire.CodeOf(err); !ok {
				t.Fatalf("an error with no code: %v", err)
			}
			return
		}
		// What is accepted is the one encoding of a valid record by the key.
		again, err := manifest.Sign(got.Manifest, signer)
		if err != nil || !bytes.Equal(again, data) {
			t.Fatalf("accepted %x, which signs as %x (%v)", data, again, err)
		}
		if got.Route == authorization.High && !slices.Equal(got.Recipients, []authorization.Route{authorization.High}) {
			t.Fatalf("accepted a HIGH manifest encrypted to %q", got.Recipients)
		}
	})
}

func FuzzOpen(f *testing.F) {
	signer := newKey(f, "source")
	data, err := manifest.Build(ordinary(f, authorization.Low), []byte("ciphertext"), signer)
	if err != nil {
		f.Fatalf("build: %v", err)
	}
	f.Add(data)
	for _, v := range readVectors(f, "package.json").Invalid {
		f.Add(unhex(f, v.Hex))
	}
	trust := keySet(f, sourceID, signer)
	f.Fuzz(func(t *testing.T, input []byte) {
		got, err := manifest.Open(input, trust)
		if err != nil {
			if _, ok := wire.CodeOf(err); !ok {
				t.Fatalf("an error with no code: %v", err)
			}
			return
		}
		again, err := manifest.Build(got.Manifest.Manifest, got.Ciphertext, signer)
		if err != nil || !bytes.Equal(again, input) {
			t.Fatalf("accepted %x, which builds as %x (%v)", input, again, err)
		}
	})
}

func FuzzUnseal(f *testing.F) {
	control := newKey(f, "control")
	_, envelope := signedAuthorization(f, authorization.Low, control)
	sealed, err := manifest.Seal(envelope, []byte("content"))
	if err != nil {
		f.Fatalf("seal: %v", err)
	}
	f.Add(sealed)
	for _, v := range readVectors(f, "sealed.json").Invalid {
		f.Add(unhex(f, v.Hex))
	}
	trust := keySet(f, controlID, control)
	f.Fuzz(func(t *testing.T, input []byte) {
		got, err := manifest.Unseal(input, trust)
		if err != nil {
			if _, ok := wire.CodeOf(err); !ok {
				t.Fatalf("an error with no code: %v", err)
			}
			return
		}
		again, err := manifest.Seal(got.Envelope, got.Content)
		if err != nil || !bytes.Equal(again, input) {
			t.Fatalf("accepted %x, which seals as %x (%v)", input, again, err)
		}
	})
}

func FuzzSeal(f *testing.F) {
	_, envelope := signedAuthorization(f, authorization.Low, newKey(f, "control"))
	f.Add(envelope, []byte("content"))
	f.Add([]byte{0xd2, 0x80}, []byte{0})
	f.Fuzz(func(t *testing.T, envelope, content []byte) {
		sealed, err := manifest.Seal(envelope, content)
		if err != nil {
			if sealed != nil {
				t.Fatal("a result with an error")
			}
			return
		}
		if !bytes.Contains(sealed, envelope) || !bytes.Contains(sealed, content) {
			t.Fatalf("what was given is not in %x", sealed)
		}
	})
}
