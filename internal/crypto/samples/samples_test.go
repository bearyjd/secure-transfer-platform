package samples_test

import (
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/bearyjd/secure-transfer-platform/internal/crypto/samples"
	"github.com/bearyjd/secure-transfer-platform/internal/crypto/samples/samplestest"
)

func TestX25519(t *testing.T) {
	samplestest.CheckCipher(t, samples.NewX25519(), samples.NewHybrid())
}

func TestHybrid(t *testing.T) {
	samplestest.CheckCipher(t, samples.NewHybrid(), samples.NewX25519())
}

func TestEd25519(t *testing.T) {
	samplestest.CheckSigner(t, samples.NewEd25519(rand.Reader), samples.NewMLDSA65(rand.Reader))
}

func TestMLDSA65(t *testing.T) {
	samplestest.CheckSigner(t, samples.NewMLDSA65(rand.Reader), samples.NewEd25519(rand.Reader))
}

// Both ciphers refuse the other's ciphertext with ErrDecrypt or ErrRecipient,
// never with plaintext.
func TestCiphersRefuseEachOthersFiles(t *testing.T) {
	x, h := samples.NewX25519(), samples.NewHybrid()
	xid, _ := x.NewIdentity()
	hid, _ := h.NewIdentity()
	xct, err := x.Seal([]byte("synthetic"), []samples.Recipient{xid.Recipient()})
	if err != nil {
		t.Fatal(err)
	}
	hct, err := h.Seal([]byte("synthetic"), []samples.Recipient{hid.Recipient()})
	if err != nil {
		t.Fatal(err)
	}
	if out, err := h.Open(xct, hid); out != nil || (!errors.Is(err, samples.ErrDecrypt) && !errors.Is(err, samples.ErrRecipient)) {
		t.Errorf("hybrid opened an X25519 file: %v", err)
	}
	if out, err := x.Open(hct, xid); out != nil || (!errors.Is(err, samples.ErrDecrypt) && !errors.Is(err, samples.ErrRecipient)) {
		t.Errorf("X25519 opened a hybrid file: %v", err)
	}
}

// toyCipher is a new module made only to show a module plugs in. It wraps the
// X25519 module under another name and adds nothing cryptographic.
type toyCipher struct {
	samples.Cipher
	name string
}

func (c toyCipher) Name() string { return c.name }
func (c toyCipher) Info() samples.Info {
	i := c.Cipher.Info()
	i.Name = c.name
	return i
}
func (c toyCipher) NewIdentity() (samples.Identity, error) {
	id, err := c.Cipher.NewIdentity()
	return toyIdentity{id, c.name}, err
}
func (c toyCipher) Seal(p []byte, rs []samples.Recipient) ([]byte, error) {
	inner := make([]samples.Recipient, len(rs))
	for i, r := range rs {
		if r.Module == "" {
			return nil, fmt.Errorf("toy: %w", samples.ErrKey)
		}
		if r.Module != c.name {
			return nil, fmt.Errorf("toy: %w", samples.ErrWrongModule)
		}
		inner[i] = samples.Recipient{Module: c.Cipher.Name(), Text: r.Text}
	}
	return c.Cipher.Seal(p, inner)
}
func (c toyCipher) Open(ct []byte, id samples.Identity) ([]byte, error) {
	if id == nil {
		return nil, fmt.Errorf("toy: %w", samples.ErrKey)
	}
	ti, ok := id.(toyIdentity)
	if !ok {
		return nil, fmt.Errorf("toy: %w", samples.ErrWrongModule)
	}
	return c.Cipher.Open(ct, ti.Identity)
}

type toyIdentity struct {
	samples.Identity
	name string
}

func (i toyIdentity) Module() string { return i.name }
func (i toyIdentity) Recipient() samples.Recipient {
	return samples.Recipient{Module: i.name, Text: i.Identity.Recipient().Text}
}
func (toyIdentity) Format(f fmt.State, _ rune) { _, _ = fmt.Fprint(f, "Identity(private)") }

// roundTrip is a caller: it knows a module's name and a policy, no module type.
func roundTrip(r *samples.Registry, name string, policy samples.Policy) error {
	c, err := r.Cipher(name, policy)
	if err != nil {
		return err
	}
	id, err := c.NewIdentity()
	if err != nil {
		return err
	}
	ct, err := c.Seal([]byte("synthetic"), []samples.Recipient{id.Recipient()})
	if err != nil {
		return err
	}
	out, err := c.Open(ct, id)
	if err != nil || !bytes.Equal(out, []byte("synthetic")) {
		return fmt.Errorf("round trip: %w", err)
	}
	return nil
}

func TestNewModulePlugsInWithOneEntry(t *testing.T) {
	r := samples.Default(rand.Reader)
	if err := roundTrip(r, "toy", samples.Policy{}); !errors.Is(err, samples.ErrBelowPolicy) {
		t.Fatalf("an unregistered module was selected: %v", err)
	}
	// The one entry.
	if err := r.AddCipher(toyCipher{samples.NewX25519(), "toy"}); err != nil {
		t.Fatal(err)
	}
	if err := roundTrip(r, "toy", samples.Policy{}); err != nil {
		t.Fatalf("caller, unchanged, cannot use the new module: %v", err)
	}
	// The conformance suite checks it with one call, against the others.
	samplestest.CheckCipher(t, toyCipher{samples.NewX25519(), "toy"}, samples.NewHybrid())
	if err := r.AddCipher(toyCipher{samples.NewX25519(), "toy"}); err == nil {
		t.Error("a second module of one name was accepted")
	}
	if err := r.AddCipher(toyCipher{samples.NewX25519(), ""}); err == nil {
		t.Error("a module with no name was accepted")
	}
	for _, name := range r.CipherNames() {
		if err := roundTrip(r, name, samples.Policy{}); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	if got := len(r.CipherNames()); got != 3 {
		t.Errorf("%d ciphers, want 3", got)
	}
}

func TestPolicyRefusesBelowTheMinimum(t *testing.T) {
	r := samples.Default(rand.Reader)
	cases := []struct {
		name   string
		cipher bool
		policy samples.Policy
		ok     bool
	}{
		{samples.NameX25519, true, samples.Policy{MinStrengthBits: 128}, true},
		{samples.NameX25519, true, samples.Policy{MinStrengthBits: 129}, false},
		{samples.NameX25519, true, samples.Policy{RequirePostQuantum: true}, false},
		{samples.NameHybrid, true, samples.Policy{MinStrengthBits: 128, RequirePostQuantum: true}, true},
		{samples.NameHybrid, true, samples.Policy{MinStrengthBits: 192}, false},
		{"no-such-module", true, samples.Policy{}, false},
		{samples.NameEd25519, false, samples.Policy{MinStrengthBits: 128}, true},
		{samples.NameEd25519, false, samples.Policy{RequirePostQuantum: true}, false},
		{samples.NameMLDSA65, false, samples.Policy{MinStrengthBits: 192, RequirePostQuantum: true}, true},
		{samples.NameMLDSA65, false, samples.Policy{MinStrengthBits: 256}, false},
	}
	for _, c := range cases {
		var err error
		if c.cipher {
			_, err = r.Cipher(c.name, c.policy)
		} else {
			_, err = r.Signer(c.name, c.policy)
		}
		if (err == nil) != c.ok || (err != nil && !errors.Is(err, samples.ErrBelowPolicy)) {
			t.Errorf("%s with %+v: %v, want ok=%t", c.name, c.policy, err, c.ok)
		}
	}
}

// The sample modules do not all rest on one foundation, and say so.
func TestFoundationsAreDeclared(t *testing.T) {
	r := samples.Default(rand.Reader)
	seen := map[string]bool{}
	for _, n := range r.CipherNames() {
		c, _ := r.Cipher(n, samples.Policy{})
		for _, f := range c.Info().Foundations {
			seen[f] = true
		}
	}
	if !seen["elliptic-curve"] || !seen["module-lattice"] {
		t.Errorf("foundations %v", seen)
	}
}

// The slot for a non-lattice signature stays open until a person fills it; it
// is not selectable and names its reason.
func TestSlotIsOpen(t *testing.T) {
	r := samples.Default(rand.Reader)
	slots := samples.Slots()
	if len(slots) != 1 || slots[0].Kind != "signer" || !strings.Contains(slots[0].Description, "no standard-library package") {
		t.Fatalf("slots %+v", slots)
	}
	for _, n := range r.SignerNames() {
		s, _ := r.Signer(n, samples.Policy{})
		for _, f := range s.Info().Foundations {
			if f == slots[0].Foundation {
				t.Errorf("signer %s fills the slot; update Slots and add a conformance test", n)
			}
		}
	}
}

func FuzzOpen(f *testing.F) {
	x, h := samples.NewX25519(), samples.NewHybrid()
	xid, _ := x.NewIdentity()
	hid, _ := h.NewIdentity()
	xct, _ := x.Seal([]byte("synthetic"), []samples.Recipient{xid.Recipient()})
	hct, _ := h.Seal([]byte("synthetic"), []samples.Recipient{hid.Recipient()})
	f.Add(xct)
	f.Add(hct)
	f.Add([]byte(nil))
	f.Add([]byte("age-encryption.org/v1\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		for _, m := range []struct {
			c  samples.Cipher
			id samples.Identity
		}{{x, xid}, {h, hid}} {
			out, err := m.c.Open(data, m.id)
			if (err == nil) == (out == nil) {
				t.Fatalf("%s: %d bytes with error %v", m.c.Name(), len(out), err)
			}
			if err == nil && !bytes.Equal(data, xct) && !bytes.Equal(data, hct) {
				t.Fatalf("%s opened data it did not seal", m.c.Name())
			}
		}
	})
}

func FuzzVerify(f *testing.F) {
	// Fixed seeds: the fuzzing workers rebuild these seeds in their own
	// processes and must get the same bytes.
	e := samples.NewEd25519(bytes.NewReader(bytes.Repeat([]byte{7}, 32)))
	m := samples.NewMLDSA65(bytes.NewReader(bytes.Repeat([]byte{9}, 32)))
	ek, _ := e.NewKey()
	mk, _ := m.NewKey()
	es, _ := e.Sign(ek, []byte("synthetic"))
	ms, _ := m.Sign(mk, []byte("synthetic"))
	f.Add(es, []byte("synthetic"), ek.VerifyKey().Bytes)
	f.Add(ms, []byte("synthetic"), mk.VerifyKey().Bytes)
	f.Add([]byte(nil), []byte(nil), []byte(nil))
	f.Fuzz(func(t *testing.T, sig, msg, key []byte) {
		for _, s := range []samples.Signer{e, m} {
			err := s.Verify(samples.VerifyKey{Module: s.Name(), Bytes: key}, msg, sig)
			if err == nil && !bytes.Equal(sig, es) && !bytes.Equal(sig, ms) {
				t.Fatalf("%s accepted a signature nobody made", s.Name())
			}
		}
	})
}
