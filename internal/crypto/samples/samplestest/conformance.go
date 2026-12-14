// Package samplestest is the conformance suite for modules of package
// samples. A module, a sample or a replacement, is checked by one call:
//
//	samplestest.CheckCipher(t, module, others...)
//	samplestest.CheckSigner(t, module, others...)
//
// where others are modules of other names that the module must refuse. The
// suite tests the contract in the documentation of package samples. Passing
// it is necessary, not sufficient: it cannot show that a module is secure. A
// person still reviews the module (docs/requests/T-252.md says what to look
// at). PROVISIONAL.
package samplestest

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/bearyjd/secure-transfer-platform/internal/crypto"
	"github.com/bearyjd/secure-transfer-platform/internal/crypto/samples"
)

func wantErr(t testing.TB, what string, err, want error) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Errorf("%s: error %v, want %v", what, err, want)
	}
}

func noPartial(t testing.TB, what string, out []byte, err error) {
	t.Helper()
	if err == nil {
		t.Errorf("%s: accepted", what)
	}
	if out != nil {
		t.Errorf("%s: returned %d bytes with an error", what, len(out))
	}
}

// CheckCipher runs the contract of samples.Cipher against c. others are
// modules of other names, at least one, that c must refuse and be refused by.
func CheckCipher(t *testing.T, c samples.Cipher, others ...samples.Cipher) {
	t.Helper()
	if len(others) == 0 {
		t.Fatal("CheckCipher needs at least one other module to refuse")
	}
	name := c.Name()
	info := c.Info()
	if name == "" || info.Name != name || len(info.Foundations) == 0 || info.StrengthBits <= 0 || c.Name() != name {
		t.Fatalf("Name %q and Info %+v do not meet the contract", name, info)
	}
	id, err := c.NewIdentity()
	if err != nil {
		t.Fatalf("NewIdentity: %v", err)
	}
	id2, err := c.NewIdentity()
	if err != nil {
		t.Fatalf("NewIdentity: %v", err)
	}
	if id.Module() != name || id.Recipient().Module != name || id.Recipient().Text == "" || id.Recipient() == id2.Recipient() {
		t.Fatalf("identities are not fresh and tagged %q", name)
	}
	if got := fmt.Sprintf("%v %+v %#v %s", id, id, id, id); got != strings.TrimSpace(strings.Repeat("Identity(private) ", 4)) {
		t.Errorf("fmt of an identity printed %q, want the fixed word", got)
	}

	plain := []byte("synthetic plaintext for the conformance suite")
	keep := bytes.Clone(plain)
	ct, err := c.Seal(plain, []samples.Recipient{id.Recipient()})
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	if !bytes.Equal(plain, keep) {
		t.Error("Seal changed its plaintext")
	}
	if bytes.Contains(ct, plain) {
		t.Error("ciphertext contains the plaintext")
	}
	ctKeep := bytes.Clone(ct)
	got, err := c.Open(ct, id)
	if err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("Open round trip: %q, %v", got, err)
	}
	if !bytes.Equal(ct, ctKeep) {
		t.Error("Open changed its ciphertext")
	}
	if len(got) > 0 && len(ct) > 0 && &got[0] == &ct[0] {
		t.Error("Open result shares memory with the ciphertext")
	}

	t.Run("sizes and recipients", func(t *testing.T) {
		for _, n := range []int{1, 2, 65536, 65537, 200000} {
			p := bytes.Repeat([]byte{0x5a}, n)
			s, err := c.Seal(p, []samples.Recipient{id.Recipient()})
			if err != nil {
				t.Fatalf("Seal %d bytes: %v", n, err)
			}
			if o, err := c.Open(s, id); err != nil || !bytes.Equal(o, p) {
				t.Fatalf("round trip of %d bytes: %v", n, err)
			}
		}
		both, err := c.Seal(plain, []samples.Recipient{id.Recipient(), id2.Recipient()})
		if err != nil {
			t.Fatalf("Seal to two: %v", err)
		}
		for i, who := range []samples.Identity{id, id2} {
			if o, err := c.Open(both, who); err != nil || !bytes.Equal(o, plain) {
				t.Errorf("recipient %d cannot open: %v", i, err)
			}
		}
		_, err = c.Seal(plain, []samples.Recipient{id.Recipient(), id.Recipient()})
		wantErr(t, "same recipient twice", err, samples.ErrRecipient)
		_, err = c.Seal(plain, nil)
		wantErr(t, "no recipients", err, samples.ErrRecipient)
		many := make([]samples.Recipient, 0, crypto.MaxRecipients+1)
		for range crypto.MaxRecipients + 1 {
			x, err := c.NewIdentity()
			if err != nil {
				t.Fatal(err)
			}
			many = append(many, x.Recipient())
		}
		_, err = c.Seal(plain, many)
		wantErr(t, "too many recipients", err, samples.ErrRecipient)
		_, err = c.Seal(plain, many[:crypto.MaxRecipients])
		if err != nil {
			t.Errorf("exactly MaxRecipients refused: %v", err)
		}
		_, err = c.Seal(plain, []samples.Recipient{{Module: name, Text: "not a recipient"}})
		wantErr(t, "text that does not parse", err, samples.ErrRecipient)
		_, err = c.Seal(plain, []samples.Recipient{{}})
		wantErr(t, "zero recipient", err, samples.ErrKey)
		out, err := c.Seal(nil, []samples.Recipient{id.Recipient()})
		noPartial(t, "empty plaintext", out, err)
		wantErr(t, "empty plaintext", err, samples.ErrEmpty)
	})

	t.Run("refusals", func(t *testing.T) {
		wrong, err := c.Open(ct, id2)
		noPartial(t, "other identity of the module", wrong, err)
		wantErr(t, "other identity of the module", err, samples.ErrDecrypt)
		out, err := c.Open(ct, nil)
		noPartial(t, "nil identity", out, err)
		wantErr(t, "nil identity", err, samples.ErrKey)
		out, err = c.Open(nil, id)
		noPartial(t, "empty ciphertext", out, err)
		wantErr(t, "empty ciphertext", err, samples.ErrEmpty)
		for _, o := range others {
			if o.Name() == name {
				t.Fatalf("other module has the same name %q", name)
			}
			oid, err := o.NewIdentity()
			if err != nil {
				t.Fatal(err)
			}
			out, err = c.Open(ct, oid)
			noPartial(t, "identity of "+o.Name(), out, err)
			wantErr(t, "identity of "+o.Name(), err, samples.ErrWrongModule)
			out, err = c.Seal(plain, []samples.Recipient{oid.Recipient()})
			noPartial(t, "recipient of "+o.Name(), out, err)
			wantErr(t, "recipient of "+o.Name(), err, samples.ErrWrongModule)
			out, err = c.Seal(plain, []samples.Recipient{id.Recipient(), oid.Recipient()})
			noPartial(t, "mixed recipients", out, err)
			wantErr(t, "mixed recipients", err, samples.ErrWrongModule)
			// What the other module sealed, c must not open, and the other
			// must not open what c sealed.
			oct, err := o.Seal(plain, []samples.Recipient{oid.Recipient()})
			if err != nil {
				t.Fatalf("%s Seal: %v", o.Name(), err)
			}
			out, err = c.Open(oct, id)
			noPartial(t, "ciphertext of "+o.Name(), out, err)
			out, err = o.Open(ct, oid)
			noPartial(t, name+" ciphertext in "+o.Name(), out, err)
		}
	})

	t.Run("tampering", func(t *testing.T) {
		// Every byte changed, every shorter length, and one byte more.
		for i := range ct {
			bad := bytes.Clone(ct)
			bad[i] ^= 0x01
			out, err := c.Open(bad, id)
			noPartial(t, fmt.Sprintf("byte %d changed", i), out, err)
		}
		for n := range ct {
			out, err := c.Open(ct[:n], id)
			noPartial(t, fmt.Sprintf("cut to %d bytes", n), out, err)
		}
		out, err := c.Open(append(bytes.Clone(ct), 0), id)
		noPartial(t, "byte appended", out, err)
		// A large file, changed in the middle of its payload.
		big := bytes.Repeat([]byte{0x33}, 200000)
		s, err := c.Seal(big, []samples.Recipient{id.Recipient()})
		if err != nil {
			t.Fatal(err)
		}
		s[len(s)/2] ^= 0x01
		out, err = c.Open(s, id)
		noPartial(t, "payload changed", out, err)
	})
}

// CheckSigner runs the contract of samples.Signer against s. others are
// modules of other names, at least one, that s must refuse.
func CheckSigner(t *testing.T, s samples.Signer, others ...samples.Signer) {
	t.Helper()
	if len(others) == 0 {
		t.Fatal("CheckSigner needs at least one other module to refuse")
	}
	name := s.Name()
	info := s.Info()
	if name == "" || info.Name != name || len(info.Foundations) == 0 || info.StrengthBits <= 0 {
		t.Fatalf("Name %q and Info %+v do not meet the contract", name, info)
	}
	key, err := s.NewKey()
	if err != nil {
		t.Fatalf("NewKey: %v", err)
	}
	key2, err := s.NewKey()
	if err != nil {
		t.Fatalf("NewKey: %v", err)
	}
	vk := key.VerifyKey()
	if key.Module() != name || vk.Module != name || len(vk.Bytes) == 0 || bytes.Equal(vk.Bytes, key2.VerifyKey().Bytes) {
		t.Fatalf("keys are not fresh and tagged %q", name)
	}
	if got := fmt.Sprintf("%v %+v %#v %s", key, key, key, key); got != strings.TrimSpace(strings.Repeat("SigningKey(private) ", 4)) {
		t.Errorf("fmt of a signing key printed %q, want the fixed word", got)
	}

	msg := []byte("synthetic message for the conformance suite")
	keep := bytes.Clone(msg)
	sig, err := s.Sign(key, msg)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if !bytes.Equal(msg, keep) {
		t.Error("Sign changed its message")
	}
	if err := s.Verify(vk, msg, sig); err != nil {
		t.Fatalf("Verify round trip: %v", err)
	}
	if empty, err := s.Sign(key, nil); err != nil {
		t.Errorf("Sign of an empty message: %v", err)
	} else if err := s.Verify(vk, nil, empty); err != nil {
		t.Errorf("Verify of an empty message: %v", err)
	}

	t.Run("refusals", func(t *testing.T) {
		wantErr(t, "other key", s.Verify(key2.VerifyKey(), msg, sig), samples.ErrSignature)
		wantErr(t, "other message", s.Verify(vk, append(bytes.Clone(msg), '!'), sig), samples.ErrSignature)
		wantErr(t, "no signature", s.Verify(vk, msg, nil), samples.ErrSignature)
		wantErr(t, "zero key", s.Verify(samples.VerifyKey{}, msg, sig), samples.ErrKey)
		wantErr(t, "malformed key", s.Verify(samples.VerifyKey{Module: name, Bytes: []byte{1, 2, 3}}, msg, sig), samples.ErrKey)
		_, err := s.Sign(nil, msg)
		wantErr(t, "nil key", err, samples.ErrKey)
		for _, o := range others {
			if o.Name() == name {
				t.Fatalf("other module has the same name %q", name)
			}
			okey, err := o.NewKey()
			if err != nil {
				t.Fatal(err)
			}
			out, err := s.Sign(okey, msg)
			noPartial(t, "key of "+o.Name(), out, err)
			wantErr(t, "key of "+o.Name(), err, samples.ErrWrongModule)
			wantErr(t, "verify key of "+o.Name(), s.Verify(okey.VerifyKey(), msg, sig), samples.ErrWrongModule)
			osig, err := o.Sign(okey, msg)
			if err != nil {
				t.Fatal(err)
			}
			if s.Verify(vk, msg, osig) == nil {
				t.Errorf("signature of %s accepted", o.Name())
			}
			if o.Verify(vk, msg, sig) == nil {
				t.Errorf("%s accepted a key of %s", o.Name(), name)
			}
		}
	})

	t.Run("tampering", func(t *testing.T) {
		for i := range sig {
			bad := bytes.Clone(sig)
			bad[i] ^= 0x01
			if err := s.Verify(vk, msg, bad); err == nil {
				t.Fatalf("signature with byte %d changed accepted", i)
			}
		}
		for n := range sig {
			if err := s.Verify(vk, msg, sig[:n]); err == nil {
				t.Fatalf("signature cut to %d bytes accepted", n)
			}
		}
		if err := s.Verify(vk, msg, append(bytes.Clone(sig), 0)); err == nil {
			t.Error("signature with a byte appended accepted")
		}
		for i := range vk.Bytes {
			bad := samples.VerifyKey{Module: name, Bytes: bytes.Clone(vk.Bytes)}
			bad.Bytes[i] ^= 0x01
			if err := s.Verify(bad, msg, sig); err == nil {
				t.Fatalf("key with byte %d changed verified", i)
			}
		}
	})
}
