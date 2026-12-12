package ageopen

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"filippo.io/age"

	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/agehead"
)

// The encoding is that of BIP 173: its test vector with an empty data part.
func TestBech32Vector(t *testing.T) {
	if got := bech32("a", nil); got != "a12uel5l" {
		t.Fatalf("bech32(a, nothing) = %s, want a12uel5l", got)
	}
}

// A key the library made itself is written as the encoder writes it, so the
// encoder and the library agree.
func TestBech32AgreesWithAge(t *testing.T) {
	identity, err := age.GenerateX25519Identity() //nolint:staticcheck // Deprecated as not post-quantum; the keys stay X25519 until D-19 is decided.
	if err != nil {
		t.Fatal(err)
	}
	for range 4 {
		key := NewKey(t)
		if _, err := age.ParseX25519Recipient(bech32("age", key.Public)); err != nil { //nolint:staticcheck // Deprecated as not post-quantum; the keys stay X25519 until D-19 is decided.
			t.Fatal(err)
		}
		if len(bech32("age", key.Public)) != len(identity.Recipient().String()) {
			t.Fatalf("a recipient of another length than age writes")
		}
	}
}

// The text form of a private key is the one section 13.5 names, and age reads
// it back as the same key.
func TestIdentityText(t *testing.T) {
	key := NewKey(t)
	text := key.Identity()
	identity, err := age.ParseX25519Identity(text)
	if err != nil || len(text) != 74 || !strings.HasPrefix(text, "AGE-SECRET-KEY-1") {
		t.Fatalf("%d bytes, %v", len(text), err)
	}
	if got, want := identity.Recipient().String(), bech32("age", key.Public); got != want {
		t.Fatalf("another key: %s, not %s", got, want)
	}
	if none := (Key{}).Identity(); none != "" {
		t.Fatal("a key without a private half has a text form")
	}
}

func TestSealAndOpen(t *testing.T) {
	one, two, other := NewKey(t), NewKey(t), NewKey(t)
	for _, size := range []int{1, 64 << 10, 3*(64<<10) + 7} {
		plaintext := bytes.Repeat([]byte{0x5a}, size)
		ciphertext, err := Seal(plaintext, one.Public, two.Public)
		if err != nil {
			t.Fatal(err)
		}
		header, err := agehead.Parse(ciphertext)
		if err != nil || header.Stanzas != 2 || header.Payload != agehead.PayloadLength(size) {
			t.Fatalf("%d bytes: header %+v, %v", size, header, err)
		}
		for _, key := range []Key{one, two} {
			got, err := key.Open(ciphertext)
			if err != nil || !bytes.Equal(got, plaintext) {
				t.Fatalf("%d bytes: a recipient does not open it: %d bytes, %v", size, len(got), err)
			}
		}
		if got, err := other.Open(ciphertext); !errors.Is(err, ErrNotForThisKey) || got != nil {
			t.Fatalf("%d bytes: another key: %d bytes, %v", size, len(got), err)
		}
	}
}

// A ciphertext that is changed or cut anywhere in its payload does not open,
// and the failure is not that the key is another's.
func TestOpenRefusesAChangedPayload(t *testing.T) {
	key := NewKey(t)
	ciphertext, err := Seal(bytes.Repeat([]byte{1}, 2*(64<<10)), key.Public)
	if err != nil {
		t.Fatal(err)
	}
	last := bytes.Clone(ciphertext)
	last[len(last)-1] ^= 1
	for name, broken := range map[string][]byte{
		"the last byte changed": last, "cut short": ciphertext[:len(ciphertext)-1], "empty": nil,
	} {
		if got, err := key.Open(broken); err == nil || errors.Is(err, ErrNotForThisKey) || got != nil {
			t.Fatalf("%s: %d bytes, %v", name, len(got), err)
		}
	}
}

func TestSealRefusesAKeyOfAnotherLength(t *testing.T) {
	if _, err := Seal([]byte("x"), make([]byte, 31)); err == nil {
		t.Fatal("sealed to a key of 31 bytes")
	}
}
