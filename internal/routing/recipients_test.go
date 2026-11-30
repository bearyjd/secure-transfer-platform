package routing_test

import (
	"bytes"
	"fmt"
	"slices"
	"testing"

	"github.com/bearyjd/secure-transfer-platform/internal/authorization"
	"github.com/bearyjd/secure-transfer-platform/internal/authorization/appliance"
	"github.com/bearyjd/secure-transfer-platform/internal/authorization/wire"
	"github.com/bearyjd/secure-transfer-platform/internal/crypto"
	"github.com/bearyjd/secure-transfer-platform/internal/routing"
)

func identity(t testing.TB) crypto.Identity {
	t.Helper()
	id, err := crypto.GenerateIdentity()
	if err != nil {
		t.Fatalf("identity: %v", err)
	}
	return id
}

// trusted is a recipient entry of an appliance.
func trusted(holder, purpose string, public []byte) appliance.TrustEntry {
	var e appliance.TrustEntry
	e.ApplianceID, e.Purpose, e.Algorithm = holder, purpose, crypto.AlgX25519
	copy(e.PublicKey[:], public)
	return e
}

// holders are the identities of an appliance's recipient entries.
type holders struct {
	config    appliance.Config
	high, low []crypto.Identity
}

func newHolders(t testing.TB, highKeys, lowKeys int) holders {
	t.Helper()
	var h holders
	add := func(purpose string, into *[]crypto.Identity, n int) {
		for i := range n {
			id := identity(t)
			*into = append(*into, id)
			h.config.Trusted = append(h.config.Trusted,
				trusted(fmt.Sprintf("%s-%d", purpose, i), purpose, id.PublicKey()))
		}
	}
	add(appliance.RecipientHigh, &h.high, highKeys)
	add(appliance.RecipientLow, &h.low, lowKeys)
	// Other entries are no recipients.
	h.config.Trusted = append(h.config.Trusted, appliance.TrustEntry{
		ApplianceID: "control-01",
		KeyEntry:    appliance.KeyEntry{Purpose: appliance.AuthorizationSigning, Algorithm: crypto.AlgEd25519},
	})
	return h
}

// Whom a package is encrypted to, shown by who can open it.
func TestSelectEncryptsToTheRoutesRecipients(t *testing.T) {
	h := newHolders(t, 2, 3)
	keys, err := routing.ReadKeys(h.config)
	if err != nil {
		t.Fatalf("read the keys: %v", err)
	}
	for _, c := range []struct {
		route         authorization.Route
		promotable    bool
		sets          []authorization.Route
		toHigh, toLow bool
	}{
		{high, false, []authorization.Route{high}, true, false},
		// promotable means nothing on HIGH.
		{high, true, []authorization.Route{high}, true, false},
		{low, false, []authorization.Route{low}, false, true},
		{low, true, []authorization.Route{high, low}, true, true},
	} {
		label := fmt.Sprintf("%s promotable %v", c.route, c.promotable)
		s, err := keys.Select(c.route, c.promotable)
		if err != nil {
			t.Fatalf("%s: %v", label, err)
		}
		want := 0
		if c.toHigh {
			want += len(h.high)
		}
		if c.toLow {
			want += len(h.low)
		}
		if s.Route != c.route || s.Level() != crypto.Level(c.route) || !slices.Equal(s.Sets, c.sets) ||
			len(s.Recipients) != want || len(s.PublicKeys) != want {
			t.Errorf("%s: %s %v, %d recipients and %d keys, want %v and %d", label, s.Route, s.Sets,
				len(s.Recipients), len(s.PublicKeys), c.sets, want)
		}
		if !slices.IsSortedFunc(s.PublicKeys, func(a, b [32]byte) int { return bytes.Compare(a[:], b[:]) }) {
			t.Errorf("%s: the public keys are not sorted", label)
		}
		ciphertext, err := crypto.Encrypt(s.Level(), []byte("sealed"), s.Recipients)
		if err != nil {
			t.Fatalf("%s: encrypt: %v", label, err)
		}
		for _, level := range []struct {
			name string
			ids  []crypto.Identity
			want bool
		}{{"HIGH", h.high, c.toHigh}, {"LOW", h.low, c.toLow}} {
			for i, id := range level.ids {
				_, err := crypto.Decrypt(ciphertext, id)
				if (err == nil) != level.want {
					t.Errorf("%s: %s holder %d opens it: %v, want %v", label, level.name, i, err == nil, level.want)
				}
				listed := slices.ContainsFunc(s.PublicKeys, func(k [32]byte) bool {
					return bytes.Equal(k[:], id.PublicKey())
				})
				if listed != level.want {
					t.Errorf("%s: %s key %d listed: %v", label, level.name, i, listed)
				}
			}
		}
	}
}

func TestSelectRefusesAMissingLevel(t *testing.T) {
	for _, counts := range [][2]int{{0, 0}, {1, 0}, {0, 1}, {1, 1}} {
		keys, err := routing.ReadKeys(newHolders(t, counts[0], counts[1]).config)
		if err != nil {
			t.Fatalf("%v: %v", counts, err)
		}
		hasHigh, hasLow := counts[0] > 0, counts[1] > 0
		for _, c := range []struct {
			route      authorization.Route
			promotable bool
			ok         bool
		}{{high, false, hasHigh}, {low, false, hasLow}, {low, true, hasHigh && hasLow}} {
			s, err := keys.Select(c.route, c.promotable)
			code, _ := wire.CodeOf(err)
			if c.ok != (err == nil) || (!c.ok && code != routing.NoRecipient) {
				t.Errorf("%v: %s promotable %v: %v", counts, c.route, c.promotable, err)
			}
			if err != nil && (s.Recipients != nil || s.Sets != nil) {
				t.Errorf("%v: a refusal returned recipients", counts)
			}
		}
	}
	var none routing.Keys
	for _, route := range []authorization.Route{high, low} {
		if _, err := none.Select(route, false); err == nil {
			t.Errorf("no keys at all: %s selected", route)
		}
	}
	keys, err := routing.ReadKeys(newHolders(t, 1, 1).config)
	check(t, err)
	for _, route := range []authorization.Route{"", "high", "MEDIUM"} {
		if _, err := keys.Select(route, true); err == nil {
			t.Errorf("route %q selected", route)
		}
	}
}

func TestSelectBoundsTheRecipients(t *testing.T) {
	keys, err := routing.ReadKeys(newHolders(t, crypto.MaxRecipients/2+1, crypto.MaxRecipients/2).config)
	check(t, err)
	if _, err := keys.Select(low, true); err == nil {
		t.Error("more recipients than a ciphertext may have")
	}
	if _, err := keys.Select(high, false); err != nil {
		t.Errorf("HIGH within the bound: %v", err)
	}
}

func TestReadKeysRefusesUnusableKeys(t *testing.T) {
	good := identity(t).PublicKey()
	topBit := bytes.Clone(good)
	topBit[31] |= 0x80
	// p, which is not below p.
	notCanonical := bytes.Repeat([]byte{0xff}, 32)
	notCanonical[0], notCanonical[31] = 0xed, 0x7f
	// A point of low order: age refuses it only when something is encrypted to
	// it.
	one := make([]byte, 32)
	one[0] = 1
	for label, public := range map[string][]byte{
		"all zero": make([]byte, 32), "the point one": one, "with the top bit": topBit, "p": notCanonical,
	} {
		for _, purpose := range []string{appliance.RecipientHigh, appliance.RecipientLow} {
			h := newHolders(t, 1, 1)
			if _, err := routing.ReadKeys(h.config); err != nil {
				t.Fatalf("%s: before the change: %v", label, err)
			}
			h.config.Trusted = append(h.config.Trusted, trusted("bad", purpose, public))
			keys, err := routing.ReadKeys(h.config)
			if err == nil {
				t.Errorf("%s as %s: accepted", label, purpose)
			}
			if _, err := keys.Select(high, false); err == nil {
				t.Errorf("%s as %s: keys were returned with the error", label, purpose)
			}
		}
	}
	h := newHolders(t, 1, 0)
	h.config.Trusted[0].Algorithm = crypto.AlgEd25519
	if _, err := routing.ReadKeys(h.config); err == nil {
		t.Error("a recipient of another algorithm: accepted")
	}
}

func TestReadKeysRefusesOneKeyAtBothLevels(t *testing.T) {
	for _, from := range []string{appliance.RecipientHigh, appliance.RecipientLow} {
		to := appliance.RecipientLow
		if from == to {
			to = appliance.RecipientHigh
		}
		h := newHolders(t, 2, 2)
		var public []byte
		for _, e := range h.config.Trusted {
			if e.Purpose == from {
				public = bytes.Clone(e.PublicKey[:])
			}
		}
		h.config.Trusted = append(h.config.Trusted, trusted("twice", to, public))
		if _, err := routing.ReadKeys(h.config); err == nil {
			t.Errorf("a %s key given as %s too: accepted", from, to)
		}
	}
}

// Whatever bytes stand as a recipient key, either it is refused or something can
// be encrypted to it, and it is never taken for the other level.
func FuzzReadKeys(f *testing.F) {
	f.Add(identity(f).PublicKey(), true)
	f.Add(make([]byte, 32), false)
	f.Add(bytes.Repeat([]byte{0xff}, 32), true)
	f.Fuzz(func(t *testing.T, public []byte, isHigh bool) {
		purpose, route, other := appliance.RecipientHigh, high, low
		if !isHigh {
			purpose, route, other = appliance.RecipientLow, low, high
		}
		keys, err := routing.ReadKeys(appliance.Config{
			Trusted: []appliance.TrustEntry{trusted("holder", purpose, public)},
		})
		if err != nil {
			return
		}
		if _, err := keys.Select(other, false); err == nil {
			t.Fatalf("a %s key serves %s", route, other)
		}
		selection, err := keys.Select(route, false)
		if err != nil {
			t.Fatalf("an accepted key is not selected: %v", err)
		}
		if _, err := crypto.Encrypt(selection.Level(), []byte("sealed"), selection.Recipients); err != nil {
			t.Fatalf("an accepted key cannot be encrypted to: %v", err)
		}
	})
}
