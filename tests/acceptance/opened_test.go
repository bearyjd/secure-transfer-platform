package acceptance

// The rows of AT-08 that open a package (docs/ACCEPTANCE.md section 10.10).
// What the judge decrypts with, and that it may, is cryptographic and needs a
// person (docs/requests/T-006.md, item 15, and T-012.md).

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"testing"

	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/ageopen"
	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/contract"
	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/judge"
	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/records"
)

// largeContent is more than three of the 64 KiB chunks a ciphertext is made of.
const largeContent = 3*(64<<10) + 1000

// openBench is a SOURCE appliance whose recipient keys the judge can open with:
// it holds the private half of every one.
type openBench struct {
	*sourceBench
	private map[string]ageopen.Key
}

// newOpenBench is newSourceBench with openable recipient keys, as many of each
// level.
func newOpenBench(t testing.TB, prog judge.Program) *openBench {
	t.Helper()
	b := &openBench{sourceBench: newSourceBench(t, prog), private: map[string]ageopen.Key{}}
	b.openableKeys(1, 2)
	return b
}

// openableKeys gives the appliance new recipient keys, this many of each level.
func (b *openBench) openableKeys(highKeys, lowKeys int) {
	b.t.Helper()
	made := func(n int) [][]byte {
		b.t.Helper()
		var publics [][]byte
		for range n {
			key := ageopen.NewKey(b.t)
			b.private[string(key.Public)] = key
			publics = append(publics, key.Public)
		}
		return publics
	}
	b.recipientsHigh, b.recipientsLow = made(highKeys), made(lowKeys)
}

// recordEleven is record 11 for a parcel: the authorization as given, the
// SHA-256 of the content and the content (docs/ACCEPTANCE.md section 10.5).
func recordEleven(p parcelOut) []byte {
	return records.Encode(records.Map{
		{Key: 0, Value: sealedType}, {Key: 1, Value: 1}, {Key: 2, Value: records.Raw(p.envelope)},
		{Key: 3, Value: records.Digest(p.content)}, {Key: 4, Value: p.content},
	})
}

// opens holds the package the bench last saw of a parcel to the recipients of
// section 10.5: no recipient key of the appliance that the table does not give
// it opens it, nor any of the replaced keys; each key the table gives it opens
// it, alone, to record 11 byte for byte.
func (b *openBench) opens(label string, c sourceCall, p parcelOut, replaced ...ageopen.Key) {
	t := b.t
	t.Helper()
	entry := b.model[p.parcelID()]
	if entry == nil || entry.pkg == nil {
		t.Fatalf("preparing the test: %s opens a package the bench has not seen", label)
	}
	got, err := contract.VerifyPackage(entry.pkg, []contract.Trust{{
		Appliance: c.config.ID, Purpose: records.ManifestSigning, KID: c.signer.KID(), Public: c.signer.Public,
	}})
	b.sourcePrepare(err)
	var purposes []string
	switch {
	case p.route() == high:
		purposes = []string{records.RecipientHigh}
	case c.rules.low.promotable:
		purposes = []string{records.RecipientHigh, records.RecipientLow}
	default:
		purposes = []string{records.RecipientLow}
	}
	type holder struct {
		name string
		key  ageopen.Key
	}
	var given, others []holder
	for _, e := range c.config.Trusted {
		if e.Purpose != records.RecipientHigh && e.Purpose != records.RecipientLow {
			continue
		}
		key, made := b.private[string(e.Public)]
		if !made {
			t.Fatalf("preparing the test: %s: the judge made no key %s", label, e.Appliance)
		}
		if slices.Contains(purposes, e.Purpose) {
			given = append(given, holder{e.Appliance, key})
		} else {
			others = append(others, holder{e.Appliance, key})
		}
	}
	for i, key := range replaced {
		others = append(others, holder{fmt.Sprintf("replaced key %d", i+1), key})
	}
	if len(given) == 0 {
		t.Fatalf("preparing the test: %s: the table gives the package no key", label)
	}
	for _, k := range others {
		switch _, err := k.key.Open(got.Ciphertext); {
		case err == nil:
			t.Fatalf("%s: the %s package opens with %s, a key the table does not give it", label, p.route(), k.name)
		case !errors.Is(err, ageopen.ErrNotForThisKey):
			t.Fatalf("%s: the %s package has a stanza for %s, a key the table does not give it: %v",
				label, p.route(), k.name, err)
		}
	}
	want := recordEleven(p)
	for _, k := range given {
		plaintext, err := k.key.Open(got.Ciphertext)
		if err != nil {
			t.Fatalf("%s: the %s package does not open with %s: %v", label, p.route(), k.name, err)
		}
		if !bytes.Equal(plaintext, want) {
			t.Fatalf("%s: the sealed contents opened with %s are not record 11 holding the authorization as "+
				"given, the SHA-256 of the content and the content: %d bytes, want %d", label, k.name,
				len(plaintext), len(want))
		}
	}
}

// allKeys are the judge's private keys of the appliance's recipient entries.
func (b *openBench) allKeys() []ageopen.Key {
	var out []ageopen.Key
	for _, public := range slices.Concat(b.recipientsHigh, b.recipientsLow) {
		out = append(out, b.private[string(public)])
	}
	return out
}

// openedPackages opens a package of each route and policy, with two numbers of
// recipient keys.
func openedPackages(t testing.TB, prog judge.Program) {
	t.Helper()
	for _, keys := range [][2]int{{1, 2}, {3, 2}} {
		b := newOpenBench(t, prog)
		b.openableKeys(keys[0], keys[1])
		label := fmt.Sprintf("opened, %d HIGH and %d LOW keys", keys[0], keys[1])
		for _, route := range []string{high, low} {
			p := b.sourceSends(label+": "+route, route)
			b.opens(label+": "+route, b.sourceSending(p), p)
		}
		kept := b.sourceParcel(label+": LOW not promotable", low)
		c := b.sourceSending(kept)
		c.rules = c.rules.with(low, func(r *sourceRule) { r.promotable = false })
		b.sourceAccepts(label+": LOW not promotable", c, kept)
		b.opens(label+": LOW not promotable", c, kept)
	}
}

// openedLargeContents opens packages whose content takes several chunks.
func openedLargeContents(t testing.TB, prog judge.Program) {
	t.Helper()
	b := newOpenBench(t, prog)
	for _, route := range []string{high, low} {
		label := "opened, a large content: " + route
		p := b.holding(b.record(label, route), b.content(label, largeContent))
		b.sourceAccepts(label, b.sourceSending(p), p)
		b.opens(label, b.sourceSending(p), p)
	}
}

// openedAfterNewKeys replaces every recipient key: what is sent afterwards
// opens with the new keys and none of the replaced ones.
func openedAfterNewKeys(t testing.TB, prog judge.Program) {
	t.Helper()
	b := newOpenBench(t, prog)
	for _, route := range []string{high, low} {
		p := b.sourceSends("opened, before the keys are replaced: "+route, route)
		b.opens("opened, before the keys are replaced: "+route, b.sourceSending(p), p)
	}
	replaced := b.allKeys()
	b.openableKeys(1, 2)
	for _, route := range []string{high, low} {
		label := "opened, every recipient key replaced: " + route
		p := b.sourceSends(label, route)
		b.opens(label, b.sourceSending(p), p, replaced...)
	}
}
