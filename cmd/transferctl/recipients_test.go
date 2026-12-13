package main

import (
	"bytes"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/bearyjd/secure-transfer-platform/internal/authorization/appliance"
	"github.com/bearyjd/secure-transfer-platform/internal/crypto"
)

// The two identity files of ACCEPTANCE.md section 13.5, written out so that a
// change of a name is seen here.
const (
	highIdentityFile = "recipients/high-recipient-01.identity"
	lowIdentityFile  = "recipients/low-recipient-01.identity"
)

// The identity files are the private halves of SOURCE's two recipient entries,
// each in its own file that only its owner can read.
func TestDevInitKeepsTheRecipientKeys(t *testing.T) {
	t.Parallel()
	d := newDeployment(t)
	dir := d.path("recipients")
	if mode := must(os.Lstat(dir))(t).Mode(); mode != fs.ModeDir|0o700 {
		t.Errorf("recipients has mode %v", mode)
	}
	want := []string{"high-recipient-01.identity", "low-recipient-01.identity"}
	if got := names(t, dir); !slices.Equal(got, want) {
		t.Fatalf("recipients holds %q, want %q", got, want)
	}
	source := must(appliance.Parse(read(t, d.record(devSource))))(t)
	for _, c := range []struct {
		file, holder, purpose string
		level                 crypto.Level
	}{
		{highIdentityFile, devHighHolder, appliance.RecipientHigh, crypto.LevelHigh},
		{lowIdentityFile, devLowHolder, appliance.RecipientLow, crypto.LevelLow},
	} {
		if mode := must(os.Lstat(d.path(c.file)))(t).Mode(); mode != fs.FileMode(0o600) {
			t.Errorf("%s has mode %v", c.file, mode)
		}
		// ParseIdentity takes one identity with nothing before or after it.
		identity := must(crypto.ParseIdentity(string(read(t, d.path(c.file)))))(t)
		found := 0
		for _, k := range source.Trusted {
			if k.Purpose != c.purpose {
				continue
			}
			found++
			if k.ApplianceID != c.holder || !bytes.Equal(k.PublicKey[:], identity.PublicKey()) {
				t.Errorf("%s is not the private half of the %s entry", c.file, c.purpose)
			}
			recipient := must(crypto.NewRecipient(k.Purpose, k.Algorithm, k.PublicKey[:]))(t)
			plain := []byte("synthetic")
			sealed := must(crypto.Encrypt(c.level, plain, []crypto.Recipient{recipient}))(t)
			if got := must(crypto.Decrypt(sealed, identity))(t); !bytes.Equal(got, plain) {
				t.Errorf("%s decrypts to other bytes", c.file)
			}
		}
		if found != 1 {
			t.Errorf("SOURCE has %d %s entries", found, c.purpose)
		}
	}

	high, low := read(t, d.path(highIdentityFile)), read(t, d.path(lowIdentityFile))
	other := newDeployment(t)
	for _, key := range [][]byte{read(t, other.path(highIdentityFile)), read(t, other.path(lowIdentityFile))} {
		if bytes.Equal(key, high) || bytes.Equal(key, low) {
			t.Error("two configurations share a recipient key")
		}
	}
	if bytes.Equal(high, low) {
		t.Error("the two levels share a recipient key")
	}
}

// No byte of a recipient key is printed, and none is in any other file.
func TestDevInitPutsNoRecipientKeyElsewhere(t *testing.T) {
	t.Parallel()
	dir := filepath.Join(t.TempDir(), "d")
	r := invoke("dev", "init", "--out", dir, "--max-package-size", "1")
	line := accepted(t, r)
	listed, ok := line["files"].([]any)
	if !ok || !slices.Contains(listed, any(highIdentityFile)) || !slices.Contains(listed, any(lowIdentityFile)) {
		t.Errorf("the answer lists %v", line["files"])
	}
	d := deployment{dir: dir}
	var secrets []string
	for _, name := range []string{highIdentityFile, lowIdentityFile} {
		// The part after the prefix, so that a printed key without it is seen.
		secret, found := strings.CutPrefix(string(read(t, d.path(name))), "AGE-SECRET-KEY-1")
		if !found {
			t.Fatalf("%s does not hold an identity", name)
		}
		secrets = append(secrets, strings.ToLower(secret))
	}
	holds := func(text string) bool {
		lower := strings.ToLower(text)
		return strings.Contains(lower, "age-secret-key") ||
			slices.ContainsFunc(secrets, func(s string) bool { return strings.Contains(lower, s) })
	}
	if holds(r.stdout) || holds(r.stderr) {
		t.Error("the output holds a recipient key")
	}
	for _, name := range names(t, dir) {
		if name != "recipients" && holds(string(read(t, d.path(name)))) {
			t.Errorf("%s holds a recipient key", name)
		}
	}
}
