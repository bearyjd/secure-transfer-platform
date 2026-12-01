package storage

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const testID = "01a21e97-e201-7b1b-aa7e-76cb5c5c64ab"

var (
	manifestA = strings.Repeat("a", 64)
	manifestB = strings.Repeat("b", 64)
)

func first() Package {
	return Package{TransferID: testID, Bytes: []byte("package A"), Digest: strings.Repeat("1", 64), Manifest: manifestA}
}

func other() Package {
	return Package{TransferID: testID, Bytes: []byte("package B, longer"), Digest: strings.Repeat("2", 64),
		Manifest: manifestB}
}

// inspect reads the synthetic receipts of these tests: id, outcome, manifest.
func inspect(envelope []byte) (Receipt, error) {
	parts := strings.Fields(string(envelope))
	if len(parts) < 3 {
		return Receipt{}, errors.New("not a receipt")
	}
	return Receipt{TransferID: parts[0], Collected: parts[1] == "collected", Manifest: parts[2]}, nil
}

func signer(p Package, note string) func(Outcome) ([]byte, error) {
	return func(o Outcome) ([]byte, error) {
		name := map[Outcome]string{Collected: "collected", Duplicate: "duplicate", Conflict: "conflict"}[o]
		return []byte(p.TransferID + " " + name + " " + p.Manifest + " " + note), nil
	}
}

func open(t *testing.T, dir string) *Store {
	t.Helper()
	s, err := Open(dir, inspect)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func commit(t *testing.T, s *Store, p Package, note string, want Outcome) []byte {
	t.Helper()
	got, receipt, err := s.Commit(p, signer(p, note))
	if err != nil || got != want {
		t.Fatalf("commit: outcome %d, %v; want %d", got, err, want)
	}
	return receipt
}

func count(t *testing.T, s *Store, id string, want int) [][]byte {
	t.Helper()
	all, err := s.Receipts(id)
	if err != nil || all == nil || len(all) != want {
		t.Fatalf("%d receipts, %v; want %d", len(all), err, want)
	}
	return all
}

func TestCommitAndReopen(t *testing.T) {
	dir := t.TempDir()
	s := open(t, dir)
	count(t, s, "", 0)
	collected := commit(t, s, first(), "1", Collected)
	if got := commit(t, s, first(), "2", Duplicate); !bytes.Equal(got, collected) {
		t.Error("a duplicate does not return the COLLECTED receipt")
	}
	commit(t, s, first(), "2", Duplicate) // the same bytes are listed once
	if got := commit(t, s, other(), "3", Conflict); got != nil {
		t.Error("a conflict returns a receipt")
	}
	held(t, s, other())
	before := count(t, s, testID, 3)
	count(t, s, "01a21e97-e201-7b1b-aa7e-000000000000", 0)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Receipts(""); !errors.Is(err, ErrBroken) {
		t.Errorf("a closed store answers: %v", err)
	}
	s = open(t, dir)
	if after := count(t, s, "", 3); !slices.EqualFunc(before, after, bytes.Equal) {
		t.Error("the receipts changed over a restart")
	}
	commit(t, s, first(), "4", Duplicate)
	commit(t, s, other(), "5", Conflict)
	count(t, s, "", 5)
}

func TestSecondStoreIsRefused(t *testing.T) {
	dir := t.TempDir()
	open(t, dir)
	if _, err := Open(dir, inspect); err == nil {
		t.Fatal("two stores hold one state")
	}
}

func TestPackageWithoutReceiptIsNotCollected(t *testing.T) {
	dir := t.TempDir()
	s := open(t, dir)
	if err := os.WriteFile(s.packagePath(testID), []byte("left by a kill"), fileMode); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, tempDir, "9"), []byte("half"), fileMode); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = open(t, dir)
	commit(t, s, first(), "1", Collected)
	if names, err := list(filepath.Join(dir, tempDir)); err != nil || len(names) != 0 {
		t.Errorf("temporary files are left: %v, %v", names, err)
	}
}

func TestFaultClaimsNothing(t *testing.T) {
	dir := t.TempDir()
	s := open(t, dir)
	failing := func(Outcome) ([]byte, error) { return nil, errors.New("no key") }
	if _, _, err := s.Commit(first(), failing); err == nil {
		t.Fatal("committed without a receipt")
	}
	receiptsPath := filepath.Join(dir, receiptsDir)
	if err := os.Chmod(receiptsPath, 0o500); err != nil { //nolint:gosec // A directory, made unwritable.
		t.Fatal(err)
	}
	if _, _, err := s.Commit(first(), signer(first(), "1")); err == nil {
		t.Fatal("committed with an unwritable receipt directory")
	}
	count(t, s, "", 0)
	if err := os.Chmod(receiptsPath, dirMode); err != nil {
		t.Fatal(err)
	}
	commit(t, s, first(), "1", Collected)
}

// A receipt is signed and listed only after the package it speaks of is
// stored: a package that cannot be written leaves no receipt, and a state that
// opens again.
func TestNoReceiptWithoutThePackage(t *testing.T) {
	quarantine := []byte(testID + " quarantined " + manifestB)
	for name, c := range map[string]struct {
		unwritable string
		// before is how many receipts there are when the write fails.
		before int
		fail   func(s *Store) error
		retry  func(t *testing.T, s *Store)
	}{
		"a collection": {packagesDir, 0,
			func(s *Store) error { _, _, err := s.Commit(first(), signer(first(), "1")); return err },
			func(t *testing.T, s *Store) { commit(t, s, first(), "1", Collected) }},
		"a conflict": {heldDir, 1,
			func(s *Store) error { _, _, err := s.Commit(other(), signer(other(), "2")); return err },
			func(t *testing.T, s *Store) { commit(t, s, other(), "2", Conflict); held(t, s, other()) }},
		"a quarantine": {heldDir, 0,
			func(s *Store) error { return s.Hold(other(), quarantine) },
			func(t *testing.T, s *Store) {
				if err := s.Hold(other(), quarantine); err != nil {
					t.Fatal(err)
				}
				held(t, s, other())
			}},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			s := open(t, dir)
			if c.before == 1 {
				commit(t, s, first(), "1", Collected)
			}
			path := filepath.Join(dir, c.unwritable)
			if err := os.Chmod(path, 0o500); err != nil { //nolint:gosec // A directory, made unwritable.
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Chmod(path, dirMode) }) //nolint:gosec // A directory.
			if err := c.fail(s); err == nil {
				t.Fatal("answered without storing the package")
			}
			count(t, s, "", c.before)
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(path, dirMode); err != nil { //nolint:gosec // A directory.
				t.Fatal(err)
			}
			s = open(t, dir)
			count(t, s, "", c.before)
			c.retry(t, s)
			count(t, s, "", c.before+1)
		})
	}
}

func TestDamagedPackageIsAFault(t *testing.T) {
	s := open(t, t.TempDir())
	commit(t, s, first(), "1", Collected)
	for _, damage := range [][]byte{[]byte("package X"), []byte("pack")} {
		if err := os.WriteFile(s.packagePath(testID), damage, fileMode); err != nil {
			t.Fatal(err)
		}
		if _, _, err := s.Commit(first(), signer(first(), "2")); err == nil {
			t.Fatal("a damaged package was answered")
		}
	}
	if err := os.Remove(s.packagePath(testID)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Commit(other(), signer(other(), "3")); err == nil {
		t.Fatal("a missing package was answered")
	}
	count(t, s, "", 1)
}

// held fails the test unless the package is held apart, byte for byte.
func held(t *testing.T, s *Store, p Package) {
	t.Helper()
	got, err := readFile(s.heldPath(p.Digest), maxPackage)
	if err != nil || !bytes.Equal(got, p.Bytes) {
		t.Errorf("the held package is %q, %v; want %q", got, err, p.Bytes)
	}
}

func TestHoldNeverCollects(t *testing.T) {
	s := open(t, t.TempDir())
	if err := s.Hold(first(), []byte(testID+" quarantined "+manifestA)); err != nil {
		t.Fatal(err)
	}
	held(t, s, first())
	commit(t, s, first(), "1", Collected)
	count(t, s, testID, 2)
}

func TestBadArguments(t *testing.T) {
	s := open(t, t.TempDir())
	for _, change := range []func(*Package){
		func(p *Package) { p.TransferID = "../escape" },
		func(p *Package) { p.Digest = "../escape" },
		func(p *Package) { p.Manifest = "" },
		func(p *Package) { p.Bytes = nil },
	} {
		p := first()
		change(&p)
		if _, _, err := s.Commit(p, signer(p, "1")); err == nil {
			t.Errorf("%+v was committed", p)
		}
		if err := s.Hold(p, []byte("receipt")); err == nil {
			t.Errorf("%+v was held", p)
		}
	}
	count(t, s, "", 0)
}

func TestStateThatIsRefused(t *testing.T) {
	receipt := func(t *testing.T, dir string, n uint64, content string) {
		t.Helper()
		s := &Store{dir: dir}
		if err := os.WriteFile(s.recordPath(receiptsDir, n, receiptSuffix), []byte(content), fileMode); err != nil {
			t.Fatal(err)
		}
	}
	collected := testID + " collected " + manifestA
	for name, damage := range map[string]func(t *testing.T, dir string){
		"a gap":                  func(t *testing.T, dir string) { receipt(t, dir, 3, collected+" 3") },
		"a second collection":    func(t *testing.T, dir string) { receipt(t, dir, 2, collected+" 2") },
		"a receipt not verified": func(t *testing.T, dir string) { receipt(t, dir, 2, "nonsense") },
		"a long receipt": func(t *testing.T, dir string) {
			receipt(t, dir, 2, collected+strings.Repeat("x", maxRecord))
		},
		"a stranger": func(t *testing.T, dir string) {
			if err := os.WriteFile(filepath.Join(dir, receiptsDir, "notes"), nil, fileMode); err != nil {
				t.Fatal(err)
			}
		},
		"a missing package": func(t *testing.T, dir string) {
			if err := os.Remove(filepath.Join(dir, packagesDir, testID+packageSuffix)); err != nil {
				t.Fatal(err)
			}
		},
		"a link for a directory": func(t *testing.T, dir string) {
			if err := os.Remove(filepath.Join(dir, heldDir)); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(t.TempDir(), filepath.Join(dir, heldDir)); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			s := open(t, dir)
			commit(t, s, first(), "1", Collected)
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			damage(t, dir)
			if s, err := Open(dir, inspect); err == nil {
				_ = s.Close()
				t.Fatal("the state was opened")
			}
		})
	}
	if _, err := Open(filepath.Join(t.TempDir(), "absent"), inspect); err == nil {
		t.Error("an absent state was opened")
	}
	if _, err := Open(t.TempDir(), nil); err == nil {
		t.Error("a state was opened without verification")
	}
}

func TestAuditSequence(t *testing.T) {
	dir := t.TempDir()
	var got []uint64
	build := func(n uint64) ([]byte, error) { got = append(got, n); return []byte("event"), nil }
	for range 2 {
		s := open(t, dir)
		if err := errors.Join(s.Audit(build), s.Audit(build), s.Close()); err != nil {
			t.Fatal(err)
		}
	}
	if !slices.Equal(got, []uint64{1, 2, 3, 4}) {
		t.Errorf("sequence %v", got)
	}
}

func TestOutbox(t *testing.T) {
	dir := t.TempDir()
	half := filepath.Join(dir, outboxTemp+"1")
	if err := os.Mkdir(half, dirMode); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".someone-elses"), nil, fileMode); err != nil {
		t.Fatal(err)
	}
	o, err := OpenOutbox(dir)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := o.Put(testID, []byte("package"), []byte("receipt")); err != nil {
			t.Fatal(err)
		}
	}
	names, err := list(dir)
	slices.Sort(names)
	if err != nil || !slices.Equal(names, []string{".someone-elses", testID + entrySuffix}) {
		t.Fatalf("the outbox holds %q, %v", names, err)
	}
	if err := o.Put(testID, []byte("package"), []byte("another")); err == nil {
		t.Error("an entry that differs was accepted")
	}
	got, err := readFile(filepath.Join(dir, testID+entrySuffix, entryRcpt), maxRecord)
	if err != nil || string(got) != "receipt" {
		t.Errorf("the entry was changed: %q, %v", got, err)
	}
	if err := os.Remove(filepath.Join(dir, testID+entrySuffix, entryRcpt)); err != nil {
		t.Fatal(err)
	}
	if err := o.Put(testID, []byte("package"), []byte("receipt")); err == nil {
		t.Error("an entry with a file missing was accepted")
	}
	if err := o.Put("../escape", []byte("package"), []byte("receipt")); err == nil {
		t.Error("a name that is no transfer id was used")
	}
	if _, err := OpenOutbox(filepath.Join(dir, "absent")); err == nil {
		t.Error("an absent outbox was opened")
	}
}
