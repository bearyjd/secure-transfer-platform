package storage

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// below returns a path of the test's own directory for a name that may hold
// anything, with no way up and out.
func below(root, name string) string {
	if name == "" {
		return root
	}
	return root + "/" + strings.NewReplacer("..", "_", "\x00", "_").Replace(name)
}

// OpenOutbox takes a directory that is there and makes nothing but the removal
// of what an earlier process left half made.
func FuzzOpenOutbox(f *testing.F) {
	for _, name := range []string{"", "outbox", "outbox/", "file", "missing", "a\x00b"} {
		f.Add(name, true)
		f.Add(name, false)
	}
	f.Fuzz(func(t *testing.T, name string, halfMade bool) {
		root := t.TempDir()
		if err := os.Mkdir(filepath.Join(root, "outbox"), dirMode); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, "file"), nil, fileMode); err != nil {
			t.Fatal(err)
		}
		half := filepath.Join(root, "outbox", outboxTemp+"1")
		if halfMade {
			if err := os.Mkdir(half, dirMode); err != nil {
				t.Fatal(err)
			}
		}
		o, err := OpenOutbox(below(root, name))
		if err != nil {
			if o != nil {
				t.Fatalf("an outbox with the error %v", err)
			}
			return
		}
		info, statErr := os.Stat(below(root, name))
		if statErr != nil || !info.IsDir() {
			t.Fatalf("an outbox in %q, which is no directory: %v", name, statErr)
		}
		if _, err := os.Lstat(half); err == nil && below(root, name) == filepath.Join(root, "outbox") {
			t.Fatal("a half made entry was left")
		}
	})
}

// Put makes an entry that holds exactly this package and this receipt, or
// refuses and leaves what is there; the same call again changes nothing, and
// another receipt for the same id is refused.
func FuzzOutboxPut(f *testing.F) {
	f.Add(testID, []byte("package"), []byte("receipt"))
	f.Add("../escape", []byte("package"), []byte("receipt"))
	f.Add(testID, []byte(nil), []byte("receipt"))
	f.Add(testID, []byte("package"), bytes.Repeat([]byte("r"), maxRecord+1))
	f.Add("", []byte("p"), []byte("r"))
	f.Fuzz(func(t *testing.T, id string, pkg, receipt []byte) {
		dir := t.TempDir()
		o, err := OpenOutbox(dir)
		if err != nil {
			t.Fatal(err)
		}
		err = o.Put(id, pkg, receipt)
		names, listErr := list(dir)
		if listErr != nil {
			t.Fatal(listErr)
		}
		if err != nil {
			if len(names) != 0 {
				t.Fatalf("Put failed with %v and left %q", err, names)
			}
			return
		}
		if !transferID.MatchString(id) || len(pkg) == 0 || len(receipt) == 0 || len(receipt) > maxRecord {
			t.Fatalf("Put took %q, %d bytes of package, %d of receipt", id, len(pkg), len(receipt))
		}
		if len(names) != 1 || names[0] != id+entrySuffix {
			t.Fatalf("the outbox holds %q", names)
		}
		got, err := readFile(filepath.Join(dir, id+entrySuffix, entryRcpt), maxRecord)
		if err != nil || !bytes.Equal(got, receipt) {
			t.Fatalf("the receipt is %q, %v", got, err)
		}
		if err := o.Put(id, pkg, receipt); err != nil {
			t.Fatalf("the same entry again: %v", err)
		}
		if err := o.Put(id, pkg, append(bytes.Clone(receipt), 'x')); err == nil && len(receipt) < maxRecord {
			t.Fatal("another receipt for the same id was accepted")
		}
	})
}

// Open takes a state directory that is there, with any receipt in it that the
// verifier accepts, and refuses every other; it is never opened twice at once.
func FuzzOpen(f *testing.F) {
	collected := testID + " collected " + manifestA
	f.Add("", collected, uint8(1), true)
	f.Add("", collected, uint8(2), true)
	f.Add("", "nonsense", uint8(1), true)
	f.Add("", strings.Repeat("x", maxRecord+1), uint8(1), true)
	f.Add("missing", collected, uint8(1), true)
	f.Add("", testID+" duplicate "+manifestA, uint8(1), false)
	f.Fuzz(func(t *testing.T, name, receipt string, number uint8, withPackage bool) {
		root := t.TempDir()
		state := filepath.Join(root, "state")
		if err := os.MkdirAll(filepath.Join(state, receiptsDir), dirMode); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(state, packagesDir), dirMode); err != nil {
			t.Fatal(err)
		}
		if withPackage {
			if err := os.WriteFile(filepath.Join(state, packagesDir, testID+packageSuffix), []byte("package"), fileMode); err != nil {
				t.Fatal(err)
			}
		}
		if number > 0 {
			path := (&Store{dir: state}).recordPath(receiptsDir, uint64(number), receiptSuffix)
			if err := os.WriteFile(path, []byte(receipt), fileMode); err != nil {
				t.Fatal(err)
			}
		}
		path := state
		if name != "" {
			path = below(root, name)
		}
		s, err := Open(path, inspect)
		if err != nil {
			if s != nil {
				t.Fatalf("a store with the error %v", err)
			}
			return
		}
		if second, err := Open(path, inspect); err == nil {
			_ = second.Close()
			t.Fatal("a second store was opened on the state")
		}
		if err := s.Close(); err != nil {
			t.Fatalf("close: %v", err)
		}
	})
}

// Hold keeps the package apart, whatever the package says it is, only if it is
// a usable package, and never makes it collected.
func FuzzHold(f *testing.F) {
	f.Add(testID, []byte("package A"), strings.Repeat("1", 64), manifestA, []byte(testID+" quarantined "+manifestA))
	f.Add("../escape", []byte("p"), strings.Repeat("1", 64), manifestA, []byte("r"))
	f.Add(testID, []byte(nil), "", "", []byte(nil))
	f.Fuzz(func(t *testing.T, id string, pkg []byte, digest, manifest string, envelope []byte) {
		s := open(t, t.TempDir())
		p := Package{TransferID: id, Bytes: pkg, Digest: digest, Manifest: manifest}
		err := s.Hold(p, envelope)
		if err != nil {
			if !p.usable() {
				return
			}
			// A usable package is refused for the receipt alone.
			if len(envelope) != 0 && len(envelope) <= maxRecord {
				t.Fatalf("Hold: %v", err)
			}
			return
		}
		if !p.usable() {
			t.Fatalf("Hold took %+v", p)
		}
		got, err := readFile(s.heldPath(p.Digest), maxPackage)
		if err != nil || !bytes.Equal(got, pkg) {
			t.Fatalf("the held package is %q, %v", got, err)
		}
		if _, statErr := os.Stat(s.packagePath(p.TransferID)); statErr == nil {
			t.Fatal("a held package is stored as collected")
		}
	})
}

// Receipts of an id lists the receipts of that id and no other, in the order
// they were signed, or all of them for the empty id; the list is never nil.
func FuzzReceipts(f *testing.F) {
	f.Add(testID)
	f.Add("")
	f.Add("../escape")
	f.Add(testID + "\x00")
	f.Fuzz(func(t *testing.T, id string) {
		s := open(t, t.TempDir())
		receipt := commit(t, s, first(), "1", Collected)
		got, err := s.Receipts(id)
		if err != nil || got == nil {
			t.Fatalf("Receipts(%q) = %v, %v", id, got, err)
		}
		switch id {
		case "", testID:
			if len(got) != 1 || !bytes.Equal(got[0], receipt) {
				t.Fatalf("Receipts(%q) = %q", id, got)
			}
		default:
			if len(got) != 0 {
				t.Fatalf("Receipts(%q) = %q", id, got)
			}
		}
		if len(got) > 0 {
			got[0][0] ^= 0xff
			again, _ := s.Receipts(id)
			if bytes.Equal(again[0], got[0]) {
				t.Fatal("a change to the answer changed the store")
			}
		}
	})
}
