package storage

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// committed returns a state directory with the first package collected, a
// duplicate and a conflict after it, and the COLLECTED receipt.
func committed(t *testing.T) (dir string, receipt []byte) {
	t.Helper()
	dir = t.TempDir()
	s := open(t, dir)
	receipt = commit(t, s, first(), "1", Collected)
	commit(t, s, first(), "2", Duplicate)
	if got, _, err := s.Commit(other(), signer(other(), "3")); err != nil || got != Conflict {
		t.Fatalf("the other package: %d, %v", got, err)
	}
	return dir, receipt
}

// A Reader gives the collected package and its COLLECTED receipt, also while a
// Store holds the state, and writes nothing there.
func TestReader(t *testing.T) {
	dir, receipt := committed(t)
	before := tree(t, dir)
	r, err := OpenReader(dir, inspect)
	if err != nil {
		t.Fatal(err)
	}
	pkg, got, err := r.Collected(testID)
	if err != nil || !bytes.Equal(pkg, first().Bytes) || !bytes.Equal(got, receipt) {
		t.Fatalf("Collected = %q, %q, %v", pkg, got, err)
	}
	if _, _, err := r.Collected("0190b5a0-0000-7000-8000-000000000000"); !errors.Is(err, ErrNotCollected) {
		t.Fatalf("an id never sent: %v", err)
	}
	if after := tree(t, dir); after != before {
		t.Fatalf("the state was changed from\n%s\nto\n%s", before, after)
	}
	empty, err := OpenReader(t.TempDir(), inspect)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := empty.Collected(testID); !errors.Is(err, ErrNotCollected) {
		t.Fatalf("an empty state: %v", err)
	}
}

// tree lists what is under a directory with modes and sizes.
func tree(t *testing.T, dir string) string {
	t.Helper()
	var b strings.Builder
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		b.WriteString(path + " " + info.Mode().String() + " " + info.ModTime().String() + "\n")
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return b.String()
}

func TestReaderRefuses(t *testing.T) {
	record := func(dir string, n uint64) string { return (&Store{dir: dir}).recordPath(receiptsDir, n, receiptSuffix) }
	for name, damage := range map[string]func(dir string) error{
		"a gap":          func(dir string) error { return os.Remove(record(dir, 2)) },
		"a bad receipt":  func(dir string) error { return os.WriteFile(record(dir, 3), []byte("junk"), fileMode) },
		"a long receipt": func(dir string) error { return os.WriteFile(record(dir, 3), make([]byte, maxRecord+1), fileMode) },
		"a second COLLECTED": func(dir string) error {
			return os.WriteFile(record(dir, 4), []byte(testID+" collected "+manifestB), fileMode)
		},
		"what is no record": func(dir string) error {
			return os.WriteFile(filepath.Join(dir, receiptsDir, "1.cose"), nil, fileMode)
		},
		"receipts that are a file": func(dir string) error {
			if err := os.Rename(filepath.Join(dir, receiptsDir), filepath.Join(dir, "moved")); err != nil {
				return err
			}
			return os.WriteFile(filepath.Join(dir, receiptsDir), nil, fileMode)
		},
	} {
		dir, _ := committed(t)
		if err := damage(dir); err != nil {
			t.Fatal(err)
		}
		if r, err := OpenReader(dir, inspect); err == nil || r != nil {
			t.Errorf("%s: %v, %v", name, r, err)
		}
	}
	dir, _ := committed(t)
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(dir, link); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenReader(link, inspect); err == nil {
		t.Error("a link to a state was read")
	}
	if _, err := OpenReader(dir, nil); err == nil {
		t.Error("receipts were read without a way to verify them")
	}
}

func TestReaderRefusesThePackage(t *testing.T) {
	for name, damage := range map[string]func(path string) error{
		"none": os.Remove,
		"a link": func(path string) error {
			if err := os.Rename(path, path+".moved"); err != nil {
				return err
			}
			return os.Symlink(path+".moved", path)
		},
		"over the ceiling": func(path string) error { return os.Truncate(path, maxPackage+1) },
	} {
		dir, _ := committed(t)
		r, err := OpenReader(dir, inspect)
		if err != nil {
			t.Fatal(err)
		}
		if err := damage((&Store{dir: dir}).packagePath(testID)); err != nil {
			t.Fatal(err)
		}
		if _, _, err := r.Collected(testID); err == nil || errors.Is(err, ErrNotCollected) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestExport(t *testing.T) {
	root := t.TempDir()
	out := filepath.Join(root, "out")
	if err := Export(out+"/", []byte("package"), []byte("receipt")); err != nil {
		t.Fatal(err)
	}
	if err := checkEntry(out, []byte("package"), []byte("receipt")); err != nil {
		t.Fatal(err)
	}
	if err := Export(out, []byte("other"), []byte("receipt")); err == nil {
		t.Error("an export was replaced")
	}
	if names, err := list(root); err != nil || len(names) != 1 {
		t.Errorf("beside the export are %q, %v", names, err)
	}
}

// OpenReader takes only a state in which every receipt verifies, and Collected
// of it only what a COLLECTED receipt names.
func FuzzOpenReader(f *testing.F) {
	collected := testID + " collected " + manifestA
	f.Add(collected, uint8(1), testID)
	f.Add(collected, uint8(2), testID)
	f.Add("nonsense", uint8(1), testID)
	f.Add(testID+" duplicate "+manifestA, uint8(1), testID)
	f.Add(collected, uint8(1), "../escape")
	f.Add(strings.Repeat("x", maxRecord+1), uint8(1), "")
	f.Fuzz(func(t *testing.T, receipt string, number uint8, id string) {
		dir := t.TempDir()
		for _, name := range []string{receiptsDir, packagesDir} {
			if err := os.Mkdir(filepath.Join(dir, name), dirMode); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile((&Store{dir: dir}).packagePath(testID), []byte("package"), fileMode); err != nil {
			t.Fatal(err)
		}
		path := (&Store{dir: dir}).recordPath(receiptsDir, uint64(number), receiptSuffix)
		if err := os.WriteFile(path, []byte(receipt), fileMode); err != nil {
			t.Fatal(err)
		}
		r, err := OpenReader(dir, inspect)
		if err != nil {
			if r != nil {
				t.Fatalf("a reader with the error %v", err)
			}
			return
		}
		got, ok := inspect([]byte(receipt))
		if number != 1 || ok != nil {
			t.Fatalf("number %d, receipt %q was accepted", number, receipt)
		}
		pkg, envelope, err := r.Collected(id)
		if err != nil {
			if pkg != nil || envelope != nil {
				t.Fatalf("bytes with the error %v", err)
			}
			return
		}
		if !got.Collected || got.TransferID != id || string(envelope) != receipt || string(pkg) != "package" {
			t.Fatalf("Collected(%q) = %q, %q for %q", id, pkg, envelope, receipt)
		}
	})
}

// Export makes exactly the entry, or nothing, whatever it is to be called.
func FuzzExport(f *testing.F) {
	for _, name := range []string{"out", "", ".", "..", "out/", "a/b", "taken", "a\x00b"} {
		f.Add(name, []byte("package"), []byte("receipt"))
	}
	f.Add("out", []byte(nil), []byte("receipt"))
	f.Fuzz(func(t *testing.T, name string, pkg, receipt []byte) {
		root := t.TempDir()
		if err := os.WriteFile(filepath.Join(root, "taken"), nil, fileMode); err != nil {
			t.Fatal(err)
		}
		// below leaves no way up and out of root.
		out := below(root, name)
		if out == root {
			return
		}
		if err := Export(out, pkg, receipt); err != nil {
			if names, listErr := list(root); listErr != nil || len(names) != 1 {
				t.Fatalf("Export failed with %v and left %q, %v", err, names, listErr)
			}
			return
		}
		if err := checkEntry(strings.TrimRight(out, "/"), pkg, receipt); err != nil {
			t.Fatal(err)
		}
	})
}
