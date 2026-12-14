package journal

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bearyjd/secure-transfer-platform/internal/authorization"
	"github.com/bearyjd/secure-transfer-platform/internal/crypto"
)

// Open takes a directory that is there and nothing else, and creates nothing.
func FuzzOpen(f *testing.F) {
	for _, path := range []string{"", ".", "state", "state/", "file", "link", "missing", "state/../state", "a\x00b"} {
		f.Add(path)
	}
	f.Fuzz(func(t *testing.T, name string) {
		root := t.TempDir()
		check(t, os.Mkdir(filepath.Join(root, "state"), 0o700))
		check(t, os.WriteFile(filepath.Join(root, "file"), nil, 0o600))
		check(t, os.Symlink(filepath.Join(root, "state"), filepath.Join(root, "link")))
		path := root
		if name != "" {
			path = root + "/" + name
		}
		before, err := os.ReadDir(root)
		check(t, err)
		j, openErr := Open(path)
		if openErr != nil {
			if j != nil {
				t.Fatalf("a journal with the error %v", openErr)
			}
		} else if err := j.Close(); err != nil {
			t.Fatalf("close: %v", err)
		}
		after, err := os.ReadDir(root)
		check(t, err)
		if len(before) != len(after) {
			t.Fatalf("Open changed the directory: %v, then %v", before, after)
		}
		if info, statErr := os.Stat(path); openErr == nil && (statErr != nil || !info.IsDir()) {
			t.Fatalf("Open took %q, which is no directory: %v", path, statErr)
		}
	})
}

// Load answers for the one id it is given: a record that decodes, nothing, or
// an error, and never a record of another transfer than the one asked for. It
// changes nothing.
func FuzzLoad(f *testing.F) {
	good, err := encode(sample(f, 1, []byte("a package")))
	check(f, err)
	f.Add([]byte{1}, uint8(0), good)
	f.Add([]byte{1}, uint8(1), good)
	f.Add([]byte{1}, uint8(2), []byte("{}"))
	f.Add([]byte{2}, uint8(1), good)
	f.Add([]byte{1}, uint8(3), good)
	f.Add([]byte(nil), uint8(1), []byte(nil))
	f.Fuzz(func(t *testing.T, raw []byte, plant uint8, content []byte) {
		var id authorization.TransferID
		copy(id[:], raw)
		id[6], id[8] = 0x70|id[6]&0x0f, 0x80|id[8]&0x3f
		dir := t.TempDir()
		j := open(t, dir)
		path := filepath.Join(dir, id.String())
		switch plant % 4 {
		case 1:
			check(t, os.Mkdir(path, 0o700))
			check(t, os.WriteFile(filepath.Join(path, recordName), content, 0o600))
		case 2:
			check(t, os.WriteFile(path, content, 0o600))
		case 3:
			check(t, os.Symlink(dir, path))
		}
		r, ok, err := j.Load(id)
		if err != nil || !ok {
			if ok || (err != nil && r.Attempts != 0) {
				t.Fatalf("a record %+v, %t, with the error %v", r, ok, err)
			}
			return
		}
		want, decodeErr := decode(content)
		if plant%4 != 1 || decodeErr != nil || !same(r, want) {
			t.Fatalf("Load gave %+v for planted %d, content %q (decode: %v)", r, plant%4, content, decodeErr)
		}
	})
}

// Create makes a record whole or leaves nothing, and what it makes is what Load
// and Package give back.
func FuzzCreate(f *testing.F) {
	f.Add(byte(1), []byte("a package"), true, uint64(1), uint64(0), "HIGH", uint8(2))
	f.Add(byte(1), []byte("a package"), false, uint64(1), uint64(0), "HIGH", uint8(2))
	f.Add(byte(2), []byte(nil), true, uint64(0), uint64(0), "LOW", uint8(1))
	f.Add(byte(3), []byte("p"), true, uint64(1), uint64(2), "LOW", uint8(0))
	f.Add(byte(4), []byte("p"), true, uint64(1), uint64(1), "BOTH", uint8(65))
	f.Fuzz(func(t *testing.T, n byte, pkg []byte, digestRight bool, attempts, written uint64, route string, recipients uint8) {
		r := sample(t, n, pkg)
		if !digestRight {
			r.PackageDigest[0]++
		}
		r.Attempts, r.Written, r.Route = attempts, written, authorization.Route(route)
		r.Recipients = nil
		for i := range recipients {
			r.Recipients = append(r.Recipients, [crypto.PublicKeySize]byte{i})
		}
		dir := t.TempDir()
		j := open(t, dir)
		err := j.Create(r, pkg)
		entries, readErr := os.ReadDir(dir)
		check(t, readErr)
		if err != nil {
			if len(entries) != 0 {
				t.Fatalf("Create failed with %v and left %v", err, entries)
			}
			return
		}
		if !digestRight || (route != "HIGH" && route != "LOW") || attempts < 1 || attempts > MaxAttempts ||
			written > attempts || recipients == 0 || recipients > 64 {
			t.Fatalf("Create took %+v", r)
		}
		got, ok, err := j.Load(r.TransferID)
		if err != nil || !ok || !same(got, r) {
			t.Fatalf("Load: %+v, %t, %v; created %+v", got, ok, err, r)
		}
		_, content, err := j.Package(got)
		if err != nil || !bytes.Equal(content, pkg) {
			t.Fatalf("Package: %q, %v", content, err)
		}
		if err := j.Create(r, pkg); err == nil || !strings.Contains(err.Error(), "not free") {
			t.Fatalf("a second Create: %v", err)
		}
	})
}
