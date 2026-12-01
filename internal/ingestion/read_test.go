package ingestion

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/bearyjd/secure-transfer-platform/internal/authorization/wire"
)

// open returns a file of the content and what was seen of it before the change,
// if any, that is made to it.
func open(t *testing.T, content []byte, change func(path string)) (*os.File, os.FileInfo) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "item")
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatalf("preparing the test: %v", err)
	}
	seen, err := os.Lstat(path)
	if err != nil {
		t.Fatalf("preparing the test: %v", err)
	}
	change(path)
	f, err := os.Open(path) //nolint:gosec // The test's own file.
	if err != nil {
		t.Fatalf("preparing the test: %v", err)
	}
	t.Cleanup(func() {
		if err := f.Close(); err != nil {
			t.Errorf("close: %v", err)
		}
	})
	return f, seen
}

// The bytes read decide, whatever the file was when it was looked at, and no
// more than one byte beyond the limit is read.
func TestReadJudgesTheBytesRead(t *testing.T) {
	const limit = 10
	for _, c := range []struct {
		label string
		after []byte
		code  wire.Code
	}{
		{"grown over the limit", make([]byte, 1000), ContentOverLimit},
		{"grown to one over the limit", make([]byte, limit+1), ContentOverLimit},
		{"grown to the limit", make([]byte, limit), ""},
		{"emptied", []byte{}, ContentEmpty},
	} {
		f, seen := open(t, []byte("before"), func(path string) {
			// Written in place: the same file with other bytes.
			if err := os.WriteFile(path, c.after, 0o600); err != nil {
				t.Fatalf("preparing the test: %v", err)
			}
		})
		got, err := read(f, seen, limit)
		code, _ := wire.CodeOf(err)
		if code != c.code || (c.code == "" && (err != nil || len(got) != len(c.after))) ||
			(c.code != "" && got != nil) {
			t.Errorf("%s: %d bytes, %v", c.label, len(got), err)
		}
		// What was read stopped one byte beyond the limit.
		at, err := f.Seek(0, 1)
		if err != nil || at > limit+1 {
			t.Errorf("%s: read up to byte %d, %v", c.label, at, err)
		}
	}
}

// Another file under the name than the one looked at is not read.
func TestReadRefusesAnotherFile(t *testing.T) {
	f, seen := open(t, []byte("before"), func(path string) {
		other := path + ".other"
		if err := os.WriteFile(other, []byte("other"), 0o600); err != nil {
			t.Fatalf("preparing the test: %v", err)
		}
		if err := os.Rename(other, path); err != nil {
			t.Fatalf("preparing the test: %v", err)
		}
	})
	got, err := read(f, seen, 100)
	if _, coded := wire.CodeOf(err); err == nil || coded || got != nil {
		t.Errorf("another file: %q, %v", got, err)
	}
}
