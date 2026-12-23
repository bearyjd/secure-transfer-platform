package fileio

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func check(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func TestReadAtTheLimit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "file")
	check(t, os.WriteFile(path, []byte("0123456789"), 0o600))
	link := path + "-link"
	check(t, os.Symlink(path, link))
	for _, c := range []struct {
		limit int
		cut   string
		over  bool
	}{
		{20, "0123456789", false},
		{11, "0123456789", false},
		{10, "0123456789", false},
		{9, "0123456789", true},
		{4, "01234", true},
		{0, "0", true},
	} {
		for _, name := range []string{path, link} {
			got, err := ReadCut(name, c.limit)
			if err != nil || string(got) != c.cut {
				t.Errorf("ReadCut, limit %d: %q, %v; want %q", c.limit, got, err, c.cut)
			}
			got, err = ReadAtMost(name, c.limit)
			if c.over && (err == nil || got != nil) || !c.over && (err != nil || string(got) != c.cut) {
				t.Errorf("ReadAtMost, limit %d: %q, %v; over %v", c.limit, got, err, c.over)
			}
		}
	}
}

func TestReadRefusesWhatIsNoRegularFile(t *testing.T) {
	dir := t.TempDir()
	pipe := filepath.Join(dir, "pipe")
	check(t, syscall.Mkfifo(pipe, 0o600))
	link := filepath.Join(dir, "link")
	check(t, os.Symlink(pipe, link))
	for label, path := range map[string]string{
		"a directory": dir, "a pipe": pipe, "a link to a pipe": link, "a device": "/dev/zero",
	} {
		for name, read := range map[string]func(string, int) ([]byte, error){"ReadCut": ReadCut, "ReadAtMost": ReadAtMost} {
			if got, err := read(path, 10); err == nil || got != nil {
				t.Errorf("%s, %s: %q, %v", name, label, got, err)
			}
		}
	}
	if _, err := ReadAtMost(filepath.Join(dir, "none"), 10); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("no file: %v", err)
	}
}

func TestSyncDir(t *testing.T) {
	dir := t.TempDir()
	check(t, SyncDir(dir))
	if err := SyncDir(filepath.Join(dir, "none")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("no directory: %v", err)
	}
	// /proc can be opened and not synced, so this fails if the sync is not made.
	if err := SyncDir("/proc"); !errors.Is(err, syscall.EINVAL) {
		t.Errorf("a directory that cannot be synced: %v", err)
	}
}

// The bytes of a file come back as they are, or as many as the limit lets.
func FuzzRead(f *testing.F) {
	f.Add([]byte("0123456789"), uint16(10))
	f.Add([]byte("0123456789"), uint16(9))
	f.Add([]byte("0123456789"), uint16(4))
	f.Add([]byte{}, uint16(0))
	f.Fuzz(func(t *testing.T, content []byte, most uint16) {
		dir, limit := t.TempDir(), int(most)
		path := filepath.Join(dir, "file")
		check(t, os.WriteFile(path, content, 0o600))
		check(t, SyncDir(dir))
		cut, err := ReadCut(path, limit)
		if err != nil || !bytes.Equal(cut, content[:min(len(content), limit+1)]) {
			t.Fatalf("ReadCut, limit %d: %q, %v", limit, cut, err)
		}
		all, err := ReadAtMost(path, limit)
		if over := len(content) > limit; over != (err != nil) || !over && !bytes.Equal(all, content) {
			t.Fatalf("ReadAtMost, limit %d: %q, %v", limit, all, err)
		}
	})
}
