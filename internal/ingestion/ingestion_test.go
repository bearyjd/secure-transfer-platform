package ingestion_test

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/bearyjd/secure-transfer-platform/internal/authorization/wire"
	"github.com/bearyjd/secure-transfer-platform/internal/ingestion"
)

func check(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("preparing the test: %v", err)
	}
}

// layout is an ingest directory beside files that are not in it.
type layout struct {
	dir, outside, secret string
}

func newLayout(t testing.TB) layout {
	t.Helper()
	root := t.TempDir()
	l := layout{dir: filepath.Join(root, "ingest"), outside: filepath.Join(root, "outside")}
	check(t, os.Mkdir(l.dir, 0o700))
	check(t, os.Mkdir(l.outside, 0o700))
	l.secret = filepath.Join(l.outside, "secret.key")
	check(t, os.WriteFile(l.secret, []byte("not for the ingest directory"), 0o600))
	return l
}

func (l layout) write(t testing.TB, name string, content []byte) {
	t.Helper()
	check(t, os.WriteFile(filepath.Join(l.dir, name), content, 0o600))
}

func expect(t testing.TB, label string, got []byte, err error, want wire.Code) {
	t.Helper()
	code, ok := wire.CodeOf(err)
	if !ok || code != want {
		t.Errorf("%s: code %q, error %v; want %s", label, code, err, want)
	}
	if got != nil {
		t.Errorf("%s: a refusal returned %d bytes", label, len(got))
	}
}

func TestMayTake(t *testing.T) {
	for _, name := range []string{
		"a", "item.bin", "name with spaces", "-rf", "--now", "$(touch x)", "a;b", "a\nb", "*", "~",
		"item.tmp.bin", "tmp", "a.tmp.", "ünïcode", "nul%00",
	} {
		if !ingestion.MayTake(name) {
			t.Errorf("%q may not be taken", name)
		}
	}
	for _, name := range []string{
		"", ".", "..", ".hidden", "..a", "a.tmp", ".tmp", "x.tmp.tmp", "a/b", "/a", "a/", "./a", "../a", "/",
		"a\x00b", "\x00",
	} {
		if ingestion.MayTake(name) {
			t.Errorf("%q may be taken", name)
		}
	}
}

func TestTakeReturnsTheBytes(t *testing.T) {
	l := newLayout(t)
	content := []byte("\x00\x01#!/bin/sh\ntouch marker\n\xff")
	for _, name := range []string{"item.bin", "$(touch marker)", "-rf", "a b"} {
		l.write(t, name, content)
		got, err := ingestion.Take(l.dir, name, 1000)
		if err != nil || !bytes.Equal(got, content) {
			t.Errorf("%q: %q, %v", name, got, err)
		}
		// The directory is as it was.
		after, err := os.ReadFile(filepath.Join(l.dir, name)) //nolint:gosec // The test's own directory.
		check(t, err)
		if !bytes.Equal(after, content) {
			t.Errorf("%q changed", name)
		}
	}
	entries, err := os.ReadDir(l.dir)
	check(t, err)
	if len(entries) != 4 {
		t.Errorf("the directory holds %d entries", len(entries))
	}
}

func TestTakeThroughALinkToTheDirectory(t *testing.T) {
	l := newLayout(t)
	l.write(t, "item", []byte("x"))
	link := filepath.Join(l.outside, "ingest")
	check(t, os.Symlink(l.dir, link))
	if got, err := ingestion.Take(link, "item", 10); err != nil || string(got) != "x" {
		t.Errorf("%q, %v", got, err)
	}
}

func TestTakeBoundsTheLength(t *testing.T) {
	l := newLayout(t)
	const limit = 100
	for _, n := range []int{1, limit - 1, limit} {
		l.write(t, "item", bytes.Repeat([]byte{7}, n))
		got, err := ingestion.Take(l.dir, "item", limit)
		if err != nil || len(got) != n {
			t.Errorf("%d bytes: %d, %v", n, len(got), err)
		}
	}
	for _, n := range []int{limit + 1, limit + 2, 10 * limit} {
		l.write(t, "item", bytes.Repeat([]byte{7}, n))
		got, err := ingestion.Take(l.dir, "item", limit)
		expect(t, "over the limit", got, err, ingestion.ContentOverLimit)
	}
	l.write(t, "empty", nil)
	got, err := ingestion.Take(l.dir, "empty", limit)
	expect(t, "empty", got, err, ingestion.ContentEmpty)
	for _, bad := range []uint64{0, wire.ParserCeiling + 1} {
		got, err := ingestion.Take(l.dir, "item", bad)
		if _, coded := wire.CodeOf(err); err == nil || coded || got != nil {
			t.Errorf("limit %d: %v", bad, err)
		}
	}
}

func TestTakeRefusesNames(t *testing.T) {
	l := newLayout(t)
	l.write(t, "item", []byte("x"))
	check(t, os.Mkdir(filepath.Join(l.dir, "sub"), 0o700))
	l.write(t, "sub/file", []byte("x"))
	l.write(t, ".hidden", []byte("x"))
	l.write(t, "part.tmp", []byte("x"))
	for _, name := range []string{
		"", ".", "..", ".hidden", "part.tmp", "sub/file", "./item", "sub/../item", "item/",
		"../outside/secret.key", l.secret, filepath.Join(l.dir, "item"), "item\x00",
	} {
		got, err := ingestion.Take(l.dir, name, 100)
		expect(t, name, got, err, ingestion.BadName)
	}
	// A name that is refused is refused whatever the directory is.
	got, err := ingestion.Take(filepath.Join(l.dir, "none"), "../secret.key", 100)
	expect(t, "without a directory", got, err, ingestion.BadName)
}

func TestTakeRefusesWhatIsNotThere(t *testing.T) {
	l := newLayout(t)
	for _, name := range []string{"none", strings.Repeat("n", 300)} {
		got, err := ingestion.Take(l.dir, name, 100)
		expect(t, "not there", got, err, ingestion.NoInput)
	}
}

// Only a regular file of the directory itself is taken, and nothing waits.
func TestTakeRefusesWhatIsNotARegularFile(t *testing.T) {
	l := newLayout(t)
	l.write(t, "inside", []byte("inside"))
	for name, make := range map[string]func(path string) error{
		"a link to a file elsewhere":   func(p string) error { return os.Symlink(l.secret, p) },
		"a relative link out":          func(p string) error { return os.Symlink("../outside/secret.key", p) },
		"a link to a file of the same": func(p string) error { return os.Symlink("inside", p) },
		"a link to nothing":            func(p string) error { return os.Symlink(l.secret+".gone", p) },
		"a link to a directory":        func(p string) error { return os.Symlink(l.outside, p) },
		"a link to itself":             func(p string) error { return os.Symlink(p, p) },
		"a directory":                  func(p string) error { return os.Mkdir(p, 0o700) },
		"a named pipe":                 func(p string) error { return syscall.Mkfifo(p, 0o600) },
		"a link to a named pipe outside": func(p string) error {
			pipe := filepath.Join(l.outside, "pipe")
			if err := syscall.Mkfifo(pipe, 0o600); err != nil {
				return err
			}
			return os.Symlink(pipe, p)
		},
	} {
		entry := strings.ReplaceAll(name, " ", "-")
		check(t, make(filepath.Join(l.dir, entry)))
		got, err := ingestion.Take(l.dir, entry, 100)
		expect(t, name, got, err, ingestion.NotRegular)
	}
}

func TestTakeWithoutADirectoryIsAFault(t *testing.T) {
	l := newLayout(t)
	l.write(t, "file", []byte("x"))
	for _, dir := range []string{"", filepath.Join(l.dir, "none"), filepath.Join(l.dir, "file")} {
		got, err := ingestion.Take(dir, "item", 100)
		if _, coded := wire.CodeOf(err); err == nil || coded || got != nil {
			t.Errorf("%q: %q, %v", dir, got, err)
		}
	}
}

// Whatever the name, only a regular file directly in the directory is read.
func FuzzTake(f *testing.F) {
	for _, name := range []string{
		"item", "../outside/secret.key", "link", "sub/x", ".item", "a.tmp", "", "..", "/etc/passwd", "item\x00",
	} {
		f.Add(name, uint64(100))
	}
	l := newLayout(f)
	l.write(f, "item", []byte("the item"))
	check(f, os.Symlink(l.secret, filepath.Join(l.dir, "link")))
	check(f, os.Symlink(l.outside, filepath.Join(l.dir, "sub")))
	f.Fuzz(func(t *testing.T, name string, limit uint64) {
		got, err := ingestion.Take(l.dir, name, limit)
		if err != nil {
			if got != nil {
				t.Fatalf("%q: bytes with an error", name)
			}
			return
		}
		if !ingestion.MayTake(name) || string(got) != "the item" || uint64(len(got)) > limit {
			t.Fatalf("%q with the limit %d gave %q", name, limit, got)
		}
	})
}
