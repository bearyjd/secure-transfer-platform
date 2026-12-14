package cds

// What happens when a file changes between the look at it and the work on it.
// Tests from outside cannot make that happen at the same moment every time, so
// these call the steps one by one.

import (
	"bytes"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"testing/iotest"
)

const internalID = "01927f3a-8c11-7abc-9def-0123456789ab"

func put(t *testing.T, path, data string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
}

func open(t *testing.T, path string) *directory {
	t.Helper()
	d, err := openDirectory(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := d.close(); err != nil {
			t.Error(err)
		}
	})
	return d
}

func names(t *testing.T, dir string) []string {
	t.Helper()
	list, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var all []string
	for _, entry := range list {
		all = append(all, entry.Name())
	}
	return all
}

type changeBench struct {
	run                     *reception
	spool, dest, quarantine string
	entry                   string
}

// newChangeBench makes the three directories with a package of "package" in the
// spool.
func newChangeBench(t *testing.T) (changeBench, fs.FileInfo) {
	t.Helper()
	b := changeBench{spool: t.TempDir(), dest: t.TempDir(), quarantine: t.TempDir(), entry: internalID + ".pkg"}
	b.run = &reception{
		spool: open(t, b.spool), dest: open(t, b.dest), quarantine: open(t, b.quarantine), limit: 16,
		taken: map[string]int{},
	}
	put(t, filepath.Join(b.spool, b.entry), "package")
	seen, err := b.run.spool.root.Lstat(b.entry)
	if err != nil {
		t.Fatal(err)
	}
	return b, seen
}

// A package that is not what it was a moment ago is not taken for complete.
func TestMoveOfAChangedFile(t *testing.T) {
	for name, change := range map[string]func(t *testing.T, path string){
		"grown":     func(t *testing.T, path string) { put(t, path, "package and more") },
		"shortened": func(t *testing.T, path string) { put(t, path, "pack") },
		"touched": func(t *testing.T, path string) {
			info, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			later := info.ModTime().Add(1)
			if err := os.Chtimes(path, later, later); err != nil {
				t.Fatal(err)
			}
		},
		"replaced": func(t *testing.T, path string) {
			put(t, path+".new.tmp", "package")
			if err := os.Rename(path+".new.tmp", path); err != nil {
				t.Fatal(err)
			}
		},
		"now a link": func(t *testing.T, path string) {
			// A link back to the very file that was seen.
			aside := filepath.Base(path) + ".aside.tmp"
			if err := errors.Join(os.Rename(path, path+".aside.tmp"), os.Symlink(aside, path)); err != nil {
				t.Fatal(err)
			}
		},
		"now a pipe": func(t *testing.T, path string) {
			if err := errors.Join(os.Remove(path), syscall.Mkfifo(path, 0o600)); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			b, seen := newChangeBench(t)
			change(t, filepath.Join(b.spool, b.entry))
			if err := b.run.move(b.entry, seen); !errors.Is(err, errChanged) {
				t.Fatalf("got %v, want %v", err, errChanged)
			}
			if got := names(t, b.dest); len(got) != 0 {
				t.Errorf("the destination holds %q", got)
			}
			if _, err := os.Lstat(filepath.Join(b.spool, b.entry)); err != nil {
				t.Errorf("the entry has gone: %v", err)
			}
			if len(b.run.report.Received)+len(b.run.report.Refused) != 0 {
				t.Errorf("reported %+v", b.run.report)
			}
		})
	}
}

// The bytes read decide: a file that is empty or over the limit by then is
// refused.
func TestMoveRefusesWhatItRead(t *testing.T) {
	for _, c := range []struct {
		data string
		code Code
	}{{"", CodePackageEmpty}, {strings.Repeat("x", 17), CodePackageOverLimit}} {
		b, seen := newChangeBench(t)
		put(t, filepath.Join(b.spool, b.entry), c.data)
		if err := b.run.move(b.entry, seen); err != nil {
			t.Fatal(err)
		}
		if len(b.run.report.Refused) != 1 || b.run.report.Refused[0].Code != c.code || len(b.run.report.Received) != 0 {
			t.Fatalf("reported %+v, want %s", b.run.report, c.code)
		}
		if got := append(names(t, b.dest), names(t, b.spool)...); len(got) != 0 {
			t.Errorf("left %q", got)
		}
		stored, err := os.ReadFile(filepath.Join(b.quarantine, b.run.report.Refused[0].StoredAs))
		if err != nil || string(stored) != c.data {
			t.Errorf("the quarantine holds %q, %v", stored, err)
		}
	}
}

// The destination is never replaced, also when its name was taken after the
// look at it.
func TestMoveReplacesNothing(t *testing.T) {
	b, seen := newChangeBench(t)
	put(t, filepath.Join(b.dest, b.entry), "was here")
	if err := b.run.move(b.entry, seen); !errors.Is(err, fs.ErrExist) {
		t.Fatalf("got %v, want %v", err, fs.ErrExist)
	}
	got, err := os.ReadFile(filepath.Join(b.dest, b.entry))
	if err != nil || string(got) != "was here" {
		t.Errorf("the destination holds %q, %v", got, err)
	}
	if left := names(t, b.dest); len(left) != 1 {
		t.Errorf("the destination holds %q", left)
	}
	if left := names(t, b.spool); len(left) != 1 {
		t.Errorf("the spool holds %q", left)
	}
}

func TestDuplicateOfAChangedFile(t *testing.T) {
	for name, after := range map[string]string{"rewritten": "PACKAGE", "grown": "package and more"} {
		t.Run(name, func(t *testing.T) {
			b, seen := newChangeBench(t)
			put(t, filepath.Join(b.dest, b.entry), "package")
			there, err := b.run.dest.root.Lstat(b.entry)
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(b.spool, b.entry)
			put(t, path, after)
			later := seen.ModTime().Add(1)
			if err := os.Chtimes(path, later, later); err != nil {
				t.Fatal(err)
			}
			if _, err := b.run.sameContent(b.entry, seen, there); !errors.Is(err, errChanged) {
				t.Errorf("compare: got %v, want %v", err, errChanged)
			}
			if err := b.run.drop(b.entry, seen, there); !errors.Is(err, errChanged) {
				t.Errorf("drop: got %v, want %v", err, errChanged)
			}
			if left := names(t, b.spool); len(left) != 1 {
				t.Errorf("the spool holds %q", left)
			}
		})
	}
}

// An entry is not removed as a duplicate of a destination that is no longer
// what it was compared with.
func TestDuplicateOfAChangedDestination(t *testing.T) {
	b, seen := newChangeBench(t)
	target := filepath.Join(b.dest, b.entry)
	put(t, target, "package")
	there, err := b.run.dest.root.Lstat(b.entry)
	if err != nil {
		t.Fatal(err)
	}
	put(t, target+".new.tmp", "package")
	if err := os.Rename(target+".new.tmp", target); err != nil {
		t.Fatal(err)
	}
	if _, err := b.run.sameContent(b.entry, seen, there); !errors.Is(err, errChanged) {
		t.Errorf("compare: got %v, want %v", err, errChanged)
	}
	if err := b.run.drop(b.entry, seen, there); !errors.Is(err, errChanged) {
		t.Errorf("drop: got %v, want %v", err, errChanged)
	}
	if left := names(t, b.spool); len(left) != 1 {
		t.Errorf("the spool holds %q", left)
	}
}

func TestEqualBytes(t *testing.T) {
	long := bytes.Repeat([]byte("0123456789abcdef"), 5000) // over two blocks
	other := slices.Clone(long)
	other[len(other)-1] ^= 1
	for _, c := range []struct {
		a, b []byte
		n    int
		want bool
	}{
		{nil, nil, 0, true}, {long, long, len(long), true}, {long, other, len(long), false},
		{long, other, len(long) - 1, true}, {[]byte("a"), []byte("b"), 1, false},
	} {
		got, err := equalBytes(bytes.NewReader(c.a), bytes.NewReader(c.b), int64(c.n))
		if err != nil || got != c.want {
			t.Errorf("%d bytes: %v, %v; want %v", c.n, got, err, c.want)
		}
	}
	// A file that ends early has changed: it is neither the same nor not.
	for _, c := range [][2]string{{"ab", "abc"}, {"abc", "ab"}} {
		got, err := equalBytes(strings.NewReader(c[0]), strings.NewReader(c[1]), 3)
		if got || err == nil {
			t.Errorf("%q and %q: %v, %v; want an error", c[0], c[1], got, err)
		}
	}
}

func TestWriteTemporary(t *testing.T) {
	path := t.TempDir()
	d := open(t, path)
	name := internalID + ".pkg"
	// It reads one byte beyond the limit and no more.
	src := strings.NewReader("0123456789")
	n, err := d.writeTemporary(name, src, 4, 0o600)
	if err != nil || n != 5 || src.Len() != 5 {
		t.Fatalf("wrote %d, %v, left %d", n, err, src.Len())
	}
	got, err := os.ReadFile(filepath.Join(path, "."+name+".stp.tmp")) //nolint:gosec // A file the test made.
	if err != nil || string(got) != "01234" {
		t.Fatalf("the temporary file holds %q, %v", got, err)
	}
	// A source that fails leaves nothing.
	broken := io.MultiReader(strings.NewReader("part"), iotest.ErrReader(io.ErrUnexpectedEOF))
	n, err = d.writeTemporary(name, broken, 100, 0o600)
	if !errors.Is(err, io.ErrUnexpectedEOF) || n != 0 {
		t.Fatalf("wrote %d, %v", n, err)
	}
	if left := names(t, path); len(left) != 0 {
		t.Errorf("a failed write left %q", left)
	}
	if !ignored(temporaryName(name)) {
		t.Error("the temporary name is not one that is ignored")
	}
}

// publish refuses, and leaves the name free, whatever changed since the checks.
func TestPublishChecksAgain(t *testing.T) {
	for _, c := range []struct {
		name   string
		code   Code
		change func(t *testing.T, flow string)
	}{
		{"the name was taken", CodeAlreadyPending, func(t *testing.T, flow string) {
			put(t, filepath.Join(flow, internalID+".pkg"), "another")
		}},
		{"the transfer was sent", CodeAlreadySubmitted, func(t *testing.T, flow string) {
			put(t, filepath.Join(flow, "sent", internalID+".pkg"), "another")
		}},
		{"the flow was replaced", CodeFlowUnavailable, func(t *testing.T, flow string) {
			if err := errors.Join(os.Rename(flow, flow+"-aside"), os.Mkdir(flow, 0o700)); err != nil {
				t.Fatal(err)
			}
		}},
		{"the flow became a link", CodeFlowUnavailable, func(t *testing.T, flow string) {
			if err := errors.Join(os.Rename(flow, flow+"-aside"), os.Symlink(flow+"-aside", flow)); err != nil {
				t.Fatal(err)
			}
		}},
		{"the other flow became this one", CodeFlowUnavailable, func(t *testing.T, flow string) {
			if err := os.Symlink("route-high", filepath.Join(filepath.Dir(flow), "route-low")); err != nil {
				t.Fatal(err)
			}
		}},
		{"the other flow became a link to a rejected/ not made yet", CodeFlowUnavailable, func(t *testing.T, flow string) {
			if err := os.Symlink("route-high/rejected", filepath.Join(filepath.Dir(flow), "route-low")); err != nil {
				t.Fatal(err)
			}
		}},
		{"the flow has gone", CodeFlowUnavailable, func(t *testing.T, flow string) {
			if err := os.Rename(flow, flow+"-aside"); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			spool := t.TempDir()
			path := filepath.Join(spool, "route-high")
			if err := os.MkdirAll(filepath.Join(path, "sent"), 0o700); err != nil {
				t.Fatal(err)
			}
			flow := open(t, path)
			name := internalID + ".pkg"
			if _, err := flow.writeTemporary(name, strings.NewReader("package"), 16, 0o600); err != nil {
				t.Fatal(err)
			}
			c.change(t, path)
			s := Submission{Spool: spool, Route: RouteHigh, TransferID: internalID, Size: 7, MaxPackageSize: 16}
			err := publish(flow, s, name, 7)
			var refusal *Refusal
			if !errors.As(err, &refusal) || refusal.Code != c.code {
				t.Fatalf("got %v, want %s", err, c.code)
			}
			got, err := os.ReadFile(filepath.Join(path, name)) //nolint:gosec // A file the test made.
			if err == nil && string(got) == "package" {
				t.Error("the package was published")
			}
		})
	}
}

// A locked directory cannot be locked again until it is closed, so that two
// calls on one directory take turns.
func TestLockExcludes(t *testing.T) {
	path := t.TempDir()
	held, err := openDirectory(path)
	if err != nil {
		t.Fatal(err)
	}
	other := open(t, path)
	try := func() error {
		return syscall.Flock(int(other.file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
	}
	if err := held.lock(); err != nil {
		t.Fatal(err)
	}
	if err := try(); !errors.Is(err, syscall.EWOULDBLOCK) {
		t.Errorf("a locked directory was locked again: %v", err)
	}
	if err := held.close(); err != nil {
		t.Fatal(err)
	}
	if err := try(); err != nil {
		t.Errorf("a closed directory is still locked: %v", err)
	}
}

// publish looks again with what the submission allows: an allowed directory that
// gets the transfer meanwhile does not stop it, the other one does.
func TestPublishAllowsOnlyWhatWasNamed(t *testing.T) {
	for _, c := range []struct {
		appears        string
		sent, rejected bool
		code           Code
	}{
		{"sent", true, false, ""},
		{"rejected", false, true, ""},
		{"rejected", true, false, CodeAlreadyRejected},
		{"sent", false, true, CodeAlreadySubmitted},
	} {
		spool := t.TempDir()
		path := filepath.Join(spool, "route-high")
		if err := os.MkdirAll(filepath.Join(path, c.appears), 0o700); err != nil {
			t.Fatal(err)
		}
		flow := open(t, path)
		name := internalID + ".pkg"
		if _, err := flow.writeTemporary(name, strings.NewReader("package"), 16, 0o600); err != nil {
			t.Fatal(err)
		}
		put(t, filepath.Join(path, c.appears, name), "another")
		s := Submission{
			Spool: spool, Route: RouteHigh, TransferID: internalID, Size: 7, MaxPackageSize: 16,
			AllowSent: c.sent, AllowRejected: c.rejected,
		}
		err := publish(flow, s, name, 7)
		var refusal *Refusal
		switch {
		case c.code == "" && err != nil:
			t.Errorf("%s, allowed: %v", c.appears, err)
		case c.code != "" && (!errors.As(err, &refusal) || refusal.Code != c.code):
			t.Errorf("%s, not allowed: got %v, want %s", c.appears, err, c.code)
		}
		_, err = os.Lstat(filepath.Join(path, name))
		if published := err == nil; published != (c.code == "") {
			t.Errorf("%s, sent %t, rejected %t: published %t", c.appears, c.sent, c.rejected, published)
		}
	}
}
