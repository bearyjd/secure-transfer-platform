package judge_test

import (
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/judge"
)

func write(t testing.TB, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func must(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// sample makes a directory holding one of everything.
func sample(t testing.TB) string {
	t.Helper()
	root := t.TempDir()
	must(t, os.Mkdir(filepath.Join(root, "dir"), 0o700))
	write(t, filepath.Join(root, "dir", "file"), "content")
	write(t, filepath.Join(root, "empty"), "")
	must(t, os.Symlink("dir/file", filepath.Join(root, "link")))
	must(t, os.Symlink("nowhere", filepath.Join(root, "dangling")))
	must(t, syscall.Mkfifo(filepath.Join(root, "pipe"), 0o600))
	return root
}

func TestTreeSeesEveryChange(t *testing.T) {
	t.Parallel()
	for name, change := range map[string]func(t *testing.T, root string){
		"a file written": func(t *testing.T, root string) {
			write(t, filepath.Join(root, "dir", "file"), "contenT")
		},
		"a file rewritten with the same content": func(t *testing.T, root string) {
			path := filepath.Join(root, "dir", "file")
			must(t, os.Chtimes(path, time.Time{}, time.Unix(1000, 0)))
		},
		"a file replaced by an equal one": func(t *testing.T, root string) {
			path := filepath.Join(root, "dir", "file")
			info, err := os.Lstat(path)
			must(t, err)
			write(t, path+".new", "content")
			must(t, os.Chtimes(path+".new", time.Time{}, info.ModTime()))
			must(t, os.Rename(path+".new", path))
		},
		"permissions": func(t *testing.T, root string) { must(t, os.Chmod(filepath.Join(root, "empty"), 0o400)) },
		"a new file":  func(t *testing.T, root string) { write(t, filepath.Join(root, "dir", ".new"), "") },
		"a new directory": func(t *testing.T, root string) {
			must(t, os.Mkdir(filepath.Join(root, "dir", "sub"), 0o700))
		},
		"a removed file": func(t *testing.T, root string) { must(t, os.Remove(filepath.Join(root, "empty"))) },
		"a renamed file": func(t *testing.T, root string) {
			must(t, os.Rename(filepath.Join(root, "empty"), filepath.Join(root, "dir", "empty")))
		},
		"a link pointed elsewhere": func(t *testing.T, root string) {
			must(t, os.Remove(filepath.Join(root, "link")))
			must(t, os.Symlink("empty", filepath.Join(root, "link")))
		},
		"a file turned into a link": func(t *testing.T, root string) {
			must(t, os.Remove(filepath.Join(root, "empty")))
			must(t, os.Symlink("dir/file", filepath.Join(root, "empty")))
		},
		"a fifo removed": func(t *testing.T, root string) { must(t, os.Remove(filepath.Join(root, "pipe"))) },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			root := sample(t)
			before, err := judge.ReadTree(root)
			must(t, err)
			verdict := judge.Record(t, func(r testing.TB) {
				same := judge.Unchanged(r, root)
				same("before anything")
				change(t, root)
				same("after the change")
			})
			if !verdict.Failed || !strings.HasPrefix(verdict.Text(), "after the change: ") {
				t.Fatalf("verdict %+v", verdict)
			}
			after, err := judge.ReadTree(root)
			must(t, err)
			if len(judge.Diff(before, after)) == 0 {
				t.Fatal("no difference seen")
			}
		})
	}
}

func TestReadTree(t *testing.T) {
	t.Parallel()
	root := sample(t)
	tree, err := judge.ReadTree(root)
	must(t, err)
	var paths []string
	for path := range tree {
		paths = append(paths, path)
	}
	slices.Sort(paths)
	if want := []string{"dangling", "dir", "dir/file", "empty", "link", "pipe"}; !slices.Equal(paths, want) {
		t.Fatalf("paths %q, want %q", paths, want)
	}
	if tree["link"].Target != "dir/file" || tree["dir/file"].Size != 7 || len(tree["dir/file"].Digest) != 64 {
		t.Fatalf("tree %v", tree)
	}
	// A root reached through a link is the same tree.
	link := filepath.Join(t.TempDir(), "root")
	must(t, os.Symlink(root, link))
	through, err := judge.ReadTree(link)
	must(t, err)
	if d := judge.Diff(tree, through); len(d) != 0 {
		t.Fatalf("through a link: %q", d)
	}
	missing, err := judge.ReadTree(filepath.Join(root, "no-such"))
	must(t, err)
	if len(missing) != 0 {
		t.Fatalf("a missing root: %v", missing)
	}
	if _, err := judge.ReadTree(filepath.Join(root, "empty")); err == nil {
		t.Fatal("a file was read as a tree")
	}
}

func TestContent(t *testing.T) {
	t.Parallel()
	content := func(path string) string {
		c, err := judge.Content(path)
		must(t, err)
		return c
	}
	a, b := sample(t), sample(t)
	must(t, os.Chmod(filepath.Join(b, "empty"), 0o400))
	if content(a) != content(b) {
		t.Fatalf("two equal trees: %s and %s", content(a), content(b))
	}
	seen := map[string]string{}
	for _, name := range []string{"dir", "dir/file", "empty", "link", "dangling", "pipe"} {
		c := content(filepath.Join(a, name))
		if other, twice := seen[c]; twice {
			t.Fatalf("%s and %s have the same content %s", name, other, c)
		}
		seen[c] = name
	}
	// Moved entries keep their content.
	moved := filepath.Join(a, "moved")
	before := content(filepath.Join(a, "dir"))
	must(t, os.Rename(filepath.Join(a, "dir"), moved))
	if content(moved) != before {
		t.Fatalf("a moved directory: %s, was %s", content(moved), before)
	}
	write(t, filepath.Join(moved, "file"), "contenT")
	if content(moved) == before {
		t.Fatal("a changed file inside a directory does not show")
	}
	if _, err := judge.Content(filepath.Join(a, "no-such")); err == nil {
		t.Fatal("a missing entry has content")
	}
}

func changes(events []judge.Event, name string) uint32 {
	var mask uint32
	for _, e := range events {
		if e.Name == name {
			mask |= e.Mask
		}
	}
	return mask
}

func TestWatchSeesWhatCameAndWent(t *testing.T) {
	t.Parallel()
	a, b := t.TempDir(), t.TempDir()
	w := judge.Watch(t, a, b)
	if events := w.Events(t); len(events) != 0 {
		t.Fatalf("events before anything: %v", events)
	}
	// A temporary file that is gone again does not show in a snapshot.
	write(t, filepath.Join(a, ".temp"), "x")
	must(t, os.Remove(filepath.Join(a, ".temp")))
	write(t, filepath.Join(b, "x.tmp"), "y")
	must(t, os.Rename(filepath.Join(b, "x.tmp"), filepath.Join(b, "final")))
	events := w.Events(t)
	if m := changes(events, ".temp"); m&syscall.IN_CREATE == 0 || m&syscall.IN_DELETE == 0 ||
		m&syscall.IN_MODIFY == 0 || m&syscall.IN_CLOSE_WRITE == 0 {
		t.Errorf("the temporary file: %v", events)
	}
	if m := changes(events, "final"); m != syscall.IN_MOVED_TO {
		t.Errorf("a renamed file: mask %#x in %v", m, events)
	}
	var from, to judge.Event
	for _, e := range events {
		if e.Mask&syscall.IN_MOVED_FROM != 0 {
			from = e
		}
		if e.Mask&syscall.IN_MOVED_TO != 0 {
			to = e
		}
		if e.Dir != a && e.Dir != b {
			t.Errorf("an event for %q", e.Dir)
		}
	}
	if from.Cookie == 0 || from.Cookie != to.Cookie || from.Name != "x.tmp" || to.Name != "final" {
		t.Errorf("the two halves of a rename: %v and %v", from, to)
	}
	// Reading changes nothing.
	if _, err := os.ReadFile(filepath.Join(b, "final")); err != nil { //nolint:gosec // A file the test made.
		t.Fatal(err)
	}
	if _, err := os.ReadDir(b); err != nil {
		t.Fatal(err)
	}
	if events := w.Events(t); len(events) != 0 {
		t.Fatalf("events from reading: %v", events)
	}
	// A watched directory that goes away is an event.
	must(t, os.Remove(filepath.Join(b, "final")))
	must(t, os.Remove(b))
	if m := changes(w.Events(t), ""); m&syscall.IN_DELETE_SELF == 0 {
		t.Errorf("removing a watched directory: mask %#x", m)
	}
}

// TestWatchKeepsUpWithManyEvents reads more events than one read returns.
func TestWatchKeepsUpWithManyEvents(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	w := judge.Watch(t, dir)
	const files = 1500
	for i := range files {
		write(t, filepath.Join(dir, strings.Repeat("n", 40)+strconv.Itoa(i)), "")
	}
	created := 0
	for _, e := range w.Events(t) {
		if e.Mask&syscall.IN_CREATE != 0 {
			created++
		}
	}
	if created != files {
		t.Fatalf("%d creations of %d", created, files)
	}
}

func TestWatchRefusesWhatIsNotADirectory(t *testing.T) {
	t.Parallel()
	root := sample(t)
	for name, path := range map[string]string{
		"a file": "empty", "a link to a directory": "dirlink", "a missing entry": "no-such",
	} {
		must(t, os.RemoveAll(filepath.Join(root, "dirlink")))
		must(t, os.Symlink("dir", filepath.Join(root, "dirlink")))
		verdict := judge.Record(t, func(r testing.TB) { judge.Watch(r, filepath.Join(root, path)) })
		if !verdict.Failed {
			t.Errorf("%s was watched", name)
		}
	}
}

func TestWaitFor(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	write(t, filepath.Join(dir, "there"), "")
	judge.WaitFor(t, filepath.Join(dir, "there"), "a file that exists")

	// The file arrives while the test waits for it, or just before it starts
	// waiting; both end the wait.
	for i, arrive := range []func(path string) error{
		func(path string) error { return os.WriteFile(path, nil, 0o600) },
		func(path string) error { return os.Mkdir(path, 0o700) },
		func(path string) error {
			if err := os.WriteFile(path+".tmp", nil, 0o600); err != nil {
				return err
			}
			return os.Rename(path+".tmp", path)
		},
	} {
		path := filepath.Join(dir, "arrives-"+strconv.Itoa(i))
		done := make(chan error, 1)
		go func() { done <- arrive(path) }()
		judge.WaitFor(t, path, "a file on its way")
		must(t, <-done)
	}
	verdict := judge.Record(t, func(r testing.TB) {
		judge.WaitFor(r, filepath.Join(dir, "no-such-directory", "file"), "a file in no directory")
	})
	if !verdict.Failed || !strings.Contains(verdict.Text(), "a file in no directory") {
		t.Fatalf("verdict %+v", verdict)
	}
}
