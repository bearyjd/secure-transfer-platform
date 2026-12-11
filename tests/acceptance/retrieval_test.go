package acceptance

// What the tests of export (docs/ACCEPTANCE.md section 12) and of the opener
// (section 13) share: both make one new directory, complete by one rename, with
// two files of fixed names and modes.

import (
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/judge"
)

// arrivedByRename holds what a run changed in the directory that is to hold
// --out: names that start with a dot, and name, which came to be there only by
// one rename from one of them.
func arrivedByRename(t testing.TB, label, name string, events []judge.Event) {
	t.Helper()
	temporaries := map[uint32]bool{}
	renamed := 0
	for _, e := range events {
		switch {
		case e.Name == name:
			if e.Mask&syscall.IN_MOVED_TO == 0 || !temporaries[e.Cookie] {
				t.Fatalf("%s: %s may appear only by one rename from a name beside it that starts with a dot, "+
					"but %s", label, name, e)
			}
			renamed++
		case !strings.HasPrefix(e.Name, "."):
			t.Fatalf("%s: beside %s only names that start with a dot may be used, but %s", label, name, e)
		case e.Mask&syscall.IN_MOVED_FROM != 0:
			temporaries[e.Cookie] = true
		}
	}
	if renamed != 1 {
		t.Fatalf("%s: %s was renamed into place %d times: %v", label, name, renamed, events)
	}
}

// holdsExactly holds a directory a program made to mode 0700 and to exactly
// these files, each a regular file of mode 0600 with this content.
func holdsExactly(t testing.TB, label, dir string, files map[string][]byte) {
	t.Helper()
	const modes = fs.ModePerm | fs.ModeSetuid | fs.ModeSetgid | fs.ModeSticky
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() {
		t.Fatalf("%s: no directory at %s: %v", label, filepath.Base(dir), err)
	}
	if got := info.Mode() & modes; got != 0o700 {
		t.Fatalf("%s: %s has mode %v, want 0700", label, filepath.Base(dir), got)
	}
	tree, err := judge.ReadTree(dir)
	if err != nil {
		t.Fatalf("%s: %v", label, err)
	}
	var names, want []string
	for name := range tree {
		names = append(names, name)
	}
	for name := range files {
		want = append(want, name)
	}
	slices.Sort(names)
	slices.Sort(want)
	if !slices.Equal(names, want) {
		t.Fatalf("%s: %s holds %q, want %q", label, filepath.Base(dir), names, want)
	}
	for name, content := range files {
		node := tree[name]
		if !node.Mode.IsRegular() || node.Digest != hexDigest(content) {
			t.Fatalf("%s: %s is %s, want a regular file of %d bytes, sha256 %.12s", label, name, node,
				len(content), hexDigest(content))
		}
		if got := node.Mode & modes; got != 0o600 {
			t.Fatalf("%s: %s has mode %v, want 0600", label, name, got)
		}
	}
}

// directoriesUnder returns root and every directory under it, links not
// followed.
func directoriesUnder(t testing.TB, root string) []string {
	t.Helper()
	var dirs []string
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err == nil && d.IsDir() {
			dirs = append(dirs, path)
		}
		return err
	})
	if err != nil {
		t.Fatalf("preparing the test: %v", err)
	}
	return dirs
}

// unwritten watches every directory under the roots and returns a check that
// nothing under them was created, changed, renamed or removed since, also if it
// was put back.
func unwritten(t testing.TB, roots ...string) func(label string) {
	t.Helper()
	var dirs []string
	for _, root := range roots {
		dirs = append(dirs, directoriesUnder(t, root)...)
	}
	same := judge.Unchanged(t, roots...)
	watch := judge.Watch(t, dirs...)
	return func(label string) {
		t.Helper()
		events := watch.Events(t)
		watch.Close(t)
		if len(events) != 0 {
			t.Fatalf("%s: nothing may be written there, but %s", label, events[0])
		}
		same(label)
	}
}

// sortedKeys are a map's keys in order, so that cases run in the same order in
// every run.
func sortedKeys[V any](m map[string]V) []string { return slices.Sorted(maps.Keys(m)) }
