package judge

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Node is what one entry of a directory tree is at one moment.
type Node struct {
	// Mode is the type and permissions, as os.Lstat gives them.
	Mode fs.FileMode
	// Digest is the SHA-256 of a regular file's content.
	Digest string
	// Size is a regular file's length.
	Size int64
	// Target is what a symbolic link points to.
	Target string
	// File, Changed and Noted say which file a regular file is, when its
	// content was last written and when it was last changed in any way, so that
	// rewriting a file or putting an equal one in its place shows.
	File    uint64
	Changed time.Time
	Noted   syscall.Timespec
}

// Tree is every entry under a directory, the directory itself left out, by
// slash-separated path relative to it. Links are not followed.
type Tree map[string]Node

// ReadTree reads the tree under root, content digests included. Of a directory
// only its type and permissions are kept, so entries that came and went again do
// not show; a Watcher sees those. A root that does not exist is an empty tree.
func ReadTree(root string) (Tree, error) { return readTree(root, ReadNode) }

// ListTree is ReadTree without the content digests: it opens no file. A file
// that was written, replaced or renamed still shows, by its length, its inode
// and its times. It serves large trees that are compared often.
func ListTree(root string) (Tree, error) { return readTree(root, listNode) }

func readTree(root string, read func(path string) (Node, error)) (Tree, error) {
	tree := Tree{}
	info, err := os.Stat(root)
	if errors.Is(err, fs.ErrNotExist) {
		return tree, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read tree %s: %w", root, err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("read tree %s: not a directory", root)
	}
	// Walk the directory itself, also when root is a link to it.
	resolved, err := filepath.EvalSymlinks(root)
	if err != nil {
		return nil, fmt.Errorf("read tree %s: %w", root, err)
	}
	err = filepath.WalkDir(resolved, func(path string, _ fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if path == resolved {
			return nil
		}
		rel, err := filepath.Rel(resolved, path)
		if err != nil {
			return err
		}
		node, err := read(path)
		if err != nil {
			return err
		}
		tree[filepath.ToSlash(rel)] = node
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("read tree %s: %w", root, err)
	}
	return tree, nil
}

// ReadNode reads one entry, without following a link. Only a regular file is
// opened.
func ReadNode(path string) (Node, error) {
	node, err := listNode(path)
	if err != nil || !node.Mode.IsRegular() {
		return node, err
	}
	node.Digest, err = fileDigest(path)
	if err != nil {
		return Node{}, err
	}
	return node, nil
}

// listNode reads one entry without opening it.
func listNode(path string) (Node, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return Node{}, err
	}
	node := Node{Mode: info.Mode()}
	switch {
	case info.Mode().IsRegular():
		node.Size, node.Changed = info.Size(), info.ModTime()
		if stat, ok := info.Sys().(*syscall.Stat_t); ok {
			node.File, node.Noted = stat.Ino, stat.Ctim
		}
	case info.Mode()&fs.ModeSymlink != 0:
		target, err := os.Readlink(path)
		if err != nil {
			return Node{}, err
		}
		node.Target = target
	}
	return node, nil
}

func fileDigest(path string) (digest string, err error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) //nolint:gosec // The tests read the files they made and the files the program made from them.
	if err != nil {
		return "", err
	}
	defer func() {
		if closeErr := f.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func (n Node) String() string {
	switch {
	case n.Mode.IsRegular() && n.Digest == "":
		return fmt.Sprintf("file %s of %d bytes, inode %d", n.Mode, n.Size, n.File)
	case n.Mode.IsRegular():
		return fmt.Sprintf("file %s of %d bytes, sha256 %.12s, inode %d", n.Mode, n.Size, n.Digest, n.File)
	case n.Mode&fs.ModeSymlink != 0:
		return fmt.Sprintf("link to %q", n.Target)
	default:
		return n.Mode.String()
	}
}

// Diff lists how after differs from before, one line a path, sorted.
func Diff(before, after Tree) []string {
	var out []string
	for path, b := range before {
		a, ok := after[path]
		switch {
		case !ok:
			out = append(out, fmt.Sprintf("%q was removed", path))
		case a.Mode != b.Mode || a.Digest != b.Digest || a.Size != b.Size || a.Target != b.Target ||
			a.File != b.File || !a.Changed.Equal(b.Changed) || a.Noted != b.Noted:
			out = append(out, fmt.Sprintf("%q changed from %s to %s", path, b, a))
		}
	}
	for path, a := range after {
		if _, ok := before[path]; !ok {
			out = append(out, fmt.Sprintf("%q appeared: %s", path, a))
		}
	}
	slices.Sort(out)
	return out
}

// Unchanged records the trees under the roots now and returns a function that
// fails the test, naming what, if any of them differs when it is called.
func Unchanged(t testing.TB, roots ...string) func(what string) {
	t.Helper()
	return unchanged(t, ReadTree, roots)
}

// UnchangedListing is Unchanged by ListTree, for large trees.
func UnchangedListing(t testing.TB, roots ...string) func(what string) {
	t.Helper()
	return unchanged(t, ListTree, roots)
}

func unchanged(t testing.TB, read func(string) (Tree, error), roots []string) func(what string) {
	t.Helper()
	before := make([]Tree, len(roots))
	for i, root := range roots {
		tree, err := read(root)
		if err != nil {
			t.Fatalf("snapshot: %v", err)
		}
		before[i] = tree
	}
	return func(what string) {
		t.Helper()
		for i, root := range roots {
			after, err := read(root)
			if err != nil {
				t.Fatalf("%s: snapshot: %v", what, err)
			}
			if d := Diff(before[i], after); len(d) != 0 {
				t.Fatalf("%s: %s changed:\n  %s", what, filepath.Base(root), strings.Join(d, "\n  "))
			}
		}
	}
}

// Content identifies what an entry is and holds, with everything under a
// directory, but not where it is, its permissions or its times. Two entries
// with equal content are the same thing moved.
func Content(path string) (string, error) {
	node, err := ReadNode(path)
	if err != nil {
		return "", fmt.Errorf("read %s: %w", path, err)
	}
	switch {
	case node.Mode.IsRegular():
		return fmt.Sprintf("file %d %s", node.Size, node.Digest), nil
	case node.Mode&fs.ModeSymlink != 0:
		return fmt.Sprintf("link %q", node.Target), nil
	case node.Mode.IsDir():
		entries, err := os.ReadDir(path)
		if err != nil {
			return "", fmt.Errorf("read %s: %w", path, err)
		}
		var parts []string
		for _, entry := range entries { // ReadDir sorts them
			part, err := Content(filepath.Join(path, entry.Name()))
			if err != nil {
				return "", err
			}
			parts = append(parts, fmt.Sprintf("%q: %s", entry.Name(), part))
		}
		return "directory {" + strings.Join(parts, ", ") + "}", nil
	default:
		return "special " + node.Mode.Type().String(), nil
	}
}
