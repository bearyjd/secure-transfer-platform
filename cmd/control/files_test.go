package main

import (
	"errors"
	"maps"
	"os"
	"testing"
)

// createFile never opens what is already there, so that a name taken after the
// check of --out is refused and not written over.
func TestCreateFileTakesOnlyANewName(t *testing.T) {
	t.Parallel()
	b := newBench(t)
	file := b.write("a file", []byte("here already"))
	dangling := b.path("dangling")
	if err := os.Symlink(b.path("nowhere"), dangling); err != nil {
		t.Fatal(err)
	}
	before := b.tree()
	for _, path := range []string{file, dangling, b.state} {
		_, err := createFile(path)
		var no *refusal
		if !errors.As(err, &no) || no.code != outputExists {
			t.Errorf("%s: %v", path, err)
		}
	}
	if !maps.Equal(before, b.tree()) {
		t.Error("a refused name was changed")
	}
}

// A file that cannot be written whole is removed.
func TestUnfinishedOutputIsRemoved(t *testing.T) {
	t.Parallel()
	b := newBench(t)
	path := b.path("out")
	out, err := createFile(path)
	if err != nil {
		t.Fatal(err)
	}
	// Closed under it, the write fails.
	if err := out.file.Close(); err != nil {
		t.Fatal(err)
	}
	if err := out.finish([]byte("authorization")); err == nil {
		t.Error("finished a closed file")
	}
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the file is still there: %v", err)
	}
}
