package main

import (
	"fmt"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
)

// stubName is the empty source file given to a base directory that holds only
// test files.
const stubName = "zz_verifyred_stub.go"

// isTestCode reports whether a file is the branch's to bring to base: a test
// file, anything under a testdata/ directory, and anything under tests/.
// Everything else is what the tests judge.
func isTestCode(rel string) bool {
	parts := segments(rel)
	return strings.HasSuffix(rel, "_test.go") ||
		slices.Contains(parts[:len(parts)-1], "testdata") ||
		(len(parts) > 1 && parts[0] == "tests")
}

// copyFiles copies the files of src that keep selects into dst. A file keeps
// its executable bit. Nothing is written over: a path that is already there
// fails.
func copyFiles(src, dst string, keep func(rel string) bool) error {
	return walkFiles(src, func(rel string, info fs.FileInfo) error {
		if !keep(rel) {
			return nil
		}
		data, err := readFile(src, rel, info)
		if err != nil {
			return err
		}
		mode := fs.FileMode(0o600)
		if info.Mode().Perm()&0o100 != 0 {
			mode = 0o700
		}
		return writeNew(dst, rel, data, mode)
	})
}

// writeNew creates dst/rel, which must not exist.
func writeNew(dst, rel string, data []byte, mode fs.FileMode) (err error) {
	target := filepath.Join(dst, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
		return fmt.Errorf("create the directory of %s: %w", rel, err)
	}
	f, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode) //nolint:gosec // G304: a path inside the work copy this run creates
	if err != nil {
		return fmt.Errorf("create %s: %w", rel, err)
	}
	defer func() {
		if cerr := f.Close(); cerr != nil && err == nil {
			err = fmt.Errorf("write %s: %w", rel, cerr)
		}
	}()
	if _, err := f.Write(data); err != nil {
		return fmt.Errorf("write %s: %w", rel, err)
	}
	return nil
}

// buildWork creates the copy one side runs in. Both sides are made the same
// way, so that what the copy itself does to a test shows on the branch side.
func buildWork(o options) error {
	if err := os.Mkdir(o.work, 0o700); err != nil {
		return fmt.Errorf("create %s, which must not exist: %w", o.work, err)
	}
	if o.side == sideBranch {
		return copyFiles(o.head, o.work, func(string) bool { return true })
	}
	if err := copyFiles(o.fork, o.work, func(rel string) bool { return !isTestCode(rel) }); err != nil {
		return err
	}
	if err := copyFiles(o.head, o.work, isTestCode); err != nil {
		return err
	}
	return addStubs(o.work)
}

// addStubs gives every directory of root that holds test files and no other
// Go file an empty one. Base does not have the package yet; empty, it can be
// imported, and what is missing from it is reported where it is used, which a
// build of a directory with no package cannot do.
func addStubs(root string) error {
	sources := map[string]bool{}
	names := map[string][]string{} // directory to the package names of its tests
	err := walkFiles(root, func(rel string, info fs.FileInfo) error {
		dir, name := path.Dir(rel), path.Base(rel)
		if !strings.HasSuffix(name, ".go") || strings.HasPrefix(name, "_") || strings.HasPrefix(name, ".") ||
			slices.Contains(segments(dir), "testdata") {
			return nil
		}
		if !strings.HasSuffix(name, "_test.go") {
			sources[dir] = true
			return nil
		}
		data, err := readFile(root, rel, info)
		if err != nil {
			return err
		}
		f, err := parser.ParseFile(token.NewFileSet(), rel, data, parser.PackageClauseOnly)
		if err != nil {
			return fmt.Errorf("parse %s: %w", rel, err)
		}
		pkg := strings.TrimSuffix(f.Name.Name, "_test")
		if !slices.Contains(names[dir], pkg) {
			names[dir] = append(names[dir], pkg)
		}
		return nil
	})
	if err != nil {
		return err
	}
	for dir, pkgs := range names {
		// Two names leave the directory as it is: it will not build, and
		// the tests in it cannot be judged.
		if sources[dir] || len(pkgs) != 1 {
			continue
		}
		if err := writeNew(root, path.Join(dir, stubName), []byte("package "+pkgs[0]+"\n"), 0o600); err != nil {
			return err
		}
	}
	return nil
}
