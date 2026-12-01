package main

import (
	"bytes"
	"fmt"
	"go/ast"
	"go/build"
	"go/doc"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// maxSource is the largest source file the check reads.
const maxSource = 8 << 20

// testID names a test as the change can add one: the same name in another
// package, or another directory, is another test.
type testID struct {
	dir, pkg, name string
}

// testDecl is one test function and where it is declared.
type testDecl struct {
	testID
	file string // relative to the tree's root, with slashes
	line int
	// built is whether the file is part of this platform's build.
	built bool
}

// pyTest is a Python test function.
type pyTest struct {
	dir, name, file string
	line            int
}

// tree is the tests found in one copy of the repository.
type tree struct {
	tests  []testDecl
	python []pyTest
}

var (
	pyFile = regexp.MustCompile(`^(test_.*|.*_test)\.py$`)
	// A test method or function. A line of a string that looks like one is
	// counted too: that fails the check rather than missing a test.
	pyFunc = regexp.MustCompile(`^[ \t]*(?:async[ \t]+)?def[ \t]+(test[A-Za-z0-9_]*)[ \t]*\(`)
)

// walkFiles calls fn for every file under root, by its slash-separated path
// relative to root, leaving out .git. An entry that is neither a directory
// nor a regular file fails: a link could stand for anything.
func walkFiles(root string, fn func(rel string, info fs.FileInfo) error) error {
	info, err := os.Lstat(root)
	if err != nil {
		return fmt.Errorf("read %s: %w", root, err)
	}
	if !info.IsDir() {
		return fmt.Errorf("%s is not a directory", root)
	}
	return filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return fmt.Errorf("read %s: %w", p, err)
		}
		if d.Name() == ".git" {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return fmt.Errorf("relative path of %s: %w", p, err)
		}
		info, err := d.Info()
		if err != nil {
			return fmt.Errorf("read %s: %w", p, err)
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("%s is not a regular file", filepath.ToSlash(rel))
		}
		return fn(filepath.ToSlash(rel), info)
	})
}

// readFile reads one file of at most maxSource bytes under root.
func readFile(root, rel string, info fs.FileInfo) ([]byte, error) {
	if info.Size() > maxSource {
		return nil, fmt.Errorf("%s is over the size limit of %d bytes", rel, maxSource)
	}
	data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel))) //nolint:gosec // G304: a file found by walking the tree under judgement
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", rel, err)
	}
	return data, nil
}

func segments(rel string) []string { return strings.Split(rel, "/") }

// discover finds the tests of the tree at root. Files under testdata/ and
// vendor/ directories are not tests of this module. A test file that cannot
// be parsed fails: its tests cannot be listed.
func discover(root string, race bool) (tree, error) {
	var found tree
	ctx := build.Default
	if race {
		ctx.BuildTags = append(slices.Clone(ctx.BuildTags), "race")
	}
	err := walkFiles(root, func(rel string, info fs.FileInfo) error {
		parts := segments(rel)
		dirs := parts[:len(parts)-1]
		if slices.Contains(dirs, "testdata") || slices.Contains(dirs, "vendor") {
			return nil
		}
		name := parts[len(parts)-1]
		isGo, isPy := strings.HasSuffix(name, "_test.go"), pyFile.MatchString(name)
		if !isGo && !isPy {
			return nil
		}
		data, err := readFile(root, rel, info)
		if err != nil {
			return err
		}
		if isPy {
			found.python = append(found.python, pythonTests(rel, data)...)
			return nil
		}
		tests, err := goTests(rel, data)
		if err != nil {
			return err
		}
		built := false
		// The go command passes over files that start with "_" or ".".
		if !strings.HasPrefix(name, "_") && !strings.HasPrefix(name, ".") {
			built, err = ctx.MatchFile(filepath.Join(root, filepath.FromSlash(path.Dir(rel))), name)
			if err != nil {
				return fmt.Errorf("%s: %w", rel, err)
			}
		}
		for i := range tests {
			tests[i].built = built
		}
		found.tests = append(found.tests, tests...)
		return nil
	})
	return found, err
}

// isTestName is go test's rule: the prefix, then nothing or something that
// is not a lower-case letter.
func isTestName(name, prefix string) bool {
	rest, ok := strings.CutPrefix(name, prefix)
	if !ok {
		return false
	}
	if rest == "" {
		return true
	}
	r, _ := utf8.DecodeRuneInString(rest)
	return !unicode.IsLower(r)
}

// isTestMain reports whether fn is the package's TestMain: the function of
// that name that takes a *testing.M. One that takes a *testing.T is a test.
func isTestMain(fn *ast.FuncDecl) bool {
	if fn.Recv != nil || fn.Name.Name != "TestMain" {
		return false
	}
	params := fn.Type.Params.List
	if len(params) != 1 || len(params[0].Names) > 1 {
		return false
	}
	star, ok := params[0].Type.(*ast.StarExpr)
	if !ok {
		return false
	}
	switch t := star.X.(type) {
	case *ast.SelectorExpr:
		return t.Sel.Name == "M"
	case *ast.Ident:
		return t.Name == "M"
	}
	return false
}

// goTests lists the tests a _test.go file declares.
func goTests(rel string, src []byte) ([]testDecl, error) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, rel, src, parser.ParseComments|parser.SkipObjectResolution)
	if err != nil {
		return nil, fmt.Errorf("parse %s: %w", rel, err)
	}
	// An example with no output comment is compiled but never run.
	runs := map[string]bool{}
	for _, e := range doc.Examples(f) {
		if e.Output != "" || e.EmptyOutput {
			runs["Example"+e.Name] = true
		}
	}
	var tests []testDecl
	for _, d := range f.Decls {
		fn, ok := d.(*ast.FuncDecl)
		if !ok || fn.Recv != nil {
			continue
		}
		name := fn.Name.Name
		isTest := isTestName(name, "Test") || isTestName(name, "Fuzz") || runs[name]
		if !isTest || isTestMain(fn) {
			continue
		}
		tests = append(tests, testDecl{
			testID: testID{dir: path.Dir(rel), pkg: f.Name.Name, name: name},
			file:   rel,
			// The position in the file itself, whatever a line directive says.
			line: fset.PositionFor(fn.Pos(), false).Line,
		})
	}
	return tests, nil
}

// pythonTests lists the functions of a Python test file whose name starts
// with "test".
func pythonTests(rel string, src []byte) []pyTest {
	var tests []pyTest
	for i, line := range bytes.Split(src, []byte("\n")) {
		if m := pyFunc.FindSubmatch(line); m != nil {
			tests = append(tests, pyTest{dir: path.Dir(rel), name: string(m[1]), file: rel, line: i + 1})
		}
	}
	return tests
}

// addedTests is the tests of head that the fork did not run: those it did not
// declare, and those it declared only in a file that was not built and that
// head builds.
func addedTests(fork, head []testDecl) []testDecl {
	ran, declared := map[testID]bool{}, map[testID]bool{}
	for _, t := range fork {
		declared[t.testID] = true
		ran[t.testID] = ran[t.testID] || t.built
	}
	var added []testDecl
	for _, t := range head {
		if ran[t.testID] || (!t.built && declared[t.testID]) {
			continue
		}
		added = append(added, t)
	}
	slices.SortFunc(added, func(a, b testDecl) int {
		if c := strings.Compare(a.file, b.file); c != 0 {
			return c
		}
		return a.line - b.line
	})
	return added
}

// addedPython is the Python tests of head beyond the number of that name the
// fork had in the same directory.
func addedPython(fork, head []pyTest) []pyTest {
	have := map[[2]string]int{}
	for _, t := range fork {
		have[[2]string{t.dir, t.name}]++
	}
	var added []pyTest
	for _, t := range head {
		k := [2]string{t.dir, t.name}
		if have[k] > 0 {
			have[k]--
			continue
		}
		added = append(added, t)
	}
	return added
}

// ambiguous is the directory and name pairs that more than one declaration
// has: go test's events name a test by its name alone.
func ambiguous(head []testDecl) map[[2]string]bool {
	seen, twice := map[[2]string]bool{}, map[[2]string]bool{}
	for _, t := range head {
		k := [2]string{t.dir, t.name}
		if seen[k] {
			twice[k] = true
		}
		seen[k] = true
	}
	return twice
}
