package main

import (
	"errors"
	"fmt"
	"go/ast"
	"go/build"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// maxSource is the largest source file read.
const maxSource = 8 << 20

// testFile is a test file this platform builds and the functions it declares
// that go test may run: Test, Fuzz and Example functions, TestMain included.
type testFile struct {
	name  string
	tests []string
}

// pkgSources is what one package directory declares in the files that are part
// of this platform's build with the race detector.
type pkgSources struct {
	// functions holds "Name" and "Type.Name" for every function and method
	// with a body in a file that is not a test file.
	functions map[string]bool
	testFiles []testFile
}

// unreadable is a package that cannot be read as it stands, which whoever is
// building it has to put right: it is not there, or does not parse.
type unreadable struct{ why string }

func (u unreadable) Error() string { return u.why }

// buildContext is the context go test -race builds in.
func buildContext() build.Context {
	ctx := build.Default
	ctx.BuildTags = append(slices.Clone(ctx.BuildTags), "race")
	return ctx
}

// readSource reads one regular file of at most maxSource bytes. A link could
// stand for anything, so it is refused.
func readSource(name string) ([]byte, error) {
	info, err := os.Lstat(name)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", name, err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", name)
	}
	return readCapped(name, maxSource)
}

// inside fails unless every directory from root down to the package is a real
// directory.
func inside(root, pkg string) error {
	dir := root
	if pkg == "." {
		return nil
	}
	for _, part := range strings.Split(pkg, "/") {
		dir = filepath.Join(dir, part)
		info, err := os.Lstat(dir)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			return unreadable{fmt.Sprintf("the package directory %s does not exist", pkg)}
		case err != nil:
			return fmt.Errorf("read %s: %w", dir, err)
		case !info.IsDir():
			return fmt.Errorf("%s is not a directory", dir)
		}
	}
	return nil
}

// inspect reads the declarations of the package in directory pkg of root.
func inspect(root, pkg string) (pkgSources, error) {
	found := pkgSources{functions: map[string]bool{}}
	if err := inside(root, pkg); err != nil {
		return found, err
	}
	dir := filepath.Join(root, filepath.FromSlash(pkg))
	entries, err := os.ReadDir(dir)
	if err != nil {
		return found, fmt.Errorf("read the package %s: %w", pkg, err)
	}
	ctx := buildContext()
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") ||
			strings.HasPrefix(name, "_") || strings.HasPrefix(name, ".") {
			continue
		}
		file := filepath.Join(dir, name)
		src, err := readSource(file)
		if err != nil {
			return found, err
		}
		built, err := ctx.MatchFile(dir, name)
		if err != nil {
			return found, unreadable{fmt.Sprintf("%s/%s: %v", pkg, name, err)}
		}
		if !built {
			continue
		}
		f, err := parser.ParseFile(token.NewFileSet(), pkg+"/"+name, src, parser.SkipObjectResolution)
		if err != nil {
			return found, unreadable{fmt.Sprintf("does not parse: %v", err)}
		}
		isTest := strings.HasSuffix(name, "_test.go")
		tf := testFile{name: name}
		for _, d := range f.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok {
				continue
			}
			switch {
			case isTest:
				if name := fn.Name.Name; fn.Recv == nil &&
					(isTestName(name, "Test") || isTestName(name, "Fuzz") || isTestName(name, "Example")) {
					tf.tests = append(tf.tests, fn.Name.Name)
				}
			case fn.Body == nil:
			case fn.Recv == nil:
				found.functions[fn.Name.Name] = true
			case len(fn.Recv.List) == 1:
				if t := receiverType(fn.Recv.List[0].Type); t != "" {
					found.functions[t+"."+fn.Name.Name] = true
				}
			}
		}
		if isTest {
			found.testFiles = append(found.testFiles, tf)
		}
	}
	return found, nil
}

// receiverType is the name of the type a method's receiver is of.
func receiverType(e ast.Expr) string {
	switch t := e.(type) {
	case *ast.Ident:
		return t.Name
	case *ast.StarExpr:
		return receiverType(t.X)
	case *ast.ParenExpr:
		return receiverType(t.X)
	case *ast.IndexExpr:
		return receiverType(t.X)
	case *ast.IndexListExpr:
		return receiverType(t.X)
	}
	return ""
}

// isTestName is go test's rule: the prefix, then nothing or something that is
// not a lower-case letter.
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
