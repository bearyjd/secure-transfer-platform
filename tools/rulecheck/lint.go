package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/build"
	"go/build/constraint"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// lint runs every rule of the lint command on the module rooted at root.
func lint(ctx context.Context, root string) ([]finding, error) {
	found, read, err := sourceFindings(root)
	if err != nil {
		return nil, err
	}
	pkgs, err := goList(ctx, root)
	if err != nil {
		return nil, err
	}
	built, err := importedFindings(root, pkgs, read)
	if err != nil {
		return nil, err
	}
	tests, err := testFindings(root, pkgs)
	if err != nil {
		return nil, err
	}
	return append(append(found, built...), tests...), nil
}

// skipDir reports whether the go command ignores a directory of this name.
func skipDir(name string) bool {
	return strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_") ||
		name == "testdata" || name == "vendor"
}

// isCryptoImport reports whether an import path is a cryptography package:
// the standard library's, golang.org/x/crypto, or a library of primitives.
func isCryptoImport(path string) bool {
	for _, p := range []string{
		"crypto", "golang.org/x/crypto",
		"filippo.io/age", "filippo.io/bigmod", "filippo.io/edwards25519", "filippo.io/hpke",
		"filippo.io/keygen", "filippo.io/mlkem768", "filippo.io/nistec",
		"github.com/cloudflare/circl", "github.com/ProtonMail/go-crypto",
	} {
		if path == p || strings.HasPrefix(path, p+"/") {
			return true
		}
	}
	return false
}

// isStandardCrypto reports whether an import path is the standard library's
// crypto or a package under it.
func isStandardCrypto(path string) bool {
	return path == "crypto" || strings.HasPrefix(path, "crypto/")
}

// acceptanceMayImport reports whether the acceptance tests may import a
// cryptography package: the standard library's, and filippo.io/age itself, to
// decrypt packages with keys a test made. No package below filippo.io/age:
// plugin, for one, runs other programs.
func acceptanceMayImport(path string) bool {
	return isStandardCrypto(path) || path == "filippo.io/age"
}

// inAcceptance reports whether a file, relative to the module's root, is part
// of the acceptance tests.
func inAcceptance(rel string) bool {
	return strings.HasPrefix(rel, acceptanceDir+"/")
}

// sourceFindings reads every Go file in the directories the go command does
// not ignore, whatever its build constraints, and reports cryptography
// imports and test files a build could leave out. It also returns the files it
// read, relative to root.
func sourceFindings(root string) ([]finding, map[string]bool, error) {
	var found []finding
	read := map[string]bool{}
	fset := token.NewFileSet()
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if path != root && skipDir(d.Name()) {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") {
			return nil
		}
		rel, err := relPath(root, path)
		if err != nil {
			return err
		}
		read[rel] = true
		f, err := parser.ParseFile(fset, path, nil, parser.ImportsOnly|parser.ParseComments)
		if err != nil {
			return fmt.Errorf("parse %s: %w", rel, err)
		}
		imports, err := cryptoImports(fset, f, rel)
		if err != nil {
			return err
		}
		found = append(found, imports...)
		out, err := leftOut(fset, f, path, rel)
		if err != nil {
			return err
		}
		found = append(found, out...)
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	return found, read, nil
}

// cryptoImports reports every import of a cryptography package in one file
// outside internal/crypto/.
func cryptoImports(fset *token.FileSet, f *ast.File, rel string) ([]finding, error) {
	if strings.HasPrefix(rel, "internal/crypto/") {
		return nil, nil
	}
	// Acceptance tests link none of the code under test, internal/crypto
	// included, so they use the standard library's, and filippo.io/age to open
	// packages.
	acceptance := inAcceptance(rel)
	var found []finding
	for _, spec := range f.Imports {
		p, err := strconv.Unquote(spec.Path.Value)
		if err != nil {
			return nil, fmt.Errorf("parse %s: import %s: %w", rel, spec.Path.Value, err)
		}
		if isCryptoImport(p) && (!acceptance || !acceptanceMayImport(p)) {
			found = append(found, finding{
				file: rel,
				line: fset.Position(spec.Path.Pos()).Line,
				rule: "crypto-outside-internal-crypto",
				msg:  fmt.Sprintf("import of %s outside internal/crypto; use the wrappers in internal/crypto", p),
			})
		}
	}
	return found, nil
}

// testSupport reports whether a file holds tests or may help them: a _test.go
// file, anything under tests/, or a file that imports testing.
func testSupport(f *ast.File, rel string) bool {
	return strings.HasSuffix(rel, "_test.go") || strings.HasPrefix(rel, "tests/") ||
		slices.ContainsFunc(f.Imports, func(s *ast.ImportSpec) bool { return s.Path.Value == `"testing"` })
}

// leftOut reports a test file, or a file that helps tests, which a build
// constraint or its name can leave out of the gate's builds: its tests would
// not run, or the rules would not see what runs.
func leftOut(fset *token.FileSet, f *ast.File, path, rel string) ([]finding, error) {
	if !testSupport(f, rel) {
		return nil, nil
	}
	at := func(line int, why string) []finding {
		return []finding{{file: rel, line: line, rule: "test-skip",
			msg: why + " can leave this test file out of a test run; a test that cannot run must fail, not skip"}}
	}
	for _, group := range f.Comments {
		for _, c := range group.List {
			if c.Pos() < f.Package && (constraint.IsGoBuild(c.Text) || constraint.IsPlusBuild(c.Text)) {
				return at(fset.Position(c.Pos()).Line, "a build constraint"), nil
			}
		}
	}
	// With no operating system or architecture matching, only a name without
	// one is built everywhere.
	ctx := build.Default
	ctx.GOOS, ctx.GOARCH = "none", "none"
	match, err := ctx.MatchFile(filepath.Dir(path), filepath.Base(path))
	if err != nil {
		return nil, fmt.Errorf("match %s: %w", rel, err)
	}
	if !match {
		return at(1, "the file's name"), nil
	}
	return nil, nil
}

// importedFindings checks the cryptography imports of the module's files that
// the walk did not read: a package under testdata/, say, that code imports.
func importedFindings(root string, pkgs map[string]*listPackage, read map[string]bool) ([]finding, error) {
	var found []finding
	fset := token.NewFileSet()
	for _, id := range sortedKeys(pkgs) {
		p := pkgs[id]
		if !p.checked(id) {
			continue
		}
		for _, name := range slices.Concat(p.GoFiles, p.CgoFiles, p.TestGoFiles, p.XTestGoFiles) {
			path := filepath.Join(p.Dir, name)
			rel, err := relPath(root, path)
			if err != nil {
				return nil, err
			}
			if read[rel] {
				continue
			}
			read[rel] = true
			f, err := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
			if err != nil {
				return nil, fmt.Errorf("parse %s: %w", rel, err)
			}
			imports, err := cryptoImports(fset, f, rel)
			if err != nil {
				return nil, err
			}
			found = append(found, imports...)
		}
	}
	return found, nil
}

func relPath(root, path string) (string, error) {
	rel, err := filepath.Rel(root, path)
	if err != nil {
		return "", fmt.Errorf("path %s: %w", path, err)
	}
	return filepath.ToSlash(rel), nil
}

// listPackage holds the fields of `go list -json` that lint reads.
type listPackage struct {
	ImportPath   string
	Dir          string
	Export       string
	ForTest      string
	GoFiles      []string
	CgoFiles     []string
	TestGoFiles  []string
	XTestGoFiles []string
	ImportMap    map[string]string
	Module       *struct{ Main bool }

	// What shippedFindings reads besides; Ignored* are left out of this
	// build, by a constraint or a name.
	SFiles            []string
	SysoFiles         []string
	IgnoredGoFiles    []string
	IgnoredOtherFiles []string
}

// checked reports whether the package listed as id is one of the main
// module's own: not a test variant, and not the test program go generates.
func (p *listPackage) checked(id string) bool {
	if p.Module == nil || !p.Module.Main || p.ForTest != "" || strings.Contains(id, " ") {
		return false
	}
	return len(p.GoFiles) == 0 || !filepath.IsAbs(p.GoFiles[0])
}

func sortedKeys(pkgs map[string]*listPackage) []string {
	keys := make([]string, 0, len(pkgs))
	for k := range pkgs {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// goList lists every package of the module at root, its test variants and
// all their dependencies, each with its compiled export data. A package that
// does not build fails the listing, and so the check.
func goList(ctx context.Context, root string) (map[string]*listPackage, error) {
	args := []string{"list", "-deps", "-test", "-export",
		"-json=ImportPath,Dir,Export,ForTest,GoFiles,CgoFiles,SFiles,SysoFiles,IgnoredGoFiles," +
			"IgnoredOtherFiles,TestGoFiles,XTestGoFiles,ImportMap,Module",
		"./..."}
	cmd := exec.CommandContext(ctx, "go", args...)
	cmd.Dir = root
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("go list: %w\n%s", err, stderr.String())
	}
	pkgs := map[string]*listPackage{}
	dec := json.NewDecoder(&stdout)
	for {
		var p listPackage
		err := dec.Decode(&p)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("go list output: %w", err)
		}
		pkgs[p.ImportPath] = &p
	}
	return pkgs, nil
}

// testFindings type-checks the test files of every package of the main
// module, and the files that help them, and applies the test rules to them.
func testFindings(root string, pkgs map[string]*listPackage) ([]finding, error) {
	var found []finding
	for _, path := range sortedKeys(pkgs) {
		p := pkgs[path]
		if !p.checked(path) {
			continue
		}
		plain := slices.Concat(p.GoFiles, p.CgoFiles)
		helpers, err := helperFiles(root, p.Dir, plain)
		if err != nil {
			return nil, err
		}
		if len(p.TestGoFiles) > 0 || len(helpers) > 0 {
			imap := p.ImportMap
			if len(p.TestGoFiles) > 0 {
				imap = importMap(pkgs, path+" ["+path+".test]")
			}
			fs, err := checkTests(root, p.Dir, path, slices.Concat(plain, p.TestGoFiles),
				slices.Concat(helpers, p.TestGoFiles), imap, pkgs)
			if err != nil {
				return nil, err
			}
			found = append(found, fs...)
		}
		if len(p.XTestGoFiles) > 0 {
			fs, err := checkTests(root, p.Dir, path+"_test", p.XTestGoFiles, p.XTestGoFiles,
				importMap(pkgs, path+"_test ["+path+".test]"), pkgs)
			if err != nil {
				return nil, err
			}
			found = append(found, fs...)
		}
	}
	return found, nil
}

// helperFiles returns those of a package's non-test files that may help
// tests: under tests/, or taking a value of one of testing's types.
func helperFiles(root, dir string, names []string) ([]string, error) {
	var helpers []string
	fset := token.NewFileSet()
	for _, name := range names {
		path := filepath.Join(dir, name)
		rel, err := relPath(root, path)
		if err != nil {
			return nil, err
		}
		f, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
		if err != nil {
			return nil, fmt.Errorf("parse %s: %w", rel, err)
		}
		if strings.HasPrefix(rel, "tests/") || usesTestingType(f) {
			helpers = append(helpers, name)
		}
	}
	return helpers, nil
}

// usesTestingType reports whether a file names testing.T, B, F, M or TB, or
// imports testing under another name. Calling testing.Testing() does not make
// a file a test helper.
func usesTestingType(f *ast.File) bool {
	imported := false
	for _, s := range f.Imports {
		if s.Path.Value != `"testing"` {
			continue
		}
		if s.Name != nil && s.Name.Name != "testing" {
			return true
		}
		imported = true
	}
	if !imported {
		return false
	}
	uses := false
	ast.Inspect(f, func(n ast.Node) bool {
		if s, ok := n.(*ast.SelectorExpr); ok {
			if x, ok := s.X.(*ast.Ident); ok && x.Name == "testing" {
				switch s.Sel.Name {
				case "T", "B", "F", "M", "TB":
					uses = true
				}
			}
		}
		return !uses
	})
	return uses
}

func importMap(pkgs map[string]*listPackage, id string) map[string]string {
	if p, ok := pkgs[id]; ok {
		return p.ImportMap
	}
	return nil
}

// checkTests type-checks one package made of files, all in dir, and applies
// the test rules to those of them named in tests. Imports resolve to the
// export data go list built, through the package's import map, so a test
// sees the same packages the compiler does. Any type error fails the check:
// without types the rules could not see what a call is.
func checkTests(root, dir, pkgPath string, files, tests []string, imap map[string]string,
	pkgs map[string]*listPackage) ([]finding, error) {
	fset := token.NewFileSet()
	isTest := map[string]bool{}
	for _, name := range tests {
		isTest[name] = true
	}
	var parsed, testFiles []*ast.File
	for _, name := range files {
		f, err := parser.ParseFile(fset, filepath.Join(dir, name), nil, parser.SkipObjectResolution)
		if err != nil {
			return nil, fmt.Errorf("parse %s: %w", name, err)
		}
		parsed = append(parsed, f)
		if isTest[name] {
			testFiles = append(testFiles, f)
		}
	}
	lookup := func(path string) (io.ReadCloser, error) {
		id := path
		if m, ok := imap[path]; ok {
			id = m
		}
		p, ok := pkgs[id]
		if !ok || p.Export == "" {
			return nil, fmt.Errorf("no export data for %s", id)
		}
		return os.Open(p.Export)
	}
	var typeErrs []error
	conf := types.Config{
		Importer:    importer.ForCompiler(fset, "gc", lookup),
		FakeImportC: true,
		Error:       func(err error) { typeErrs = append(typeErrs, err) },
	}
	info := &types.Info{
		Types:      map[ast.Expr]types.TypeAndValue{},
		Defs:       map[*ast.Ident]types.Object{},
		Uses:       map[*ast.Ident]types.Object{},
		Selections: map[*ast.SelectorExpr]*types.Selection{},
	}
	_, _ = conf.Check(pkgPath, fset, parsed, info) // every error is in typeErrs
	if len(typeErrs) > 0 {
		return nil, fmt.Errorf("type-check %s: %w", pkgPath, errors.Join(typeErrs...))
	}
	var found []finding
	for _, f := range testFiles {
		rel, err := relPath(root, fset.Position(f.Pos()).Filename)
		if err != nil {
			return nil, err
		}
		found = append(found, testCallFindings(fset, info, f, rel)...)
		found = append(found, retryFindings(fset, info, f, rel)...)
	}
	return found, nil
}
