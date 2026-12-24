// The rule that the code the gate judges is the code the images hold. The gate
// builds with cgo, and the images are built without it
// (deploy/podman/Containerfile), so whatever picks files by the build can make
// the two differ.

package main

import (
	"context"
	"fmt"
	"go/ast"
	"go/build"
	"go/build/constraint"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"slices"
	"strings"
)

// shippedRule names a finding of shippedFindings.
const shippedRule = "shipped-build-differs"

// constrained lists the files outside the tests that may hold a build
// constraint, each with the one line it may be. An entry is added only for code
// that no image is built from.
var constrained = map[string]string{
	// The test CDS: tests build it with -tags cdsmock.
	"integration/cds/mock/main.go": "//go:build cdsmock",
}

// shippedFindings reports, in every Go file of the module at root that is not a
// test file: a build constraint outside the list above, a name that limits what
// builds the file, and an import of "C". It also reports assembly and object
// files of the module's packages, which pick their build the same way.
// Constraints of files that help tests are leftOut's to report, where the walk
// of sourceFindings reaches them.
func shippedFindings(ctx context.Context, root string) ([]finding, error) {
	var found []finding
	read := map[string]bool{}
	visit := func(path string, walked bool) error {
		rel, err := relPath(root, path)
		if err != nil {
			return err
		}
		if read[rel] || strings.HasSuffix(rel, "_test.go") {
			return nil
		}
		read[rel] = true
		fs, err := shippedFile(path, rel, walked)
		if err != nil {
			return err
		}
		found = append(found, fs...)
		return nil
	}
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
		return visit(path, true)
	})
	if err != nil {
		return nil, err
	}
	pkgs, err := goList(ctx, root)
	if err != nil {
		return nil, err
	}
	for _, id := range sortedKeys(pkgs) {
		p := pkgs[id]
		if !p.checked(id) {
			continue
		}
		// A package the walk does not reach, under testdata/ say, that code
		// imports: its files left out of this build included.
		for _, name := range slices.Concat(p.GoFiles, p.CgoFiles, p.IgnoredGoFiles) {
			if err := visit(filepath.Join(p.Dir, name), false); err != nil {
				return nil, err
			}
		}
		for _, name := range slices.Concat(p.SFiles, p.SysoFiles, p.IgnoredOtherFiles) {
			rel, err := relPath(root, filepath.Join(p.Dir, name))
			if err != nil {
				return nil, err
			}
			found = append(found, finding{file: rel, line: 1, rule: shippedRule,
				msg: "assembly or object file: what it adds can differ between the gate's build and the images'"})
		}
	}
	return found, nil
}

// shippedFile reports what in one non-test Go file can make the gate's build and
// the images' differ. walked says that sourceFindings reads the file too.
func shippedFile(path, rel string, walked bool) ([]finding, error) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, path, nil, parser.ImportsOnly|parser.ParseComments)
	if err != nil {
		return nil, fmt.Errorf("parse %s: %w", rel, err)
	}
	var found []finding
	report := func(pos token.Pos, msg string) {
		found = append(found, finding{file: rel, line: fset.Position(pos).Line, rule: shippedRule, msg: msg})
	}
	for _, spec := range f.Imports {
		if spec.Path.Value == `"C"` || spec.Path.Value == "`C`" {
			report(spec.Path.Pos(), `import of "C": the images are built without cgo and leave this file out`)
		}
	}
	if walked && testSupport(f, rel) {
		return found, nil
	}
	for _, c := range constraintLines(f) {
		if c.Text != constrained[rel] {
			report(c.Pos(), "a build constraint can make the images' code differ from the code the gate judges")
		}
	}
	// With no operating system or architecture matching, only a name without
	// one is built everywhere. Constraints are matched too, so a file that has
	// one is judged by the lines above alone.
	if len(constraintLines(f)) > 0 {
		return found, nil
	}
	ctx := build.Default
	ctx.GOOS, ctx.GOARCH = "none", "none"
	match, err := ctx.MatchFile(filepath.Dir(path), filepath.Base(path))
	if err != nil {
		return nil, fmt.Errorf("match %s: %w", rel, err)
	}
	if !match {
		report(f.Package, "the file's name limits what builds it")
	}
	return found, nil
}

// constraintLines returns a file's build constraint comments.
func constraintLines(f *ast.File) []*ast.Comment {
	var lines []*ast.Comment
	for _, group := range f.Comments {
		for _, c := range group.List {
			if c.Pos() < f.Package && (constraint.IsGoBuild(c.Text) || constraint.IsPlusBuild(c.Text)) {
				lines = append(lines, c)
			}
		}
	}
	return lines
}
