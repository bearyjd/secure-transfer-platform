package main

import (
	"bytes"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// acceptanceDir is where the acceptance tests live, relative to a tree's root.
const acceptanceDir = "tests/acceptance"

// testDecl is one declaration of a test function.
type testDecl struct {
	file string // relative to the tree's root
	fset *token.FileSet
	fn   *ast.FuncDecl
}

// judged compares, for each acceptance id, its test (Test_AT_NN) under
// root/tests/acceptance with the one under base/tests/acceptance. A test
// that is new has nothing to compare with; one that is gone is for
// verify-acceptance to report.
func judged(root, base string, ids []string) ([]finding, error) {
	idPattern := regexp.MustCompile(`^AT-[0-9]+$`)
	for _, id := range ids {
		if !idPattern.MatchString(id) {
			return nil, fmt.Errorf("%q is not an acceptance id", id)
		}
	}
	if info, err := os.Stat(base); err != nil || !info.IsDir() {
		return nil, fmt.Errorf("base %s is not a directory", base)
	}
	head, err := testDecls(root)
	if err != nil {
		return nil, err
	}
	old, err := testDecls(base)
	if err != nil {
		return nil, err
	}
	var found []finding
	for _, id := range ids {
		name := "Test_" + strings.ReplaceAll(id, "-", "_")
		h, b := head[name], old[name]
		if len(h) == 0 || len(b) == 0 {
			continue
		}
		if len(h) > 1 || len(b) > 1 {
			d := h[0]
			found = append(found, finding{
				file: d.file,
				line: d.fset.Position(d.fn.Pos()).Line,
				rule: "judged-test-ambiguous",
				msg: fmt.Sprintf("%s is judged by %s and is declared %d time(s), %d at BASE; a judged test is declared once",
					name, id, len(h), len(b)),
			})
			continue
		}
		found = append(found, compareTest(name, id, b[0], h[0])...)
	}
	return found, nil
}

// testDecls returns every top-level function declared in a _test.go file
// under root/tests/acceptance, by name. A missing directory has none.
func testDecls(root string) (map[string][]testDecl, error) {
	decls := map[string][]testDecl{}
	dir := filepath.Join(root, acceptanceDir)
	if _, err := os.Stat(dir); errors.Is(err, fs.ErrNotExist) {
		return decls, nil
	}
	fset := token.NewFileSet()
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if path != dir && skipDir(d.Name()) {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, "_test.go") {
			return nil
		}
		rel, err := relPath(root, path)
		if err != nil {
			return err
		}
		f, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
		if err != nil {
			return fmt.Errorf("parse %s: %w", rel, err)
		}
		for _, decl := range f.Decls {
			if fn, ok := decl.(*ast.FuncDecl); ok && fn.Recv == nil && fn.Body != nil {
				decls[fn.Name.Name] = append(decls[fn.Name.Name], testDecl{file: rel, fset: fset, fn: fn})
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return decls, nil
}

// failing lists the testing methods that fail the test.
func failing(method string) bool {
	switch method {
	case "Error", "Errorf", "Fatal", "Fatalf", "Fail", "FailNow":
		return true
	}
	return false
}

// methodCall is one call of the form recv.method(args) in a test.
type methodCall struct {
	recv, method string
	key          string // recv and args, without the method
	line         int
}

func methodCalls(d testDecl) ([]methodCall, error) {
	var calls []methodCall
	var perr error
	ast.Inspect(d.fn.Body, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		var buf bytes.Buffer
		if err := printer.Fprint(&buf, d.fset, sel.X); err != nil {
			perr = err
			return false
		}
		recv := buf.String()
		buf.WriteString("(")
		for i, a := range call.Args {
			if i > 0 {
				buf.WriteString(", ")
			}
			if err := printer.Fprint(&buf, d.fset, a); err != nil {
				perr = err
				return false
			}
		}
		buf.WriteString(")")
		calls = append(calls, methodCall{
			recv:   recv,
			method: sel.Sel.Name,
			key:    buf.String(),
			line:   d.fset.Position(call.Pos()).Line,
		})
		return true
	})
	if perr != nil {
		return nil, perr
	}
	return calls, nil
}

// compareTest reports a failing check of BASE's test that, in the change's
// test, became a call that does not fail the test, such as t.Fatalf turned
// into t.Logf; and, failing that, a test with fewer failing checks than at
// BASE.
func compareTest(name, id string, base, head testDecl) []finding {
	at := func(line int, msg string) []finding {
		return []finding{{file: head.file, line: line, rule: "weakened-assertion", msg: msg}}
	}
	bcalls, err := methodCalls(base)
	if err != nil {
		return at(head.fset.Position(head.fn.Pos()).Line, fmt.Sprintf("%s is judged by %s and could not be compared with BASE: %v", name, id, err))
	}
	hcalls, err := methodCalls(head)
	if err != nil {
		return at(head.fset.Position(head.fn.Pos()).Line, fmt.Sprintf("%s is judged by %s and could not be compared: %v", name, id, err))
	}
	baseFail := map[string][]methodCall{}
	var keys []string
	nbase := 0
	for _, c := range bcalls {
		if failing(c.method) {
			if _, seen := baseFail[c.key]; !seen {
				keys = append(keys, c.key)
			}
			baseFail[c.key] = append(baseFail[c.key], c)
			nbase++
		}
	}
	headFail := map[string]int{}
	headOther := map[string][]methodCall{}
	nhead := 0
	for _, c := range hcalls {
		if failing(c.method) {
			headFail[c.key]++
			nhead++
		} else {
			headOther[c.key] = append(headOther[c.key], c)
		}
	}
	var found []finding
	for _, k := range keys {
		lost := baseFail[k][min(headFail[k], len(baseFail[k])):]
		for i, was := range lost {
			if i >= len(headOther[k]) {
				break
			}
			now := headOther[k][i]
			found = append(found, at(now.line, fmt.Sprintf(
				"%s is judged by %s and its %s.%s became %s.%s, so the failure no longer fails the test",
				name, id, was.recv, was.method, now.recv, now.method))...)
		}
	}
	if len(found) == 0 && nhead < nbase {
		found = at(head.fset.Position(head.fn.Pos()).Line, fmt.Sprintf(
			"%s is judged by %s and has %d failing check(s) where BASE had %d; a judged test must not lose one",
			name, id, nhead, nbase))
	}
	return found
}
