package main

// The judged rule (AGENTS.md rule 3). A judged test is compared with BASE's
// copy together with everything under tests/acceptance/ it reaches: helper
// functions, methods and package variables, found by name. A check is a call
// that fails the test (t.Error and the like) or a call that is handed the
// test's *testing.T, together with the conditions it runs under and the
// number of ways out of its function written before it.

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
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// acceptanceDir is where the acceptance tests live, relative to a tree's root.
const acceptanceDir = "tests/acceptance"

// decl is one top-level function, method or variable under tests/acceptance/.
type decl struct {
	dir     string // relative to the tree's root
	file    string // relative to the tree's root
	node    ast.Node
	imports map[string]string // the file's import names, to import paths
}

// testTree is everything declared under one tree's tests/acceptance/.
type testTree struct {
	fset    *token.FileSet
	funcs   map[string]map[string][]decl // directory, name: functions and variables
	methods map[string]map[string][]decl // directory, name
	tests   map[string][]decl            // functions in _test.go files, by name
	testing map[string]bool              // names that hold a testing value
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
	head, err := readTree(root)
	if err != nil {
		return nil, err
	}
	old, err := readTree(base)
	if err != nil {
		return nil, err
	}
	var found []finding
	for _, id := range ids {
		name := "Test_" + strings.ReplaceAll(id, "-", "_")
		h, b := head.tests[name], old.tests[name]
		if len(h) == 0 || len(b) == 0 {
			continue
		}
		if len(h) > 1 || len(b) > 1 {
			found = append(found, finding{
				file: h[0].file,
				line: head.line(h[0].node),
				rule: "judged-test-ambiguous",
				msg: fmt.Sprintf("%s is judged by %s and is declared %d time(s), %d at BASE; a judged test is declared once",
					name, id, len(h), len(b)),
			})
			continue
		}
		fs, err := compareTest(name, id, old, b[0], head, h[0])
		if err != nil {
			return nil, err
		}
		found = append(found, fs...)
	}
	return found, nil
}

func (t *testTree) line(n ast.Node) int { return t.fset.Position(n.Pos()).Line }

// readTree parses every Go file under root/tests/acceptance. A missing
// directory declares nothing. A symbolic link fails: it could stand for
// anything.
func readTree(root string) (*testTree, error) {
	t := &testTree{
		fset:    token.NewFileSet(),
		funcs:   map[string]map[string][]decl{},
		methods: map[string]map[string][]decl{},
		tests:   map[string][]decl{},
		testing: map[string]bool{},
	}
	dir := filepath.Join(root, acceptanceDir)
	for _, p := range []string{filepath.Join(root, "tests"), dir} {
		info, err := os.Lstat(p)
		if errors.Is(err, fs.ErrNotExist) {
			return t, nil
		}
		if err != nil {
			return nil, err
		}
		if !info.IsDir() {
			return nil, fmt.Errorf("%s is not a directory", p)
		}
	}
	var files []*ast.File
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.Type()&fs.ModeSymlink != 0 {
			return fmt.Errorf("%s is a symbolic link", p)
		}
		if d.IsDir() {
			if p != dir && skipDir(d.Name()) {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(p, ".go") {
			return nil
		}
		rel, err := relPath(root, p)
		if err != nil {
			return err
		}
		f, err := parser.ParseFile(t.fset, p, nil, parser.SkipObjectResolution)
		if err != nil {
			return fmt.Errorf("parse %s: %w", rel, err)
		}
		files = append(files, f)
		return t.add(rel, f)
	})
	if err != nil {
		return nil, err
	}
	t.findTestingNames(files)
	return t, nil
}

// add records the declarations of one file.
func (t *testTree) add(rel string, f *ast.File) error {
	imports := map[string]string{}
	for _, s := range f.Imports {
		p, err := strconv.Unquote(s.Path.Value)
		if err != nil {
			return fmt.Errorf("parse %s: import %s: %w", rel, s.Path.Value, err)
		}
		name := path.Base(p)
		if s.Name != nil {
			name = s.Name.Name
		}
		imports[name] = p
	}
	dir := path.Dir(rel)
	put := func(m map[string]map[string][]decl, name string, d decl) {
		if m[dir] == nil {
			m[dir] = map[string][]decl{}
		}
		m[dir][name] = append(m[dir][name], d)
	}
	for _, x := range f.Decls {
		switch x := x.(type) {
		case *ast.FuncDecl:
			if x.Body == nil {
				continue
			}
			d := decl{dir: dir, file: rel, node: x, imports: imports}
			if x.Recv != nil {
				put(t.methods, x.Name.Name, d)
				continue
			}
			put(t.funcs, x.Name.Name, d)
			if strings.HasSuffix(rel, "_test.go") {
				t.tests[x.Name.Name] = append(t.tests[x.Name.Name], d)
			}
		case *ast.GenDecl:
			for _, spec := range x.Specs {
				if v, ok := spec.(*ast.ValueSpec); ok {
					for _, name := range v.Names {
						put(t.funcs, name.Name, decl{dir: dir, file: rel, node: v, imports: imports})
					}
				}
			}
		}
	}
	return nil
}

// findTestingNames records every name declared with one of testing's types, or
// with a struct that embeds one, and every name assigned from such a name.
func (t *testTree) findTestingNames(files []*ast.File) {
	structs := map[string]bool{}
	// pkg is the name the file at hand imports testing under.
	pkg := "testing"
	enter := func(f *ast.File) {
		pkg = "testing"
		for _, s := range f.Imports {
			if s.Path.Value == `"testing"` && s.Name != nil {
				pkg = s.Name.Name
			}
		}
	}
	named := func(name string) bool { return slices.Contains([]string{"T", "B", "F", "TB"}, name) }
	isTesting := func(e ast.Expr) bool {
		if s, ok := e.(*ast.StarExpr); ok {
			e = s.X
		}
		switch x := e.(type) {
		case *ast.SelectorExpr:
			id, ok := x.X.(*ast.Ident)
			return ok && id.Name == pkg && named(x.Sel.Name)
		case *ast.Ident:
			return structs[x.Name] || (pkg == "." && named(x.Name))
		}
		return false
	}
	for _, f := range files {
		enter(f)
		ast.Inspect(f, func(n ast.Node) bool {
			spec, ok := n.(*ast.TypeSpec)
			if !ok {
				return true
			}
			var fields *ast.FieldList
			switch x := spec.Type.(type) {
			case *ast.StructType:
				fields = x.Fields
			case *ast.InterfaceType:
				fields = x.Methods
			default:
				return true
			}
			for _, field := range fields.List {
				if len(field.Names) == 0 && isTesting(field.Type) {
					structs[spec.Name.Name] = true
				}
			}
			return true
		})
	}
	for _, f := range files {
		enter(f)
		ast.Inspect(f, func(n ast.Node) bool {
			var names []*ast.Ident
			var typ ast.Expr
			switch x := n.(type) {
			case *ast.Field:
				names, typ = x.Names, x.Type
			case *ast.ValueSpec:
				names, typ = x.Names, x.Type
			case *ast.AssignStmt:
				for i, r := range x.Rhs {
					id, ok := r.(*ast.Ident)
					if ok && t.testing[id.Name] && i < len(x.Lhs) {
						if l, ok := x.Lhs[i].(*ast.Ident); ok {
							t.testing[l.Name] = true
						}
					}
				}
			}
			if typ != nil && isTesting(typ) {
				for _, name := range names {
					t.testing[name.Name] = true
				}
			}
			return true
		})
	}
}

// isTestingValue reports whether an expression holds a testing value.
func (t *testTree) isTestingValue(e ast.Expr) bool {
	switch x := ast.Unparen(e).(type) {
	case *ast.Ident:
		return t.testing[x.Name]
	case *ast.SelectorExpr:
		return t.testing[x.Sel.Name]
	case *ast.CallExpr:
		sel, ok := x.Fun.(*ast.SelectorExpr)
		return ok && sel.Sel.Name == "T" && len(x.Args) == 0
	}
	return false
}

// reached returns the test and every declaration under tests/acceptance/ it
// refers to, directly or through another, found by name. Naming too much is
// harmless: the same is named at BASE.
func (t *testTree) reached(test decl) []decl {
	list := []decl{test}
	seen := map[ast.Node]bool{test.node: true}
	for i := 0; i < len(list); i++ {
		d := list[i]
		add := func(ds []decl) {
			for _, x := range ds {
				if !seen[x.node] {
					seen[x.node] = true
					list = append(list, x)
				}
			}
		}
		// The directories under tests/acceptance/ this file imports.
		imported := map[string]string{}
		for name, p := range d.imports {
			if at := strings.Index(p, acceptanceDir); at >= 0 {
				imported[name] = p[at:]
			}
		}
		ast.Inspect(d.node, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.Ident:
				add(t.funcs[d.dir][x.Name])
			case *ast.SelectorExpr:
				if id, ok := x.X.(*ast.Ident); ok {
					if dir, ok := imported[id.Name]; ok {
						add(t.funcs[dir][x.Sel.Name])
						return false
					}
					if _, other := d.imports[id.Name]; other {
						return false
					}
				}
				add(t.methods[d.dir][x.Sel.Name])
				for _, dir := range imported {
					add(t.methods[dir][x.Sel.Name])
				}
			}
			return true
		})
	}
	return list
}

// failing lists the testing methods that fail the test.
func failing(method string) bool {
	switch method {
	case "Error", "Errorf", "Fatal", "Fatalf", "Fail", "FailNow":
		return true
	}
	return false
}

// check is one call in a judged test or in something it reaches.
type check struct {
	failing      bool   // fails the test itself
	delegated    bool   // is handed a testing value
	recv, method string // for a method call
	args         string // recv and arguments, without the method
	text         string // the whole call, as written
	guard        string // the conditions it runs under
	exits        int    // ways out of its functions written before it
	file         string
	line         int
}

// calls lists every method call and every delegated check of the declarations.
func (t *testTree) calls(decls []decl) ([]check, error) {
	var found []check
	var perr error
	show := func(n ast.Node) string {
		if n == nil {
			return ""
		}
		var buf bytes.Buffer
		if err := printer.Fprint(&buf, t.fset, n); err != nil {
			perr = err
		}
		return strings.Join(strings.Fields(buf.String()), " ")
	}
	for _, d := range decls {
		var stack []ast.Node
		ast.Inspect(d.node, func(n ast.Node) bool {
			if n == nil {
				stack = stack[:len(stack)-1]
				return true
			}
			stack = append(stack, n)
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			c := check{file: d.file, line: t.fset.Position(call.Pos()).Line}
			var args []string
			for _, a := range call.Args {
				args = append(args, show(a))
				c.delegated = c.delegated || t.isTestingValue(a)
			}
			list := "(" + strings.Join(args, ", ") + ")"
			c.text = show(call.Fun) + list
			if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
				c.recv, c.method = show(sel.X), sel.Sel.Name
				c.args = c.recv + list
				if t.isTestingValue(sel.X) {
					c.delegated = false
					// err.Error() takes nothing; t.Error is given something.
					c.failing = failing(c.method) &&
						(len(call.Args) > 0 || c.method == "Fail" || c.method == "FailNow")
				}
			}
			if c.method == "" && !c.delegated {
				return true
			}
			c.guard, c.exits = guardOf(stack, show)
			found = append(found, c)
			return true
		})
	}
	return found, perr
}

// guardOf describes the conditions the last node of the stack runs under, and
// counts the ways out written before it in each function around it.
func guardOf(stack []ast.Node, show func(ast.Node) string) (string, int) {
	target := stack[len(stack)-1]
	var guards []string
	exits := 0
	// header joins the parts of a statement's header that are there.
	header := func(parts ...ast.Node) string {
		var s []string
		for _, p := range parts {
			if p != nil {
				s = append(s, show(p))
			}
		}
		return strings.Join(s, "; ")
	}
	list := func(es []ast.Expr) string {
		var s []string
		for _, e := range es {
			s = append(s, show(e))
		}
		return strings.Join(s, ", ")
	}
	for i := 0; i < len(stack)-1; i++ {
		child := stack[i+1]
		switch x := stack[i].(type) {
		case *ast.FuncDecl:
			exits += exitsBefore(x.Body, target.Pos())
		case *ast.FuncLit:
			exits += exitsBefore(x.Body, target.Pos())
			g := "func"
			if i > 0 {
				switch p := stack[i-1].(type) {
				case *ast.CallExpr:
					g = "func passed to " + show(p.Fun)
				case *ast.AssignStmt:
					g = "func assigned to " + list(p.Lhs)
				case *ast.ValueSpec:
					g = "func in a var"
				}
			}
			guards = append(guards, g)
		case *ast.IfStmt:
			switch child {
			case x.Body:
				guards = append(guards, "if "+header(stmtNode(x.Init), x.Cond))
			case x.Else:
				guards = append(guards, "else of if "+header(stmtNode(x.Init), x.Cond))
			}
		case *ast.ForStmt:
			if child == x.Body {
				guards = append(guards, "for "+header(stmtNode(x.Init), exprNode(x.Cond), stmtNode(x.Post)))
			}
		case *ast.RangeStmt:
			if child == x.Body {
				guards = append(guards, "range "+show(x.X))
			}
		case *ast.SwitchStmt:
			if child == x.Body {
				guards = append(guards, "switch "+header(stmtNode(x.Init), exprNode(x.Tag))+" "+otherCases(x.Body, list))
			}
		case *ast.TypeSwitchStmt:
			if child == x.Body {
				guards = append(guards, "switch "+header(stmtNode(x.Init), x.Assign))
			}
		case *ast.CaseClause:
			if x.List == nil {
				guards = append(guards, "default")
			} else {
				guards = append(guards, "case "+list(x.List))
			}
		case *ast.CommClause:
			guards = append(guards, "select case "+show(stmtNode(x.Comm)))
		case *ast.GoStmt:
			guards = append(guards, "go")
		case *ast.DeferStmt:
			guards = append(guards, "defer")
		case *ast.BinaryExpr:
			if child == x.Y && (x.Op == token.LAND || x.Op == token.LOR) {
				guards = append(guards, "after "+show(x.X)+" "+x.Op.String())
			}
		}
	}
	return strings.Join(guards, " / "), exits
}

// otherCases names the cases of a switch that has a default, which is taken
// only when none of them holds.
func otherCases(body *ast.BlockStmt, list func([]ast.Expr) string) string {
	var all []string
	hasDefault := false
	for _, s := range body.List {
		if c, ok := s.(*ast.CaseClause); ok {
			if c.List == nil {
				hasDefault = true
			}
			all = append(all, list(c.List))
		}
	}
	if !hasDefault {
		return ""
	}
	return "[" + strings.Join(all, "|") + "]"
}

// stmtNode and exprNode turn an absent statement or expression into a nil
// node.
func stmtNode(s ast.Stmt) ast.Node {
	if s == nil {
		return nil
	}
	return s
}

func exprNode(e ast.Expr) ast.Node {
	if e == nil {
		return nil
	}
	return e
}

// exitsBefore counts the returns and jumps of one function, its function
// literals apart, that end before pos.
func exitsBefore(body *ast.BlockStmt, pos token.Pos) int {
	n := 0
	ast.Inspect(body, func(x ast.Node) bool {
		switch x.(type) {
		case *ast.FuncLit:
			return false
		case *ast.ReturnStmt, *ast.BranchStmt:
			if x.End() <= pos {
				n++
			}
		}
		return true
	})
	return n
}

// compareTest reports, for one judged test and what it reaches: a failing
// check of BASE's that became a call which does not fail the test, such as
// t.Fatalf turned into t.Logf; failing that, fewer failing checks than at
// BASE; and failing that, a check that no longer runs as it did: under the
// same conditions, with no further way out before it.
func compareTest(name, id string, old *testTree, base decl, head *testTree, now decl) ([]finding, error) {
	at := func(file string, line int, format string, a ...any) finding {
		return finding{file: file, line: line, rule: "weakened-assertion",
			msg: fmt.Sprintf("%s is judged by %s and ", name, id) + fmt.Sprintf(format, a...)}
	}
	bcalls, err := old.calls(old.reached(base))
	if err != nil {
		return nil, fmt.Errorf("compare %s with BASE: %w", name, err)
	}
	hcalls, err := head.calls(head.reached(now))
	if err != nil {
		return nil, fmt.Errorf("compare %s: %w", name, err)
	}
	baseFail := map[string][]check{}
	var keys []string
	nbase := 0
	for _, c := range bcalls {
		if c.failing {
			if _, seen := baseFail[c.args]; !seen {
				keys = append(keys, c.args)
			}
			baseFail[c.args] = append(baseFail[c.args], c)
			nbase++
		}
	}
	headFail := map[string]int{}
	headOther := map[string][]check{}
	nhead := 0
	for _, c := range hcalls {
		switch {
		case c.failing:
			headFail[c.args]++
			nhead++
		case c.method != "":
			headOther[c.args] = append(headOther[c.args], c)
		}
	}
	var found []finding
	for _, k := range keys {
		lost := baseFail[k][min(headFail[k], len(baseFail[k])):]
		for i, was := range lost {
			if i >= len(headOther[k]) {
				break
			}
			is := headOther[k][i]
			found = append(found, at(is.file, is.line,
				"its %s.%s became %s.%s, so the failure no longer fails the test",
				was.recv, was.method, is.recv, is.method))
		}
	}
	if len(found) > 0 {
		return found, nil
	}
	if nhead < nbase {
		return []finding{at(now.file, head.line(now.node),
			"has %d failing check(s) where BASE had %d; a judged test must not lose one", nhead, nbase)}, nil
	}
	for _, c := range unmatched(bcalls, hcalls) {
		where := "outside any condition"
		if c.guard != "" {
			where = "under " + strconv.Quote(c.guard)
		}
		found = append(found, at(now.file, head.line(now.node),
			"BASE's check %s, %s, no longer runs as it did (a condition changed, a way out was added before it, "+
				"or it was dropped); a judged test must not lose one", strconv.Quote(c.text), where))
	}
	return found, nil
}

// unmatched returns the checks of BASE's that none of the change's stands for.
// A check needs one of the same kind, under the same conditions, with no more
// ways out before it: a failing check may have another message, a delegated
// one must be the same call. Checks written as before are matched first, so
// that the one reported is one that changed.
func unmatched(base, head []check) []check {
	var want, have []check
	for _, c := range base {
		if c.failing || c.delegated {
			want = append(want, c)
		}
	}
	for _, c := range head {
		if c.failing || c.delegated {
			have = append(have, c)
		}
	}
	// Matching those with the fewest ways out first finds a match whenever
	// there is one.
	byExits := func(a, b check) int { return a.exits - b.exits }
	slices.SortStableFunc(want, byExits)
	slices.SortStableFunc(have, byExits)
	match := func(key func(check) string) {
		free := map[string][]int{}
		for i, c := range have {
			free[key(c)] = append(free[key(c)], i)
		}
		used := map[int]bool{}
		want = slices.DeleteFunc(want, func(c check) bool {
			k := key(c)
			if len(free[k]) == 0 || have[free[k][0]].exits > c.exits {
				return false
			}
			used[free[k][0]] = true
			free[k] = free[k][1:]
			return true
		})
		var left []check
		for i, c := range have {
			if !used[i] {
				left = append(left, c)
			}
		}
		have = left
	}
	match(func(c check) string { return fmt.Sprint(c.failing, "\x00", c.guard, "\x00", c.text) })
	match(func(c check) string {
		if c.failing {
			return "fail\x00" + c.guard
		}
		return "call\x00" + c.guard + "\x00" + c.text
	})
	return want
}
