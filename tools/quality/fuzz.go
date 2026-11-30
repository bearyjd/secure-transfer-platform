package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"io"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
)

// listPackage holds the fields of go list -json that the check reads.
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
	Error        *struct{ Err string }
}

// goList lists every package of the module at root, its test variants and all
// their dependencies, each with its compiled export data, built with the race
// detector as the tests are run (buildContext). A package that does not build
// is listed with its error.
func goList(ctx context.Context, root string, goTool goRunner) (map[string]*listPackage, error) {
	stdout, stderr, status, err := goTool(ctx, root, "list", "-race", "-e", "-deps", "-test", "-export",
		"-json=ImportPath,Dir,Export,ForTest,GoFiles,CgoFiles,TestGoFiles,XTestGoFiles,ImportMap,Module,Error",
		"./...")
	if err != nil {
		return nil, err
	}
	if status != 0 {
		return nil, fmt.Errorf("go list exited %d: %s", status, bytes.TrimSpace(stderr))
	}
	pkgs := map[string]*listPackage{}
	dec := json.NewDecoder(bytes.NewReader(stdout))
	for {
		var p listPackage
		err := dec.Decode(&p)
		if errors.Is(err, io.EOF) {
			return pkgs, nil
		}
		if err != nil {
			return nil, fmt.Errorf("go list output: %w", err)
		}
		pkgs[p.ImportPath] = &p
	}
}

// packageIn is the module's own package in the directory dir: not a test
// variant, and not the test program go generates.
func packageIn(pkgs map[string]*listPackage, dir string) (*listPackage, error) {
	for _, id := range slices.Sorted(maps.Keys(pkgs)) {
		p := pkgs[id]
		if p.Module == nil || !p.Module.Main || p.ForTest != "" || strings.Contains(id, " ") ||
			(len(p.GoFiles) > 0 && filepath.IsAbs(p.GoFiles[0])) {
			continue
		}
		if same, err := sameDir(p.Dir, dir); err != nil {
			return nil, err
		} else if !same {
			continue
		}
		if p.Error != nil {
			return nil, fmt.Errorf("the package %s cannot be built: %s", p.ImportPath, p.Error.Err)
		}
		return p, nil
	}
	return nil, fmt.Errorf("go list names no package in %s", dir)
}

func sameDir(a, b string) (bool, error) {
	if a == "" {
		return false, nil
	}
	x, err := os.Stat(a)
	if err != nil {
		return false, fmt.Errorf("read %s: %w", a, err)
	}
	y, err := os.Stat(b)
	if err != nil {
		return false, fmt.Errorf("read %s: %w", b, err)
	}
	return os.SameFile(x, y), nil
}

// checked is one type-checked package: a package with its own tests, or the
// external test package beside it.
type checked struct {
	fset  *token.FileSet
	files []*ast.File
	info  *types.Info
	pkg   *types.Package
}

// typeCheck type-checks one package made of files, all in dir. Imports resolve
// to the export data go list built, through the import map of the package
// listed as id, so a test sees the packages the compiler does. Any type error
// fails: without types nothing says what a call is.
func typeCheck(pkgs map[string]*listPackage, id, pkgPath, dir string, names []string) (*checked, error) {
	c := &checked{fset: token.NewFileSet()}
	for _, name := range names {
		if !filepath.IsAbs(name) {
			name = filepath.Join(dir, name)
		}
		f, err := parser.ParseFile(c.fset, name, nil, parser.SkipObjectResolution)
		if err != nil {
			return nil, fmt.Errorf("parse %s: %w", name, err)
		}
		c.files = append(c.files, f)
	}
	var imports map[string]string
	if p, ok := pkgs[id]; ok {
		imports = p.ImportMap
	}
	lookup := func(path string) (io.ReadCloser, error) {
		want := path
		if m, ok := imports[path]; ok {
			want = m
		}
		p, ok := pkgs[want]
		if !ok || p.Export == "" {
			return nil, fmt.Errorf("no export data for %s", want)
		}
		return os.Open(p.Export)
	}
	var typeErrs []error
	conf := types.Config{
		Importer:    importer.ForCompiler(c.fset, "gc", lookup),
		FakeImportC: true,
		Error:       func(err error) { typeErrs = append(typeErrs, err) },
	}
	c.info = &types.Info{
		Types:      map[ast.Expr]types.TypeAndValue{},
		Defs:       map[*ast.Ident]types.Object{},
		Uses:       map[*ast.Ident]types.Object{},
		Selections: map[*ast.SelectorExpr]*types.Selection{},
	}
	c.pkg, _ = conf.Check(pkgPath, c.fset, c.files, c.info) // every error is in typeErrs
	if len(typeErrs) > 0 {
		return nil, fmt.Errorf("type-check %s: %w", pkgPath, errors.Join(typeErrs...))
	}
	return c, nil
}

// object is the function, method or package variable declared in a checked
// file as d describes, or nil.
func (c *checked) object(d exported) types.Object {
	matches := func(id *ast.Ident) bool {
		at := c.fset.PositionFor(id.Pos(), false)
		return id.Name == d.name && at.Line == d.line && filepath.Base(at.Filename) == path.Base(d.file)
	}
	for _, f := range c.files {
		for _, decl := range f.Decls {
			switch decl := decl.(type) {
			case *ast.FuncDecl:
				recv := ""
				if decl.Recv != nil && len(decl.Recv.List) == 1 {
					recv = receiverName(decl.Recv.List[0].Type)
				}
				if recv == d.recv && matches(decl.Name) {
					return c.info.Defs[decl.Name]
				}
			case *ast.GenDecl:
				for _, spec := range decl.Specs {
					v, ok := spec.(*ast.ValueSpec)
					if !ok || decl.Tok != token.VAR || d.recv != "" {
						continue
					}
					for _, name := range v.Names {
						if matches(name) {
							return c.info.Defs[name]
						}
					}
				}
			}
		}
	}
	return nil
}

// objectName names a package-level function, method or variable the same way
// in every check of a package, whether it was read from source or from export
// data: the package's path, then "Name" or "Type.Name". It returns "" for
// anything else.
func objectName(obj types.Object) string {
	if obj == nil || obj.Pkg() == nil {
		return ""
	}
	switch o := obj.(type) {
	case *types.Func:
		recv := o.Origin().Signature().Recv()
		if recv == nil {
			return o.Pkg().Path() + " " + o.Name()
		}
		t := types.Unalias(recv.Type())
		if p, ok := t.(*types.Pointer); ok {
			t = types.Unalias(p.Elem())
		}
		if n, ok := t.(*types.Named); ok {
			return o.Pkg().Path() + " " + n.Obj().Name() + "." + o.Name()
		}
	case *types.Var:
		if o.Parent() == o.Pkg().Scope() {
			return o.Pkg().Path() + " " + o.Name()
		}
	}
	return ""
}

// reached is a piece of test code with what says what its names mean.
type reached struct {
	node ast.Node
	info *types.Info
}

// testCode is what the test files of one directory declare: the functions and
// the values given to variables, by what they are known as.
type testCode struct {
	// named holds package-level functions, methods and variables by
	// objectName; local holds the other variables.
	named   map[string][]reached
	local   map[types.Object][]reached
	targets []reached
}

func (t *testCode) add(obj types.Object, r reached) {
	if name := objectName(obj); name != "" {
		t.named[name] = append(t.named[name], r)
	} else if v, ok := obj.(*types.Var); ok && !v.IsField() {
		t.local[v] = append(t.local[v], r)
	}
}

// isFuzzTarget reports whether obj is a function go test runs as a fuzz
// target.
func isFuzzTarget(obj types.Object) bool {
	f, ok := obj.(*types.Func)
	if !ok || !isTestName(f.Name(), "Fuzz") {
		return false
	}
	sig := f.Signature()
	return sig.Recv() == nil && sig.Results().Len() == 0 && sig.Params().Len() == 1 &&
		types.TypeString(sig.Params().At(0).Type(), nil) == "*testing.F"
}

// collect reads the test files of one checked package into t.
func (t *testCode) collect(c *checked) {
	for _, f := range c.files {
		if !strings.HasSuffix(c.fset.PositionFor(f.Pos(), false).Filename, "_test.go") {
			continue
		}
		ast.Inspect(f, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.FuncDecl:
				obj := c.info.Defs[n.Name]
				if n.Body == nil || obj == nil {
					return true
				}
				t.add(obj, reached{n.Body, c.info})
				if isFuzzTarget(obj) {
					t.targets = append(t.targets, reached{n.Body, c.info})
				}
			case *ast.ValueSpec:
				for _, name := range n.Names {
					for _, value := range n.Values {
						t.add(c.info.Defs[name], reached{value, c.info})
					}
				}
			case *ast.AssignStmt:
				for i, left := range n.Lhs {
					id, ok := left.(*ast.Ident)
					if !ok {
						continue
					}
					obj := c.info.Defs[id]
					if obj == nil {
						obj = c.info.Uses[id]
					}
					values := n.Rhs
					if len(n.Lhs) == len(n.Rhs) {
						values = n.Rhs[i : i+1]
					}
					for _, value := range values {
						t.add(obj, reached{value, c.info})
					}
				}
			}
			return true
		})
	}
}

// holdsFunctions reports whether a value of t is a function, or a list or map
// of functions.
func holdsFunctions(t types.Type) bool {
	switch u := t.Underlying().(type) {
	case *types.Signature:
		return true
	case *types.Slice:
		return isFunction(u.Elem())
	case *types.Array:
		return isFunction(u.Elem())
	case *types.Map:
		return isFunction(u.Elem())
	}
	return false
}

func isFunction(t types.Type) bool {
	_, ok := t.Underlying().(*types.Signature)
	return ok
}

// follow visits every piece of test code that roots reach: each root, what the
// functions named in it declare, and what the variables named in it that hold
// functions are given. A variable that holds anything else is not followed: the
// call that made a value, once, outside the fuzzed function, is not a call the
// fuzzing makes.
func (t *testCode) follow(roots []reached, visit func(ast.Node, *types.Info)) {
	seen := map[ast.Node]bool{}
	for len(roots) > 0 {
		r := roots[0]
		roots = roots[1:]
		if seen[r.node] {
			continue
		}
		seen[r.node] = true
		ast.Inspect(r.node, func(n ast.Node) bool {
			if n == nil {
				return false
			}
			visit(n, r.info)
			if id, ok := n.(*ast.Ident); ok {
				obj := r.info.Uses[id]
				if v, ok := obj.(*types.Var); ok && !holdsFunctions(v.Type()) {
					return true
				}
				if name := objectName(obj); name != "" {
					roots = append(roots, t.named[name]...)
				} else if obj != nil {
					roots = append(roots, t.local[obj]...)
				}
			}
			return true
		})
	}
}

// called is the object an expression names, when it is the function of a call
// or a function handed to one.
func called(info *types.Info, e ast.Expr) types.Object {
	switch e := ast.Unparen(e).(type) {
	case *ast.Ident:
		return info.Uses[e]
	case *ast.SelectorExpr:
		if s := info.Selections[e]; s != nil {
			if s.Kind() == types.FieldVal {
				return nil
			}
			return s.Obj()
		}
		return info.Uses[e.Sel]
	case *ast.IndexExpr:
		return called(info, e.X)
	case *ast.IndexListExpr:
		return called(info, e.X)
	}
	return nil
}

// fuzzed is the names (objectName) of everything the fuzz targets among the
// checked packages call, or hand to a call, inside the function given to
// (*testing.F).Fuzz or in what it reaches in the test files.
func fuzzed(packages ...*checked) map[string]bool {
	t := &testCode{named: map[string][]reached{}, local: map[types.Object][]reached{}}
	for _, c := range packages {
		t.collect(c)
	}
	var callbacks []reached
	t.follow(t.targets, func(n ast.Node, info *types.Info) {
		call, ok := n.(*ast.CallExpr)
		if !ok || len(call.Args) != 1 {
			return
		}
		f, ok := called(info, call.Fun).(*types.Func)
		if ok && f.FullName() == "(*testing.F).Fuzz" {
			callbacks = append(callbacks, reached{call.Args[0], info})
		}
	})
	names := map[string]bool{}
	t.follow(callbacks, func(n ast.Node, info *types.Info) {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return
		}
		for _, e := range append([]ast.Expr{call.Fun}, call.Args...) {
			if name := objectName(called(info, e)); name != "" {
				names[name] = true
			}
		}
	})
	return names
}

// judgeDir judges the declarations of one directory that have to be checked:
// how many take outside input, and a finding for each of those that no fuzz
// target calls.
func judgeDir(pkgs map[string]*listPackage, root, dir string, required []exported) (int, []finding, error) {
	p, err := packageIn(pkgs, filepath.Join(root, filepath.FromSlash(dir)))
	if err != nil {
		return 0, nil, err
	}
	variant := p.ImportPath + " [" + p.ImportPath + ".test]"
	if _, ok := pkgs[variant]; !ok {
		variant = p.ImportPath
	}
	own, err := typeCheck(pkgs, variant, p.ImportPath, p.Dir, slices.Concat(p.GoFiles, p.CgoFiles, p.TestGoFiles))
	if err != nil {
		return 0, nil, err
	}
	packages := []*checked{own}
	if len(p.XTestGoFiles) > 0 {
		external, err := typeCheck(pkgs, p.ImportPath+"_test ["+p.ImportPath+".test]", p.ImportPath+"_test",
			p.Dir, p.XTestGoFiles)
		if err != nil {
			return 0, nil, err
		}
		packages = append(packages, external)
	}
	covered := fuzzed(packages...)
	count := 0
	var found []finding
	for _, d := range required {
		obj := own.object(d)
		if obj == nil {
			return 0, nil, fmt.Errorf("%s:%d: no declaration of %s was type-checked", d.file, d.line, d.full())
		}
		sig, ok := obj.Type().Underlying().(*types.Signature)
		if !ok {
			continue
		}
		inputs := takesInput(d.name, sig, own.pkg)
		if len(inputs) == 0 {
			continue
		}
		count++
		if !covered[objectName(obj)] {
			found = append(found, finding{file: d.file, line: d.line, rule: "fuzz-required", msg: fmt.Sprintf(
				"%s is exported, takes input that can come from outside (%s), and no fuzz target of %s calls it",
				d.full(), strings.Join(inputs, ", "), dir)})
		}
	}
	return count, found, nil
}

// fuzzRequired judges which exported functions of the change need a fuzz
// target and reports whether each has one.
func fuzzRequired(ctx context.Context, r *report, fork, head tree, goTool goRunner) (bool, error) {
	required, found := toCheck(fork, head)
	byDir := map[string][]exported{}
	for _, d := range required {
		if head.files[d.file].built {
			byDir[d.dir] = append(byDir[d.dir], d)
		} else if d.takes {
			found = append(found, finding{file: d.file, line: d.line, rule: "fuzz-required-unjudged", msg: d.full() +
				" is exported and takes parameters in a file this platform does not build, so no fuzz target can be shown to call it"})
		}
	}
	count := 0
	if len(byDir) > 0 {
		pkgs, err := goList(ctx, head.root, goTool)
		if err != nil {
			return false, err
		}
		for _, dir := range slices.Sorted(maps.Keys(byDir)) {
			n, findings, err := judgeDir(pkgs, head.root, dir, byDir[dir])
			if err != nil {
				return false, err
			}
			count += n
			found = append(found, findings...)
		}
	}
	sortFindings(found)
	for _, f := range found {
		r.say("%s", f)
	}
	switch {
	case len(found) > 0:
		r.say("verify-quality: fuzz: %d finding(s)", len(found))
	case count == 0:
		r.say("verify-quality: fuzz: the change adds or changes no exported function that takes outside input")
	default:
		r.say("verify-quality: fuzz: %d exported function(s) that take outside input, each called by a fuzz target", count)
	}
	return len(found) == 0, nil
}
