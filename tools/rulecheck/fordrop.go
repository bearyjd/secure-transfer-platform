package main

// The one edit of a judged test the judged rule lets pass: one netkit.ForDrop
// argument added, last, to a call of Client on a netkit.Authority
// (docs/ACCEPTANCE.md section 5.1; approved by the owner on 2026-12-22 for
// T-272). Such a call is compared as if the argument were not there, also
// where it is part of the text of a condition or of a value. Nothing else
// about the comparison changes.
//
// Unlike the rest of the judged rule, this resolves names by type, from the
// source under tests/acceptance/ alone. What cannot be resolved is no
// exception, and is compared as written.

import (
	"errors"
	"fmt"
	"go/ast"
	"go/printer"
	"go/token"
	"go/types"
	"io"
	"io/fs"
	"os"
	"slices"
	"strings"
)

// netkitDir is the directory of the netkit package, relative to a tree's root.
const netkitDir = acceptanceDir + "/netkit"

// allowForDrop records in head the calls whose added ForDrop argument is left
// out of the comparison. module is the path of the repository's module; with
// none there is no exception. In each declaration, calls that are the same
// without the argument are taken together: they are allowed only if BASE has
// that call at least as often as head has it with and without the argument,
// and never has it with one, so that nothing but an addition is allowed.
func allowForDrop(old, head *testTree, module string) error {
	if module == "" {
		return nil
	}
	was, err := old.clientCalls(module)
	if err != nil {
		return err
	}
	is, err := head.clientCalls(module)
	if err != nil {
		return err
	}
	head.dropped = map[*ast.CallExpr]bool{}
	for key, now := range is {
		base := was[key]
		if len(base.with) > 0 || len(now.with)+now.without > base.without {
			continue
		}
		for _, call := range now.with {
			head.dropped[call] = true
		}
	}
	return nil
}

// clientCalls is the calls of Client in one declaration that have the same
// text once a last ForDrop argument is left out.
type clientCalls struct {
	with    []*ast.CallExpr // that have the argument
	without int
}

// clientCalls returns the calls of Client on a netkit.Authority, by the
// declaration's owner, then "\x00" and the text without a last ForDrop.
func (t *testTree) clientCalls(module string) (map[string]clientCalls, error) {
	info := t.resolve(module)
	netkit := module + "/" + netkitDir
	found := map[string]clientCalls{}
	seen := map[ast.Node]bool{}
	var perr error
	in := func(d decl) {
		if seen[d.node] { // a declaration of several variables is there for each
			return
		}
		seen[d.node] = true
		ast.Inspect(d.node, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok || !isAuthorityClient(info, netkit, call) {
				return true
			}
			last := len(call.Args) - 1
			with := last >= 0 && !call.Ellipsis.IsValid() && isForDrop(info, netkit, call.Args[last]) &&
				!slices.ContainsFunc(call.Args[:last], func(a ast.Expr) bool { return isForDrop(info, netkit, a) })
			var text strings.Builder
			var omit map[*ast.CallExpr]bool
			if with {
				omit = map[*ast.CallExpr]bool{call: true}
			}
			if err := printWithout(&text, t.fset, call, omit); err != nil {
				perr = fmt.Errorf("print a call of Client in %s: %w", d.file, err)
				return false
			}
			key := d.owner + "\x00" + strings.Join(strings.Fields(text.String()), " ")
			c := found[key]
			if with {
				c.with = append(c.with, call)
			} else {
				c.without++
			}
			found[key] = c
			return true
		})
	}
	for _, all := range []map[string]map[string][]decl{t.funcs, t.methods} {
		for _, byName := range all {
			for _, ds := range byName {
				for _, d := range ds {
					in(d)
				}
			}
		}
	}
	return found, perr
}

// isAuthorityClient reports whether a call is of the method Client of the
// type Authority of the package at path netkit, on a value of that type.
func isAuthorityClient(info *types.Info, netkit string, call *ast.CallExpr) bool {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != "Client" {
		return false
	}
	s := info.Selections[sel]
	if s == nil || s.Kind() != types.MethodVal || len(s.Index()) != 1 {
		return false
	}
	recv := s.Recv()
	if p, ok := types.Unalias(recv).(*types.Pointer); ok {
		recv = p.Elem()
	}
	named, ok := types.Unalias(recv).(*types.Named)
	return ok && named.Obj().Name() == "Authority" && named.Obj().Pkg() != nil && named.Obj().Pkg().Path() == netkit
}

// isForDrop reports whether an expression is a call, through the import of the
// package at path netkit, of its function ForDrop. One with a function literal
// in it is not: that could do anything.
func isForDrop(info *types.Info, netkit string, e ast.Expr) bool {
	call, ok := e.(*ast.CallExpr)
	if !ok {
		return false
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	id, ok := sel.X.(*ast.Ident)
	if !ok {
		return false
	}
	if _, ok := info.Uses[id].(*types.PkgName); !ok {
		return false
	}
	fn, ok := info.Uses[sel.Sel].(*types.Func)
	if !ok || fn.Name() != "ForDrop" || fn.Pkg() == nil || fn.Pkg().Path() != netkit {
		return false
	}
	literal := false
	ast.Inspect(call, func(n ast.Node) bool {
		if _, ok := n.(*ast.FuncLit); ok {
			literal = true
		}
		return !literal
	})
	return !literal
}

// resolve type-checks the packages under tests/acceptance/, as far as their
// own source tells. Whatever comes from another package is unknown, and the
// errors that follow from that are expected: what they touch stays unresolved.
func (t *testTree) resolve(module string) *types.Info {
	info := &types.Info{Uses: map[*ast.Ident]types.Object{}, Selections: map[*ast.SelectorExpr]*types.Selection{}}
	imp := &treeImporter{t: t, module: module, done: map[string]*types.Package{}}
	files := map[string][]*ast.File{}
	dirs := map[string]string{}
	for _, s := range t.files {
		key := packageKey(s.rel, s.dir, s.file)
		files[key], dirs[key] = append(files[key], s.file), s.dir
	}
	for key, fs := range files {
		imp.check(module+"/"+dirs[key]+strings.TrimPrefix(key, dirs[key]), fs, info)
	}
	return info
}

// treeImporter imports the packages under a tree's tests/acceptance/, and no
// other.
type treeImporter struct {
	t      *testTree
	module string
	done   map[string]*types.Package // nil while a package is being checked
}

// Import returns the package at a path, made of its files that are not tests.
func (i *treeImporter) Import(path string) (*types.Package, error) {
	if p, ok := i.done[path]; ok {
		if p == nil {
			return nil, fmt.Errorf("import cycle through %s", path)
		}
		return p, nil
	}
	var files []*ast.File
	for _, s := range i.t.files {
		if i.module+"/"+s.dir == path && !strings.HasSuffix(s.rel, "_test.go") {
			files = append(files, s.file)
		}
	}
	if len(files) == 0 {
		return nil, fmt.Errorf("%s is not under %s", path, acceptanceDir)
	}
	i.done[path] = nil
	p := i.check(path, files, nil)
	i.done[path] = p
	return p, nil
}

// check type-checks one package, whatever errors it has. With no info it is
// for others to import, which does not take the bodies of its functions.
func (i *treeImporter) check(path string, files []*ast.File, info *types.Info) *types.Package {
	conf := types.Config{Importer: i, Error: func(error) {}, IgnoreFuncBodies: info == nil}
	p := types.NewPackage(path, files[0].Name.Name)
	if err := types.NewChecker(&conf, i.t.fset, p, info).Files(files); err != nil {
		return p // what the error touches is unresolved, so no exception
	}
	return p
}

// modulePath returns the path of the module at root, or "" if it has no go.mod
// that names one on a line of its own.
func modulePath(root string) (string, error) {
	data, err := fs.ReadFile(os.DirFS(root), "go.mod")
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	for line := range strings.Lines(string(data)) {
		if f := strings.Fields(line); len(f) == 2 && f[0] == "module" {
			return f[1], nil
		}
	}
	return "", nil
}

// printWithout prints a node, leaving out the last argument of the calls in
// omit. The tree is as it was afterwards.
func printWithout(w io.Writer, fset *token.FileSet, n ast.Node, omit map[*ast.CallExpr]bool) error {
	for call := range omit {
		all := call.Args
		call.Args = all[:len(all)-1]
		defer func() { call.Args = all }()
	}
	return printer.Fprint(w, fset, n)
}

// args returns the arguments of a call that are compared.
func (t *testTree) args(call *ast.CallExpr) []ast.Expr {
	if t.dropped[call] {
		return call.Args[:len(call.Args)-1]
	}
	return call.Args
}
