package main

// The part of the judged rule about checks made indirectly: through a closure,
// a method value, or a method of a value that holds the testing value. Such a
// call neither fails the test itself nor is handed a testing value, yet an
// early return before it, or its removal, disables the checks behind it. So
// what holds a check is worked out for the declarations a judged test reaches,
// by name, and a call of it, or one that is handed it, is a delegated check.

import (
	"go/ast"
	"go/token"
	"slices"
)

// holding is what holds a check among the declarations of one tree.
type holding struct {
	t *testTree
	// names holds, by a declaration's owner or a package, then "\x00" and the
	// name: the variables and functions that hold a check.
	names map[string]bool
	// methods holds the names of the methods and function fields that do.
	methods map[string]bool
}

// held works out what holds a check, until nothing more is found.
func (t *testTree) held(decls []decl) *holding {
	h := &holding{t: t, names: map[string]bool{}, methods: map[string]bool{}}
	for grew := true; grew; {
		before := len(h.names) + len(h.methods)
		for _, d := range decls {
			h.learn(d)
		}
		grew = len(h.names)+len(h.methods) > before
	}
	return h
}

// learn records what one declaration gives a check to, and whether it holds one
// itself.
func (h *holding) learn(d decl) {
	// assign records that what is written to now holds a check.
	assign := func(to ast.Expr) {
		switch x := ast.Unparen(to).(type) {
		case *ast.SelectorExpr:
			h.methods[x.Sel.Name] = true
		default:
			names := chain(to)
			if len(names) == 0 {
				return
			}
			name := names[len(names)-1]
			if name == "_" {
				return
			}
			h.names[d.owner+"\x00"+name] = true
			if len(h.t.funcs[d.pkg][name]) > 0 {
				h.names[d.pkg+"\x00"+name] = true
			}
		}
	}
	ast.Inspect(d.node, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.CallExpr:
			for i, a := range x.Args {
				if h.passes(d, a) {
					h.parameter(d, x.Fun, i)
				}
			}
		case *ast.AssignStmt:
			for i, lhs := range x.Lhs {
				rhs := x.Rhs[0]
				if len(x.Rhs) == len(x.Lhs) {
					rhs = x.Rhs[i]
				}
				if h.value(d, rhs) {
					assign(lhs)
				}
			}
		case *ast.ValueSpec:
			for i, name := range x.Names {
				if len(x.Values) == 0 || !h.value(d, x.Values[min(i, len(x.Values)-1)]) {
					continue
				}
				if n == d.node { // a package variable
					h.names[d.pkg+"\x00"+name.Name] = true
				} else {
					assign(name)
				}
			}
		case *ast.RangeStmt:
			if h.value(d, x.X) {
				for _, e := range []ast.Expr{x.Key, x.Value} {
					if e != nil {
						assign(e)
					}
				}
			}
		case *ast.KeyValueExpr:
			if key, ok := x.Key.(*ast.Ident); ok && h.value(d, x.Value) {
				h.methods[key.Name] = true
			}
		}
		return true
	})
	if fn, ok := d.node.(*ast.FuncDecl); ok && h.checks(d, fn.Body) {
		if fn.Recv != nil {
			h.methods[fn.Name.Name] = true
		} else {
			h.names[d.pkg+"\x00"+fn.Name.Name] = true
		}
	}
}

// parameter records that the i-th parameter of the functions and methods a
// call may reach holds a check, since the call hands it one: they are found by
// name, as reached finds them.
func (h *holding) parameter(d decl, fun ast.Expr, i int) {
	var callees []decl
	imported, dots := h.t.imported(d)
	switch x := ast.Unparen(fun).(type) {
	case *ast.Ident:
		callees = slices.Clone(h.t.funcs[d.pkg][x.Name])
		for _, dir := range dots {
			callees = append(callees, h.t.funcs[dir][x.Name]...)
		}
	case *ast.SelectorExpr:
		callees = slices.Clone(h.t.methods[d.dir][x.Sel.Name])
		for _, dir := range imported {
			callees = append(callees, h.t.methods[dir][x.Sel.Name]...)
		}
		if id, ok := x.X.(*ast.Ident); ok {
			if dir, ok := imported[id.Name]; ok {
				callees = append(callees, h.t.funcs[dir][x.Sel.Name]...)
			}
		}
	}
	for _, c := range callees {
		fn, ok := c.node.(*ast.FuncDecl)
		if !ok {
			continue
		}
		var names []string
		for _, f := range fn.Type.Params.List {
			if len(f.Names) == 0 {
				names = append(names, "_")
			}
			for _, name := range f.Names {
				names = append(names, name.Name)
			}
		}
		// What is past the last parameter goes into it, a variadic one.
		if at := min(i, len(names)-1); at >= 0 && names[at] != "_" {
			h.names[c.owner+"\x00"+names[at]] = true
		}
	}
}

// checks reports whether a node has a call in it that is a check.
func (h *holding) checks(d decl, root ast.Node) bool {
	found := false
	ast.Inspect(root, func(n ast.Node) bool {
		if call, ok := n.(*ast.CallExpr); ok && !found {
			failing, delegated := h.kind(d, call)
			found = failing || delegated
		}
		return !found
	})
	return found
}

// kind reports whether a call fails the test itself, or delegates a check: it
// is handed a testing value or something that holds a check, or it calls
// something that holds one.
func (h *holding) kind(d decl, call *ast.CallExpr) (fails, delegated bool) {
	onTesting := false
	if sel, ok := call.Fun.(*ast.SelectorExpr); ok && h.t.isTestingValue(sel.X) {
		onTesting = true
		// err.Error() takes nothing; t.Error is given something.
		if failing(sel.Sel.Name) &&
			(len(call.Args) > 0 || sel.Sel.Name == "Fail" || sel.Sel.Name == "FailNow") {
			return true, false
		}
	}
	// Of testing's own methods on a testing value, only these run what they are
	// given.
	if sel, ok := call.Fun.(*ast.SelectorExpr); onTesting && ok && testingMethod(sel.Sel.Name) &&
		sel.Sel.Name != "Run" && sel.Sel.Name != "Cleanup" {
		return false, false
	}
	delegated = slices.ContainsFunc(call.Args, func(a ast.Expr) bool {
		// A method of a testing value given one is that value's own business.
		return (!onTesting && h.t.isTestingValue(a)) || h.passes(d, a)
	})
	return false, delegated || h.callee(d, call.Fun)
}

// passes reports whether an argument hands over something that holds a check,
// by name. A function literal does not: its checks are compared where they are
// written.
func (h *holding) passes(d decl, e ast.Expr) bool {
	if lit, ok := ast.Unparen(e).(*ast.CompositeLit); ok {
		return slices.ContainsFunc(lit.Elts, func(x ast.Expr) bool {
			if kv, ok := x.(*ast.KeyValueExpr); ok {
				x = kv.Value
			}
			return h.passes(d, x)
		})
	}
	return h.refers(d, e)
}

// testingMethod reports whether a name is one of testing's own methods.
func testingMethod(name string) bool {
	return failing(name) || slices.Contains([]string{"ArtifactDir", "Attr", "Chdir", "Cleanup", "Context",
		"Deadline", "Failed", "Helper", "Log", "Logf", "Loop", "Name", "Output", "Parallel", "Run", "Setenv",
		"Skip", "SkipNow", "Skipf", "Skipped", "TempDir"}, name)
}

// callee reports whether what a call calls holds a check.
func (h *holding) callee(d decl, fun ast.Expr) bool {
	for {
		switch x := ast.Unparen(fun).(type) {
		case *ast.IndexExpr:
			fun = x.X
		case *ast.IndexListExpr:
			fun = x.X
		case *ast.SelectorExpr:
			if h.t.isTestingValue(x.X) && testingMethod(x.Sel.Name) {
				return false
			}
			return h.refers(d, x)
		default:
			return h.refers(d, x)
		}
	}
}

// refers reports whether an expression names something that holds a check.
func (h *holding) refers(d decl, e ast.Expr) bool {
	imported, dots := h.t.imported(d)
	switch x := ast.Unparen(e).(type) {
	case *ast.Ident:
		return h.names[d.owner+"\x00"+x.Name] || h.names[d.pkg+"\x00"+x.Name] ||
			slices.ContainsFunc(dots, func(dir string) bool { return h.names[dir+"\x00"+x.Name] })
	case *ast.SelectorExpr:
		if id, ok := x.X.(*ast.Ident); ok {
			dir, acceptance := imported[id.Name]
			if acceptance && h.names[dir+"\x00"+x.Sel.Name] {
				return true
			}
			if _, other := d.imports[id.Name]; other && !acceptance {
				return false // another package's, which is not read
			}
		}
		if failing(x.Sel.Name) {
			// t.Errorf as a value; another's Error is an error's.
			return h.t.isTestingValue(x.X)
		}
		return h.methods[x.Sel.Name] || h.refers(d, x.X)
	case *ast.IndexExpr:
		return h.refers(d, x.X)
	case *ast.SliceExpr:
		return h.refers(d, x.X)
	case *ast.StarExpr:
		return h.refers(d, x.X)
	case *ast.UnaryExpr:
		return x.Op == token.AND && h.refers(d, x.X)
	}
	return false
}

// value reports whether a value holds a check: it names something that does,
// is a function literal with one, or is built from such a value. The result of
// a call does when the call is handed the name of something that does, or when
// it appends to a slice, or is written as returning a function, and is given or
// holds one. Another result of a call that is only handed a literal, such as an
// error, does not.
func (h *holding) value(d decl, e ast.Expr) bool {
	switch x := ast.Unparen(e).(type) {
	case *ast.FuncLit:
		return h.checks(d, x.Body)
	case *ast.CompositeLit:
		return slices.ContainsFunc(x.Elts, func(el ast.Expr) bool { return h.value(d, el) })
	case *ast.KeyValueExpr:
		return h.value(d, x.Value)
	case *ast.UnaryExpr:
		return x.Op == token.AND && h.value(d, x.X)
	case *ast.CallExpr:
		if slices.ContainsFunc(x.Args, func(a ast.Expr) bool { return h.passes(d, a) }) {
			return true
		}
		literal := slices.ContainsFunc(x.Args, func(a ast.Expr) bool { return h.value(d, a) })
		if id, ok := ast.Unparen(x.Fun).(*ast.Ident); ok && id.Name == "append" {
			return literal
		}
		return h.returnsFunc(d, x.Fun) && (literal || h.callee(d, x.Fun))
	}
	return h.refers(d, e)
}

// returnsFunc reports whether a call is of a function, of the package or of a
// helper package under tests/acceptance/, whose result is written as a function
// type.
func (h *holding) returnsFunc(d decl, fun ast.Expr) bool {
	fun = ast.Unparen(fun)
	switch x := fun.(type) { // a generic function given its types
	case *ast.IndexExpr:
		fun = ast.Unparen(x.X)
	case *ast.IndexListExpr:
		fun = ast.Unparen(x.X)
	}
	var callees []decl
	imported, dots := h.t.imported(d)
	switch x := fun.(type) {
	case *ast.Ident:
		callees = slices.Clone(h.t.funcs[d.pkg][x.Name])
		for _, dir := range dots {
			callees = append(callees, h.t.funcs[dir][x.Name]...)
		}
	case *ast.SelectorExpr:
		if id, ok := x.X.(*ast.Ident); ok {
			if dir, ok := imported[id.Name]; ok {
				callees = h.t.funcs[dir][x.Sel.Name]
			}
		}
	}
	return slices.ContainsFunc(callees, func(f decl) bool {
		fn, ok := f.node.(*ast.FuncDecl)
		return ok && fn.Type.Results != nil && slices.ContainsFunc(fn.Type.Results.List, func(r *ast.Field) bool {
			_, isFunc := r.Type.(*ast.FuncType)
			return isFunc
		})
	})
}

// through returns, as the keys of names, what the checks of the declarations
// are made through besides testing values: what holds a check, the values whose
// methods those calls are, and the values built around a testing value.
func (h *holding) through(decls []decl) map[string]bool {
	found := map[string]bool{}
	for k := range h.names {
		found[k] = true
	}
	for _, d := range decls {
		mark := func(e ast.Expr) {
			if names := chain(e); len(names) > 0 {
				found[d.owner+"\x00"+names[len(names)-1]] = true
			}
		}
		built := func(to, from ast.Expr) {
			if h.wraps(from) {
				mark(to)
			}
		}
		ast.Inspect(d.node, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.CallExpr:
				if sel, ok := ast.Unparen(x.Fun).(*ast.SelectorExpr); ok && h.callee(d, x.Fun) {
					mark(sel.X)
				}
			case *ast.AssignStmt:
				if len(x.Lhs) == len(x.Rhs) {
					for i := range x.Lhs {
						built(x.Lhs[i], x.Rhs[i])
					}
				}
			case *ast.ValueSpec:
				if len(x.Names) == len(x.Values) {
					for i := range x.Names {
						built(x.Names[i], x.Values[i])
					}
				}
			}
			return true
		})
	}
	return found
}

// wraps reports whether a value is a composite literal built around a testing
// value, or has one in it.
func (h *holding) wraps(e ast.Expr) bool {
	found := false
	ast.Inspect(e, func(n ast.Node) bool {
		if _, ok := n.(*ast.FuncLit); ok {
			return false
		}
		if lit, ok := n.(*ast.CompositeLit); ok {
			for _, el := range lit.Elts {
				if kv, ok := el.(*ast.KeyValueExpr); ok {
					el = kv.Value
				}
				found = found || h.t.isTestingValue(el)
			}
		}
		return !found
	})
	return found
}

// given prints what a name is given. A function literal, and a composite
// literal that has one, is known by its type and the testing values it is
// built from: the checks written in it are compared on their own, so that
// changing a message or adding a case is not a new value.
func (t *testTree) given(what ast.Node) string {
	if lit, ok := what.(*ast.FuncLit); ok {
		return t.text(lit.Type)
	}
	lit, ok := what.(*ast.CompositeLit)
	if !ok || lit.Type == nil {
		return t.text(what)
	}
	literals, values := false, []string{}
	ast.Inspect(lit, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.FuncLit:
			literals = true
			return false
		case *ast.Ident:
			if t.testing[x.Name] {
				values = append(values, x.Name)
			}
		}
		return true
	})
	if !literals {
		return t.text(what)
	}
	text := t.text(lit.Type)
	slices.Sort(values)
	for _, v := range slices.Compact(values) {
		text += " " + v
	}
	return text
}
