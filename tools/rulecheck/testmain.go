package main

// The TestMain part of the skip rule (AGENTS.md rule 5). TestMain, and every
// function that is handed its *testing.M, decides whether a package's tests
// run and whether their failure fails the run. So only a few shapes pass, and
// anything else is reported:
//
//   - m.Run, or one call that is handed m, is a statement of its own in the
//     function body: m.Run(), code := m.Run() (also as the start of an if),
//     os.Exit(m.Run()) or return m.Run();
//   - before it, nothing returns or exits, except with a constant status that
//     fails the run, or inside the branch of a helper process, which only a
//     variable that names itself a helper's opens: if os.Getenv("..HELPER..")
//     == "<value>";
//   - after it, the status is the result, a constant that fails the run, or 0
//     once "if code != 0" has handed a failure on;
//   - the variable that holds the result is given nothing else but a constant
//     that fails the run;
//   - nothing in the function recovers from a panic.

import (
	"go/ast"
	"go/constant"
	"go/token"
	"go/types"
	"strings"
)

const mustFail = "a failing test must fail the run"

// testMainFindings applies the rule to every function of the file that takes a
// *testing.M, and reports an exit made before any test of the file's package
// can run: in init or in a package variable.
func testMainFindings(info *types.Info, f *ast.File, report reporter) {
	for _, decl := range f.Decls {
		switch d := decl.(type) {
		case *ast.GenDecl:
			startExits(info, d, func(token.Pos) bool { return false }, report)
		case *ast.FuncDecl:
			if d.Body == nil {
				continue
			}
			if d.Recv == nil && d.Name.Name == "init" {
				// An init may be where a helper process runs.
				startExits(info, d.Body, helperBranches(info, d.Body, d.Body.End()), report)
			}
			for _, field := range d.Type.Params.List {
				// By its type, whatever name testing is imported under.
				if !isTestingM(info.TypeOf(field.Type)) {
					continue
				}
				if len(field.Names) == 0 {
					neverRuns(d, report)
				}
				for _, name := range field.Names {
					checkRunner(info, d, info.Defs[name], report)
				}
			}
		}
	}
}

// isTestingM reports whether a type is *testing.M, under that name or an
// alias: go test runs a TestMain written with either.
func isTestingM(t types.Type) bool {
	if t == nil {
		return false
	}
	p, ok := types.Unalias(t).(*types.Pointer)
	if !ok {
		return false
	}
	n, ok := types.Unalias(p.Elem()).(*types.Named)
	return ok && n.Obj().Pkg() != nil && n.Obj().Pkg().Path() == "testing" && n.Obj().Name() == "M"
}

func neverRuns(fn *ast.FuncDecl, report reporter) {
	report(fn.Pos(), "test-skip", fn.Name.Name+" never runs the tests; "+skipAdvice)
}

// isExit reports whether an object is os.Exit or syscall.Exit.
func isExit(o types.Object) bool {
	fn, ok := o.(*types.Func)
	return ok && fn.Pkg() != nil && (fn.Pkg().Path() == "os" || fn.Pkg().Path() == "syscall") && fn.Name() == "Exit"
}

// exitCall returns a call of os.Exit or syscall.Exit, or nil.
func exitCall(info *types.Info, n ast.Node) *ast.CallExpr {
	call, ok := n.(*ast.CallExpr)
	if !ok || len(call.Args) != 1 {
		return nil
	}
	if fn := calledFunc(info, call); fn == nil || !isExit(fn) {
		return nil
	}
	return call
}

// failingStatus reports whether an expression is a constant exit status that
// fails the run. A status is taken modulo 256, so 256 is success.
func failingStatus(info *types.Info, e ast.Expr) bool {
	tv, ok := info.Types[e]
	if !ok || tv.Value == nil || tv.Value.Kind() != constant.Int {
		return false
	}
	n, exact := constant.Int64Val(tv.Value)
	return exact && n >= 1 && n <= 125
}

func isZero(info *types.Info, e ast.Expr) bool {
	tv, ok := info.Types[e]
	return ok && tv.Value != nil && tv.Value.ExactString() == "0"
}

// startExits reports an exit that is made while a test binary starts, outside
// the branch of a helper process.
func startExits(info *types.Info, root ast.Node, exempt func(token.Pos) bool, report reporter) {
	ast.Inspect(root, func(n ast.Node) bool {
		if call := exitCall(info, n); call != nil && !failingStatus(info, call.Args[0]) && !exempt(call.Pos()) {
			report(call.Pos(), "test-skip", "an exit in init or in a package variable ends the test binary "+
				"before its tests run; "+skipAdvice)
		}
		return true
	})
}

// runner is one function that takes a *testing.M, under examination.
type runner struct {
	info   *types.Info
	fn     *ast.FuncDecl
	m      types.Object
	report reporter

	run    *ast.CallExpr // the one call that runs the tests
	stmt   ast.Stmt      // the statement of the body that holds it
	code   types.Object  // the variable that holds the result, if one does
	named  types.Object  // the function's named result, if it has one
	direct ast.Node      // the exit or return the run is written into
}

// checkRunner applies the rule to one function and its *testing.M.
func checkRunner(info *types.Info, fn *ast.FuncDecl, m types.Object, report reporter) {
	r := &runner{info: info, fn: fn, m: m, report: report}
	runs, followed := r.uses()
	if !followed {
		return
	}
	if len(runs) == 0 {
		neverRuns(fn, report)
		return
	}
	if len(runs) > 1 {
		report(runs[1].Pos(), "test-skip", fn.Name.Name+" runs the tests more than once, so one run can hide "+
			"another's failure; "+mustFail)
		return
	}
	r.run = runs[0]
	if !r.place() {
		report(r.run.Pos(), "test-skip", "in "+fn.Name.Name+", m.Run is not reached unconditionally with its "+
			"result kept; write m.Run(), code := m.Run(), os.Exit(m.Run()) or return m.Run() as a statement of "+
			"the function body; "+mustFail)
		return
	}
	if results := fn.Type.Results; r.returnsStatus() && len(results.List[0].Names) == 1 {
		r.named = info.Defs[results.List[0].Names[0]]
	}
	r.assignments()
	r.ways()
}

// uses returns the calls that run the tests: m.Run, and a function handed m.
// Any other use of m is reported, since this check could not follow it.
func (r *runner) uses() (runs []*ast.CallExpr, followed bool) {
	allowed := map[*ast.Ident]bool{}
	isM := func(e ast.Expr) *ast.Ident {
		id, ok := ast.Unparen(e).(*ast.Ident)
		if ok && r.m != nil && r.info.Uses[id] == r.m {
			return id
		}
		return nil
	}
	ast.Inspect(r.fn.Body, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		if sel, ok := ast.Unparen(call.Fun).(*ast.SelectorExpr); ok && sel.Sel.Name == "Run" {
			if id := isM(sel.X); id != nil {
				allowed[id] = true
				runs = append(runs, call)
			}
		}
		// A function that takes *testing.M is checked where it is declared.
		callee := calledFunc(r.info, call)
		if callee == nil {
			return true
		}
		sig, ok := callee.Type().(*types.Signature)
		if !ok {
			return true
		}
		for i, a := range call.Args {
			if id := isM(a); id != nil && i < sig.Params().Len() && isTestingM(sig.Params().At(i).Type()) {
				allowed[id] = true
				runs = append(runs, call)
			}
		}
		return true
	})
	followed = true
	ast.Inspect(r.fn.Body, func(n ast.Node) bool {
		if id, ok := n.(*ast.Ident); ok && r.m != nil && r.info.Uses[id] == r.m && !allowed[id] {
			followed = false
			r.report(id.Pos(), "test-skip", r.fn.Name.Name+" uses its *testing.M in a way this check cannot "+
				"follow; call m.Run, or hand m to a function that takes *testing.M; "+mustFail)
		}
		return true
	})
	return runs, followed
}

// place finds the statement of the body that runs the tests unconditionally,
// and what becomes of the result there.
func (r *runner) place() bool {
	is := func(e ast.Expr) bool { return ast.Unparen(e) == ast.Expr(r.run) }
	kept := func(s ast.Stmt) bool {
		switch x := s.(type) {
		case *ast.AssignStmt:
			if len(x.Lhs) != 1 || len(x.Rhs) != 1 || !is(x.Rhs[0]) ||
				(x.Tok != token.ASSIGN && x.Tok != token.DEFINE) {
				return false
			}
			if id, ok := x.Lhs[0].(*ast.Ident); ok {
				if id.Name == "_" {
					return true
				}
				r.code = r.info.ObjectOf(id)
			}
		case *ast.DeclStmt:
			d, ok := x.Decl.(*ast.GenDecl)
			if !ok || len(d.Specs) != 1 {
				return false
			}
			v, ok := d.Specs[0].(*ast.ValueSpec)
			if !ok || len(v.Names) != 1 || len(v.Values) != 1 || !is(v.Values[0]) || v.Names[0].Name == "_" {
				return false
			}
			r.code = r.info.Defs[v.Names[0]]
		}
		// A variable of the package could be changed anywhere.
		return r.code != nil && r.code.Parent() != r.code.Pkg().Scope()
	}
	for _, s := range r.fn.Body.List {
		if s.Pos() > r.run.Pos() || s.End() < r.run.End() {
			continue
		}
		r.stmt = s
		switch x := s.(type) {
		case *ast.ExprStmt:
			if is(x.X) {
				return true
			}
			if exit := exitCall(r.info, x.X); exit != nil && is(exit.Args[0]) {
				r.direct = exit
				return true
			}
		case *ast.ReturnStmt:
			if len(x.Results) == 1 && is(x.Results[0]) {
				r.direct = x
				return true
			}
		case *ast.IfStmt:
			return x.Init != nil && kept(x.Init)
		default:
			return kept(s)
		}
	}
	return false
}

// assignments reports a change to the result: any assignment that can follow
// the run, to its variable or to the function's named result, other than of a
// constant that fails it.
func (r *runner) assignments() {
	changed := func(pos token.Pos) {
		r.report(pos, "test-skip", r.fn.Name.Name+" changes the result of m.Run; "+mustFail)
	}
	is := func(e ast.Expr) bool {
		id, ok := ast.Unparen(e).(*ast.Ident)
		if !ok {
			return false
		}
		o := r.info.ObjectOf(id)
		return o != nil && (o == r.code || o == r.named)
	}
	var walk func(n ast.Node, inFunc bool)
	walk = func(root ast.Node, inFunc bool) {
		ast.Inspect(root, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.FuncLit:
				// A closure written before the run can be called after it.
				walk(x.Body, true)
				return false
			case *ast.AssignStmt:
				if !inFunc && ast.Unparen(x.Rhs[0]) == ast.Expr(r.run) {
					return true // the run itself
				}
				if !inFunc && x.End() < r.run.Pos() {
					return true
				}
				for i, lhs := range x.Lhs {
					if is(lhs) && (x.Tok != token.ASSIGN && x.Tok != token.DEFINE ||
						len(x.Rhs) != len(x.Lhs) || !failingStatus(r.info, x.Rhs[i])) {
						changed(x.Pos())
					}
				}
			case *ast.IncDecStmt:
				if is(x.X) {
					changed(x.Pos())
				}
			case *ast.RangeStmt:
				if (x.Key != nil && is(x.Key)) || (x.Value != nil && is(x.Value)) {
					changed(x.Pos())
				}
			case *ast.UnaryExpr:
				if x.Op == token.AND && is(x.X) {
					changed(x.Pos())
				}
			}
			return true
		})
	}
	walk(r.fn.Body, false)
}

// returnsStatus reports whether the function returns one int, or a type
// parameter, which a caller can make an int, so that its caller can exit with
// the result. A function with any other result, or none, leaves the exit to its
// caller, which is checked too, and in the end to go, which knows whether the
// tests failed.
func (r *runner) returnsStatus() bool {
	results := r.fn.Type.Results
	if results == nil || len(results.List) != 1 || len(results.List[0].Names) > 1 {
		return false
	}
	switch t := types.Unalias(r.info.TypeOf(results.List[0].Type)).(type) {
	case *types.Basic:
		return t.Kind() == types.Int
	case *types.TypeParam:
		return true
	}
	return false
}

// ways reports every return and exit that can lose a failure: before the run,
// one that does not fail it; after, one that hands on something else.
func (r *runner) ways() {
	name := r.fn.Name.Name
	returns := r.returnsStatus()
	// A function that returns a status must hand the result back.
	if returns && r.direct == nil && r.code == nil {
		r.report(r.run.Pos(), "test-skip", name+" drops the result of m.Run; "+mustFail)
		return
	}
	exempt := helperBranches(r.info, r.fn.Body, r.run.Pos())
	guard := r.guard()
	after := func(pos token.Pos) bool { return pos > r.run.End() }
	// status judges what one way out hands on.
	status := func(n ast.Node, value ast.Expr, inFunc bool, verb string) {
		switch {
		case n == r.direct:
		case failingStatus(r.info, value):
		case n.Pos() < r.run.Pos():
			if !exempt(n.Pos()) {
				r.report(n.Pos(), "test-skip", name+" can "+verb+" before the tests run; "+skipAdvice+
					` (a helper process goes inside if os.Getenv("..HELPER..") == "<value>")`)
			}
		case r.direct != nil: // never reached
		case r.code != nil && !inFunc && after(n.Pos()) && r.isCode(value):
		case isZero(r.info, value) && !inFunc && guard.IsValid() && n.Pos() > guard:
		case r.code == nil:
			r.report(r.stmt.Pos(), "test-skip", name+" drops the result of m.Run and exits by itself; "+mustFail)
		case isZero(r.info, value):
			r.report(n.Pos(), "test-skip", name+" exits 0 after the tests whatever their result; "+mustFail)
		default:
			r.report(n.Pos(), "test-skip", name+" exits with something other than the result of m.Run; "+mustFail)
		}
	}
	called := map[*ast.Ident]bool{}
	var walk func(root ast.Node, inFunc bool)
	walk = func(root ast.Node, inFunc bool) {
		ast.Inspect(root, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.FuncLit:
				walk(x.Body, true)
				return false
			case *ast.DeferStmt:
				// A deferred exit replaces whatever the function would hand on.
				if exit := exitCall(r.info, x.Call); exit != nil {
					called[calledIdent(exit)] = true
					if !failingStatus(r.info, exit.Args[0]) && !exempt(x.Pos()) {
						r.report(x.Pos(), "test-skip", name+" defers an exit that can replace a failing result; "+mustFail)
					}
					return false
				}
			case *ast.BranchStmt:
				if x.Tok == token.GOTO {
					r.report(x.Pos(), "test-skip", name+" jumps with goto, which this check cannot follow; "+mustFail)
				}
			case *ast.CallExpr:
				if exit := exitCall(r.info, x); exit != nil {
					called[calledIdent(exit)] = true
					status(exit, exit.Args[0], inFunc, "exit 0")
				}
				// A recovered panic returns as if all were well.
				if id, ok := ast.Unparen(x.Fun).(*ast.Ident); ok && id.Name == "recover" {
					if _, builtin := r.info.Uses[id].(*types.Builtin); builtin {
						r.report(x.Pos(), "test-skip", name+" recovers from a panic, which can end it without the "+
							"tests or their result; "+mustFail)
					}
				}
			case *ast.Ident:
				if isExit(r.info.Uses[x]) && !called[x] {
					r.report(x.Pos(), "test-skip", "in "+name+", os.Exit is used as a value, which this check cannot "+
						"follow; "+mustFail)
				}
			case *ast.ReturnStmt:
				switch {
				case inFunc:
				case !returns:
					// Returning leaves the exit to the caller, and in the end to
					// go, which knows the result once the tests have run.
					if x.Pos() < r.run.Pos() && !exempt(x.Pos()) {
						r.report(x.Pos(), "test-skip", name+" can return before the tests run; "+skipAdvice+
							` (a helper process goes inside if os.Getenv("..HELPER..") == "<value>")`)
					}
				case len(x.Results) == 1:
					status(x, x.Results[0], false, "return 0")
				case x == r.direct, after(x.Pos()) && r.named != nil && r.named == r.code, exempt(x.Pos()):
				default:
					r.report(x.Pos(), "test-skip", name+" can return before the tests run, or without their "+
						"result; "+mustFail)
				}
			}
			return true
		})
	}
	walk(r.fn.Body, false)
}

// calledIdent returns the identifier a call of a package's function names it
// by.
func calledIdent(call *ast.CallExpr) *ast.Ident {
	switch x := ast.Unparen(call.Fun).(type) {
	case *ast.Ident:
		return x
	case *ast.SelectorExpr:
		return x.Sel
	}
	return nil
}

func (r *runner) isCode(e ast.Expr) bool {
	id, ok := ast.Unparen(e).(*ast.Ident)
	return ok && r.code != nil && r.info.Uses[id] == r.code
}

// guard returns the end of the first statement of the body, from the run on,
// that always hands a failing result on: if code != 0, ending in os.Exit(code)
// or return code. It is invalid when there is none, or when the result is
// assigned again later.
func (r *runner) guard() token.Pos {
	if r.code == nil {
		return token.NoPos
	}
	for _, s := range r.fn.Body.List {
		x, ok := s.(*ast.IfStmt)
		if !ok || s.Pos() < r.stmt.Pos() || len(x.Body.List) == 0 {
			continue
		}
		cond, ok := ast.Unparen(x.Cond).(*ast.BinaryExpr)
		if !ok || cond.Op != token.NEQ || !r.isCode(cond.X) || !isZero(r.info, cond.Y) {
			continue
		}
		var out ast.Expr
		switch last := x.Body.List[len(x.Body.List)-1].(type) {
		case *ast.ExprStmt:
			if exit := exitCall(r.info, last.X); exit != nil {
				out = exit.Args[0]
			}
		case *ast.ReturnStmt:
			if len(last.Results) == 1 {
				out = last.Results[0]
			}
		}
		if out == nil || !r.isCode(out) || r.assignedAfter(x.End()) {
			continue
		}
		return x.End()
	}
	return token.NoPos
}

func (r *runner) assignedAfter(pos token.Pos) bool {
	found := false
	ast.Inspect(r.fn.Body, func(n ast.Node) bool {
		if a, ok := n.(*ast.AssignStmt); ok && a.Pos() > pos {
			for _, lhs := range a.Lhs {
				found = found || r.isCode(lhs)
			}
		}
		return !found
	})
	return found
}

// helperBranches returns a test for a position inside the branch of a helper
// process, among the statements of the body that end before pos. The gate sets
// no variable named for a helper, so the branch is closed in a test run.
func helperBranches(info *types.Info, body *ast.BlockStmt, pos token.Pos) func(token.Pos) bool {
	var blocks []*ast.BlockStmt
	for _, s := range body.List {
		x, ok := s.(*ast.IfStmt)
		if ok && x.End() <= pos && opensForHelper(info, x.Cond, x.Init) {
			blocks = append(blocks, x.Body)
		}
	}
	return func(p token.Pos) bool { return within(blocks, p) }
}

// opensForHelper reports whether a condition holds only when a helper's
// variable has been set: it, or one side of an &&, compares that variable with
// a value that is not empty, or asks that it is not empty.
func opensForHelper(info *types.Info, cond ast.Expr, init ast.Stmt) bool {
	x, ok := ast.Unparen(cond).(*ast.BinaryExpr)
	if !ok {
		return false
	}
	if x.Op == token.LAND {
		return opensForHelper(info, x.X, init) || opensForHelper(info, x.Y, init)
	}
	if x.Op != token.EQL && x.Op != token.NEQ {
		return false
	}
	for _, p := range [][2]ast.Expr{{x.X, x.Y}, {x.Y, x.X}} {
		tv, ok := info.Types[p[1]]
		if !ok || tv.Value == nil || tv.Value.Kind() != constant.String || !isHelperVariable(info, p[0], init) {
			continue
		}
		if empty := constant.StringVal(tv.Value) == ""; empty == (x.Op == token.NEQ) {
			return true
		}
	}
	return false
}

// isHelperVariable reports whether an expression is os.Getenv of a name that
// says it is a helper's, written there or in the if's own first statement.
func isHelperVariable(info *types.Info, e ast.Expr, init ast.Stmt) bool {
	if id, ok := ast.Unparen(e).(*ast.Ident); ok {
		a, ok := init.(*ast.AssignStmt)
		if !ok || a.Tok != token.DEFINE || len(a.Lhs) != 1 || len(a.Rhs) != 1 {
			return false
		}
		if l, ok := a.Lhs[0].(*ast.Ident); !ok || info.Defs[l] != info.Uses[id] {
			return false
		}
		e = a.Rhs[0]
	}
	call, ok := ast.Unparen(e).(*ast.CallExpr)
	if !ok || len(call.Args) != 1 {
		return false
	}
	fn := calledFunc(info, call)
	if fn == nil || fn.Pkg() == nil || fn.Pkg().Path() != "os" || fn.Name() != "Getenv" {
		return false
	}
	tv := info.Types[call.Args[0]]
	return tv.Value != nil && tv.Value.Kind() == constant.String &&
		strings.Contains(constant.StringVal(tv.Value), "HELPER")
}
