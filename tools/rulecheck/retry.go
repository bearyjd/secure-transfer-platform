package main

// The retry rule (AGENTS.md rule 5). A retry is a loop that does the same
// thing again until it stops failing. So a loop is reported when
//
//   - an error that decides how the loop goes on is produced inside the loop,
//     by an operation that does not depend on anything the loop changes from
//     one time round to the next (an index, an element, a value read from a
//     stream or a channel), and
//   - success is what gets out of the loop: the loop goes on while the error
//     is a failure, or a break or return is reached on success, or a failure
//     goes round again in a loop that can be left.
//
// A path that fails the test (t.Error, t.Fatal) is not a retry: the test does
// not pass because of it.

import (
	"go/ast"
	"go/token"
	"go/types"
	"slices"
	"strings"
)

// consuming names the methods whose result is the next item of a stream, so
// that calling one again is not the same operation again.
var consuming = map[string]bool{
	"Decode": true, "Next": true, "Pop": true, "Read": true, "ReadByte": true,
	"ReadBytes": true, "ReadLine": true, "ReadRune": true, "ReadSlice": true,
	"ReadString": true, "Recv": true, "Receive": true, "Scan": true, "Token": true,
}

// advancing names the methods that, called in a loop condition, move their
// receiver to its next item.
var advancing = map[string]bool{"More": true, "Next": true, "Scan": true}

// atom is one thing a condition says about an error: that it succeeded (or at
// least may have: it is not some particular failure), or that it failed.
type atom struct {
	success bool
	isNil   bool      // a comparison of the error with nil
	text    string    // as the finding shows it
	err     ast.Expr  // the error expression
	at      token.Pos // where the error is looked at
	stmt    token.Pos // the statement that holds the condition
}

// def is one assignment inside a loop.
type def struct {
	pos  token.Pos
	rhs  ast.Expr // nil for x++ and x--
	self bool     // the new value is computed from the old one
}

// loop is one for or range statement under examination.
type loop struct {
	info    *types.Info
	body    *ast.BlockStmt
	label   string
	inner   map[string]bool // labels declared inside the body
	defs    map[types.Object][]def
	varying map[types.Object]bool // differs from one time round to the next

	exits      []atom // successes under which the loop is left
	repeats    []atom // failures under which the loop goes round again
	otherExits int    // breaks and returns not under a failure
}

// retryFindings reports every retry loop in one file.
func retryFindings(fset *token.FileSet, info *types.Info, f *ast.File, rel string) []finding {
	var found []finding
	seen := map[int]bool{}
	report := func(pos token.Pos, desc string) {
		line := fset.Position(pos).Line
		if seen[line] {
			return
		}
		seen[line] = true
		found = append(found, finding{
			file: rel,
			line: line,
			rule: "test-retry",
			msg:  desc + " in a test; a test that passes sometimes is failing, so fix the cause, do not retry",
		})
	}
	labels := map[ast.Stmt]string{}
	ast.Inspect(f, func(n ast.Node) bool {
		switch s := n.(type) {
		case *ast.LabeledStmt:
			labels[s.Stmt] = s.Label.Name
		case *ast.ForStmt:
			examine(&loop{info: info, body: s.Body, label: labels[s]}, s, report)
		case *ast.RangeStmt:
			// Each value received from a channel is a new event.
			if t := info.TypeOf(s.X); t != nil {
				if _, ok := t.Underlying().(*types.Chan); ok {
					return true
				}
			}
			examine(&loop{info: info, body: s.Body, label: labels[s]}, s, report)
		}
		return true
	})
	return found
}

// examine applies the rule to one loop.
func examine(l *loop, s ast.Stmt, report func(token.Pos, string)) {
	l.collect(s)
	l.walk(l.body.List, walkState{breaks: true, continues: true})

	// A loop whose condition requires a failure ends only on success.
	if f, ok := s.(*ast.ForStmt); ok && f.Cond != nil && !reportsFailure(l.info, f.Body.List) {
		for _, a := range l.atoms(f.Cond, false, f.Cond.Pos(), 0) {
			if !a.success && l.sameOperation(a) {
				report(f.Pos(), "the loop goes on while "+a.text)
			}
		}
	}
	for _, a := range l.exits {
		if l.sameOperation(a) {
			report(a.stmt, a.text+" ends the loop")
		}
	}
	if l.otherExits == 0 {
		return // success goes round again as a failure does
	}
	for _, a := range l.repeats {
		if l.sameOperation(a) {
			report(a.stmt, a.text+" goes round the loop again")
		}
	}
}

// collect records what the loop assigns and which values differ from one time
// round to the next.
func (l *loop) collect(s ast.Stmt) {
	l.inner = map[string]bool{}
	l.defs = map[types.Object][]def{}
	l.varying = map[types.Object]bool{}
	nodes := []ast.Node{l.body}
	switch s := s.(type) {
	case *ast.RangeStmt:
		for _, e := range []ast.Expr{s.Key, s.Value} {
			if o := l.object(e); o != nil {
				l.varying[o] = true
			}
		}
	case *ast.ForStmt:
		// Counters: what the post statement changes. What the init statement
		// declares differs only if the loop changes it (declared, below).
		// Errors and booleans are judged by what is assigned to them.
		counter := func(e ast.Expr) {
			if o := l.object(e); o != nil && !errorOrBool(o.Type()) {
				l.varying[o] = true
			}
		}
		switch p := s.Post.(type) {
		case *ast.AssignStmt:
			for _, e := range p.Lhs {
				counter(e)
			}
		case *ast.IncDecStmt:
			counter(p.X)
		}
		if s.Post != nil {
			nodes = append(nodes, s.Post)
		}
		if s.Cond != nil {
			nodes = append(nodes, s.Cond)
			ast.Inspect(s.Cond, func(n ast.Node) bool {
				if call, ok := n.(*ast.CallExpr); ok {
					if sel := l.method(call); sel != nil && advancing[sel.Sel.Name] {
						if o := l.object(base(sel.X)); o != nil {
							l.varying[o] = true
						}
					}
				}
				return true
			})
		}
	}
	add := func(lhs, rhs ast.Expr, pos token.Pos, compound bool) {
		o := l.object(lhs)
		if o == nil {
			return
		}
		self := compound || rhs == nil || l.mentions(rhs, o)
		l.defs[o] = append(l.defs[o], def{pos: pos, rhs: rhs, self: self})
	}
	pick := func(rhs []ast.Expr, i, n int) ast.Expr {
		if len(rhs) == n {
			return rhs[i]
		}
		if len(rhs) > 0 {
			return rhs[0]
		}
		return nil
	}
	for _, root := range nodes {
		ast.Inspect(root, func(n ast.Node) bool {
			switch s := n.(type) {
			case *ast.LabeledStmt:
				l.inner[s.Label.Name] = true
			case *ast.AssignStmt:
				for i, lhs := range s.Lhs {
					add(lhs, pick(s.Rhs, i, len(s.Lhs)), s.Pos(), s.Tok != token.ASSIGN && s.Tok != token.DEFINE)
				}
			case *ast.IncDecStmt:
				add(s.X, nil, s.Pos(), true)
			case *ast.ValueSpec:
				for i, name := range s.Names {
					if len(s.Values) > 0 {
						add(name, pick(s.Values, i, len(s.Names)), s.Pos(), false)
					}
				}
			case *ast.RangeStmt:
				for _, e := range []ast.Expr{s.Key, s.Value} {
					if e != nil {
						add(e, s.X, s.Pos(), false)
					}
				}
			case *ast.CallExpr:
				// dec.Decode(&v) puts the next item in v.
				if sel := l.method(s); sel != nil && consuming[sel.Sel.Name] {
					for _, a := range s.Args {
						if u, ok := a.(*ast.UnaryExpr); ok && u.Op == token.AND {
							if o := l.object(base(u.X)); o != nil {
								l.varying[o] = true
							}
						}
					}
				}
			}
			return true
		})
	}
	if s, ok := s.(*ast.ForStmt); ok {
		l.declared(s)
	}
	// A value computed from its own last value, directly or by way of others
	// (parent := filepath.Dir(dir); dir = parent), differs each time.
	for o := range l.defs {
		if !errorOrBool(o.Type()) && l.carried(o) {
			l.varying[o] = true
		}
	}
	// Spread through the assignments until nothing changes.
	for changed := true; changed; {
		changed = false
		for o, ds := range l.defs {
			if l.varying[o] {
				continue
			}
			if l.differs(o, ds) {
				l.varying[o] = true
				changed = true
			}
		}
	}
}

// declared marks, of the values a for statement's init declares, those the loop
// changes: assigned to, whole or in part, by the body or the post statement;
// handed on by address; or the receiver of a method call made for its effect,
// as the post statement or a statement of its own.
func (l *loop) declared(s *ast.ForStmt) {
	init, ok := s.Init.(*ast.AssignStmt)
	if !ok {
		return
	}
	own := map[types.Object]bool{}
	for _, e := range init.Lhs {
		if o := l.object(e); o != nil && !errorOrBool(o.Type()) {
			own[o] = true
		}
	}
	changed := func(e ast.Expr) {
		// a, a.b, a[i] and *a all start from a.
		for {
			if o := l.object(e); o != nil && own[o] {
				l.varying[o] = true
			}
			switch x := e.(type) {
			case *ast.ParenExpr:
				e = x.X
			case *ast.SelectorExpr:
				e = x.X
			case *ast.IndexExpr:
				e = x.X
			case *ast.StarExpr:
				e = x.X
			default:
				return
			}
		}
	}
	effect := func(st ast.Stmt) {
		if x, ok := st.(*ast.ExprStmt); ok {
			if call, ok := x.X.(*ast.CallExpr); ok {
				if sel := l.method(call); sel != nil {
					changed(sel.X)
				}
			}
		}
	}
	effect(s.Post)
	nodes := []ast.Node{l.body}
	if s.Post != nil {
		nodes = append(nodes, s.Post)
	}
	if s.Cond != nil {
		nodes = append(nodes, s.Cond)
	}
	for _, root := range nodes {
		ast.Inspect(root, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.AssignStmt:
				for _, e := range x.Lhs {
					changed(e)
				}
			case *ast.IncDecStmt:
				changed(x.X)
			case *ast.UnaryExpr:
				if x.Op == token.AND {
					changed(x.X)
				}
			case *ast.ExprStmt:
				effect(x)
			}
			return true
		})
	}
}

// carried reports whether an assignment to o in the loop reads, through the
// loop's other assignments, a value of o's own.
func (l *loop) carried(o types.Object) bool {
	seen := map[types.Object]bool{}
	var reaches func(from types.Object) bool
	reaches = func(from types.Object) bool {
		for _, d := range l.defs[from] {
			if d.rhs == nil {
				continue
			}
			found := false
			ast.Inspect(d.rhs, func(n ast.Node) bool {
				if id, ok := n.(*ast.Ident); ok && !found {
					read := l.info.ObjectOf(id)
					switch {
					case read == o:
						found = true
					case read != nil && !seen[read] && len(l.defs[read]) > 0 && !errorOrBool(read.Type()):
						seen[read] = true
						found = reaches(read)
					}
				}
				return !found
			})
			if found {
				return true
			}
		}
		return false
	}
	return reaches(o)
}

// differs reports whether an assigned value differs between times round. An
// error differs only if everything that produces it does (wrapping it does not
// count); anything else, if any assignment to it does.
func (l *loop) differs(o types.Object, ds []def) bool {
	if isError(o.Type()) {
		for _, d := range ds {
			if !d.self && !l.varies(d.rhs) {
				return false
			}
		}
		return true // includes err = errors.Unwrap(err): a walk down a chain
	}
	boolean := errorOrBool(o.Type())
	for _, d := range ds {
		if (d.self && !boolean) || (d.rhs != nil && l.varies(d.rhs)) {
			return true
		}
	}
	return false
}

// varies reports whether an expression's operation differs between times round.
func (l *loop) varies(e ast.Expr) bool {
	varies := false
	ast.Inspect(e, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.Ident:
			if o := l.info.ObjectOf(x); o != nil && l.varying[o] {
				varies = true
			}
		case *ast.UnaryExpr:
			if x.Op == token.ARROW {
				varies = true
			}
		case *ast.CallExpr:
			if sel := l.method(x); sel != nil && consuming[sel.Sel.Name] {
				varies = true
			}
		}
		return !varies
	})
	return varies
}

// sameOperation reports whether the error an atom looks at is produced inside
// the loop by an operation that is the same each time round.
func (l *loop) sameOperation(a atom) bool {
	e := ast.Unparen(a.err)
	if call, ok := e.(*ast.CallExpr); ok {
		return !l.varies(call)
	}
	o := l.object(e)
	if o == nil || len(l.defs[o]) == 0 {
		o = l.object(base(e))
	}
	if o == nil || len(l.defs[o]) == 0 {
		return false // not produced in this loop
	}
	if _, isIdent := e.(*ast.Ident); !isIdent && l.varies(e) {
		return false
	}
	var plain []def
	for _, d := range l.defs[o] {
		if !d.self && d.rhs != nil {
			plain = append(plain, d)
		}
	}
	if len(plain) == 0 {
		return false
	}
	// The assignment that reaches the condition, in source order; with none
	// before it, every assignment.
	reaching := -1
	for i, d := range plain {
		if d.pos < a.at && (reaching < 0 || d.pos > plain[reaching].pos) {
			reaching = i
		}
	}
	if reaching >= 0 {
		return !l.varies(plain[reaching].rhs)
	}
	for _, d := range plain {
		if !l.varies(d.rhs) {
			return true
		}
	}
	return false
}

// atoms lists what a condition, negated when neg, says about errors.
func (l *loop) atoms(e ast.Expr, neg bool, at token.Pos, depth int) []atom {
	switch x := e.(type) {
	case *ast.ParenExpr:
		return l.atoms(x.X, neg, at, depth)
	case *ast.UnaryExpr:
		if x.Op == token.NOT {
			return l.atoms(x.X, !neg, at, depth)
		}
	case *ast.BinaryExpr:
		switch x.Op {
		case token.LAND, token.LOR:
			both := append(l.atoms(x.X, neg, at, depth), l.atoms(x.Y, neg, at, depth)...)
			if (x.Op == token.LAND) != neg {
				both = onlyFailures(both)
			}
			return both
		case token.EQL, token.NEQ:
			return l.comparison(x.X, x.Y, (x.Op == token.EQL) != neg, at, depth)
		}
	case *ast.CallExpr:
		fn := l.callee(x)
		if fn == nil || fn.Pkg() == nil || len(x.Args) == 0 {
			return nil
		}
		pkg, name := fn.Pkg().Path(), fn.Name()
		success := neg // "the error is X" is a failure
		switch {
		case pkg == "errors" && name == "Is" && len(x.Args) == 2:
			if l.isNil(x.Args[1]) {
				success = !neg
			}
		case pkg == "errors" && (name == "As" || name == "AsType"):
		case pkg == "os" && strings.HasPrefix(name, "Is"):
		default:
			return nil
		}
		text := types.ExprString(x)
		if neg {
			text = "!" + text
		}
		return []atom{{success: success, text: text, err: x.Args[0], at: at}}
	case *ast.Ident:
		// A boolean that holds the answer: ok := err == nil.
		o, ok := l.info.ObjectOf(x).(*types.Var)
		if !ok || depth > 2 {
			return nil
		}
		var found []atom
		for _, d := range l.defs[o] {
			if d.rhs == nil || d.self {
				continue
			}
			for _, a := range l.atoms(d.rhs, neg, d.pos+token.Pos(1), depth+1) {
				a.at = d.rhs.End()
				a.text = x.Name
				if neg {
					a.text = "!" + x.Name
				}
				a.isNil = false
				found = append(found, a)
			}
		}
		return found
	}
	return nil
}

// onlyFailures applies to a conjunction: once one side says the error is not
// nil, no other side can make the whole true on success.
func onlyFailures(atoms []atom) []atom {
	failed := map[string]bool{}
	for _, a := range atoms {
		if a.isNil && !a.success {
			failed[types.ExprString(a.err)] = true
		}
	}
	return slices.DeleteFunc(atoms, func(a atom) bool {
		return a.success && !a.isNil && failed[types.ExprString(a.err)]
	})
}

// comparison lists what "x == y" (or, when equal is false, "x != y") says.
func (l *loop) comparison(x, y ast.Expr, equal bool, at token.Pos, depth int) []atom {
	if l.isNil(x) {
		x, y = y, x
	}
	op := " != "
	if equal {
		op = " == "
	}
	xt, yt := l.info.TypeOf(x), l.info.TypeOf(y)
	switch {
	case l.isNil(y) && xt != nil && isError(xt):
		return []atom{{success: equal, isNil: true, text: types.ExprString(x) + op + "nil", err: x, at: at}}
	case xt != nil && yt != nil && isError(xt) && isError(yt):
		return []atom{{success: !equal, text: types.ExprString(x) + op + types.ExprString(y), err: x, at: at}}
	}
	for _, p := range [][2]ast.Expr{{x, y}, {y, x}} {
		if tv, ok := l.info.Types[p[1]]; ok && tv.Value != nil {
			switch tv.Value.ExactString() {
			case "true":
				return l.atoms(p[0], !equal, at, depth)
			case "false":
				return l.atoms(p[0], equal, at, depth)
			}
		}
	}
	return nil
}

// walkState is where in the loop body the walk is.
type walkState struct {
	guards    []atom
	breaks    bool // an unlabelled break leaves the loop under examination
	continues bool // an unlabelled continue goes round it again
	reported  bool // the test has already been failed on this path
}

func (s walkState) with(atoms []atom, stmt token.Pos) walkState {
	guards := slices.Clone(s.guards)
	for _, a := range atoms {
		a.stmt = stmt
		guards = append(guards, a)
	}
	s.guards = guards
	return s
}

// walk records, for every way out of the loop and round it again, what the
// conditions on the way say about errors.
func (l *loop) walk(list []ast.Stmt, s walkState) {
	for _, stmt := range list {
		switch x := stmt.(type) {
		case *ast.ReturnStmt:
			l.leave(s)
		case *ast.BranchStmt:
			l.branch(x, s)
		case *ast.BlockStmt:
			l.walk(x.List, s)
		case *ast.LabeledStmt:
			l.walk([]ast.Stmt{x.Stmt}, s)
		case *ast.IfStmt:
			l.walkIf(x, s)
		case *ast.ForStmt:
			l.walk(x.Body.List, walkState{guards: s.guards, reported: s.reported})
		case *ast.RangeStmt:
			l.walk(x.Body.List, walkState{guards: s.guards, reported: s.reported})
		case *ast.SwitchStmt:
			l.walkSwitch(x, s)
		case *ast.TypeSwitchStmt:
			l.walkTypeSwitch(x, s)
		case *ast.SelectStmt:
			in := s
			in.breaks = false
			for _, c := range x.Body.List {
				if comm, ok := c.(*ast.CommClause); ok {
					l.walk(comm.Body, in)
				}
			}
		case *ast.ExprStmt:
			if failsTest(l.info, x) {
				s.reported = true
			}
		}
	}
}

func (l *loop) branch(b *ast.BranchStmt, s walkState) {
	label := ""
	if b.Label != nil {
		label = b.Label.Name
	}
	switch b.Tok {
	case token.BREAK:
		if (label == "" && s.breaks) || (label != "" && !l.inner[label]) {
			l.leave(s)
		}
	case token.CONTINUE:
		switch {
		case (label == "" && s.continues) || (label != "" && label == l.label):
			l.again(s)
		case label != "" && !l.inner[label]:
			l.leave(s) // continues an enclosing loop
		}
	case token.GOTO:
		if !l.inner[label] {
			l.leave(s)
		}
	}
}

// leave records a way out of the loop.
func (l *loop) leave(s walkState) {
	if s.reported {
		return
	}
	failure := false
	for _, a := range s.guards {
		if a.success {
			l.exits = append(l.exits, a)
		} else {
			failure = true
		}
	}
	if !failure {
		l.otherExits++
	}
}

// again records a way round the loop again.
func (l *loop) again(s walkState) {
	if s.reported {
		return
	}
	for _, a := range s.guards {
		if !a.success {
			l.repeats = append(l.repeats, a)
		}
	}
}

func (l *loop) walkIf(x *ast.IfStmt, s walkState) {
	then := l.atoms(x.Cond, false, x.Cond.Pos(), 0)
	other := l.atoms(x.Cond, true, x.Cond.Pos(), 0)
	// When the other branch deals with the failure for good (it leaves the
	// loop or fails the test), success is not what a retry waits for.
	var elseList []ast.Stmt
	if b, ok := x.Else.(*ast.BlockStmt); ok {
		elseList = b.List
	}
	thenHandles, elseHandles := handles(l.info, x.Body.List), handles(l.info, elseList)
	if elseHandles {
		then = onlyFailed(then)
	}
	if thenHandles {
		other = onlyFailed(other)
	}
	l.walk(x.Body.List, s.with(then, x.Pos()))
	if x.Else != nil {
		l.walk([]ast.Stmt{x.Else}, s.with(other, x.Pos()))
	}
}

func onlyFailed(atoms []atom) []atom {
	return slices.DeleteFunc(slices.Clone(atoms), func(a atom) bool { return a.success })
}

// clause is one case of a switch with what taking it says.
type clause struct {
	pos   token.Pos
	body  []ast.Stmt
	atoms []atom
}

func (l *loop) walkClauses(clauses []clause, s walkState) {
	handled := false
	for _, c := range clauses {
		if slices.ContainsFunc(c.atoms, func(a atom) bool { return !a.success }) &&
			!slices.ContainsFunc(c.atoms, func(a atom) bool { return a.success }) && handles(l.info, c.body) {
			handled = true
		}
	}
	for _, c := range clauses {
		atoms := c.atoms
		if handled {
			atoms = onlyFailed(atoms)
		}
		in := s.with(atoms, c.pos)
		in.breaks = false
		l.walk(c.body, in)
	}
}

// walkSwitch treats a switch as the chain of ifs it stands for: a case is
// taken when it holds and the cases before it do not, and the default when
// none holds.
func (l *loop) walkSwitch(x *ast.SwitchStmt, s walkState) {
	says := func(c *ast.CaseClause, neg bool) []atom {
		var found []atom
		for _, e := range c.List {
			if x.Tag == nil {
				found = append(found, l.atoms(e, neg, c.Pos(), 0)...)
			} else {
				found = append(found, l.comparison(x.Tag, e, !neg, x.Tag.Pos(), 0)...)
			}
		}
		return found
	}
	var cases []*ast.CaseClause
	for _, st := range x.Body.List {
		if c, ok := st.(*ast.CaseClause); ok {
			cases = append(cases, c)
		}
	}
	var clauses []clause
	var before []atom
	for _, c := range cases {
		var atoms []atom
		if c.List == nil {
			for _, other := range cases {
				atoms = append(atoms, says(other, true)...)
			}
		} else {
			atoms = append(says(c, false), before...)
			before = append(before, says(c, true)...)
		}
		clauses = append(clauses, clause{pos: c.Pos(), body: c.Body, atoms: atoms})
	}
	l.walkClauses(clauses, s)
}

// walkTypeSwitch reads "switch err.(type)": case nil is success, a case of a
// type a failure, and the default whatever the cases do not name.
func (l *loop) walkTypeSwitch(x *ast.TypeSwitchStmt, s walkState) {
	var subject ast.Expr
	ast.Inspect(x.Assign, func(n ast.Node) bool {
		if a, ok := n.(*ast.TypeAssertExpr); ok {
			subject = a.X
		}
		return true
	})
	isErr := false
	if subject != nil {
		t := l.info.TypeOf(subject)
		isErr = t != nil && isError(t)
	}
	var clauses []clause
	var named []string
	hasNil := false
	var cases []*ast.CaseClause
	for _, st := range x.Body.List {
		if c, ok := st.(*ast.CaseClause); ok {
			cases = append(cases, c)
			for _, e := range c.List {
				if l.isNil(e) {
					hasNil = true
				} else {
					named = append(named, types.ExprString(e))
				}
			}
		}
	}
	for _, c := range cases {
		var atoms []atom
		if isErr {
			err := types.ExprString(subject)
			for _, e := range c.List {
				if l.isNil(e) {
					atoms = append(atoms, atom{success: true, isNil: true, text: err + " == nil", err: subject, at: x.Pos()})
				} else {
					atoms = append(atoms, atom{text: err + " is " + types.ExprString(e), err: subject, at: x.Pos()})
				}
			}
			if c.List == nil {
				text := err + " is none of " + strings.Join(named, ", ")
				if hasNil {
					atoms = append(atoms, atom{text: err + " != nil", isNil: true, err: subject, at: x.Pos()})
				} else {
					atoms = append(atoms, atom{success: true, text: text, err: subject, at: x.Pos()})
				}
			}
		}
		clauses = append(clauses, clause{pos: c.Pos(), body: c.Body, atoms: atoms})
	}
	l.walkClauses(clauses, s)
}

// object returns the variable or field an expression names, or nil.
func (l *loop) object(e ast.Expr) types.Object {
	var id *ast.Ident
	switch x := e.(type) {
	case *ast.Ident:
		id = x
	case *ast.SelectorExpr:
		id = x.Sel
	default:
		return nil
	}
	if id.Name == "_" {
		return nil
	}
	if v, ok := l.info.ObjectOf(id).(*types.Var); ok {
		return v
	}
	return nil
}

// base returns what an expression such as a.b[i].c starts from.
func base(e ast.Expr) ast.Expr {
	for {
		switch x := e.(type) {
		case *ast.ParenExpr:
			e = x.X
		case *ast.SelectorExpr:
			e = x.X
		case *ast.IndexExpr:
			e = x.X
		case *ast.StarExpr:
			e = x.X
		case *ast.TypeAssertExpr:
			e = x.X
		case *ast.CallExpr:
			e = x.Fun
		default:
			return e
		}
	}
}

func (l *loop) mentions(e ast.Expr, o types.Object) bool {
	found := false
	ast.Inspect(e, func(n ast.Node) bool {
		if id, ok := n.(*ast.Ident); ok && l.info.ObjectOf(id) == o {
			found = true
		}
		return !found
	})
	return found
}

// method returns the selector of a method call, or nil.
func (l *loop) method(call *ast.CallExpr) *ast.SelectorExpr {
	sel, ok := ast.Unparen(call.Fun).(*ast.SelectorExpr)
	if !ok {
		return nil
	}
	if s, ok := l.info.Selections[sel]; !ok || s.Kind() != types.MethodVal {
		return nil
	}
	return sel
}

// callee returns the function a call names, or nil.
func (l *loop) callee(call *ast.CallExpr) *types.Func {
	return calledFunc(l.info, call)
}

func (l *loop) isNil(e ast.Expr) bool {
	tv, ok := l.info.Types[e]
	return ok && tv.IsNil()
}

// isError reports whether a type is an error: an interface or a pointer that
// implements error.
func isError(t types.Type) bool {
	errType, ok := types.Universe.Lookup("error").Type().Underlying().(*types.Interface)
	if !ok {
		return false
	}
	switch t.Underlying().(type) {
	case *types.Interface, *types.Pointer:
		return types.Implements(t, errType)
	}
	return false
}

func errorOrBool(t types.Type) bool {
	if b, ok := t.Underlying().(*types.Basic); ok && b.Info()&types.IsBoolean != 0 {
		return true
	}
	return isError(t)
}

// failsTest reports whether a statement is a call that fails the test.
func failsTest(info *types.Info, s ast.Stmt) bool {
	x, ok := s.(*ast.ExprStmt)
	if !ok {
		return false
	}
	call, ok := x.X.(*ast.CallExpr)
	if !ok {
		return false
	}
	fn := calledFunc(info, call)
	return fn != nil && fn.Pkg() != nil && fn.Pkg().Path() == "testing" && failing(fn.Name())
}

func reportsFailure(info *types.Info, list []ast.Stmt) bool {
	return slices.ContainsFunc(list, func(s ast.Stmt) bool { return failsTest(info, s) })
}

// handles reports whether a block deals with what led into it for good: it
// leaves the loop or the function, or fails the test. Going round again does
// not.
func handles(info *types.Info, list []ast.Stmt) bool {
	if len(list) == 0 {
		return false
	}
	if reportsFailure(info, list) {
		return true
	}
	switch last := list[len(list)-1].(type) {
	case *ast.ReturnStmt:
		return true
	case *ast.BranchStmt:
		return last.Tok == token.BREAK || last.Tok == token.GOTO
	case *ast.ExprStmt:
		call, ok := last.X.(*ast.CallExpr)
		if !ok {
			return false
		}
		if id, ok := call.Fun.(*ast.Ident); ok {
			_, builtin := info.Uses[id].(*types.Builtin)
			return builtin && id.Name == "panic"
		}
		fn := calledFunc(info, call)
		if fn == nil || fn.Pkg() == nil {
			return false
		}
		pkg := fn.Pkg().Path()
		return (pkg == "os" && fn.Name() == "Exit") || (pkg == "log" && strings.HasPrefix(fn.Name(), "Fatal"))
	}
	return false
}

// calledFunc returns the function or method a call names, or nil.
func calledFunc(info *types.Info, call *ast.CallExpr) *types.Func {
	e := ast.Unparen(call.Fun)
	for {
		switch x := e.(type) {
		case *ast.IndexExpr:
			e = x.X
			continue
		case *ast.IndexListExpr:
			e = x.X
			continue
		}
		break
	}
	var id *ast.Ident
	switch x := e.(type) {
	case *ast.Ident:
		id = x
	case *ast.SelectorExpr:
		id = x.Sel
	default:
		return nil
	}
	fn, _ := info.Uses[id].(*types.Func)
	return fn
}
