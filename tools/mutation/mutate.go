package main

import (
	"cmp"
	"go/ast"
	"go/constant"
	"go/token"
	"go/types"
	"slices"
	"strconv"
	"strings"
)

// The kinds of edit. Each is made once at each place it fits.
const (
	// "<" and "<=" are swapped, and ">" and ">=".
	opBoundary = "conditional-boundary"
	// "==" and "!=" are swapped, and each of "<" "<=" ">" ">=" becomes its
	// opposite.
	opNegation = "conditional-negation"
	// "+" and "-" are swapped, "*" and "/", "&" and "|", "<<" and ">>"; "%"
	// becomes "*", and "^" and "&^" become "&".
	opArithmetic = "arithmetic"
	// "&&" and "||" are swapped.
	opLogical = "logical"
	// "!x" and "^x" become "x", and "-x" becomes "+x".
	opUnary = "unary-removal"
	// A condition that is none of a comparison, "&&", "||" or "!x" is negated.
	opCondition = "condition-negation"
	// true and false are swapped.
	opBoolean = "boolean-literal"
	// "++" and "--" are swapped.
	opIncrement = "increment"
	// "+=" and "-=" are swapped, and so on, as for arithmetic.
	opAssignment = "assignment"
	// break and continue are swapped.
	opBranchKeyword = "loop-control"
	// A returned error becomes nil.
	opReturnError = "return-error"
	// A returned truth value that no other edit negates is negated.
	opReturnBool = "return-bool"
	// A returned number, string, pointer, slice, map, channel, function or
	// interface becomes its zero value.
	opReturnZero = "return-zero"
	// A call whose results are not used, deferred and go statements included,
	// is removed.
	opStatement = "statement-removal"
	// The targets of an assignment with "=" become "_", so nothing is stored.
	opStore = "store-removal"
	// The statements of an if, an else, a case or a select clause are removed.
	opBlock = "block-removal"
	// Nothing of the function can be edited, and no test run could see an edit
	// of it: counted so that it is not passed in silence.
	opNone = "no-edit"
)

// swapped holds, for each operator token that is edited in place, what it
// becomes and the kind of edit that is.
var swapped = map[token.Token][]struct {
	to   token.Token
	kind string
}{
	token.LSS: {{token.LEQ, opBoundary}, {token.GEQ, opNegation}},
	token.LEQ: {{token.LSS, opBoundary}, {token.GTR, opNegation}},
	token.GTR: {{token.GEQ, opBoundary}, {token.LEQ, opNegation}},
	token.GEQ: {{token.GTR, opBoundary}, {token.LSS, opNegation}},
	token.EQL: {{token.NEQ, opNegation}},
	token.NEQ: {{token.EQL, opNegation}},

	token.ADD:     {{token.SUB, opArithmetic}},
	token.SUB:     {{token.ADD, opArithmetic}},
	token.MUL:     {{token.QUO, opArithmetic}},
	token.QUO:     {{token.MUL, opArithmetic}},
	token.REM:     {{token.MUL, opArithmetic}},
	token.AND:     {{token.OR, opArithmetic}},
	token.OR:      {{token.AND, opArithmetic}},
	token.XOR:     {{token.AND, opArithmetic}},
	token.AND_NOT: {{token.AND, opArithmetic}},
	token.SHL:     {{token.SHR, opArithmetic}},
	token.SHR:     {{token.SHL, opArithmetic}},

	token.LAND: {{token.LOR, opLogical}},
	token.LOR:  {{token.LAND, opLogical}},

	token.INC: {{token.DEC, opIncrement}},
	token.DEC: {{token.INC, opIncrement}},

	token.ADD_ASSIGN:     {{token.SUB_ASSIGN, opAssignment}},
	token.SUB_ASSIGN:     {{token.ADD_ASSIGN, opAssignment}},
	token.MUL_ASSIGN:     {{token.QUO_ASSIGN, opAssignment}},
	token.QUO_ASSIGN:     {{token.MUL_ASSIGN, opAssignment}},
	token.REM_ASSIGN:     {{token.MUL_ASSIGN, opAssignment}},
	token.AND_ASSIGN:     {{token.OR_ASSIGN, opAssignment}},
	token.OR_ASSIGN:      {{token.AND_ASSIGN, opAssignment}},
	token.XOR_ASSIGN:     {{token.AND_ASSIGN, opAssignment}},
	token.AND_NOT_ASSIGN: {{token.AND_ASSIGN, opAssignment}},
	token.SHL_ASSIGN:     {{token.SHR_ASSIGN, opAssignment}},
	token.SHR_ASSIGN:     {{token.SHL_ASSIGN, opAssignment}},

	token.BREAK:    {{token.CONTINUE, opBranchKeyword}},
	token.CONTINUE: {{token.BREAK, opBranchKeyword}},
}

// mutant is one edit of one file: the bytes from start to end become with.
type mutant struct {
	file, function string
	start, end     int
	with           string
	kind           string
	line, column   int
	// was and now show a reader the edit; now is "" for a removal.
	was, now string
	// repairs is what else must change for the file to build (repair.go), nil
	// for nothing. It is behind a pointer so that mutants stay comparable.
	repairs *[]patch
}

// apply is the file's source with the edit made, and its repairs.
func (m mutant) apply(src []byte) []byte {
	edited := patched(src, []patch{{start: m.start, end: m.end, with: m.with}})
	if m.repairs == nil {
		return edited
	}
	return patched(edited, *m.repairs)
}

// snippetRunes is how much of a piece of source a report shows.
const snippetRunes = 80

// snippet is a piece of source on one line, cut short if it is long, in
// quotes.
func snippet(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > snippetRunes {
		s = string(r[:snippetRunes]) + "..."
	}
	return strconv.Quote(s)
}

// describe says what the edit does.
func (m mutant) describe() string {
	switch {
	case m.kind == opNone:
		return fmt3(m.column, m.kind, "nothing here can be edited")
	case m.now == "":
		return fmt3(m.column, m.kind, "removed "+snippet(m.was))
	}
	return fmt3(m.column, m.kind, snippet(m.was)+" became "+snippet(m.now))
}

func fmt3(column int, kind, what string) string {
	return "column " + strconv.Itoa(column) + ": " + kind + ": " + what
}

// generator makes the mutants of one declaration. info holds the types of the
// declaration's package; without it, the edits that need types are left out.
type generator struct {
	fset     *token.FileSet
	src      []byte
	info     *types.Info
	file     string
	function string
	found    []mutant
	// stack holds the nodes around the one being looked at, outermost first.
	stack []ast.Node
}

func (g *generator) offset(p token.Pos) int { return g.fset.PositionFor(p, false).Offset }

func (g *generator) text(from, to token.Pos) string {
	return string(g.src[g.offset(from):g.offset(to)])
}

// add records the edit of the source between from and to, reported at the
// position at.
func (g *generator) add(kind string, at, from, to token.Pos, with, was, now string) {
	p := g.fset.PositionFor(at, false)
	g.found = append(g.found, mutant{
		file: g.file, function: g.function, start: g.offset(from), end: g.offset(to), with: with, kind: kind,
		line: p.Line, column: p.Column, was: was, now: now,
	})
}

// operator records the edits of the token op written at the position at,
// inside the code from from to to, which the report shows.
func (g *generator) operator(op token.Token, at, from, to token.Pos) {
	for _, s := range swapped[op] {
		after := at + token.Pos(len(op.String()))
		g.add(s.kind, at, at, after, s.to.String(), g.text(from, to),
			g.text(from, at)+s.to.String()+g.text(after, to))
	}
}

// value reports whether an expression is a value, and not a type such as the
// "int | string" of a constraint. Without types everything is taken as one.
func (g *generator) value(e ast.Expr) bool {
	if g.info == nil {
		return true
	}
	tv, ok := g.info.Types[e]
	return ok && tv.IsValue()
}

// binary records the edits of a binary expression. The operands are put in
// brackets, so that the operator that is put in binds them as the one it
// replaces did.
func (g *generator) binary(e *ast.BinaryExpr) {
	if !g.value(e) {
		return
	}
	for _, s := range swapped[e.Op] {
		after := e.OpPos + token.Pos(len(e.Op.String()))
		with := "((" + g.text(e.X.Pos(), e.X.End()) + ")" + g.text(e.X.End(), e.OpPos) + s.to.String() +
			g.text(after, e.Y.Pos()) + "(" + g.text(e.Y.Pos(), e.Y.End()) + "))"
		g.add(s.kind, e.OpPos, e.Pos(), e.End(), with, g.text(e.Pos(), e.End()),
			g.text(e.Pos(), e.OpPos)+s.to.String()+g.text(after, e.End()))
	}
}

func (g *generator) unary(e *ast.UnaryExpr) {
	if !g.value(e) {
		return
	}
	was := g.text(e.Pos(), e.End())
	switch e.Op {
	case token.NOT, token.XOR:
		operand := g.text(e.X.Pos(), e.X.End())
		g.add(opUnary, e.OpPos, e.Pos(), e.End(), "("+operand+")", was, operand)
	case token.SUB:
		g.add(opUnary, e.OpPos, e.OpPos, e.OpPos+1, "+", was, "+"+g.text(e.OpPos+1, e.End()))
	}
}

// negatedElsewhere reports whether another edit already turns the truth value
// of an expression around.
func negatedElsewhere(e ast.Expr) bool {
	switch e := ast.Unparen(e).(type) {
	case *ast.BinaryExpr:
		return len(swapped[e.Op]) > 0
	case *ast.UnaryExpr:
		return e.Op == token.NOT
	case *ast.Ident:
		return e.Name == "true" || e.Name == "false"
	}
	return false
}

// condition records the negation of a condition that no other edit negates.
func (g *generator) condition(e ast.Expr) {
	if e == nil || negatedElsewhere(e) {
		return
	}
	was := g.text(e.Pos(), e.End())
	g.add(opCondition, e.Pos(), e.Pos(), e.End(), "!("+was+")", was, "!("+was+")")
}

// boolean records the swap of the literal true or false. Without types the
// name alone decides.
func (g *generator) boolean(id *ast.Ident) {
	other := map[string]string{"true": "false", "false": "true"}[id.Name]
	if other == "" || (g.info != nil && g.info.Uses[id] != types.Universe.Lookup(id.Name)) {
		return
	}
	g.add(opBoolean, id.Pos(), id.Pos(), id.End(), other, id.Name, other)
}

// signature is the type of the function around the statement being looked at,
// or nil if it is not known.
func (g *generator) signature() *types.Signature {
	for _, n := range slices.Backward(g.stack) {
		switch n := n.(type) {
		case *ast.FuncLit:
			s, _ := g.info.TypeOf(n).(*types.Signature)
			return s
		case *ast.FuncDecl:
			if obj := g.info.Defs[n.Name]; obj != nil {
				s, _ := obj.Type().(*types.Signature)
				return s
			}
			return nil
		}
	}
	return nil
}

var errorInterface, _ = types.Universe.Lookup("error").Type().Underlying().(*types.Interface)

// isZero reports whether an expression is written as the zero value of its
// type, so that putting that value there changes nothing.
func (g *generator) isZero(e ast.Expr) bool {
	tv := g.info.Types[e]
	if tv.IsNil() {
		return true
	}
	if tv.Value == nil {
		return false
	}
	switch tv.Value.Kind() {
	case constant.String:
		return constant.StringVal(tv.Value) == ""
	case constant.Int, constant.Float, constant.Complex:
		return constant.Compare(tv.Value, token.EQL, constant.MakeInt64(0))
	}
	return false
}

// returned records the edits of one returned expression of the result type t.
func (g *generator) returned(e ast.Expr, t types.Type) {
	if _, generic := types.Unalias(t).(*types.TypeParam); generic || g.isZero(e) {
		return
	}
	was := g.text(e.Pos(), e.End())
	put := func(kind, now string) { g.add(kind, e.Pos(), e.Pos(), e.End(), now, was, now) }
	switch u := t.Underlying().(type) {
	case *types.Basic:
		switch {
		case u.Info()&types.IsBoolean != 0:
			if !negatedElsewhere(e) {
				put(opReturnBool, "!("+was+")")
			}
		case u.Info()&types.IsNumeric != 0:
			put(opReturnZero, "0")
		case u.Info()&types.IsString != 0:
			put(opReturnZero, `""`)
		case u.Kind() == types.UnsafePointer:
			put(opReturnZero, "nil")
		}
	case *types.Interface:
		if types.Implements(t, errorInterface) {
			put(opReturnError, "nil")
		} else {
			put(opReturnZero, "nil")
		}
	case *types.Pointer, *types.Slice, *types.Map, *types.Chan, *types.Signature:
		put(opReturnZero, "nil")
	}
}

func (g *generator) returns(s *ast.ReturnStmt) {
	if g.info == nil {
		return
	}
	sig := g.signature()
	// With one call returning several values there is no expression for each.
	if sig == nil || sig.Results().Len() != len(s.Results) {
		return
	}
	for i, e := range s.Results {
		g.returned(e, sig.Results().At(i).Type())
	}
}

// remove records the removal of a whole statement.
func (g *generator) remove(s ast.Stmt) {
	g.add(opStatement, s.Pos(), s.Pos(), s.End(), "", g.text(s.Pos(), s.End()), "")
}

// store records an assignment that stores nothing.
func (g *generator) store(s *ast.AssignStmt) {
	blank := make([]string, len(s.Lhs))
	stores := false
	for i, e := range s.Lhs {
		blank[i] = "_"
		id, ok := e.(*ast.Ident)
		stores = stores || !ok || id.Name != "_"
	}
	if !stores {
		return
	}
	from, to := s.Lhs[0].Pos(), s.Lhs[len(s.Lhs)-1].End()
	with := strings.Join(blank, ", ")
	g.add(opStore, from, from, to, with, g.text(s.Pos(), s.End()), with+g.text(to, s.End()))
}

// empty records the removal of the statements between two positions, those
// listed.
func (g *generator) empty(list []ast.Stmt, from, to token.Pos) {
	if len(list) == 0 {
		return
	}
	g.add(opBlock, list[0].Pos(), from, to, "\n", g.text(list[0].Pos(), list[len(list)-1].End()), "")
}

// clause records the removal of the statements of a case or select clause.
func (g *generator) clause(colon token.Pos, body []ast.Stmt) {
	if len(body) > 0 {
		g.empty(body, colon+1, body[len(body)-1].End())
	}
}

// look records the edits of one node.
func (g *generator) look(n ast.Node) {
	switch n := n.(type) {
	case *ast.BinaryExpr:
		g.binary(n)
	case *ast.UnaryExpr:
		g.unary(n)
	case *ast.Ident:
		g.boolean(n)
	case *ast.IncDecStmt:
		g.operator(n.Tok, n.TokPos, n.Pos(), n.End())
	case *ast.AssignStmt:
		if n.Tok == token.ASSIGN {
			g.store(n)
		} else {
			g.operator(n.Tok, n.TokPos, n.Pos(), n.End())
		}
	case *ast.BranchStmt:
		g.operator(n.Tok, n.TokPos, n.Pos(), n.End())
	case *ast.ReturnStmt:
		g.returns(n)
	case *ast.ExprStmt:
		if _, call := ast.Unparen(n.X).(*ast.CallExpr); call {
			g.remove(n)
		}
	case *ast.DeferStmt:
		g.remove(n)
	case *ast.GoStmt:
		g.remove(n)
	case *ast.IfStmt:
		g.condition(n.Cond)
		g.empty(n.Body.List, n.Body.Lbrace+1, n.Body.Rbrace)
		if other, ok := n.Else.(*ast.BlockStmt); ok {
			g.empty(other.List, other.Lbrace+1, other.Rbrace)
		}
	case *ast.ForStmt:
		g.condition(n.Cond)
	case *ast.SwitchStmt:
		// Without a tag, the expressions of a case are conditions.
		if n.Tag != nil {
			return
		}
		for _, s := range n.Body.List {
			if c, ok := s.(*ast.CaseClause); ok {
				for _, e := range c.List {
					g.condition(e)
				}
			}
		}
	case *ast.CaseClause:
		g.clause(n.Colon, n.Body)
	case *ast.CommClause:
		g.clause(n.Colon, n.Body)
	}
}

// walk records the edits of every node under root. within says whether root is
// code to edit as a whole; if not, only the bodies of function literals under
// it are.
func (g *generator) walk(root ast.Node, within bool) {
	literals := 0
	ast.Inspect(root, func(n ast.Node) bool {
		if n == nil {
			last := g.stack[len(g.stack)-1]
			g.stack = g.stack[:len(g.stack)-1]
			if _, ok := last.(*ast.FuncLit); ok {
				literals--
			}
			return true
		}
		if within || literals > 0 {
			g.look(n)
		}
		g.stack = append(g.stack, n)
		if _, ok := n.(*ast.FuncLit); ok {
			literals++
		}
		return true
	})
}

// generate is the mutants of one declaration of a file, in the order of the
// file. Each place gets each edit once.
func generate(fset *token.FileSet, file string, src []byte, d declared, info *types.Info) []mutant {
	g := &generator{fset: fset, src: src, info: info, file: file, function: d.name}
	switch n := d.node.(type) {
	case *ast.FuncDecl:
		// The signature holds types, and expressions only in them.
		g.stack = []ast.Node{n}
		g.walk(n.Body, true)
	case *ast.ValueSpec:
		for _, v := range n.Values {
			g.walk(v, false)
		}
	}
	slices.SortStableFunc(g.found, func(a, b mutant) int {
		return cmp.Or(cmp.Compare(a.start, b.start), cmp.Compare(a.end, b.end), cmp.Compare(a.with, b.with))
	})
	return slices.CompactFunc(g.found, func(a, b mutant) bool {
		return a.start == b.start && a.end == b.end && a.with == b.with
	})
}
