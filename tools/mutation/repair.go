package main

import (
	"go/ast"
	"go/token"
	"go/types"
	"slices"
	"strings"
)

// An edit that removes the only use of a local variable, an import or a label
// leaves code that the compiler refuses for that alone. Such edits include
// those that turn a refusal into an acceptance ("return err" made "return
// nil"), and which edits they are depends only on how the function is spelt.
// So the use is put back where it changes nothing the code does, and the tests
// are run against the edit like any other.

// fitness is whether the tests can be run against an edit.
type fitness int

const (
	// runnable: the package builds, as far as go/types says, perhaps with
	// names put to use.
	runnable fitness = iota
	// unrepairable: the type checker faults only what the check should be able
	// to write otherwise, and could not. The edit counts as survived.
	unrepairable
	// notAProgram: the edit does not parse, or is wrong in another way.
	notAProgram
)

// patch is a further change that lets an edited file build: the bytes from
// start to end, counted in the file with the edit made, become with.
type patch struct {
	start, end int
	with       string
}

// patched is src with the patches made. They do not overlap; two that put text
// at one place keep their order.
func patched(src []byte, patches []patch) []byte {
	ordered := slices.Clone(patches)
	slices.SortStableFunc(ordered, func(a, b patch) int { return a.start - b.start })
	var out []byte
	from := 0
	for _, p := range ordered {
		out = append(append(out, src[from:p.start]...), p.with...)
		from = p.end
	}
	return append(out, src[from:]...)
}

// buildable is the edit as the tests can be run against it, if they can.
//
// The type checker marks as soft the faults that leave the meaning of the code
// clear, an unused name among them. An edit with any other fault is not a
// program. One with soft faults alone that cannot be repaired here, whatever
// the faults are, is not left out of the figure.
func (l *loaded) buildable(m mutant) (mutant, fitness) {
	edited, faults := l.diagnose(m)
	switch {
	case edited == nil || slices.ContainsFunc(faults, func(e types.Error) bool { return !e.Soft }):
		return m, notAProgram
	case len(faults) == 0:
		return m, runnable
	}
	patches := make([]patch, len(faults))
	for i, e := range faults {
		var ok bool
		if patches[i], ok = l.repair(edited, m.file, e); !ok {
			return m, unrepairable
		}
	}
	repaired := m
	repaired.repairs = &patches
	if !l.accepts(repaired) {
		return m, unrepairable
	}
	return repaired, runnable
}

// around is the nodes of the file down to the name or import that starts at
// pos, outermost first, or nil if there is none.
func around(file *ast.File, pos token.Pos) []ast.Node {
	var stack, found []ast.Node
	ast.Inspect(file, func(n ast.Node) bool {
		if n == nil {
			stack = stack[:len(stack)-1]
			return true
		}
		if found != nil {
			return false
		}
		stack = append(stack, n)
		switch n.(type) {
		case *ast.Ident, *ast.ImportSpec:
			if n.Pos() == pos {
				found = slices.Clone(stack)
			}
		}
		// A node that is not entered is not left either.
		if found != nil {
			stack = stack[:len(stack)-1]
			return false
		}
		return true
	})
	return found
}

// repair is the patch that answers one fault of the edited file, if it is that
// a local variable, an import or a label has no use. The faults are told apart
// by their words, which are the toolchain's; one that is worded otherwise is
// not repaired.
func (l *loaded) repair(edited *ast.File, file string, e types.Error) (patch, bool) {
	if l.fset.PositionFor(e.Pos, false).Filename != file {
		return patch{}, false
	}
	path := around(edited, e.Pos)
	if len(path) == 0 {
		return patch{}, false
	}
	offset := func(p token.Pos) int { return l.fset.PositionFor(p, false).Offset }
	insert := func(at token.Pos, text string) patch { return patch{start: offset(at), end: offset(at), with: text} }
	switch n := path[len(path)-1].(type) {
	case *ast.ImportSpec:
		if !strings.HasSuffix(e.Msg, " and not used") || !strings.Contains(e.Msg, " imported ") {
			return patch{}, false
		}
		// A blank import still runs the package's initialisation.
		if n.Name != nil {
			return patch{start: offset(n.Name.Pos()), end: offset(n.Name.End()), with: "_"}, true
		}
		return insert(n.Path.Pos(), "_ "), true
	case *ast.Ident:
		switch e.Msg {
		case "label " + n.Name + " declared and not used":
			s, ok := path[len(path)-2].(*ast.LabeledStmt)
			if !ok || s.Label != n {
				return patch{}, false
			}
			return patch{start: offset(s.Pos()), end: offset(s.Colon) + 1, with: " "}, true
		case "declared and not used: " + n.Name, n.Name + " declared and not used":
			at, before, after, ok := useOf(path)
			if !ok {
				return patch{}, false
			}
			return insert(at, before+"_ = "+n.Name+after), true
		}
	}
	return patch{}, false
}

// useOf is where a use of the variable declared at the end of path can be
// written, and what must stand before and after it there. No line is added, so
// that every line of the file stays where the edit left it.
func useOf(path []ast.Node) (at token.Pos, before, after string, ok bool) {
	i := len(path) - 2
	for ; i > 0; i-- {
		switch path[i].(type) {
		case *ast.AssignStmt, *ast.DeclStmt, *ast.RangeStmt:
		default:
			continue
		}
		break
	}
	if i <= 0 {
		return token.NoPos, "", "", false
	}
	if r, isRange := path[i].(*ast.RangeStmt); isRange {
		return r.Body.Lbrace + 1, "", ";", true
	}
	declaration := path[i]
	parent := path[i-1]
	if labeled, isLabeled := parent.(*ast.LabeledStmt); isLabeled && i > 1 {
		declaration, parent = labeled, path[i-2]
	}
	// The first clause of a switch sees what its header declares.
	clauses := func(body *ast.BlockStmt) (token.Pos, string, string, bool) {
		if len(body.List) == 0 {
			return body.Lbrace + 1, "default: ", ";", true
		}
		first, isClause := body.List[0].(*ast.CaseClause)
		if !isClause {
			return token.NoPos, "", "", false
		}
		return first.Colon + 1, "", ";", true
	}
	switch p := parent.(type) {
	case *ast.BlockStmt, *ast.CaseClause:
		return declaration.End(), ";", "", true
	case *ast.CommClause:
		if p.Comm == declaration {
			return p.Colon + 1, "", ";", true
		}
		return declaration.End(), ";", "", true
	case *ast.IfStmt:
		return p.Body.Lbrace + 1, "", ";", true
	case *ast.ForStmt:
		return p.Body.Lbrace + 1, "", ";", true
	case *ast.SwitchStmt:
		return clauses(p.Body)
	case *ast.TypeSwitchStmt:
		return clauses(p.Body)
	}
	return token.NoPos, "", "", false
}
