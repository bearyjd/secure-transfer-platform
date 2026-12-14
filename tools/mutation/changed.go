package main

import (
	"go/ast"
	"go/parser"
	"go/scanner"
	"go/token"
	"maps"
	"path"
	"slices"
	"strings"
)

// declared is one declaration of a file that holds code to mutate: a function
// or method with a body, or a specification of package variables that holds a
// function literal.
type declared struct {
	// name is the function's name, "Type.Name" for a method, or the names of
	// the variables.
	name string
	// line and offset are of the declaration's name in the file itself,
	// whatever a line directive says.
	line, offset int
	// text is the declaration's code, comments and layout apart.
	text string
	node ast.Node
}

// codeText is the code of a piece of source with comments and layout left out:
// two texts are equal only if the compiler reads the same tokens.
func codeText(src []byte) string {
	file := token.NewFileSet().AddFile("", -1, len(src))
	var s scanner.Scanner
	s.Init(file, src, nil, 0)
	var parts []string
	semicolon := false
	for {
		_, tok, lit := s.Scan()
		if tok == token.EOF {
			return strings.Join(parts, "\x00")
		}
		if tok == token.SEMICOLON {
			semicolon = true
			continue
		}
		// A semicolon before a closing bracket, written or implied by the
		// end of a line, changes nothing.
		if semicolon && tok != token.RBRACE && tok != token.RPAREN {
			parts = append(parts, ";")
		}
		semicolon = false
		if lit == "" {
			lit = tok.String()
		}
		parts = append(parts, lit)
	}
}

// receiverName is the name of the type a method's receiver is written as.
func receiverName(e ast.Expr) string {
	switch t := e.(type) {
	case *ast.Ident:
		return t.Name
	case *ast.StarExpr:
		return receiverName(t.X)
	case *ast.ParenExpr:
		return receiverName(t.X)
	case *ast.IndexExpr:
		return receiverName(t.X)
	case *ast.IndexListExpr:
		return receiverName(t.X)
	}
	return ""
}

// holdsFunction reports whether a function literal is in one of the
// expressions.
func holdsFunction(values []ast.Expr) bool {
	found := false
	for _, v := range values {
		ast.Inspect(v, func(n ast.Node) bool {
			_, lit := n.(*ast.FuncLit)
			found = found || lit
			return !found
		})
	}
	return found
}

// declarationsOf lists the declarations of a parsed file that hold code to
// mutate, in the order of the file.
func declarationsOf(fset *token.FileSet, f *ast.File, src []byte) []declared {
	var found []declared
	add := func(name string, at token.Pos, node ast.Node) {
		p := fset.PositionFor(at, false)
		from, to := fset.PositionFor(node.Pos(), false).Offset, fset.PositionFor(node.End(), false).Offset
		found = append(found, declared{
			name: name, line: p.Line, offset: p.Offset, text: codeText(src[from:to]), node: node,
		})
	}
	for _, d := range f.Decls {
		switch d := d.(type) {
		case *ast.FuncDecl:
			if d.Body == nil {
				continue
			}
			name := d.Name.Name
			if d.Recv != nil && len(d.Recv.List) == 1 {
				name = receiverName(d.Recv.List[0].Type) + "." + name
			}
			add(name, d.Name.Pos(), d)
		case *ast.GenDecl:
			if d.Tok != token.VAR {
				continue
			}
			for _, spec := range d.Specs {
				v, ok := spec.(*ast.ValueSpec)
				if !ok || !holdsFunction(v.Values) {
					continue
				}
				names := make([]string, len(v.Names))
				for i, n := range v.Names {
					names[i] = n.Name
				}
				add(strings.Join(names, ","), v.Pos(), v)
			}
		}
	}
	return found
}

// function is a declaration the change adds or changes.
type function struct {
	declared
	file string
	// unseen is why no test run could see an edit of the function, or "".
	unseen string
}

// changedFunctions is the declarations of the change's tree, test files apart,
// that the fork did not have, in the same directory under the same name, with
// the same code, and those that a test run here builds and did not build at the
// fork. A finding is a changed file whose functions cannot be listed.
func changedFunctions(fork, head tree) (changed []function, unjudged []finding) {
	type key struct{ dir, name, text string }
	// For each declaration of the fork: whether it was built.
	before := map[key]bool{}
	for _, name := range slices.Sorted(maps.Keys(fork.files)) {
		f := fork.files[name]
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		// A file of the fork that does not parse leaves its functions out, so
		// the change's are all new: more is asked, not less.
		fset := token.NewFileSet()
		parsed, err := parser.ParseFile(fset, name, f.src, parser.SkipObjectResolution)
		if err != nil {
			continue
		}
		for _, d := range declarationsOf(fset, parsed, f.src) {
			k := key{path.Dir(name), d.name, d.text}
			before[k] = before[k] || f.unbuilt == ""
		}
	}
	for _, name := range slices.Sorted(maps.Keys(head.files)) {
		f := head.files[name]
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		fset := token.NewFileSet()
		parsed, err := parser.ParseFile(fset, name, f.src, parser.SkipObjectResolution)
		if err != nil {
			if was, ok := fork.files[name]; !ok || string(was.src) != string(f.src) {
				unjudged = append(unjudged, finding{file: name, line: 1, rule: "mutation-unjudged",
					msg: "the file does not parse, so its functions cannot be listed"})
			}
			continue
		}
		for _, d := range declarationsOf(fset, parsed, f.src) {
			wasBuilt, was := before[key{path.Dir(name), d.name, d.text}]
			if was && (wasBuilt || f.unbuilt != "") {
				continue
			}
			c := function{declared: d, file: name, unseen: f.unbuilt}
			if fd, ok := d.node.(*ast.FuncDecl); ok && c.unseen == "" && fd.Name.Name == "_" {
				c.unseen = "a function named _ is never run"
			}
			changed = append(changed, c)
		}
	}
	return changed, unjudged
}
