package main

import (
	"go/ast"
	"go/parser"
	"go/scanner"
	"go/token"
	"maps"
	"path"
	"slices"
	"strconv"
	"strings"
)

// This file reads source only: which exported functions a tree declares, which
// of them the change added or changed, and what the fork's fuzz targets named.

// funcKey names a function of a tree: its directory, the name of its
// receiver's type ("" for a function or a variable) and its name.
type funcKey struct{ dir, recv, name string }

func (k funcKey) full() string {
	if k.recv == "" {
		return k.name
	}
	return k.recv + "." + k.name
}

// exported is one declaration that an exported name makes callable, or may: a
// function or method with something to take, or a package variable.
type exported struct {
	funcKey
	file string
	line int
	// text is the declaration's code, comments and layout apart.
	text string
	// takes is whether the declaration, as written, shows that it can be
	// given input. It decides for a file that cannot be type-checked.
	takes bool
}

// codeText is the code between two offsets of a file with comments and layout
// left out: two texts are equal only if the compiler reads the same tokens.
func codeText(src []byte, from, to int) string {
	file := token.NewFileSet().AddFile("", -1, to-from)
	var s scanner.Scanner
	s.Init(file, src[from:to], nil, 0)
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

// namesRejection reports whether a list of results, as written, names an error
// or a boolean.
func namesRejection(results *ast.FieldList) bool {
	if results == nil {
		return false
	}
	return slices.ContainsFunc(results.List, func(f *ast.Field) bool {
		id, ok := f.Type.(*ast.Ident)
		return ok && (id.Name == "error" || id.Name == "bool")
	})
}

// declarations lists the exported declarations of one file.
func declarations(rel string, src []byte) ([]exported, error) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, rel, src, parser.SkipObjectResolution)
	if err != nil {
		return nil, err
	}
	// Positions in the file itself, whatever a line directive says.
	offset := func(p token.Pos) int { return fset.PositionFor(p, false).Offset }
	line := func(p token.Pos) int { return fset.PositionFor(p, false).Line }
	var found []exported
	add := func(recv string, name *ast.Ident, node ast.Node, takes bool) {
		found = append(found, exported{
			funcKey: funcKey{dir: path.Dir(rel), recv: recv, name: name.Name},
			file:    rel,
			line:    line(name.Pos()),
			text:    codeText(src, offset(node.Pos()), offset(node.End())),
			takes:   takes,
		})
	}
	for _, d := range f.Decls {
		switch d := d.(type) {
		case *ast.FuncDecl:
			params := len(d.Type.Params.List) > 0
			recv := ""
			if d.Recv != nil && len(d.Recv.List) == 1 {
				recv = receiverName(d.Recv.List[0].Type)
			}
			if !d.Name.IsExported() || (!params && d.Recv == nil) {
				continue
			}
			add(recv, d.Name, d, params || namesRejection(d.Type.Results))
		case *ast.GenDecl:
			if d.Tok != token.VAR {
				continue
			}
			for _, spec := range d.Specs {
				v, ok := spec.(*ast.ValueSpec)
				if !ok {
					continue
				}
				takes := false
				if t, ok := v.Type.(*ast.FuncType); ok {
					takes = len(t.Params.List) > 0
				}
				for _, value := range v.Values {
					if lit, ok := value.(*ast.FuncLit); ok {
						takes = takes || len(lit.Type.Params.List) > 0
					}
				}
				for _, name := range v.Names {
					if name.IsExported() {
						add("", name, v, takes)
					}
				}
			}
		}
	}
	return found, nil
}

// testFiles is the test files of one directory that the go command reads as
// the module's, by name.
func (t tree) testFiles(dir string) map[string]string {
	found := map[string]string{}
	for name, f := range t.files {
		if path.Dir(name) == dir && f.outside == "" && strings.HasSuffix(name, "_test.go") {
			found[name] = string(f.src)
		}
	}
	return found
}

// testDeclaration is a declaration of a test file, with the names its file's
// imports go by.
type testDeclaration struct {
	node    ast.Node
	imports map[string]string
}

// importNames maps the name each import of a file is likely written as to its
// path. An import under a name this cannot tell is left out.
func importNames(f *ast.File) map[string]string {
	names := map[string]string{}
	for _, spec := range f.Imports {
		p, err := strconv.Unquote(spec.Path.Value)
		if err != nil {
			continue
		}
		name := path.Base(p)
		if spec.Name != nil {
			name = spec.Name.Name
		}
		names[name] = p
	}
	return names
}

// testingValue reports whether x is a parameter that takes one of testing's
// values, such as the f of a fuzz target. It goes by the declaration x refers
// to, so a local of the same name is not one. The parser says which that is:
// go/types, which go/ast prefers for it, would need the fork built.
func testingValue(x *ast.Ident, imports map[string]string) bool {
	if x.Obj == nil || imports["testing"] != "testing" {
		return false
	}
	field, ok := x.Obj.Decl.(*ast.Field)
	if !ok {
		return false
	}
	t := field.Type
	if star, ok := t.(*ast.StarExpr); ok {
		t = star.X
	}
	s, ok := t.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	pkg, ok := s.X.(*ast.Ident)
	return ok && pkg.Name == "testing"
}

// calledName is the name an expression calls or hands on, if it could be one
// of the package imported as own: not a method of a testing value, such as
// f.Add, and not a function of another package, such as bytes.Equal. With own
// unknown, "", every package's counts.
func calledName(e ast.Expr, own string, imports map[string]string) string {
	switch e := ast.Unparen(e).(type) {
	case *ast.Ident:
		return e.Name
	case *ast.IndexExpr:
		return calledName(e.X, own, imports)
	case *ast.IndexListExpr:
		return calledName(e.X, own, imports)
	case *ast.SelectorExpr:
		if x, ok := e.X.(*ast.Ident); ok {
			if testingValue(x, imports) {
				return ""
			}
			// A name the file declares is that declaration, even if an
			// import of the file is spelt the same.
			if p, ok := imports[x.Name]; ok && x.Obj == nil && own != "" && p != own {
				return ""
			}
		}
		return e.Sel.Name
	}
	return ""
}

// parseTestFile reads a test file, with each name tied to the declaration in
// the file that it refers to, and the names its imports go by. The parser gives
// up on that for a file nested too deeply. Such a file is read without it, and
// without import names, so that no call in it is taken for another's.
func parseTestFile(name, src string) (*ast.File, map[string]string, error) {
	f, err := parser.ParseFile(token.NewFileSet(), name, src, 0)
	if err == nil {
		return f, importNames(f), nil
	}
	f, err = parser.ParseFile(token.NewFileSet(), name, src, parser.SkipObjectResolution)
	return f, nil, err
}

// fuzzNames is every name that the fuzz targets among a directory's test files
// call or hand on, in their own bodies or in what they reach in those files.
// own is the import path of the directory's package, or "". It goes by names
// alone, so it can name more than they truly call.
func fuzzNames(own string, files map[string]string) map[string]bool {
	declared := map[string][]testDeclaration{}
	var targets []testDeclaration
	for _, name := range slices.Sorted(maps.Keys(files)) {
		f, imports, err := parseTestFile(name, files[name])
		if err != nil {
			continue
		}
		for _, d := range f.Decls {
			switch d := d.(type) {
			case *ast.FuncDecl:
				declared[d.Name.Name] = append(declared[d.Name.Name], testDeclaration{d, imports})
				if d.Recv == nil && isTestName(d.Name.Name, "Fuzz") {
					targets = append(targets, testDeclaration{d, imports})
				}
			case *ast.GenDecl:
				for _, spec := range d.Specs {
					if v, ok := spec.(*ast.ValueSpec); ok {
						for _, n := range v.Names {
							declared[n.Name] = append(declared[n.Name], testDeclaration{v, imports})
						}
					}
				}
			}
		}
	}
	names := map[string]bool{}
	seen := map[ast.Node]bool{}
	for len(targets) > 0 {
		d := targets[0]
		targets = targets[1:]
		if seen[d.node] {
			continue
		}
		seen[d.node] = true
		ast.Inspect(d.node, func(n ast.Node) bool {
			if id, ok := n.(*ast.Ident); ok {
				targets = append(targets, declared[id.Name]...)
			}
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			for _, e := range append([]ast.Expr{call.Fun}, call.Args...) {
				if name := calledName(e, own, d.imports); name != "" {
					names[name] = true
				}
			}
			return true
		})
	}
	return names
}

// toCheck is the exported declarations of the change's tree that have to be
// called by a fuzz target if they take outside input: those the fork did not
// have with the same code, those this platform builds and did not build at the
// fork, and those a fuzz target of the fork called, in a directory whose test
// files the change changed.
func toCheck(fork, head tree) (required []exported, unparsed []finding) {
	// For each declaration of the fork, by its code: whether it was built.
	before := map[funcKey]map[string]bool{}
	for _, name := range slices.Sorted(maps.Keys(fork.files)) {
		f := fork.files[name]
		if f.outside != "" || strings.HasSuffix(name, "_test.go") {
			continue
		}
		// A file of the fork that does not parse leaves its functions out,
		// so the change's are all new: more is asked, not less.
		decls, err := declarations(name, f.src)
		if err != nil {
			continue
		}
		for _, d := range decls {
			if before[d.funcKey] == nil {
				before[d.funcKey] = map[string]bool{}
			}
			before[d.funcKey][d.text] = before[d.funcKey][d.text] || f.built
		}
	}
	lost := map[string]map[string]bool{}
	fuzzedBefore := func(dir string) map[string]bool {
		if names, ok := lost[dir]; ok {
			return names
		}
		var names map[string]bool
		if was := fork.testFiles(dir); !maps.Equal(was, head.testFiles(dir)) {
			names = fuzzNames(fork.packagePath(dir), was)
		}
		lost[dir] = names
		return names
	}
	for _, name := range slices.Sorted(maps.Keys(head.files)) {
		f := head.files[name]
		if f.outside != "" || strings.HasSuffix(name, "_test.go") {
			continue
		}
		decls, err := declarations(name, f.src)
		if err != nil {
			if was, ok := fork.files[name]; !ok || string(was.src) != string(f.src) {
				unparsed = append(unparsed, finding{file: name, line: 1, rule: "fuzz-required-unjudged",
					msg: "the file does not parse, so its exported functions cannot be listed"})
			}
			continue
		}
		for _, d := range decls {
			wasBuilt, was := before[d.funcKey][d.text]
			if was && (wasBuilt || !f.built) && !fuzzedBefore(d.dir)[d.name] {
				continue
			}
			required = append(required, d)
		}
	}
	return required, unparsed
}
