package main

// The part of the judged rule about names. A check is compared as it is
// written, so a change that leaves the text alone and gives a name in it
// another meaning would pass: a local that hides a helper, a testing value or
// a helper replaced by one that fails nothing, a type with its own Errorf, a
// second method that takes the call. Each such addition is reported.

import (
	"bytes"
	"fmt"
	"go/ast"
	"go/printer"
	"go/token"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// change is one addition that can give a check another meaning.
type change struct {
	file string
	line int
	msg  string
}

// site is where something was found: what identifies it in both trees, and
// where to report it.
type site struct {
	key string
	change
}

// added returns the changes of head's sites that base does not have as many
// of.
func added(base, head []site) []change {
	count := map[string]int{}
	for _, s := range base {
		count[s.key]++
	}
	var found []change
	for _, s := range head {
		if count[s.key] > 0 {
			count[s.key]--
			continue
		}
		found = append(found, s.change)
	}
	return found
}

// hiddenChanges compares what the declarations a judged test reaches bind, and
// what is declared in the directories they come from. held is what holds a
// check among BASE's.
func hiddenChanges(held *holding, bdecls []decl, bcalls []check, head *testTree, hdecls []decl) []change {
	old := held.t
	dirs := head.dirsOf(hdecls)
	wanted := func(d string) bool { return dirs[d] }
	names := checkNames{through: held.through(bdecls), mentioned: old.mentions(bdecls)}
	baseShadows, baseValues := old.bound(old, names, bdecls)
	headShadows, headValues := head.bound(old, names, hdecls)
	found := added(baseShadows, headShadows)
	found = append(found, added(baseValues, headValues)...)
	found = append(found, added(old.packageNames(wanted), head.packageNames(wanted))...)
	found = append(found, added(old.ownMethods(wanted), head.ownMethods(wanted))...)
	return append(found, secondMethods(old, bdecls, bcalls, head, dirs)...)
}

// dirsOf returns the directories of the declarations and every directory under
// tests/acceptance/ that their files import, directly or through another.
func (t *testTree) dirsOf(decls []decl) map[string]bool {
	dirs := map[string]bool{}
	for _, d := range decls {
		dirs[d.dir] = true
	}
	for grew := true; grew; {
		grew = false
		for _, s := range t.files {
			if !dirs[s.dir] {
				continue
			}
			for _, spec := range s.file.Imports {
				at := strings.Index(spec.Path.Value, acceptanceDir)
				if at < 0 {
					continue
				}
				if dir := strings.TrimSuffix(spec.Path.Value[at:], `"`); !dirs[dir] {
					dirs[dir] = true
					grew = true
				}
			}
		}
	}
	return dirs
}

// predeclared names whose hiding changes what a condition or a check means.
func predeclared(name string) bool {
	return slices.Contains([]string{"true", "false", "nil", "panic", "recover"}, name)
}

// checkNames is what BASE's declarations say about the names a check is made
// through, besides those that hold a testing value.
type checkNames struct {
	through   map[string]bool // holding.through
	mentioned map[string]bool // "<owner>\x00<name>" of every identifier
}

// bound lists, in the declarations, every local that hides a name old's tree
// declares or imports in that directory, and every place where a name a check
// is made through is given a value, whatever the value: a name that holds a
// testing value or is one of names.through, in a declaration whose namesake at
// BASE mentions it.
func (t *testTree) bound(old *testTree, names checkNames, decls []decl) (shadows, values []site) {
	for _, d := range decls {
		at := func(n ast.Node, msg string) change {
			return change{file: d.file, line: t.line(n), msg: msg}
		}
		hide := func(e ast.Expr) {
			id, ok := e.(*ast.Ident)
			if !ok || (!old.names[d.dir][id.Name] && !predeclared(id.Name)) {
				return
			}
			shadows = append(shadows, site{key: d.owner + "\x00" + id.Name, change: at(id,
				"the change declares "+id.Name+", which hides what BASE's code calls by that name")})
		}
		give := func(name ast.Expr, what ast.Node) {
			for _, id := range chain(name) {
				subject := id
				switch {
				case !names.mentioned[d.owner+"\x00"+id]:
					continue
				case old.testing[id]:
					subject = "the testing value " + id
				case !names.through[d.owner+"\x00"+id] && !names.through[d.pkg+"\x00"+id]:
					continue
				}
				text := t.given(what)
				values = append(values, site{key: d.owner + "\x00" + id + "\x00" + text, change: at(name,
					"the change gives "+subject+" "+strconv.Quote(text)+", which BASE does not, so a check made "+
						"through it may not fail the test")})
				return
			}
		}
		fields := func(lists ...*ast.FieldList) {
			for _, list := range lists {
				if list == nil {
					continue
				}
				for _, f := range list.List {
					for _, name := range f.Names {
						hide(name)
						if !t.isTestingType(f.Type, d.testing) {
							give(name, f.Type)
						}
					}
				}
			}
		}
		ast.Inspect(d.node, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.FuncDecl:
				fields(x.Recv, x.Type.TypeParams, x.Type.Params, x.Type.Results)
			case *ast.FuncLit:
				fields(x.Type.Params, x.Type.Results)
			case *ast.AssignStmt:
				for i, lhs := range x.Lhs {
					if x.Tok == token.DEFINE {
						hide(lhs)
					}
					rhs := x.Rhs[0]
					if len(x.Rhs) == len(x.Lhs) {
						rhs = x.Rhs[i]
					}
					give(lhs, rhs)
				}
			case *ast.UnaryExpr:
				// Whoever holds the address can give it anything.
				if x.Op == token.AND {
					give(x.X, x)
				}
			case *ast.ValueSpec:
				for i, name := range x.Names {
					if n != d.node {
						hide(name)
					}
					switch {
					case len(x.Values) == len(x.Names):
						give(name, x.Values[i])
					case len(x.Values) > 0:
						give(name, x.Values[0])
					case x.Type != nil:
						give(name, x.Type)
					}
				}
			case *ast.TypeSpec:
				hide(x.Name)
			case *ast.RangeStmt:
				for _, e := range []ast.Expr{x.Key, x.Value} {
					if e == nil {
						continue
					}
					if x.Tok == token.DEFINE {
						hide(e)
					}
					give(e, x.X)
				}
			}
			return true
		})
	}
	return shadows, values
}

// chain returns the names an expression that is written to goes through: x.a.b
// and *x.a.b[i] go through b, a and x.
func chain(e ast.Expr) []string {
	var names []string
	for {
		switch x := e.(type) {
		case *ast.ParenExpr:
			e = x.X
		case *ast.StarExpr:
			e = x.X
		case *ast.IndexExpr:
			e = x.X
		case *ast.SliceExpr:
			e = x.X
		case *ast.SelectorExpr:
			names = append(names, x.Sel.Name)
			e = x.X
		case *ast.Ident:
			return append(names, x.Name)
		default:
			return names
		}
	}
}

// mentions returns, as "<owner>\x00<name>", every identifier of the
// declarations.
func (t *testTree) mentions(decls []decl) map[string]bool {
	found := map[string]bool{}
	for _, d := range decls {
		ast.Inspect(d.node, func(n ast.Node) bool {
			if id, ok := n.(*ast.Ident); ok {
				found[d.owner+"\x00"+id.Name] = true
			}
			return true
		})
	}
	return found
}

// packageNames lists, in the wanted directories, a package-level declaration
// of a predeclared name, and a dot import.
func (t *testTree) packageNames(wanted func(dir string) bool) []site {
	var found []site
	for _, s := range t.files {
		if !wanted(s.dir) {
			continue
		}
		add := func(key string, n ast.Node, msg string) {
			found = append(found, site{key: s.dir + "\x00" + key,
				change: change{file: s.rel, line: t.line(n), msg: msg}})
		}
		declared := func(id *ast.Ident) {
			if predeclared(id.Name) {
				add(id.Name, id, "the change declares "+id.Name+", which hides what BASE's code calls by that name")
			}
		}
		for _, spec := range s.file.Imports {
			if spec.Name != nil && spec.Name.Name == "." {
				add(". "+spec.Path.Value, spec, "the change adds a dot import of "+spec.Path.Value+
					", which can hide a name its checks use")
			}
		}
		for _, d := range s.file.Decls {
			switch x := d.(type) {
			case *ast.FuncDecl:
				if x.Recv == nil {
					declared(x.Name)
				}
			case *ast.GenDecl:
				for _, spec := range x.Specs {
					switch v := spec.(type) {
					case *ast.TypeSpec:
						declared(v.Name)
					case *ast.ValueSpec:
						for _, name := range v.Names {
							declared(name)
						}
					}
				}
			}
		}
	}
	return found
}

// ownMethods lists, in the wanted directories, every method and function field
// that stands where one of testing's would: one named like a method that fails
// a test, and on a type that embeds a testing value, also Run, Cleanup and
// Failed. Each is known by all of its text, so a changed one counts as new.
func (t *testTree) ownMethods(wanted func(dir string) bool) []site {
	var found []site
	stands := func(typ, name string, params *ast.FieldList) bool {
		if t.structs[typ] && slices.Contains([]string{"Run", "Cleanup", "Failed"}, name) {
			return true
		}
		if !failing(name) {
			return false
		}
		// Error() string is an error's; a test's Error is given something.
		return name == "Fail" || name == "FailNow" || (params != nil && len(params.List) > 0)
	}
	for _, s := range t.files {
		if !wanted(s.dir) {
			continue
		}
		// A field is printed by its type, which is what go/printer prints.
		add := func(typ, name string, n, written ast.Node) {
			found = append(found, site{key: s.dir + "\x00" + typ + "\x00" + name + "\x00" + t.text(written),
				change: change{file: s.rel, line: t.line(n), msg: fmt.Sprintf(
					"the change gives it its own %s on %s, which can take a check's place", name, typ)}})
		}
		typeNames := map[*ast.StructType]string{}
		ast.Inspect(s.file, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.FuncDecl:
				if x.Recv != nil && stands(receiverType(x), x.Name.Name, x.Type.Params) {
					add(receiverType(x), x.Name.Name, x, x)
				}
			case *ast.TypeSpec:
				if st, ok := x.Type.(*ast.StructType); ok {
					typeNames[st] = x.Name.Name
				}
			case *ast.StructType:
				typ, ok := typeNames[x]
				if !ok {
					typ = "an unnamed struct"
				}
				embeds := slices.ContainsFunc(x.Fields.List, func(f *ast.Field) bool {
					return len(f.Names) == 0 && t.isTestingType(f.Type, testingName(s.file))
				})
				for _, f := range x.Fields.List {
					_, isFunc := f.Type.(*ast.FuncType)
					for _, name := range f.Names {
						if (failing(name.Name) && (isFunc || embeds)) ||
							(embeds && slices.Contains([]string{"Run", "Cleanup", "Failed"}, name.Name)) {
							add(typ, name.Name, f, f.Type)
						}
					}
				}
			}
			return true
		})
	}
	return found
}

// secondMethods reports a method the change adds under the name of one of
// BASE's that holds a check: which of the two a call reaches is decided by
// types this check does not resolve.
func secondMethods(old *testTree, bdecls []decl, bcalls []check, head *testTree, dirs map[string]bool) []change {
	holds := map[string]bool{}
	for _, c := range bcalls {
		if c.failing || c.delegated {
			holds[c.owner] = true
		}
	}
	names := map[string]bool{}
	for _, d := range bdecls {
		if fn, ok := d.node.(*ast.FuncDecl); ok && fn.Recv != nil && holds[d.owner] {
			names[fn.Name.Name] = true
		}
	}
	var found []change
	for name := range names {
		known := map[string]bool{}
		for _, ds := range old.methods {
			for _, d := range ds[name] {
				known[d.owner] = true
			}
		}
		for dir := range dirs {
			for _, d := range head.methods[dir][name] {
				if fn, ok := d.node.(*ast.FuncDecl); ok && !known[d.owner] {
					found = append(found, change{file: d.file, line: head.line(fn), msg: fmt.Sprintf(
						"the change adds a second method %s, on %s, which may receive a call that is a check at BASE",
						name, receiverType(fn))})
				}
			}
		}
	}
	sort.Slice(found, func(i, j int) bool {
		if found[i].file != found[j].file {
			return found[i].file < found[j].file
		}
		return found[i].line < found[j].line
	})
	return found
}

// text prints a node of the tree on one line. A node that cannot be printed is
// shown by where it is, which matches nothing at BASE.
func (t *testTree) text(n ast.Node) string {
	var buf bytes.Buffer
	if err := printer.Fprint(&buf, t.fset, n); err != nil {
		return fmt.Sprintf("unprintable at %s: %v", t.fset.Position(n.Pos()), err)
	}
	return strings.Join(strings.Fields(buf.String()), " ")
}
