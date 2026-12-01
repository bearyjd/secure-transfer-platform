package main

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// compileError is one diagnostic of a failed build, at one place.
type compileError struct {
	file      string // as printed, cleaned
	line, col int    // col is 0 when none was printed
	msg       string
}

func (e compileError) String() string {
	return fmt.Sprintf("%s:%d:%d: %s", e.file, e.line, e.col, e.msg)
}

var errorLine = regexp.MustCompile(`^([^\s:][^:]*\.go):([0-9]+):(?:([0-9]+):)? (.+)$`)

// parseCompileErrors reads the positioned diagnostics in the output of a
// build. Other lines (package headers, continuation lines, "too many errors")
// are not diagnostics of one place.
func parseCompileErrors(output string) []compileError {
	var found []compileError
	for _, l := range strings.Split(output, "\n") {
		m := errorLine.FindStringSubmatch(strings.TrimSuffix(l, "\r"))
		if m == nil {
			continue
		}
		line, err := strconv.Atoi(m[2])
		if err != nil || line < 1 {
			continue
		}
		col := 0
		if m[3] != "" {
			if col, err = strconv.Atoi(m[3]); err != nil {
				continue
			}
		}
		found = append(found, compileError{file: path.Clean(m[1]), line: line, col: col, msg: m[4]})
	}
	return found
}

// An import may be taken out only when its package is not there on base, or
// nothing that is left uses it. Any other trouble with one, such as a module
// that was not downloaded, says nothing about the tests.
var removableImport = []*regexp.Regexp{
	regexp.MustCompile(`^cannot find module providing package `),
	regexp.MustCompile(`^no required module provides package `),
	regexp.MustCompile(`^package \S+ is not in (std|GOROOT)\b`),
	regexp.MustCompile(`^no (non-test )?Go files in `),
	regexp.MustCompile(`^".*" imported and not used$`),
	regexp.MustCompile(`^".*" imported as \S+ and not used$`),
}

// span is the bytes [from, to) of a file.
type span struct{ from, to int }

// cut is what pruning one file takes out of it.
type cut struct {
	spans []span
	// funcs names the functions taken out, with the diagnostic that did it.
	funcs map[string]string
}

// cannotPrune is why a build failure cannot be answered by taking code out.
type cannotPrune struct{ why string }

func (c cannotPrune) Error() string { return c.why }

// pruneSource returns src with every top-level declaration, or import, that
// holds one of errs blanked out, line breaks kept. It fails, leaving the file
// to be reported as unjudged, when an error is anywhere else, is in a
// TestMain or an init (without which the other tests would not run as
// written), or is one an import cannot be removed for.
func pruneSource(rel string, src []byte, errs []compileError) ([]byte, cut, error) {
	taken := cut{funcs: map[string]string{}}
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, rel, src, parser.ParseComments|parser.SkipObjectResolution)
	if err != nil {
		return nil, taken, cannotPrune{fmt.Sprintf("cannot parse %s: %v", rel, err)}
	}
	for _, g := range f.Comments {
		for _, c := range g.List {
			if strings.HasPrefix(c.Text, "//line ") || strings.HasPrefix(c.Text, "/*line ") {
				return nil, taken, cannotPrune{rel + " has a line directive, so a diagnostic's place cannot be trusted"}
			}
		}
	}
	tf := fset.File(f.FileStart)
	if tf == nil {
		return nil, taken, cannotPrune{"cannot place " + rel}
	}
	for _, e := range errs {
		if e.line < 1 || e.line > tf.LineCount() {
			return nil, taken, cannotPrune{"a diagnostic outside the file: " + e.String()}
		}
		if strings.HasPrefix(e.msg, "internal compiler error") {
			return nil, taken, cannotPrune{e.String()}
		}
		at := tf.Offset(tf.LineStart(e.line))
		if e.col > 0 {
			end := len(src)
			if e.line < tf.LineCount() {
				end = tf.Offset(tf.LineStart(e.line+1)) - 1
			}
			if e.col-1 > end-at {
				return nil, taken, cannotPrune{"a diagnostic with a column outside its line: " + e.String()}
			}
			at += e.col - 1
		}
		d := declAt(tf, f, e, at)
		if d == nil {
			return nil, taken, cannotPrune{"not inside a declaration or an import: " + e.String()}
		}
		var node ast.Node = d
		doc := (*ast.CommentGroup)(nil)
		switch d := d.(type) {
		case *ast.FuncDecl:
			if d.Recv == nil && (d.Name.Name == "init" || isTestMain(d)) {
				return nil, taken, cannotPrune{d.Name.Name + " does not compile on base: " + e.String()}
			}
			doc = d.Doc
			if _, seen := taken.funcs[d.Name.Name]; d.Recv == nil && !seen {
				taken.funcs[d.Name.Name] = e.String()
			}
		case *ast.GenDecl:
			doc = d.Doc
			spec := specAt(tf, d, e, at)
			if d.Tok == token.IMPORT {
				if spec == nil || !slices.ContainsFunc(removableImport, func(r *regexp.Regexp) bool { return r.MatchString(e.msg) }) {
					return nil, taken, cannotPrune{"an import cannot be taken out for this: " + e.String()}
				}
			}
			// One spec of a group goes alone, so that what else the group
			// declares stays, unless that would change the other specs.
			if spec != nil && d.Lparen.IsValid() && (d.Tok != token.CONST || independent(d)) {
				node, doc = spec, specDoc(spec)
			}
		default:
			return nil, taken, cannotPrune{"not a declaration that can be taken out: " + e.String()}
		}
		from := node.Pos()
		if doc != nil && doc.Pos() < from {
			from = doc.Pos()
		}
		s := span{tf.Offset(from), tf.Offset(node.End())}
		if !slices.Contains(taken.spans, s) {
			taken.spans = append(taken.spans, s)
		}
	}
	out := slices.Clone(src)
	for _, s := range taken.spans {
		for i := s.from; i < s.to && i < len(out); i++ {
			if out[i] != '\n' {
				out[i] = ' '
			}
		}
	}
	if _, err := parser.ParseFile(token.NewFileSet(), rel, out, parser.SkipObjectResolution); err != nil {
		return nil, taken, cannotPrune{fmt.Sprintf("%s does not parse with the declarations taken out: %v", rel, err)}
	}
	return out, taken, nil
}

// within reports whether the diagnostic at e, byte offset at, is in n: by
// offset when a column was printed, by line when not.
func within(tf *token.File, n ast.Node, e compileError, at int) bool {
	if e.col > 0 {
		return tf.Offset(n.Pos()) <= at && at < tf.Offset(n.End())
	}
	return tf.PositionFor(n.Pos(), false).Line <= e.line && e.line <= tf.PositionFor(n.End(), false).Line
}

// declAt is the top-level declaration the diagnostic is in: the one that
// holds its place, or the only one on its line (a diagnostic in a comment
// above a declaration belongs to it).
func declAt(tf *token.File, f *ast.File, e compileError, at int) ast.Decl {
	var onLine []ast.Decl
	for _, d := range f.Decls {
		if within(tf, d, e, at) {
			return d
		}
		from := d.Pos()
		switch d := d.(type) {
		case *ast.FuncDecl:
			if d.Doc != nil {
				from = d.Doc.Pos()
			}
		case *ast.GenDecl:
			if d.Doc != nil {
				from = d.Doc.Pos()
			}
		}
		if tf.PositionFor(from, false).Line <= e.line && e.line <= tf.PositionFor(d.End(), false).Line {
			onLine = append(onLine, d)
		}
	}
	if len(onLine) == 1 {
		return onLine[0]
	}
	return nil
}

// specAt is the spec of a declaration the diagnostic is in, or nil.
func specAt(tf *token.File, d *ast.GenDecl, e compileError, at int) ast.Spec {
	var onLine []ast.Spec
	for _, s := range d.Specs {
		if within(tf, s, e, at) {
			return s
		}
		if tf.PositionFor(s.Pos(), false).Line <= e.line && e.line <= tf.PositionFor(s.End(), false).Line {
			onLine = append(onLine, s)
		}
	}
	if len(onLine) == 1 {
		return onLine[0]
	}
	return nil
}

// independent reports whether each constant of a group has its own values and
// none counts with iota, so that taking one out changes no other.
func independent(d *ast.GenDecl) bool {
	for _, s := range d.Specs {
		v, ok := s.(*ast.ValueSpec)
		if !ok || len(v.Values) == 0 {
			return false
		}
		for _, value := range v.Values {
			counts := false
			ast.Inspect(value, func(n ast.Node) bool {
				id, ok := n.(*ast.Ident)
				counts = counts || ok && id.Name == "iota"
				return !counts
			})
			if counts {
				return false
			}
		}
	}
	return true
}

func specDoc(s ast.Spec) *ast.CommentGroup {
	switch s := s.(type) {
	case *ast.ImportSpec:
		return s.Doc
	case *ast.ValueSpec:
		return s.Doc
	case *ast.TypeSpec:
		return s.Doc
	}
	return nil
}

// prune takes out of the work copy the declarations of the branch's test code
// that the build's diagnostics are in, and notes the functions that went. A
// diagnostic anywhere else means base itself does not build.
func (s *session) prune(errs []compileError) error {
	byFile := map[string][]compileError{}
	var files []string
	for _, e := range errs {
		rel := e.file
		if filepath.IsAbs(rel) {
			r, err := filepath.Rel(s.work, rel)
			if err != nil {
				return cannotPrune{"a diagnostic outside the work copy: " + e.String()}
			}
			rel = filepath.ToSlash(r)
		}
		if !filepath.IsLocal(rel) || !isTestCode(rel) || !strings.HasSuffix(rel, ".go") {
			return cannotPrune{"base does not build outside the branch's test code: " + e.String()}
		}
		if _, ok := byFile[rel]; !ok {
			files = append(files, rel)
		}
		byFile[rel] = append(byFile[rel], e)
	}
	if len(files) == 0 {
		return cannotPrune{"the build failed without saying where"}
	}
	for _, rel := range files {
		target := filepath.Join(s.work, filepath.FromSlash(rel))
		info, err := os.Lstat(target)
		if err != nil || !info.Mode().IsRegular() {
			return cannotPrune{"a diagnostic in a file the work copy does not hold: " + rel}
		}
		src, err := readFile(s.work, rel, info)
		if err != nil {
			return cannotPrune{err.Error()}
		}
		out, taken, err := pruneSource(rel, src, byFile[rel])
		if err != nil {
			return err
		}
		if string(out) == string(src) {
			return cannotPrune{"nothing could be taken out of " + rel}
		}
		if err := os.WriteFile(target, out, 0o600); err != nil {
			return fmt.Errorf("rewrite %s: %w", rel, err)
		}
		if s.removed[rel] == nil {
			s.removed[rel] = map[string]string{}
		}
		for name, why := range taken.funcs {
			s.removed[rel][name] = why
		}
	}
	return nil
}
