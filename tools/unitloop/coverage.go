package main

import (
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/scanner"
	"go/token"
	"io/fs"
	"maps"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

// block is one entry of a coverage profile: the statements from one position,
// included, to another, not included, and how often they ran.
type block struct {
	startLine, startCol, endLine, endCol int
	statements, count                    int
}

func (b block) holds(line, col int) bool {
	after := line > b.startLine || (line == b.startLine && col >= b.startCol)
	before := line < b.endLine || (line == b.endLine && col < b.endCol)
	return after && before
}

// parseProfile reads a coverage profile of one package, as go test
// -coverprofile writes it, and returns its blocks by file name. The profile is
// written by a process that runs the change's code, so anything unexpected
// fails.
func parseProfile(data []byte) (map[string][]block, error) {
	lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	switch lines[0] {
	case "mode: set", "mode: count", "mode: atomic":
	default:
		return nil, errors.New("the coverage profile does not start with its mode")
	}
	files := map[string][]block{}
	for n, line := range lines[1:] {
		// file.go:line.column,line.column statements count
		colon := strings.LastIndex(line, ":")
		if colon < 1 {
			return nil, fmt.Errorf("coverage profile line %d names no file", n+2)
		}
		name := path.Base(line[:colon])
		fields := strings.FieldsFunc(line[colon+1:], func(r rune) bool { return r == '.' || r == ',' || r == ' ' })
		var v [6]int
		if len(fields) != len(v) {
			return nil, fmt.Errorf("coverage profile line %d does not have six numbers", n+2)
		}
		for i, f := range fields {
			x, err := strconv.Atoi(f)
			if err != nil || x < 0 {
				return nil, fmt.Errorf("coverage profile line %d: %q is not a count", n+2, f)
			}
			v[i] = x
		}
		b := block{startLine: v[0], startCol: v[1], endLine: v[2], endCol: v[3], statements: v[4], count: v[5]}
		if line[colon+1:] != fmt.Sprintf("%d.%d,%d.%d %d %d", v[0], v[1], v[2], v[3], v[4], v[5]) {
			return nil, fmt.Errorf("coverage profile line %d is not written as a profile line is", n+2)
		}
		files[name] = append(files[name], b)
	}
	return files, nil
}

// fileCoverage is what a run says about the changed lines of one file.
type fileCoverage struct {
	// measured is the number of changed lines that hold statements, and
	// notRun the ones among them with a statement that did not run.
	measured int
	notRun   []int
	// unmeasured is why the file's changed lines cannot be measured, or "".
	unmeasured string
}

// significant is whether a token is part of a statement's text. Brackets and
// separators alone do not make a line one that can run.
func significant(t token.Token) bool {
	switch t {
	case token.LBRACE, token.RBRACE, token.LPAREN, token.RPAREN, token.LBRACK, token.RBRACK,
		token.SEMICOLON, token.COMMA, token.COMMENT, token.EOF:
		return false
	}
	return true
}

// lineDirective is whether a comment moves the positions the compiler, and so
// the coverage profile, gives the code after it.
func lineDirective(comment string, column int) bool {
	return strings.HasPrefix(comment, "/*line ") || (column == 1 && strings.HasPrefix(comment, "//line "))
}

// hasStatements is whether a file has a function with something in it.
func hasStatements(name string, src []byte) (bool, error) {
	f, err := parser.ParseFile(token.NewFileSet(), name, src, parser.SkipObjectResolution)
	if err != nil {
		return false, fmt.Errorf("parse %s: %w", name, err)
	}
	found := false
	ast.Inspect(f, func(n ast.Node) bool {
		var body *ast.BlockStmt
		switch fn := n.(type) {
		case *ast.FuncDecl:
			body = fn.Body
		case *ast.FuncLit:
			body = fn.Body
		}
		found = found || (body != nil && len(body.List) > 0)
		return !found
	})
	return found, nil
}

// measure works out which changed lines of one file ran. A line can run if
// part of a statement on it is in a block of the profile, and it ran only if
// every such part's block did: a line partly run is not run. The innermost
// block that holds a position is the one that counts for it.
func measure(name string, src []byte, blocks []block, changed [][]int) fileCoverage {
	statements, err := hasStatements(name, src)
	switch {
	case err != nil:
		return fileCoverage{unmeasured: "it does not parse"}
	case statements && len(blocks) == 0:
		return fileCoverage{unmeasured: "the coverage profile says nothing about it"}
	}
	isChanged := func(line int) bool {
		return slices.ContainsFunc(changed, func(r []int) bool { return r[0] <= line && line <= r[1] })
	}
	// ran holds each line that can run, and whether it did.
	ran := map[int]bool{}
	fset := token.NewFileSet()
	file := fset.AddFile(name, -1, len(src))
	var s scanner.Scanner
	s.Init(file, src, nil, scanner.ScanComments)
	for {
		pos, tok, text := s.Scan()
		if tok == token.EOF {
			break
		}
		at := file.PositionFor(pos, false)
		if tok == token.COMMENT && lineDirective(text, at.Column) {
			return fileCoverage{unmeasured: "it has a line directive"}
		}
		if !significant(tok) {
			continue
		}
		inner := -1
		for i, b := range blocks {
			if b.statements == 0 || !b.holds(at.Line, at.Column) {
				continue
			}
			if inner < 0 || b.startLine > blocks[inner].startLine ||
				(b.startLine == blocks[inner].startLine && b.startCol > blocks[inner].startCol) {
				inner = i
			}
		}
		if inner < 0 {
			continue
		}
		// A raw string is on every line it spans.
		for line := at.Line; line <= at.Line+strings.Count(text, "\n"); line++ {
			if !isChanged(line) {
				continue
			}
			before, seen := ran[line]
			ran[line] = blocks[inner].count > 0 && (before || !seen)
		}
	}
	c := fileCoverage{measured: len(ran)}
	for _, line := range slices.Sorted(maps.Keys(ran)) {
		if !ran[line] {
			c.notRun = append(c.notRun, line)
		}
	}
	return c
}

// lineList writes sorted line numbers as "3, 5-7".
func lineList(lines []int) string {
	var parts []string
	for i := 0; i < len(lines); {
		j := i
		for j+1 < len(lines) && lines[j+1] == lines[j]+1 {
			j++
		}
		if i == j {
			parts = append(parts, strconv.Itoa(lines[i]))
		} else {
			parts = append(parts, fmt.Sprintf("%d-%d", lines[i], lines[j]))
		}
		i = j + 1
	}
	return strings.Join(parts, ", ")
}

// percent writes part of whole to one decimal, rounded down, so that only all
// of it reads as 100.0%.
func percent(part, whole int) string {
	tenths := part * 1000 / whole
	return fmt.Sprintf("%d.%d%%", tenths/10, tenths%10)
}

func lineTotal(ranges [][]int) int {
	n := 0
	for _, r := range ranges {
		n += r[1] - r[0] + 1
	}
	return n
}

// reportCoverage says which changed lines of the package the run reached, and
// which changed lines it says nothing about.
func reportCoverage(r *report, root, pkg, base string, changed map[string][][]int, v verdict) error {
	var here []string
	elsewhere := map[string]bool{}
	outside := 0
	for _, name := range slices.Sorted(maps.Keys(changed)) {
		if path.Dir(name) == pkg {
			here = append(here, name)
		} else {
			elsewhere[path.Dir(name)] = true
			outside += lineTotal(changed[name])
		}
	}
	defer func() {
		if outside > 0 {
			r.say("unit-check: not measured here: %d changed line(s) of Go outside %s, in: %s",
				outside, pkg, strings.Join(slices.Sorted(maps.Keys(elsewhere)), " "))
		}
	}()
	switch {
	case len(here) == 0:
		r.say("unit-check: coverage: no Go source line of %s changed since %s", pkg, base)
		return nil
	case !v.ran:
		r.say("unit-check: coverage: not measured, the tests were not run")
		return nil
	case v.profile == nil:
		r.say("unit-check: coverage: not measured, the run wrote no profile")
		return nil
	}
	profile, err := parseProfile(v.profile)
	if err != nil {
		return err
	}
	if len(profile) == 0 && !v.finished() {
		r.say("unit-check: coverage: not measured, the failed run recorded none (a build that failed, or a panic)")
		return nil
	}
	ctx := buildContext()
	dir := filepath.Join(root, filepath.FromSlash(pkg))
	measured, ran, skippedLines := 0, 0, 0
	var detail []string
	for _, name := range here {
		file := path.Base(name)
		src, err := readSource(filepath.Join(dir, file))
		if errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("%s has changed lines but is not in the tree", name)
		}
		if err != nil {
			return err
		}
		built, err := ctx.MatchFile(dir, file)
		var c fileCoverage
		switch {
		case err != nil:
			c.unmeasured = "its build constraints cannot be read"
		case !built:
			c.unmeasured = "it is not built on this platform"
		default:
			c = measure(name, src, profile[file], changed[name])
		}
		if c.unmeasured != "" {
			skippedLines += lineTotal(changed[name])
			detail = append(detail, fmt.Sprintf("  %s: not measured: %s", name, c.unmeasured))
			continue
		}
		measured += c.measured
		ran += c.measured - len(c.notRun)
		if len(c.notRun) > 0 {
			detail = append(detail, fmt.Sprintf("  %s: not run: line(s) %s", name, lineList(c.notRun)))
		}
	}
	switch {
	case measured > 0:
		r.say("unit-check: coverage of changed lines in %s since %s: %d of %d run by this package's tests (%s)",
			pkg, base, ran, measured, percent(ran, measured))
	case skippedLines == 0:
		r.say("unit-check: coverage of changed lines in %s since %s: none of them holds a statement", pkg, base)
	default:
		r.say("unit-check: coverage of changed lines in %s since %s: no figure", pkg, base)
	}
	if skippedLines > 0 {
		r.say("unit-check: coverage: %d changed line(s) of %s are not measured", skippedLines, pkg)
	}
	for _, d := range detail {
		r.say("%s", d)
	}
	return nil
}
