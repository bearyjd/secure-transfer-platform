package main

import (
	"context"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/scanner"
	"go/token"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

// coverageFloor is D-28 (provisional, ADR 0012): the least percentage of the
// changed lines that hold statements that tests must run. Nothing outside this
// file sets it.
const coverageFloor = 90

const (
	// testTimeout is the longest one package's tests may take.
	testTimeout = 10 * time.Minute
	// acceptanceDir holds the acceptance tests, and acceptanceTests names
	// them, as the Makefile's ACCEPTANCE_TESTS does: they judge code and
	// fail until it lands, so only make verify-acceptance runs them.
	acceptanceDir   = "tests/acceptance"
	acceptanceTests = "^Test_AT_[0-9]+$"
)

// meetsFloor reports whether ran of total lines reach the floor, without
// rounding.
func meetsFloor(ran, total int) bool { return ran*100 >= coverageFloor*total }

// percent writes part of whole to one decimal, rounded down, so that only all
// of it reads as 100.0%, and nothing under the floor reads as the floor.
func percent(part, whole int) string {
	tenths := part * 1000 / whole
	return fmt.Sprintf("%d.%d%%", tenths/10, tenths%10)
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
		var v [6]int
		fields := strings.FieldsFunc(line[colon+1:], func(r rune) bool { return r == '.' || r == ',' || r == ' ' })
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
		if line[colon+1:] != fmt.Sprintf("%d.%d,%d.%d %d %d", v[0], v[1], v[2], v[3], v[4], v[5]) {
			return nil, fmt.Errorf("coverage profile line %d is not written as a profile line is", n+2)
		}
		name := path.Base(line[:colon])
		files[name] = append(files[name], block{
			startLine: v[0], startCol: v[1], endLine: v[2], endCol: v[3], statements: v[4], count: v[5],
		})
	}
	return files, nil
}

// codeToken is one token of a file that is part of a statement's or a
// declaration's text: brackets, separators and comments alone are left out.
type codeToken struct {
	kind token.Token
	// line and col are the position in the file itself, whatever a line
	// directive says; last is the line the token ends on.
	line, col, last int
	offset          int
}

// scanCode lists the code tokens of a file, and reports whether one of its
// comments is a line directive, which moves the positions the compiler, and so
// the coverage profile, gives the code after it.
func scanCode(src []byte) (tokens []codeToken, directive bool) {
	file := token.NewFileSet().AddFile("", -1, len(src))
	var s scanner.Scanner
	s.Init(file, src, nil, scanner.ScanComments)
	for {
		pos, tok, text := s.Scan()
		if tok == token.EOF {
			return tokens, directive
		}
		at := file.PositionFor(pos, false)
		switch tok {
		case token.COMMENT:
			directive = directive || strings.HasPrefix(text, "/*line ") ||
				(at.Column == 1 && strings.HasPrefix(text, "//line "))
		case token.LBRACE, token.RBRACE, token.LPAREN, token.RPAREN, token.LBRACK, token.RBRACK,
			token.SEMICOLON, token.COMMA:
		default:
			// A raw string is on every line it spans.
			tokens = append(tokens, codeToken{
				kind: tok, line: at.Line, col: at.Column, last: at.Line + strings.Count(text, "\n"), offset: at.Offset,
			})
		}
	}
}

// bodyLines is the lines that hold code inside the body of a function, which
// are the only lines a test can run. It does not need the file to be built.
// For a file that does not parse, every line that holds code is one: nothing
// says which of them could run.
func bodyLines(src []byte) map[int]bool {
	tokens, _ := scanCode(src)
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "", src, parser.SkipObjectResolution)
	// The offsets of the bodies, braces included. Nested ones add nothing.
	var bodies [][2]int
	if err == nil {
		ast.Inspect(f, func(n ast.Node) bool {
			var body *ast.BlockStmt
			switch fn := n.(type) {
			case *ast.FuncDecl:
				body = fn.Body
			case *ast.FuncLit:
				body = fn.Body
			}
			if body == nil {
				return true
			}
			bodies = append(bodies, [2]int{
				fset.PositionFor(body.Lbrace, false).Offset, fset.PositionFor(body.Rbrace, false).Offset,
			})
			return false
		})
	}
	lines := map[int]bool{}
	next := 0
	// Both lists are in the order of the file.
	for _, t := range tokens {
		for next < len(bodies) && bodies[next][1] < t.offset {
			next++
		}
		if err == nil && (next == len(bodies) || t.offset < bodies[next][0]) {
			continue
		}
		for line := t.line; line <= t.last; line++ {
			lines[line] = true
		}
	}
	return lines
}

// profiled is a file with the blocks a coverage profile of its package gives
// it. f is nil for a file that does not parse.
type profiled struct {
	fset   *token.FileSet
	f      *ast.File
	blocks []block
}

// at is how often the innermost block with statements that holds a position
// ran, and whether any holds it.
func (p profiled) at(line, col int) (count int, held bool) {
	var inner *block
	for _, b := range p.blocks {
		if b.statements == 0 || !b.holds(line, col) {
			continue
		}
		if inner == nil || b.startLine > inner.startLine ||
			(b.startLine == inner.startLine && b.startCol > inner.startCol) {
			inner = &b
		}
	}
	if inner == nil {
		return 0, false
	}
	return inner.count, true
}

// start reports whether the block that holds the start of a statement ran, and
// whether any holds it.
func (p profiled) start(s ast.Stmt) (ran, held bool) {
	at := p.fset.PositionFor(s.Pos(), false)
	count, held := p.at(at.Line, at.Column)
	return held && count > 0, held
}

// entered reports whether what follows a colon was reached, going by the first
// block that starts after the colon and not past end: the body of a clause of a
// switch or select, or the statement a label names. The go command puts a block
// there, for an empty body too, and none over the words and expressions before
// the colon of a clause. With no such block, it was not reached.
func (p profiled) entered(colon, end token.Pos) bool {
	from, to := p.fset.PositionFor(colon, false), p.fset.PositionFor(end, false)
	var first *block
	for _, b := range p.blocks {
		after := b.startLine > from.Line || (b.startLine == from.Line && b.startCol > from.Column)
		within := b.startLine < to.Line || (b.startLine == to.Line && b.startCol <= to.Column)
		if !after || !within {
			continue
		}
		// Of two that start together, the one that ran less.
		if first == nil || b.startLine < first.startLine ||
			(b.startLine == first.startLine && (b.startCol < first.startCol ||
				(b.startCol == first.startCol && b.count < first.count))) {
			first = &b
		}
	}
	return first != nil && first.count > 0
}

// outsideBlocks judges a token of a function body that no block with statements
// holds, and reports whether the offset is in a body at all. Going out from the
// token, the first of these that applies decides:
//
//   - the words and expressions of a clause, up to its colon, ran if the
//     clause was entered;
//   - a label ran if the statement it names was reached; one at the end of a
//     block names none that a profile records;
//   - the rest of a statement after a function literal in it, where the block
//     before the literal ends, ran if the statement's start did; the nearest
//     statement whose start a block holds decides, since one around it may
//     have run when it did not.
//
// Anything else did not run: what no rule explains cannot be measured.
func (p profiled) outsideBlocks(offset int) (ran, inBody bool) {
	pos := p.fset.File(p.f.FileStart).Pos(offset)
	var path []ast.Node
	ast.Inspect(p.f, func(n ast.Node) bool {
		if n == nil || pos < n.Pos() || pos >= n.End() {
			return false
		}
		path = append(path, n)
		return true
	})
	holds := func(body *ast.BlockStmt) bool { return body != nil && body.Lbrace <= pos && pos <= body.Rbrace }
	// The first node that decides is kept; going further out only finds out
	// whether a function body holds the token.
	decided := false
	decide := func(v bool) {
		if !decided {
			ran, decided = v, true
		}
	}
	for _, n := range slices.Backward(path) {
		switch n := n.(type) {
		case *ast.FuncDecl:
			if holds(n.Body) {
				return ran, true
			}
		case *ast.FuncLit:
			if holds(n.Body) {
				return ran, true
			}
		case *ast.CaseClause:
			decide(pos <= n.Colon && p.entered(n.Colon, n.End()))
		case *ast.CommClause:
			decide(pos <= n.Colon && p.entered(n.Colon, n.End()))
		case *ast.LabeledStmt:
			decide(pos <= n.Colon && p.entered(n.Colon, n.End()))
		case *ast.BlockStmt:
			// A statement of a block that no block of the profile holds.
			decide(false)
		case ast.Stmt:
			if ran, held := p.start(n); held {
				decide(ran)
			}
		}
	}
	return false, false
}

// measure says, for each line of a file that holds code in a function body,
// whether it ran. A line ran only if every part of a statement on it did: a
// line partly run is not run. A part is judged by the innermost block that holds
// it, and one that no block holds by outsideBlocks. The word else alone is not
// a part: it holds no statement. A line of a file that does not parse did not
// run.
func measure(src []byte, blocks []block) map[int]bool {
	ran := map[int]bool{}
	p := profiled{fset: token.NewFileSet(), blocks: blocks}
	f, err := parser.ParseFile(p.fset, "", src, parser.SkipObjectResolution)
	if err != nil {
		for line := range bodyLines(src) {
			ran[line] = false
		}
		return ran
	}
	p.f = f
	tokens, _ := scanCode(src)
	for _, t := range tokens {
		if t.kind == token.ELSE {
			continue
		}
		count, held := p.at(t.line, t.col)
		run := count > 0
		if !held {
			var inBody bool
			if run, inBody = p.outsideBlocks(t.offset); !inBody {
				continue
			}
		}
		for line := t.line; line <= t.last; line++ {
			before, seen := ran[line]
			ran[line] = run && (before || !seen)
		}
	}
	return ran
}

// tally adds up the changed lines of a change.
type tally struct {
	ran, total int
	findings   []finding
}

// notRun records changed lines of one file that count as not run, and why.
func (t *tally) notRun(file string, lines []int, why string) {
	if len(lines) == 0 {
		return
	}
	t.total += len(lines)
	t.findings = append(t.findings, finding{
		file: file, line: lines[0], rule: "coverage-not-run",
		msg: fmt.Sprintf("changed line(s) %s are not run: %s", lineList(lines), why),
	})
}

// changedFile is a file whose changed lines a run of its package's tests can
// say something about.
type changedFile struct {
	name string
	// changed holds every changed line, and inBody those a function body
	// holds code on.
	changed map[int]bool
	inBody  []int
}

// coverage judges the changed lines of the change's tree and reports whether
// enough of them are run.
func coverage(ctx context.Context, r *report, head tree, req request, goTool goRunner) (bool, error) {
	var t tally
	byDir := map[string][]changedFile{}
	for _, name := range slices.Sorted(maps.Keys(req.Changed)) {
		f, ok := head.files[name]
		if !ok {
			return false, fmt.Errorf("%s has changed lines but is not in the tree", name)
		}
		count := 1 + strings.Count(string(f.src), "\n")
		c := changedFile{name: name, changed: map[int]bool{}}
		for _, lines := range req.Changed[name] {
			if lines[1] > count {
				return false, fmt.Errorf("%s has changed lines %d to %d but only %d lines", name, lines[0], lines[1], count)
			}
			for line := lines[0]; line <= lines[1]; line++ {
				c.changed[line] = true
			}
		}
		body := bodyLines(f.src)
		for _, line := range slices.Sorted(maps.Keys(c.changed)) {
			if body[line] {
				c.inBody = append(c.inBody, line)
			}
		}
		if len(c.inBody) == 0 {
			continue
		}
		_, directive := scanCode(f.src)
		dir := path.Dir(name)
		switch {
		case f.outside != "":
			t.notRun(name, c.inBody, f.outside)
		case !f.built:
			t.notRun(name, c.inBody, "this platform does not build the file")
		case directive:
			t.notRun(name, c.inBody, "the file has a line directive, so a profile cannot be matched to its lines")
		case strings.Contains(dir, "..."):
			t.notRun(name, c.inBody, "the go command reads the directory's name as a pattern")
		default:
			byDir[dir] = append(byDir[dir], c)
		}
	}
	testsFail := false
	for _, dir := range slices.Sorted(maps.Keys(byDir)) {
		files := byDir[dir]
		output, status, profile, err := runCovered(ctx, head.root, dir, goTool)
		if err != nil {
			return false, err
		}
		if status != 0 {
			testsFail = true
			t.findings = append(t.findings, finding{
				file: files[0].name, line: files[0].inBody[0], rule: "coverage-tests-fail",
				msg: fmt.Sprintf("the tests of %s fail (go test exited %d), so its changed lines cannot be judged", dir, status),
			})
			r.say("verify-quality: coverage: go test of %s exited %d:", dir, status)
			r.quote(output)
			for _, c := range files {
				t.notRun(c.name, c.inBody, "the tests of "+dir+" fail")
			}
			continue
		}
		blocks := map[string][]block{}
		if profile != nil {
			if blocks, err = parseProfile(profile); err != nil {
				return false, fmt.Errorf("the tests of %s: %w", dir, err)
			}
		}
		for _, c := range files {
			own := blocks[path.Base(c.name)]
			if len(own) == 0 {
				t.notRun(c.name, c.inBody, "the coverage profile of "+dir+" says nothing about the file")
				continue
			}
			ran := measure(head.files[c.name].src, own)
			var missed []int
			for _, line := range slices.Sorted(maps.Keys(ran)) {
				switch {
				case !c.changed[line]:
				case ran[line]:
					t.ran++
					t.total++
				default:
					missed = append(missed, line)
				}
			}
			t.notRun(c.name, missed, "no test of "+dir+" runs them")
		}
	}
	sortFindings(t.findings)
	for _, f := range t.findings {
		r.say("%s", f)
	}
	if t.total == 0 {
		r.say("verify-quality: coverage: no changed line of Go outside test files holds a statement; nothing to measure")
		return !testsFail, nil
	}
	r.say("verify-quality: coverage: %d of %d changed line(s) that hold statements are run (%s); the floor is %d%% (D-28)",
		t.ran, t.total, percent(t.ran, t.total), coverageFloor)
	return !testsFail && meetsFloor(t.ran, t.total), nil
}

// runCovered runs the tests of the package in dir once, with the race
// detector, and returns what they printed, the exit status and the coverage
// profile, nil if the run wrote none.
func runCovered(ctx context.Context, root, dir string, goTool goRunner) (output string, status int, profile []byte, err error) {
	tmp, err := os.MkdirTemp("", "quality-")
	if err != nil {
		return "", 0, nil, fmt.Errorf("create a temporary directory: %w", err)
	}
	defer func() {
		if rerr := os.RemoveAll(tmp); rerr != nil && err == nil {
			err = fmt.Errorf("remove %s: %w", tmp, rerr)
		}
	}()
	name := filepath.Join(tmp, "cover.out")
	args := []string{"test", "-race", "-count=1", "-timeout", testTimeout.String(),
		"-covermode=atomic", "-coverprofile=" + name}
	if dir == acceptanceDir || strings.HasPrefix(dir, acceptanceDir+"/") {
		args = append(args, "-skip", acceptanceTests)
	}
	target := "."
	if dir != "." {
		target = "./" + dir
	}
	// Beyond the tests' own limit, for a build that hangs.
	ctx, cancel := context.WithTimeout(ctx, testTimeout+5*time.Minute)
	defer cancel()
	stdout, stderr, status, err := goTool(ctx, root, append(args, target)...)
	if err != nil {
		return "", 0, nil, fmt.Errorf("run the tests of %s: %w", dir, err)
	}
	output = string(stdout) + string(stderr)
	profile, err = readCapped(name, maxOutput)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return output, status, nil, nil
	case err != nil:
		return "", 0, nil, fmt.Errorf("read the coverage profile of %s: %w", dir, err)
	}
	return output, status, profile, nil
}
