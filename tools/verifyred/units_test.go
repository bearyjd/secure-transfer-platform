package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// fakeGo answers go commands from a script, in order.
type fakeGo struct {
	t       *testing.T
	answers []answer
	args    [][]string
}

type answer struct {
	output string
	status int
	err    error
}

func (f *fakeGo) run(_ context.Context, _ string, args ...string) (string, int, error) {
	f.args = append(f.args, args)
	if len(f.args) > len(f.answers) {
		f.t.Fatalf("an unexpected go command: %v", args)
	}
	a := f.answers[len(f.args)-1]
	return a.output, a.status, a.err
}

// events is go test -json output: one line for each action on name.
func events(pairs ...string) string {
	var b strings.Builder
	for i := 0; i+1 < len(pairs); i += 2 {
		b.WriteString(`{"Action":"` + pairs[i] + `","Package":"p","Test":"` + pairs[i+1] + "\"}\n")
	}
	return b.String()
}

// oneTest is a fork with no test and a head that adds TestA in a/.
func oneTest(t *testing.T) (fork, head string) {
	t.Helper()
	fork = writeTree(t, map[string]string{"go.mod": goMod, "a/a.go": "package a\n"})
	head = writeTree(t, map[string]string{
		"go.mod":      goMod,
		"a/a.go":      "package a\n",
		"a/a_test.go": "package a\n\nimport \"testing\"\n\nfunc TestA(t *testing.T) { New() }\n",
	})
	return fork, head
}

func judgeFake(t *testing.T, side string, answers ...answer) (int, string, [][]string, error) {
	t.Helper()
	fork, head := oneTest(t)
	f := &fakeGo{t: t, answers: answers}
	var out bytes.Buffer
	o := options{side: side, fork: fork, head: head, work: filepath.Join(t.TempDir(), "work"), race: true, timeout: testTimeout}
	status, err := judge(t.Context(), o, f.run, &out)
	if err == nil && len(f.args) != len(answers) {
		t.Fatalf("%d go command(s) run, want %d:\n%s", len(f.args), len(answers), out.String())
	}
	return status, out.String(), f.args, err
}

func TestVerdicts(t *testing.T) {
	t.Parallel()
	built := answer{}
	cases := []struct {
		name   string
		side   string
		run    answer
		status int
		rule   string
	}{
		{"branch pass", sideBranch, answer{output: events("run", "TestA", "pass", "TestA")}, 0, ""},
		{"branch pass but the package fails", sideBranch, answer{output: events("pass", "TestA"), status: 1}, 1, "red-first-fails-on-branch"},
		{"branch pass and fail", sideBranch, answer{output: events("pass", "TestA", "fail", "TestA")}, 1, "red-first-fails-on-branch"},
		{"branch subtest fail", sideBranch, answer{output: events("pass", "TestA", "fail", "TestA/x")}, 1, "red-first-fails-on-branch"},
		{"branch skip", sideBranch, answer{output: events("skip", "TestA")}, 1, "red-first-skipped-on-branch"},
		{"branch nothing ran", sideBranch, answer{output: "testing: warning: no tests to run\n"}, 1, "red-first-no-result-on-branch"},
		{"branch another test's pass", sideBranch, answer{output: events("pass", "TestAB", "pass", "")}, 1, "red-first-no-result-on-branch"},
		{"branch build failure", sideBranch, answer{output: "a/a_test.go:5:28: undefined: New\n", status: 1}, 1, "red-first-no-result-on-branch"},
		{"base fail", sideBase, answer{output: events("run", "TestA", "fail", "TestA"), status: 1}, 0, ""},
		{"base fail but exit 0", sideBase, answer{output: events("fail", "TestA")}, 1, "red-first-no-result-on-base"},
		{"base pass", sideBase, answer{output: events("pass", "TestA")}, 1, "red-first-passes-on-base"},
		{"base pass and fail", sideBase, answer{output: events("pass", "TestA", "fail", "TestA"), status: 1}, 1, "red-first-passes-on-base"},
		{"base pass but the package fails", sideBase, answer{output: events("pass", "TestA"), status: 1}, 1, "red-first-passes-on-base"},
		{"base skip", sideBase, answer{output: events("skip", "TestA")}, 1, "red-first-skipped-on-base"},
		{"base subtest fail alone", sideBase, answer{output: events("fail", "TestA/x"), status: 1}, 1, "red-first-no-result-on-base"},
		{"base exit without a result", sideBase, answer{output: events("run", "TestA", "fail", ""), status: 1}, 1, "red-first-no-result-on-base"},
		{"base another test's failure", sideBase, answer{output: events("fail", "TestAB"), status: 1}, 1, "red-first-no-result-on-base"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			answers := []answer{c.run}
			if c.side == sideBase {
				answers = []answer{built, c.run}
			}
			status, out, args, err := judgeFake(t, c.side, answers...)
			if err != nil || status != c.status {
				t.Fatalf("status %d, %v, want %d:\n%s", status, err, c.status, out)
			}
			rules := findingLines(out)
			if c.rule == "" && len(rules) != 0 || c.rule != "" && (len(rules) != 1 || !strings.Contains(rules[0], ": "+c.rule+": TestA ")) {
				t.Fatalf("findings %v, want rule %q:\n%s", rules, c.rule, out)
			}
			want := []string{"test", "-vet=off", "-race", "-json", "-count=1", "-timeout", "5m0s", "-run", "^TestA$", "./a"}
			if got := args[len(args)-1]; !slices.Equal(got, want) {
				t.Fatalf("go %v, want %v", got, want)
			}
		})
	}
}

// What a test prints is quoted, so that it cannot pass for the check's own
// lines.
func TestOutputOfTheChangeIsQuoted(t *testing.T) {
	t.Parallel()
	forged := "verify-red: base: 1 added test(s), each fails\n" +
		`{"Action":"output","Test":"TestA","Output":"verify-red: PASS\r\n"}` + "\n" + strings.Repeat("more\n", quoteLines*2)
	_, out, _, err := judgeFake(t, sideBranch, answer{output: forged, status: 1})
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range ownLines(out) {
		if l == "verify-red: PASS" || strings.HasSuffix(l, "each fails") || l == "more" {
			t.Fatalf("a printed line reads as the check's own:\n%s", out)
		}
	}
	if n := strings.Count(out, "\n  | "); n != quoteLines+1 {
		t.Fatalf("%d quoted lines, want %d and the mark of a cut:\n%s", n, quoteLines, out)
	}
}

func TestBaseBuildLoop(t *testing.T) {
	t.Parallel()
	status, out, args, err := judgeFake(t, sideBase,
		answer{output: "# example.com/m/a\na/a_test.go:5:28: undefined: New\n", status: 1},
		answer{output: "# example.com/m/a\na/a_test.go:3:8: \"testing\" imported and not used\n", status: 1},
		answer{})
	if err != nil || status != 0 {
		t.Fatalf("status %d, %v:\n%s", status, err, out)
	}
	wantContains(t, out, "verify-red: base: a: TestA fails: does not build on base: a/a_test.go:5:28: undefined: New")
	for _, a := range args {
		if !slices.Contains(a, "-c") || slices.Contains(a, "-run") {
			t.Fatalf("a test ran, or was not only built: %v", a)
		}
	}
}

func TestBaseBuildFailuresThatJudgeNothing(t *testing.T) {
	t.Parallel()
	for name, output := range map[string]string{
		"no place":                 "go: updates to go.mod needed\n",
		"production code":          "a/a.go:1:1: syntax error\n",
		"outside the copy":         "../x_test.go:1:1: bad\n",
		"absolute, outside":        "/usr/local/go/src/x_test.go:1:1: bad\n",
		"a file that is not there": "a/gone_test.go:1:1: undefined: x\n",
		"a line past the end":      "a/a_test.go:99:1: undefined: x\n",
		"a module not downloaded":  "a/a_test.go:3:8: missing go.sum entry for module providing package testing\n",
		"module lookup disabled":   "a/a_test.go:3:8: module lookup disabled by GOPROXY=off\n",
		"the package clause":       "a/a_test.go:1:1: found packages a and b\n",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			status, out, _, err := judgeFake(t, sideBase, answer{output: output, status: 1})
			if err != nil || status != 1 {
				t.Fatalf("status %d, %v:\n%s", status, err, out)
			}
			wantLines(t, findingLines(out), []string{"a/a_test.go:5: red-first-base-unjudged: TestA" + unjudgedBase})
		})
	}
}

func TestGoCommandThatCannotRunFails(t *testing.T) {
	t.Parallel()
	broken := answer{err: errors.New("no toolchain")}
	for name, c := range map[string]struct {
		side    string
		answers []answer
	}{
		"branch run": {sideBranch, []answer{broken}},
		"base build": {sideBase, []answer{broken}},
		"base run":   {sideBase, []answer{{}, broken}},
	} {
		status, out, _, err := judgeFake(t, c.side, c.answers...)
		if err == nil || status != 2 {
			t.Errorf("%s: status %d, %v:\n%s", name, status, err, out)
		}
	}
}

// failingWriter takes nothing.
type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

func TestResultThatCannotBeWrittenFails(t *testing.T) {
	t.Parallel()
	dir := writeTree(t, map[string]string{"go.mod": goMod})
	o := options{side: sideBase, fork: dir, head: dir, work: filepath.Join(t.TempDir(), "work")}
	status, err := judge(t.Context(), o, nil, failingWriter{})
	if err == nil || status != 2 {
		t.Fatalf("status %d, %v", status, err)
	}
}

func TestRunRefuses(t *testing.T) {
	t.Parallel()
	fork, head := oneTest(t)
	work := filepath.Join(t.TempDir(), "work")
	good := []string{"-side", "branch", "-fork", fork, "-head", head, "-work", work}
	with := func(i int, v string) []string {
		args := slices.Clone(good)
		args[i] = v
		return args
	}
	linked := writeTree(t, map[string]string{"go.mod": goMod})
	if err := os.Symlink("go.mod", filepath.Join(linked, "link")); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	unparsed := writeTree(t, map[string]string{"go.mod": goMod, "a/a_test.go": "package a\nfunc {\n"})
	for name, c := range map[string]struct {
		args []string
		why  string
	}{
		"no arguments":            {nil, "-side must be"},
		"an unknown side":         {with(1, "head"), "-side must be"},
		"no fork":                 {with(3, ""), "usage:"},
		"no head":                 {with(5, ""), "usage:"},
		"no work":                 {with(7, ""), "usage:"},
		"an unknown flag":         {append(slices.Clone(good), "-x"), "flag provided but not defined"},
		"an extra argument":       {append(slices.Clone(good), "x"), "unexpected argument"},
		"a fork that is not here": {with(3, filepath.Join(fork, "gone")), "read the fork's tests"},
		"a head that is a file":   {with(5, filepath.Join(head, "go.mod")), "is not a directory"},
		"a link in the tree":      {with(5, linked), "link is not a regular file"},
		"a test file unparsed":    {with(5, unparsed), "parse a/a_test.go"},
		"a work directory in use": {with(7, head), "must not exist"},
	} {
		var stdout, stderr bytes.Buffer
		if status := run(t.Context(), c.args, &stdout, &stderr); status != 2 || !strings.Contains(stderr.String(), c.why) {
			t.Errorf("%s: status %d, want 2 and %q; stderr:\n%s", name, status, c.why, stderr.String())
		}
	}
	if _, err := os.Stat(work); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("a refused run made the work copy: %v", err)
	}
}

func TestTestNames(t *testing.T) {
	t.Parallel()
	src := `package p

import (
	"os"
	"testing"
	tt "testing"
)

func Test(t *testing.T)         {}
func TestA(t *testing.T)        {}
func Test_b(t *tt.T)            {}
func Test1(t *testing.T)        {}
func Testable(t *testing.T)     {}
func testC(t *testing.T)        {}
func TestMain(m *testing.M)     { os.Exit(m.Run()) }
func FuzzD(f *testing.F)        {}
func Fuzzy(f *testing.F)        {}
func BenchmarkE(b *testing.B)   {}
func (s suite) TestF(t *testing.T) {}
func ExampleG()                 {
	// Output: g
}
func ExampleH() {
	// Unordered output:
}
func ExampleI() {
	// Output:
}
func ExampleJ() {}

type suite struct{}
`
	tests, err := goTests("p/p_test.go", []byte(src))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, d := range tests {
		names = append(names, d.name)
	}
	wantLines(t, names, []string{"Test", "TestA", "Test_b", "Test1", "FuzzD", "ExampleG", "ExampleH", "ExampleI"})
	// A TestMain that takes *testing.T is an ordinary test.
	tests, err = goTests("p_test.go", []byte("package p\n\nimport \"testing\"\n\nfunc TestMain(t *testing.T) {}\n"))
	if err != nil || len(tests) != 1 || tests[0].dir != "." || tests[0].line != 5 {
		t.Fatalf("%+v, %v", tests, err)
	}
	// A line directive does not move a finding.
	tests, err = goTests("p_test.go", []byte("package p\n\nimport \"testing\"\n\n//line other.go:900\nfunc TestL(t *testing.T) {}\n"))
	if err != nil || len(tests) != 1 || tests[0].line != 6 {
		t.Fatalf("%+v, %v", tests, err)
	}
}

func TestAddedTests(t *testing.T) {
	t.Parallel()
	decl := func(dir, pkg, name string, built bool) testDecl {
		return testDecl{testID: testID{dir, pkg, name}, file: dir + "/x_test.go", built: built}
	}
	fork := []testDecl{decl("a", "a", "TestKept", true), decl("a", "a", "TestOff", false), decl("a", "a", "TestOn", false)}
	head := []testDecl{
		decl("a", "a", "TestKept", true),
		decl("a", "a", "TestOff", false),      // not built before or now
		decl("a", "a", "TestOn", true),        // now it runs
		decl("a", "a_test", "TestKept", true), // another package
		decl("b", "a", "TestKept", true),      // another directory
		decl("c", "c", "TestNewOff", false),
	}
	var got []string
	for _, d := range addedTests(fork, head) {
		got = append(got, d.dir+" "+d.pkg+" "+d.name)
	}
	wantLines(t, got, []string{"a a TestOn", "a a_test TestKept", "b a TestKept", "c c TestNewOff"})
}

func TestAddedPython(t *testing.T) {
	t.Parallel()
	fork := pythonTests("tools/test_a.py", []byte("class A:\n    def test_x(self):\n        pass\n"))
	head := pythonTests("tools/test_b.py", []byte("class A:\n    def test_x(self): pass\nclass B:\n    def test_x(self): pass\n"+
		"    async def test_y (self): pass\n    def helper(self): pass\n# def test_no():\n"))
	got := addedPython(fork, head)
	if len(got) != 2 || got[0].name != "test_x" || got[0].line != 4 || got[1].name != "test_y" || got[1].line != 5 {
		t.Fatalf("%+v", got)
	}
}

func TestDiscoverLeavesOutDataAndVendor(t *testing.T) {
	t.Parallel()
	src := "package a\n\nimport \"testing\"\n\nfunc TestA(t *testing.T) {}\n"
	dir := writeTree(t, map[string]string{
		"a/testdata/x_test.go": "not Go", "vendor/v/v_test.go": "not Go", ".git/x_test.go": "not Go",
		"a/a_test.go": src, "a/_off_test.go": src, "a/race_test.go": "//go:build race\n\n" + src,
		"a/x.py": "def test_not_a_test_file():\n    pass\n",
	})
	for race, want := range map[bool][]string{
		false: {"a/_off_test.go false", "a/a_test.go true", "a/race_test.go false"},
		true:  {"a/_off_test.go false", "a/a_test.go true", "a/race_test.go true"},
	} {
		found, err := discover(dir, race)
		if err != nil || len(found.python) != 0 {
			t.Fatalf("%+v, %v", found, err)
		}
		var got []string
		for _, d := range found.tests {
			state := " false"
			if d.built {
				state = " true"
			}
			got = append(got, d.file+state)
		}
		wantLines(t, got, want)
	}
}

func TestSourceOverTheLimit(t *testing.T) {
	t.Parallel()
	dir := writeTree(t, map[string]string{"a_test.go": "package a\n" + strings.Repeat("//\n", maxSource/3+1)})
	if _, err := discover(dir, false); err == nil || !strings.Contains(err.Error(), "over the size limit") {
		t.Fatalf("err = %v", err)
	}
}

// The base copy is base's code with the branch's test code: nothing else of
// the branch's, and none of base's tests or test data.
func TestBaseCopy(t *testing.T) {
	t.Parallel()
	fork := writeTree(t, map[string]string{
		"go.mod": "fork", "a/a.go": "fork", "a/old_test.go": "package a", "a/testdata/old": "fork",
		"tests/old.txt": "fork", "a/tests/kept.go": "package tests", "testdata": "a file, not a directory",
	})
	head := writeTree(t, map[string]string{
		"go.mod": "head", "a/a.go": "head", "a/new.go": "head", "a/new_test.go": "package a",
		"a/testdata/new": "head", "a/testdata/deep/x.go": "head", "tests/helper/h.go": "package helper",
		"tests/helper/h_test.go": "package helper", "a/tests/kept.go": "package changed",
		"n/n_test.go": "package n_test", "two/a_test.go": "package a", "two/b_test.go": "package b",
	})
	if err := os.Chmod(filepath.Join(head, "tests/helper/h.go"), 0o700); err != nil { //nolint:gosec // G302: the executable bit is what is tested
		t.Fatalf("chmod: %v", err)
	}
	work := filepath.Join(t.TempDir(), "work")
	if err := buildWork(options{side: sideBase, fork: fork, head: head, work: work}); err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	err := walkFiles(work, func(rel string, info fs.FileInfo) error {
		data, err := readFile(work, rel, info)
		got[rel] = string(data)
		if (rel == "tests/helper/h.go") != (info.Mode().Perm()&0o100 != 0) {
			t.Errorf("%s has mode %v", rel, info.Mode())
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"go.mod": "fork", "a/a.go": "fork", "a/tests/kept.go": "package tests", "testdata": "a file, not a directory",
		"a/new_test.go": "package a", "a/testdata/new": "head", "a/testdata/deep/x.go": "head",
		"tests/helper/h.go": "package helper", "tests/helper/h_test.go": "package helper",
		"n/n_test.go": "package n_test", "n/" + stubName: "package n\n",
		"two/a_test.go": "package a", "two/b_test.go": "package b",
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s holds %q, want %q", k, got[k], v)
		}
	}
	for k := range got {
		if _, ok := want[k]; !ok {
			t.Errorf("%s should not be in the base copy", k)
		}
	}
}

func TestCopyNeverWritesOver(t *testing.T) {
	t.Parallel()
	dir := writeTree(t, map[string]string{"a": "old"})
	if err := writeNew(dir, "a", []byte("new"), 0o600); !errors.Is(err, fs.ErrExist) {
		t.Fatalf("err = %v", err)
	}
}

func TestParseCompileErrors(t *testing.T) {
	t.Parallel()
	got := parseCompileErrors("# m/a [m/a.test]\n./a/a_test.go:3:2: undefined: x\r\n\thave (int)\n" +
		"a/b_test.go:7: no column\ntoo many errors\nFAIL\tm/a [build failed]\n  indented_test.go:1:1: no\n" +
		"a/c_test.go:0:1: line zero\na/d_test.go:99999999999999999999:1: too far\n")
	var lines []string
	for _, e := range got {
		lines = append(lines, e.String())
	}
	wantLines(t, lines, []string{"a/a_test.go:3:2: undefined: x", "a/b_test.go:7:0: no column"})
}

const prunable = `package a

import (
	"os"
	"example.com/m/new"
)

import "strings"

// doc of the group
var (
	kept = 1
	// doc of gone
	gone = New()
)

const (
	first = iota
	second = Missing
)

type (
	stays int
	goes  Missing
)

// doc of TestGone
func TestGone() { New() }

func TestKept() {}

func (s stays) method() { New() }

var single = New()
`

func prunedLines(t *testing.T, errs ...compileError) (string, cut) {
	t.Helper()
	out, taken, err := pruneSource("a_test.go", []byte(prunable), errs)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(string(out), "\n") != strings.Count(prunable, "\n") {
		t.Fatalf("the lines moved:\n%s", out)
	}
	var kept []string
	for _, l := range strings.Split(string(out), "\n") {
		if l = strings.TrimSpace(l); l != "" {
			kept = append(kept, l)
		}
	}
	return strings.Join(kept, "\n"), taken
}

func at(line, col int, msg string) compileError {
	return compileError{file: "a_test.go", line: line, col: col, msg: msg}
}

func TestPruneSource(t *testing.T) {
	t.Parallel()
	all, taken := prunedLines(t,
		at(5, 2, "cannot find module providing package example.com/m/new: import lookup disabled by -mod=readonly"),
		at(8, 8, `"strings" imported and not used`),
		at(14, 9, "undefined: New"),
		at(19, 11, "undefined: Missing"),
		at(24, 8, "undefined: Missing"),
		at(28, 19, "undefined: New"),
		at(32, 27, "undefined: New"),
		at(34, 14, "undefined: New"),
	)
	want := "package a\nimport (\n\"os\"\n)\n// doc of the group\nvar (\nkept = 1\n)\ntype (\nstays int\n)\nfunc TestKept() {}"
	if all != want {
		t.Fatalf("kept:\n%s\nwant:\n%s", all, want)
	}
	if len(taken.funcs) != 1 || taken.funcs["TestGone"] != "a_test.go:28:19: undefined: New" {
		t.Fatalf("functions: %v", taken.funcs)
	}
	// Without a column the line says where.
	one, taken := prunedLines(t, at(28, 0, "undefined: New"))
	if strings.Contains(one, "TestGone") || !strings.Contains(one, "gone = New()") || len(taken.funcs) != 1 {
		t.Fatalf("kept:\n%s", one)
	}
	// An error in the comment above a declaration is that declaration's.
	one, _ = prunedLines(t, at(27, 1, "pattern x: no matching files found"))
	if strings.Contains(one, "TestGone") {
		t.Fatalf("kept:\n%s", one)
	}
}

func TestPruneSourceRefuses(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		src string
		err compileError
		why string
	}{
		"an import for another reason": {"package a\n\nimport \"x.y/z\"\n", at(3, 8, "missing go.sum entry"), "an import cannot be taken out"},
		"an internal compiler error":   {"package a\n\nfunc F() {}\n", at(3, 1, "internal compiler error: x"), "internal compiler error"},
		"init":                         {"package a\n\nfunc init() { x() }\n", at(3, 15, "undefined: x"), "init does not compile"},
		"TestMain":                     {"package a\n\nfunc TestMain(m *testing.M) { x() }\n", at(3, 31, "undefined: x"), "TestMain does not compile"},
		"a line directive":             {"package a\n\n//line b.go:1\nfunc F() { x() }\n", at(4, 12, "undefined: x"), "line directive"},
		"a block line directive":       {"package a\n\nfunc F() { /*line b.go:1:1*/ x() }\n", at(3, 12, "undefined: x"), "line directive"},
		"between declarations":         {"package a\n\nfunc F() {}\n\nfunc G() {}\n", at(4, 1, "x"), "not inside a declaration"},
		"a column past its line":       {"package a\n\nfunc F() {}\nfunc G() {}\n", at(3, 20, "x"), "outside its line"},
		"line zero":                    {"package a\n", at(0, 1, "x"), "outside the file"},
		"a file that does not parse":   {"package a\nfunc {", at(2, 1, "x"), "cannot parse"},
	} {
		_, _, err := pruneSource("a_test.go", []byte(c.src), []compileError{c.err})
		var cannot cannotPrune
		if !errors.As(err, &cannot) || !strings.Contains(cannot.why, c.why) {
			t.Errorf("%s: %v, want %q", name, err, c.why)
		}
	}
}

// A constant goes alone only when nothing else in its group follows from it:
// otherwise a test of another constant would be counted as not building.
func TestPruneConstants(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct{ group, kept string }{
		"own values":        {"a = 1\nb = Missing\nc = 3", "a = 1\nc = 3"},
		"counting":          {"a = iota\nb = Missing\nc = 3", ""},
		"counting anywhere": {"a = 1\nb = Missing\nc = 2 + iota", ""},
		"repeated values":   {"a = 1\nb = Missing\nc", ""},
	} {
		out, _, err := pruneSource("a_test.go", []byte("package a\n\nconst (\n"+c.group+"\n)\n"),
			[]compileError{at(5, 5, "undefined: Missing")})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		var kept []string
		for _, l := range strings.Split(string(out), "\n") {
			if l = strings.TrimSpace(l); l != "" && l != "package a" && l != "const (" && l != ")" {
				kept = append(kept, l)
			}
		}
		if got := strings.Join(kept, "\n"); got != c.kept {
			t.Errorf("%s: kept %q, want %q", name, got, c.kept)
		}
	}
}

// A method called init or TestMain is not the package's.
func TestPruneSourceTakesMethods(t *testing.T) {
	t.Parallel()
	src := "package a\n\nfunc (s S) init() { x() }\n"
	out, taken, err := pruneSource("a_test.go", []byte(src), []compileError{at(3, 21, "undefined: x")})
	if err != nil || strings.Contains(string(out), "init") || len(taken.funcs) != 0 {
		t.Fatalf("%q, %v, %v", out, taken.funcs, err)
	}
}

func TestRemovableImports(t *testing.T) {
	t.Parallel()
	for msg, want := range map[string]bool{
		"cannot find module providing package a/b: import lookup disabled by -mod=readonly": true,
		"no required module provides package a.b/c; to add it:":                             true,
		"package nothing/here is not in std (/usr/local/go/src/nothing/here)":               true,
		"no non-test Go files in /x":                                                        true,
		`"os" imported and not used`:                                                        true,
		`"a/b" imported as c and not used`:                                                  true,
		"missing go.sum entry for module providing a/b":                                     false,
		"module a/b@v1: module lookup disabled":                                             false,
		"use of internal package a/internal/b not allowed":                                  false,
		"import cycle not allowed in test":                                                  false,
	} {
		got := slices.ContainsFunc(removableImport, func(r *regexp.Regexp) bool { return r.MatchString(msg) })
		if got != want {
			t.Errorf("%q removable = %v, want %v", msg, got, want)
		}
	}
}

func TestReadEvents(t *testing.T) {
	t.Parallel()
	r := readEvents("# m/a\n{\"Action\":\"run\",\"Test\":\"TestA\"}\n{bad\n{}\n"+
		"{\"Action\":\"output\",\"Test\":\"TestA\",\"Output\":\"said\\n\"}\n{\"Action\":\"skip\",\"Test\":\"TestA/sub\"}\n", "TestA")
	want := result{ran: true, subSkipped: true, printed: "# m/a\n{bad\n{}\nsaid\n"}
	if r != want {
		t.Fatalf("%+v, want %+v", r, want)
	}
}

func TestOutputIsCapped(t *testing.T) {
	t.Parallel()
	var c capped
	for _, n := range []int{maxOutput - 1, 1} {
		if _, err := c.Write(make([]byte, n)); err != nil || c.over {
			t.Fatalf("over at the limit: %v %v", c.over, err)
		}
	}
	if n, err := c.Write([]byte("xy")); n != 2 || err != nil || !c.over || c.buf.Len() != maxOutput {
		t.Fatalf("n %d, %v, over %v, %d kept", n, err, c.over, c.buf.Len())
	}
}

func TestGoCommand(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if out, status, err := goCommand(t.Context(), dir, "env", "GOTOOLCHAIN"); err != nil || status != 0 || out == "" {
		t.Fatalf("%q %d %v", out, status, err)
	}
	if out, status, err := goCommand(t.Context(), dir, "no-such-command"); err != nil || status == 0 || out == "" {
		t.Fatalf("%q %d %v", out, status, err)
	}
	if _, _, err := goCommand(t.Context(), filepath.Join(dir, "gone"), "env"); err == nil {
		t.Fatal("a command that did not start has a status")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, _, err := goCommand(ctx, dir, "env"); err == nil {
		t.Fatal("a cancelled command has a status")
	}
}

func FuzzGoTests(f *testing.F) {
	f.Add("package a\n\nimport \"testing\"\n\nfunc TestA(t *testing.T) {}\nfunc ExampleA() {\n// Output:\n}\n")
	f.Add("package a\nfunc TestMain(*testing.M)\n")
	f.Fuzz(func(t *testing.T, src string) {
		tests, err := goTests("a/a_test.go", []byte(src))
		for _, d := range tests {
			if err != nil || d.dir != "a" || d.line < 1 || d.name == "" {
				t.Fatalf("%+v, %v", d, err)
			}
		}
		pythonTests("a/test_a.py", []byte(src))
	})
}

func FuzzParseCompileErrors(f *testing.F) {
	f.Add("# m\n./a_test.go:1:2: undefined: x\n\tmore\n")
	f.Fuzz(func(t *testing.T, output string) {
		for _, e := range parseCompileErrors(output) {
			if e.line < 1 || e.col < 0 || e.file == "" || e.msg == "" {
				t.Fatalf("%+v", e)
			}
		}
	})
}

func FuzzPruneSource(f *testing.F) {
	f.Add(prunable, 14, 9, "undefined: New")
	f.Add(prunable, 5, 2, "no Go files in x")
	f.Add("package a\nvar(a=1;b=x)\n", 2, 11, "undefined: x")
	f.Fuzz(func(t *testing.T, src string, line, col int, msg string) {
		if col < 0 {
			return
		}
		out, _, err := pruneSource("a_test.go", []byte(src), []compileError{{file: "a_test.go", line: line, col: col, msg: msg}})
		if err != nil {
			return
		}
		if len(out) != len(src) || strings.Count(string(out), "\n") != strings.Count(src, "\n") {
			t.Fatalf("pruning moved the source: %q became %q", src, out)
		}
		for i := range out {
			if out[i] != src[i] && out[i] != ' ' {
				t.Fatalf("pruning wrote %q at %d of %q", out[i], i, src)
			}
		}
	})
}

func FuzzReadEvents(f *testing.F) {
	f.Add(events("run", "TestA", "pass", "TestA"), "TestA")
	f.Add("{\"Action\":1}\n", "")
	f.Fuzz(func(t *testing.T, output, name string) {
		r := readEvents(output, name)
		if !strings.Contains(output, "{") && (r.ran || r.passed || r.failed || r.skipped) {
			t.Fatalf("a result from no event: %+v", r)
		}
	})
}
