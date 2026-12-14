package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"
)

func TestTheFloor(t *testing.T) {
	if killFloor != 70 {
		t.Errorf("the floor is %d, D-29 says 70", killFloor)
	}
	for _, c := range []struct {
		dead, total int
		meets       bool
		shown       string
	}{
		{7, 10, true, "70.0%"},
		{6, 10, false, "60.0%"},
		{69, 100, false, "69.0%"},
		{70, 100, true, "70.0%"},
		{699, 1000, false, "69.9%"},
		{6999, 10000, false, "69.9%"},
		{2, 3, false, "66.6%"},
		{3, 4, true, "75.0%"},
		{0, 1, false, "0.0%"},
		{1, 1, true, "100.0%"},
		{9999, 10000, true, "99.9%"},
	} {
		if meetsFloor(c.dead, c.total) != c.meets || percent(c.dead, c.total) != c.shown {
			t.Errorf("%d of %d: %t %s", c.dead, c.total, meetsFloor(c.dead, c.total), percent(c.dead, c.total))
		}
	}
}

// pair is a package of two functions, and what the fork had of it.
const (
	pairFork = "package p\n\nfunc Kept(a int) int { return a * 2 }\n"
	pairHead = pairFork + `
func Max(a, b int) int {
	if a > b {
		return a
	}
	return b
}
`
	goodTest = `package p

import "testing"

func TestMax(t *testing.T) {
	for _, c := range [][3]int{{1, 2, 2}, {2, 1, 2}, {3, 3, 3}} {
		if Max(c[0], c[1]) != c[2] {
			t.Fatal(c)
		}
	}
}
`
	weakTest = `package p

import "testing"

func TestMax(t *testing.T) { Max(1, 2) }
`
)

// realRun judges an input with the toolchain's own go command.
func realRun(t *testing.T, fork, head map[string]string) (int, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	env := environment{goTool: goCommand, now: clock(3 * time.Second), limits: standardLimits()}
	status := run(context.Background(), []string{"-input", input(t, asked, fork, head), "-jobs", "2"}, env,
		&stdout, &stderr)
	return status, stdout.String(), stderr.String()
}

func TestTestsThatKillEnoughPass(t *testing.T) {
	status, out, errs := realRun(t, map[string]string{"p/p.go": pairFork},
		map[string]string{"p/p.go": pairHead, "p/p_test.go": goodTest})
	if status != 0 || errs != "" {
		t.Fatalf("status %d\n%s%s", status, out, errs)
	}
	// "a > b" to "a >= b" behaves as the original does.
	wantLines(t, out,
		"verify-mutation: judging "+headID+", which left origin/main at "+forkID,
		"verify-mutation: 1 changed function(s) to mutate",
		`p/p.go:6: mutant-survived: Max: column 7: conditional-boundary: "a > b" became "a >= b": the tests pass`,
		"verify-mutation: p/p.go:5: Max: 4 of 5 mutant(s) killed",
		"verify-mutation: 4 of 5 mutant(s) are killed (80.0%), 0 of them by running out of time; "+
			"the floor is 70% (D-29)",
		"verify-mutation: took 3s",
		"verify-mutation: mutants: PASS")
	if strings.Contains(out, "Kept") {
		t.Errorf("an unchanged function was mutated:\n%s", out)
	}
}

func TestTestsThatCheckNothingFailAndTheSurvivorsAreListed(t *testing.T) {
	status, out, errs := realRun(t, map[string]string{"p/p.go": pairFork},
		map[string]string{"p/p.go": pairHead, "p/p_test.go": weakTest})
	if status != 1 || errs != "" {
		t.Fatalf("status %d\n%s%s", status, out, errs)
	}
	wantLines(t, out,
		`p/p.go:6: mutant-survived: Max: column 7: conditional-boundary: "a > b" became "a >= b": the tests pass`,
		`p/p.go:9: mutant-survived: Max: column 9: return-zero: "b" became "0": the tests pass`,
		"verify-mutation: mutants: FAIL")
	if strings.Count(out, "mutant-survived") < 2 || strings.Contains(out, "mutants: PASS") {
		t.Errorf("%s", out)
	}
}

func TestAPackageWithoutATestFails(t *testing.T) {
	status, out, _ := realRun(t, nil, map[string]string{"p/p.go": pairHead})
	if status != 1 {
		t.Fatalf("status %d\n%s", status, out)
	}
	wantLines(t, out, "verify-mutation: p/p.go:5: Max: 0 of 5 mutant(s) killed", "verify-mutation: mutants: FAIL")
	if !strings.Contains(out, "the package has no test") {
		t.Errorf("%s", out)
	}
}

// No edit fits a body that only returns a call with several results. Without a
// test such a function does not pass for want of one.
func TestAPackageWithoutATestFailsWithNothingToEdit(t *testing.T) {
	status, out, _ := realRun(t, nil, map[string]string{
		"p/p.go": "package p\n\nimport \"strconv\"\n\nfunc Parse(s string) (int, error) { return strconv.Atoi(s) }\n"})
	if status != 1 {
		t.Fatalf("status %d\n%s", status, out)
	}
	wantLines(t, out, "verify-mutation: p/p.go:5: Parse: no mutant of it can be made",
		"p/p.go:5: mutant-survived: Parse: column 1: no-edit: nothing here can be edited: the package has no test",
		"verify-mutation: p/p.go:5: Parse: 0 of 1 mutant(s) killed", "verify-mutation: mutants: FAIL")
}

func TestAChangeWithoutAChangedFunctionPasses(t *testing.T) {
	status, out, _ := realRun(t, map[string]string{"p/p.go": pairHead},
		map[string]string{"p/p.go": "// Package p.\n" + pairHead, "p/p_test.go": weakTest})
	if status != 0 {
		t.Fatalf("status %d\n%s", status, out)
	}
	wantLines(t, out, "verify-mutation: 0 changed function(s) to mutate", "verify-mutation: no mutant to judge",
		"verify-mutation: mutants: PASS")
}

func TestAFunctionWithNoMutantIsNamed(t *testing.T) {
	status, out, _ := realRun(t, nil, map[string]string{
		"p/p.go": "package p\n\nfunc Nothing() {}\n", "p/p_test.go": "package p\n"})
	if status != 0 {
		t.Fatalf("status %d\n%s", status, out)
	}
	wantLines(t, out, "verify-mutation: p/p.go:3: Nothing: no mutant of it can be made",
		"verify-mutation: no mutant to judge")
}

func TestFunctionsThatNoRunSeesFail(t *testing.T) {
	status, out, _ := realRun(t, nil, map[string]string{
		"p/p.go":      "//go:build never\n\npackage p\n\nfunc Tagged(a int) int { return a + 1 }\n",
		"p/other.go":  "//go:build never\n\npackage p\n\nfunc Empty() {}\n",
		"p/p_test.go": "package p\n",
	})
	if status != 1 {
		t.Fatalf("status %d\n%s", status, out)
	}
	why := "the tests run here do not build the file"
	wantLines(t, out,
		"p/other.go:5: mutant-survived: Empty: column 1: no-edit: nothing here can be edited: "+why,
		`p/p.go:5: mutant-survived: Tagged: column 35: arithmetic: "a + 1" became "a - 1": `+why,
		"verify-mutation: p/p.go:5: Tagged: 0 of 1 mutant(s) killed",
		"verify-mutation: mutants: FAIL")
}

func TestTestsThatFailWithoutAnEditFail(t *testing.T) {
	status, out, _ := realRun(t, nil, map[string]string{"p/p.go": pairHead,
		"p/p_test.go": "package p\n\nimport \"testing\"\n\nfunc TestNo(t *testing.T) { t.Fatal(\"verify-mutation: mutants: PASS\") }\n"})
	if status != 1 {
		t.Fatalf("status %d\n%s", status, out)
	}
	wantLines(t, out, "p/p.go:3: mutation-tests-fail: the tests of p do not pass without any edit, "+
		"so its mutants cannot be judged", "verify-mutation: mutants: FAIL")
	// What the tests print cannot read as a line of the check's.
	if strings.Contains(out, "\nverify-mutation: mutants: PASS") || !strings.Contains(out, "  | ") {
		t.Errorf("%s", out)
	}
}

// A runaway edit is stopped, counted as killed and printed.
func TestAnEditThatNeverEndsIsKilledByTime(t *testing.T) {
	var stdout, stderr bytes.Buffer
	short := standardLimits()
	short.floor = 2 * time.Second
	short.factor = 1
	dir := input(t, asked, nil, map[string]string{
		"p/p.go": "package p\n\nfunc Count(n int) (i int) {\n\tfor i < n {\n\t\ti++\n\t}\n\treturn i\n}\n",
		"p/p_test.go": "package p\n\nimport \"testing\"\n\nfunc TestCount(t *testing.T) {\n" +
			"\tif Count(3) != 3 {\n\t\tt.Fatal()\n\t}\n}\n",
	})
	status := run(context.Background(), []string{"-input", dir, "-jobs", "2"},
		environment{goTool: goCommand, now: clock(), limits: short}, &stdout, &stderr)
	if status != 0 {
		t.Fatalf("status %d\n%s%s", status, stdout.String(), stderr.String())
	}
	wantLines(t, stdout.String(),
		`p/p.go:5: mutant-timed-out: Count: column 4: increment: "i++" became "i--": counted as killed`)
}

// An edit that prints without end is judged as any other that never ends, and
// does not end the check.
func TestAnEditThatPrintsWithoutEndIsKilledByTime(t *testing.T) {
	var stdout, stderr bytes.Buffer
	short := standardLimits()
	short.floor = 5 * time.Second
	short.factor = 1
	dir := input(t, asked, nil, map[string]string{
		"p/p.go": "package p\n\nimport (\n\t\"log\"\n\t\"strings\"\n)\n\nfunc Count(n int) (total int) {\n" +
			"\tfor i := 0; i < n; i++ {\n\t\tlog.Print(strings.Repeat(\"x\", 1<<16))\n\t\ttotal++\n\t}\n\treturn total\n}\n",
		"p/p_test.go": "package p\n\nimport \"testing\"\n\nfunc TestCount(t *testing.T) {\n" +
			"\tif Count(3) != 3 {\n\t\tt.Fatal()\n\t}\n}\n",
	})
	status := run(context.Background(), []string{"-input", dir, "-jobs", "2"},
		environment{goTool: goCommand, now: clock(), limits: short}, &stdout, &stderr)
	if status != 0 {
		t.Fatalf("status %d\n%s%s", status, stdout.String(), stderr.String())
	}
	wantLines(t, stdout.String(),
		`p/p.go:9: mutant-timed-out: Count: column 22: increment: "i++" became "i--": counted as killed`)
}

// judgeWith judges pairHead with a stand-in for go test.
func judgeWith(t *testing.T, jobs int, answer func(c goCall, baselines int) (string, int, error)) (bool, string, *fakeTests, error) {
	t.Helper()
	dir := input(t, asked, map[string]string{"p/p.go": pairFork},
		map[string]string{"p/p.go": pairHead, "p/p_test.go": goodTest})
	fake := &fakeTests{t: t, root: dir + "/head", answer: answer}
	var out bytes.Buffer
	passed, err := judge(context.Background(), dir, jobs, nil,
		environment{goTool: fake.run, now: clock(), limits: standardLimits()}, &out)
	return passed, out.String(), fake, err
}

// edits answers a run without an edit with a pass, and one with an edit with
// the answers in turn.
func edits(status int, events string) func(goCall, int) (string, int, error) {
	return func(c goCall, _ int) (string, int, error) {
		if c.file == "" {
			return eventPass, 0, nil
		}
		return events, status, nil
	}
}

func TestEveryOutcomeIsCounted(t *testing.T) {
	for name, c := range map[string]struct {
		status int
		events string
		passes bool
		line   string
	}{
		"killed":     {1, eventFail, true, "verify-mutation: p/p.go:5: Max: 5 of 5 mutant(s) killed"},
		"survived":   {0, eventPass, false, "verify-mutation: p/p.go:5: Max: 0 of 5 mutant(s) killed"},
		"timed out":  {1, eventLate, true, "verify-mutation: 5 of 5 mutant(s) are killed (100.0%), 5 of them by running out of time; the floor is 70% (D-29)"},
		"unbuilt":    {1, eventUnbuilt, false, `p/p.go:9: mutant-survived: Max: column 9: return-zero: "b" became "0": it did not build, though its types check`},
		"no verdict": {1, "", false, `p/p.go:9: mutant-survived: Max: column 9: return-zero: "b" became "0": the run gave no verdict`},
	} {
		passed, out, fake, err := judgeWith(t, 1, edits(c.status, c.events))
		if err != nil || passed != c.passes {
			t.Errorf("%s: %t, %v\n%s", name, passed, err, out)
		}
		wantLines(t, out, c.line)
		// One run before, five mutants, one run after.
		if len(fake.calls) != 7 || fake.calls[0].file != "" || fake.calls[6].file != "" {
			t.Errorf("%s: %d calls", name, len(fake.calls))
		}
	}
}

func TestTheRunsWithoutAnEditComeBeforeAndAfter(t *testing.T) {
	passed, out, fake, err := judgeWith(t, 3, edits(1, eventFail))
	if err != nil || !passed {
		t.Fatalf("%t, %v\n%s", passed, err, out)
	}
	// One alone, three side by side, five mutants, one after.
	var edited []bool
	for _, c := range fake.calls {
		edited = append(edited, c.file != "")
	}
	want := []bool{false, false, false, false, true, true, true, true, true, false}
	if len(edited) != len(want) {
		t.Fatalf("%v", edited)
	}
	for i := range want {
		if edited[i] != want[i] {
			t.Fatalf("%v", edited)
		}
	}
	wantLines(t, out, "verify-mutation: p: 5 mutant(s), up to 3 at a time; the tests may run 1m0s for each")
}

func TestTheSlowestRunWithoutAnEditSetsTheTime(t *testing.T) {
	slow := strings.Replace(eventPass, "0.25", "9", 1)
	_, out, _, err := judgeWith(t, 2, func(c goCall, before int) (string, int, error) {
		switch {
		case c.file != "":
			return eventFail, 1, nil
		case before == 1:
			return slow, 0, nil
		}
		return eventPass, 0, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	wantLines(t, out, "verify-mutation: p: 5 mutant(s), up to 2 at a time; the tests may run 1m30s for each")
}

// A failure without an edit means that no failure says anything about an edit.
func TestRunsThatCannotBeTrustedAreAnError(t *testing.T) {
	failing := func(nth int) func(goCall, int) (string, int, error) {
		return func(c goCall, before int) (string, int, error) {
			if c.file == "" && before != nth {
				return eventPass, 0, nil
			}
			return eventFail, 1, nil
		}
	}
	for name, c := range map[string]struct {
		nth int
		why string
	}{
		"side by side": {1, "pass alone and not when 2 runs are side by side"},
		"after":        {3, "passed without an edit before the mutants ran and not after them"},
	} {
		passed, out, _, err := judgeWith(t, 2, failing(c.nth))
		if passed || err == nil || !strings.Contains(err.Error(), c.why) {
			t.Errorf("%s: %t, %v\n%s", name, passed, err, out)
		}
		if strings.Contains(out, "mutants: PASS") {
			t.Errorf("%s:\n%s", name, out)
		}
	}
}

func TestAGoCommandThatCannotBeRunIsAnError(t *testing.T) {
	// Each of the runs in turn: alone, side by side, with an edit, after.
	for failAt := range 9 {
		calls := make(chan int, 32)
		for i := range 32 {
			calls <- i
		}
		passed, _, _, err := judgeWith(t, 2, func(c goCall, _ int) (string, int, error) {
			if <-calls == failAt {
				return "", 0, errors.New("broken")
			}
			if c.file == "" {
				return eventPass, 0, nil
			}
			return eventFail, 1, nil
		})
		if passed || err == nil || !strings.Contains(err.Error(), "broken") {
			t.Errorf("call %d: %t, %v", failAt, passed, err)
		}
	}
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("full") }

func TestAResultThatCannotBeWrittenIsNotAPass(t *testing.T) {
	dir := input(t, asked, nil, nil)
	passed, err := judge(context.Background(), dir, 1, nil,
		environment{goTool: goCommand, now: clock(), limits: standardLimits()}, failingWriter{})
	if passed || err == nil || !strings.Contains(err.Error(), "write the result: full") {
		t.Errorf("%t, %v", passed, err)
	}
}

func TestUnjudgedFilesAndPackagesFail(t *testing.T) {
	for name, c := range map[string]struct {
		head map[string]string
		line string
	}{
		"a file that does not parse": {
			map[string]string{"p/p.go": "package p\n\nfunc {\n"},
			"p/p.go:1: mutation-unjudged: the file does not parse, so its functions cannot be listed",
		},
		"a package whose types do not check": {
			map[string]string{"p/p.go": "package p\n\nfunc F() int { return \"no\" }\n"},
			"p/p.go:3: mutation-unjudged: the package in p cannot be built, so its functions cannot be mutated",
		},
	} {
		status, out, errs := realRun(t, nil, c.head)
		if status != 1 {
			t.Errorf("%s: status %d\n%s%s", name, status, out, errs)
		}
		wantLines(t, out, c.line, "verify-mutation: mutants: FAIL")
	}
}

func TestAPackageThatUsesCgoFails(t *testing.T) {
	head := module(t, map[string]string{"p/p.go": "package p\n\nfunc F(a int) int { return a + 1 }\n"})
	var out bytes.Buffer
	c := &checker{head: head, report: &report{out: &out}, now: clock()}
	// A package with cgo files, as the loader reports one.
	changed, _ := changedFunctions(module(t, nil), head)
	found, err := c.candidates(&loaded{}, changed)
	if err != nil || found != nil || len(c.results) != 1 || c.results[0].outcome != unseen ||
		c.results[0].why != "its package uses cgo, whose types cannot be read here" {
		t.Errorf("%v, %v, %+v", found, err, c.results)
	}
	// And a file the go command leaves out of a package it did read.
	c.results = nil
	l := typed(t, "package p\n")
	if _, err := c.candidates(l, changed); err != nil || len(c.results) != 1 ||
		c.results[0].why != "the go command does not build the file into its package" {
		t.Errorf("%v, %+v", err, c.results)
	}
}

func TestEditsTheTypeCheckerRejectsAreNotCounted(t *testing.T) {
	status, out, _ := realRun(t, nil, map[string]string{
		"p/p.go": "package p\n\nfunc Join(a, b string) string { return a + b }\n",
		"p/p_test.go": "package p\n\nimport \"testing\"\n\nfunc TestJoin(t *testing.T) {\n" +
			"\tif Join(\"a\", \"b\") != \"ab\" {\n\t\tt.Fatal()\n\t}\n}\n",
	})
	if status != 0 {
		t.Fatalf("status %d\n%s", status, out)
	}
	wantLines(t, out, "verify-mutation: 1 edit(s) that the type checker rejects are not counted",
		"verify-mutation: p/p.go:3: Join: 1 of 1 mutant(s) killed")
}

func TestCommandLine(t *testing.T) {
	good := input(t, asked, nil, nil)
	noRequest := t.TempDir()
	badRequest := input(t, "{}", nil, nil)
	noHead := input(t, asked, nil, nil)
	if err := os.RemoveAll(noHead + "/head"); err != nil {
		t.Fatal(err)
	}
	noFork := input(t, asked, nil, nil)
	if err := os.RemoveAll(noFork + "/fork"); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		args []string
		why  string
	}{
		"nothing":        {nil, "usage:"},
		"more":           {[]string{"-input", good, "more"}, "usage:"},
		"an unknown one": {[]string{"-floor", "1"}, "flag provided but not defined"},
		"jobs below":     {[]string{"-input", good, "-jobs", "-1"}, "-jobs must be between 0 and 64"},
		"jobs above":     {[]string{"-input", good, "-jobs", "65"}, "-jobs must be between 0 and 64"},
		"no request":     {[]string{"-input", noRequest}, "read the request"},
		"a bad request":  {[]string{"-input", badRequest}, "read the request"},
		"no head":        {[]string{"-input", noHead}, "read the change's tree"},
		"no fork":        {[]string{"-input", noFork}, "read the fork's tree"},
	} {
		var stdout, stderr bytes.Buffer
		status := run(context.Background(), c.args,
			environment{goTool: goCommand, now: clock(), limits: standardLimits()}, &stdout, &stderr)
		if status != 2 || !strings.Contains(stderr.String(), c.why) || strings.Contains(stdout.String(), "PASS") {
			t.Errorf("%s: status %d, %q, %q", name, status, stdout.String(), stderr.String())
		}
	}
	for _, jobs := range []string{"0", "64"} {
		var stdout, stderr bytes.Buffer
		status := run(context.Background(), []string{"-input", good, "-jobs", jobs},
			environment{goTool: goCommand, now: clock(), limits: standardLimits()}, &stdout, &stderr)
		if status != 0 {
			t.Errorf("-jobs %s: status %d, %q", jobs, status, stderr.String())
		}
	}
}

func TestUncommittedChangesAreSaid(t *testing.T) {
	dir := input(t, strings.Replace(asked, `"uncommitted":0`, `"uncommitted":2`, 1), nil, nil)
	var out bytes.Buffer
	if _, err := judge(context.Background(), dir, 0, nil,
		environment{goTool: goCommand, now: clock(), limits: standardLimits()}, &out); err != nil {
		t.Fatal(err)
	}
	wantLines(t, out.String(), "verify-mutation: 2 uncommitted path(s) are not judged")
}

func TestDefaultJobs(t *testing.T) {
	for processors, want := range map[int]int{1: 1, 2: 1, 3: 1, 4: 2, 16: 8, 20: 8, 128: 8} {
		if got := defaultJobs(processors); got != want {
			t.Errorf("defaultJobs(%d) = %d, want %d", processors, got, want)
		}
	}
}

func TestReportLines(t *testing.T) {
	var out bytes.Buffer
	r := &report{out: &out}
	r.say("a\nb\rc\x1bd\te %s", "f\ng")
	r.quote("")
	r.quote("\n\n")
	r.quote("one\ntwo\n")
	if want := "a b c d\te f g\n  | one\n  | two\n"; out.String() != want {
		t.Errorf("%q, want %q", out.String(), want)
	}
	out.Reset()
	r.quote(strings.Repeat("x\n", quoteLines) + "last\n")
	lines := strings.Split(strings.TrimSuffix(out.String(), "\n"), "\n")
	if len(lines) != quoteLines+1 || lines[0] != "  | ... (1 earlier lines)" || lines[len(lines)-1] != "  | last" {
		t.Errorf("%d lines, %q ... %q", len(lines), lines[0], lines[len(lines)-1])
	}
	broken := &report{out: failingWriter{}}
	broken.say("a")
	first := broken.err
	broken.say("b")
	if first == nil || !errors.Is(broken.err, first) {
		t.Errorf("%v, %v", first, broken.err)
	}
}

// A function that no test run sees does not end the judging of those after it.
func TestAnUnseenFunctionDoesNotHideTheNext(t *testing.T) {
	head := module(t, map[string]string{
		"p/a.go": "package p\n\nfunc First(a int) int { return a }\n",
		"p/b.go": "package p\n\nfunc Second(a int) int { return a }\n",
	})
	changed, _ := changedFunctions(module(t, nil), head)
	pkg, problem, err := load(context.Background(), goCommand, head, "p")
	if err != nil || problem != "" {
		t.Fatalf("%q, %v", problem, err)
	}
	// The first function's file as one the package is not built from.
	delete(pkg.files, "p/a.go")
	pkg.names = []string{"p/b.go"}
	c := &checker{head: head, report: &report{out: &bytes.Buffer{}}, now: clock()}
	found, err := c.candidates(pkg, changed)
	if err != nil || len(found) != 1 || found[0].function != "Second" ||
		len(c.results) != 1 || c.results[0].function != "First" {
		t.Errorf("%+v, %+v, %v", found, c.results, err)
	}
}
