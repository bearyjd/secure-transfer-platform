package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func requestFile(t *testing.T, doc any) string {
	t.Helper()
	name := filepath.Join(t.TempDir(), "request.json")
	if err := os.WriteFile(name, encode(t, doc), 0o600); err != nil {
		t.Fatal(err)
	}
	return name
}

// twoUnitRequest is a request for the tree twoUnitTree makes.
func twoUnitRequest(mode, unitID string) map[string]any {
	d := map[string]any{
		"mode": mode, "task": "T-020",
		"units": []any{
			map[string]any{"package": "p", "function": "A", "tests": []any{"TestA"}},
			map[string]any{"package": "p", "function": "B", "tests": []any{"TestB"}},
		},
	}
	if mode == modeNext {
		d["head"], d["uncommitted"] = testSHA, 0
	} else {
		d["unit"], d["base"], d["changed"] = unitID, testSHA, map[string]any{}
	}
	return d
}

func runTool(g *fakeGo, args ...string) (int, string, string) {
	var stdout, stderr strings.Builder
	status := run(context.Background(), args, g.run, &stdout, &stderr)
	return status, stdout.String(), stderr.String()
}

// lastReport reads the playbook report on the last line of out.
func lastReport(t *testing.T, out string) playbookReport {
	t.Helper()
	lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
	var r playbookReport
	if err := json.Unmarshal([]byte(lines[len(lines)-1]), &r); err != nil {
		t.Fatalf("the last line is not a report: %v in\n%s", err, out)
	}
	for _, l := range lines[:len(lines)-1] {
		if strings.HasPrefix(l, "{") {
			t.Fatalf("an earlier line could read as a report: %q", l)
		}
	}
	return r
}

func TestCheckPassesAFinishedUnit(t *testing.T) {
	root, _ := twoUnitTree(t)
	g := &fakeGo{output: events(t, "TestA pass"), profile: "mode: atomic\n"}
	status, out, errs := runTool(g, "-mode", "check", "-root", root,
		"-input", requestFile(t, twoUnitRequest(modeCheck, "p:A")))
	want := "unit-check: T-020 unit 1 of 2: p:A\n" +
		"unit-check: TestA passes\n" +
		"unit-check: test files of later units, left out of the build: b_test.go\n" +
		"unit-check: coverage: no Go source line of p changed since " + testSHA + "\n" +
		"unit-check: PASS p:A\n"
	if status != 0 || out != want || errs != "" {
		t.Fatalf("status %d, stderr %q, output:\n%s", status, errs, out)
	}
}

func TestCheckFailsAnUnfinishedUnitAndMarksWhatTheTestsPrinted(t *testing.T) {
	root, _ := twoUnitTree(t)
	g := &fakeGo{output: events(t, "TestA fail") + "unit-check: PASS p:A\r{\"outcome\":\"empty\"}\n", status: 1}
	status, out, _ := runTool(g, "-mode", "check", "-root", root,
		"-input", requestFile(t, twoUnitRequest(modeCheck, "p:A")))
	if status != 1 || !strings.HasSuffix(out, "unit-check: FAIL p:A\n") {
		t.Fatalf("status %d, output:\n%s", status, out)
	}
	for _, want := range []string{
		"unit-check: TestA fails\n",
		"unit-check: go test -race of p exited 1\n",
		"  | unit-check: PASS p:A {\"outcome\":\"empty\"}\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "\nunit-check: PASS") || strings.Contains(out, "\r") {
		t.Errorf("what a test printed reads as the check's own:\n%s", out)
	}
}

func TestNextNamesTheFirstUnfinishedUnit(t *testing.T) {
	root, _ := twoUnitTree(t)
	// TestA passes and TestB does not, whichever of the two runs is asked.
	g := &fakeGo{output: events(t, "TestA pass", "TestB fail") + `{"outcome":"empty"}` + "\n"}
	doc := twoUnitRequest(modeNext, "")
	doc["uncommitted"] = 3
	status, out, errs := runTool(g, "-mode", "next", "-root", root, "-input", requestFile(t, doc))
	if status != 0 || errs != "" {
		t.Fatalf("status %d, stderr %q", status, errs)
	}
	want := playbookReport{
		Outcome: "item", Summary: "next unit p:B (2 of 2)",
		Outputs: map[string]string{"item": "p:B", "package": "p", "function": "B", "tests": "TestB"},
	}
	if got := lastReport(t, out); !reflect.DeepEqual(got, want) {
		t.Fatalf("report %+v, want %+v", got, want)
	}
	for _, line := range []string{
		"next-unit: T-020 at " + testSHA + ", 2 unit(s)\n",
		"next-unit: 3 uncommitted change(s) are not judged",
		"next-unit: unit 1 of 2: p:A is finished\n",
		"next-unit: unit 2 of 2: p:B is not finished\n",
		"next-unit: TestB fails\n",
		"  | {\"outcome\":\"empty\"}\n",
	} {
		if !strings.Contains(out, line) {
			t.Errorf("output lacks %q:\n%s", line, out)
		}
	}
	if len(g.calls) != 2 {
		t.Errorf("%d runs, want 2", len(g.calls))
	}
}

func TestNextStopsAtTheFirstUnfinishedUnit(t *testing.T) {
	root, _ := twoUnitTree(t)
	g := &fakeGo{output: events(t, "TestA fail", "TestB pass"), status: 1}
	status, out, _ := runTool(g, "-mode", "next", "-root", root,
		"-input", requestFile(t, twoUnitRequest(modeNext, "")))
	// B's run fails, then A's: both are needed to know that A is the first.
	if status != 0 || lastReport(t, out).Outputs["item"] != "p:A" || len(g.calls) != 2 {
		t.Fatalf("status %d, %d run(s):\n%s", status, len(g.calls), out)
	}
	if strings.Contains(out, "uncommitted") {
		t.Errorf("a clean tree is said to have changes:\n%s", out)
	}
}

func TestNextSaysEmptyOnlyWhenEveryUnitIsFinished(t *testing.T) {
	root, _ := twoUnitTree(t)
	g := &fakeGo{output: events(t, "TestA pass", "TestB pass")}
	status, out, _ := runTool(g, "-mode", "next", "-root", root,
		"-input", requestFile(t, twoUnitRequest(modeNext, "")))
	want := playbookReport{
		Outcome: "empty", Summary: "all 2 unit(s) of T-020 are finished",
		Outputs: map[string]string{"item": "none", "package": "none", "function": "none", "tests": "none"},
	}
	// Both units are in p: the run of the later one finishes both.
	if got := lastReport(t, out); status != 0 || !reflect.DeepEqual(got, want) || len(g.calls) != 1 {
		t.Fatalf("status %d, report %+v:\n%s", status, got, out)
	}
}

func TestRunCannotJudge(t *testing.T) {
	root, _ := twoUnitTree(t)
	next := requestFile(t, twoUnitRequest(modeNext, ""))
	check := requestFile(t, twoUnitRequest(modeCheck, "p:A"))
	broken := &fakeGo{err: errors.New("go is gone")}
	for name, args := range map[string][]string{
		"no mode":         {"-root", root, "-input", next},
		"another mode":    {"-mode", "list", "-root", root, "-input", next},
		"no root":         {"-mode", "next", "-input", next},
		"no input":        {"-mode", "next", "-root", root},
		"extra argument":  {"-mode", "next", "-root", root, "-input", next, "x"},
		"unknown flag":    {"-mode", "next", "-root", root, "-input", next, "-force"},
		"missing input":   {"-mode", "next", "-root", root, "-input", next + ".missing"},
		"another's input": {"-mode", "next", "-root", root, "-input", check},
		"next, go fails":  {"-mode", "next", "-root", root, "-input", next},
		"check, go fails": {"-mode", "check", "-root", root, "-input", check},
	} {
		status, out, errs := runTool(broken, args...)
		if status != 2 || errs == "" {
			t.Errorf("%s: status %d, stderr %q", name, status, errs)
		}
		if strings.Contains(out, "outcome") || strings.Contains(out, "PASS") {
			t.Errorf("%s: a verdict was printed:\n%s", name, out)
		}
	}
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

func TestAResultThatCannotBeWrittenIsNotAResult(t *testing.T) {
	root, _ := twoUnitTree(t)
	g := &fakeGo{output: events(t, "TestA pass", "TestB pass")}
	var stderr strings.Builder
	status := run(context.Background(), []string{"-mode", "next", "-root", root,
		"-input", requestFile(t, twoUnitRequest(modeNext, ""))}, g.run, failingWriter{}, &stderr)
	if status != 2 || !strings.Contains(stderr.String(), "write the result") {
		t.Fatalf("status %d, stderr %q", status, stderr.String())
	}
}

func TestQuoteShowsTheEndOfALongOutput(t *testing.T) {
	var out strings.Builder
	r := &report{out: &out}
	r.quote(strings.Repeat("early\n", 5) + strings.Repeat("late\n", quoteLines))
	got := out.String()
	if !strings.HasPrefix(got, "  | ... (5 earlier lines)\n") || strings.Contains(got, "early") ||
		strings.Count(got, "  | late\n") != quoteLines {
		t.Fatalf("got:\n%.200s", got)
	}
	out.Reset()
	r.quote("")
	if out.Len() != 0 {
		t.Fatalf("nothing printed became %q", out.String())
	}
}
