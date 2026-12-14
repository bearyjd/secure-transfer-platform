package main

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
)

// input writes an input directory: the request and the two trees.
func input(t *testing.T, request string, fork, head map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	writeFiles(t, dir, map[string]string{"request.json": request, "fork/go.mod": goMod, "head/go.mod": goMod})
	for side, files := range map[string]map[string]string{"fork": fork, "head": head} {
		for name, text := range files {
			writeFiles(t, dir, map[string]string{side + "/" + name: text})
		}
	}
	return dir
}

func runCheck(args []string, goTool goRunner) (int, string, string) {
	var stdout, stderr bytes.Buffer
	status := run(context.Background(), args, goTool, &stdout, &stderr)
	return status, stdout.String(), stderr.String()
}

const jobSource = "package p\n\nfunc ParseJob(line string) (int, error) {\n\treturn len(line), nil\n}\n"

func TestBothChecksPassAndFailAsTheChangeDoes(t *testing.T) {
	request := requestWith(`"uncommitted":0,"changed":{}`, `"uncommitted":2,"changed":{"p/p.go":[[1,5]]}`)
	fork := map[string]string{"p/doc.go": "package p\n"}
	bare := map[string]string{"p/doc.go": "package p\n", "p/p.go": jobSource}
	judged := "verify-quality: fuzz: judging " + headID + ", which left origin/main at " + forkID

	dir := input(t, request, fork, bare)
	status, out, errs := runCheck([]string{"-check", "fuzz", "-input", dir}, goCommand)
	if status != 1 {
		t.Errorf("fuzz without a target: %d\n%s%s", status, out, errs)
	}
	wantLines(t, out, judged, "verify-quality: fuzz: 2 uncommitted path(s) are not judged", "verify-quality: fuzz: FAIL")
	status, out, errs = runCheck([]string{"-check", "coverage", "-input", dir}, goCommand)
	if status != 1 {
		t.Errorf("coverage without a test: %d\n%s%s", status, out, errs)
	}
	wantLines(t, out,
		"verify-quality: coverage: 0 of 1 changed line(s) that hold statements are run (0.0%); the floor is 90% (D-28)",
		"verify-quality: coverage: FAIL")

	bare["p/p_test.go"] = "package p\n\nimport \"testing\"\n\nfunc FuzzParseJob(f *testing.F) {\n" +
		"\tf.Add(\"x\")\n\tf.Fuzz(func(t *testing.T, s string) {\n\t\tif n, err := ParseJob(s); err != nil || n != len(s) {\n" +
		"\t\t\tt.Fatal(n, err)\n\t\t}\n\t})\n}\n"
	dir = input(t, noChangeWith(`{"p/p.go":[[1,5]]}`), fork, bare)
	for _, check := range []string{"fuzz", "coverage"} {
		status, out, errs = runCheck([]string{"-check", check, "-input", dir}, goCommand)
		if status != 0 || strings.Contains(out, "uncommitted") {
			t.Errorf("%s of a tested change: %d\n%s%s", check, status, out, errs)
		}
		wantLines(t, out, "verify-quality: "+check+": PASS")
	}
}

func noChangeWith(changed string) string { return requestWith(`"changed":{}`, `"changed":`+changed) }

func TestACheckThatCannotRunFails(t *testing.T) {
	good := input(t, noChange, nil, nil)
	badRequest := input(t, "{}", nil, nil)
	noHead := t.TempDir()
	writeFiles(t, noHead, map[string]string{"request.json": noChange, "fork/go.mod": goMod})
	noFork := t.TempDir()
	writeFiles(t, noFork, map[string]string{"request.json": noChange, "head/go.mod": goMod})
	failing := input(t, noChangeWith(`{"gone.go":[[1,1]]}`), nil, nil)
	for name, c := range map[string]struct {
		args []string
		want string
	}{
		"no check":            {[]string{"-input", good}, `-check must be fuzz or coverage, not ""`},
		"another check":       {[]string{"-check", "all", "-input", good}, `not "all"`},
		"no input":            {[]string{"-check", "fuzz"}, "usage:"},
		"an argument too far": {[]string{"-check", "fuzz", "-input", good, "x"}, "usage:"},
		"an unknown flag":     {[]string{"-floor", "0"}, "flag provided but not defined"},
		"no request":          {[]string{"-check", "fuzz", "-input", t.TempDir()}, "read the request"},
		"a bad request":       {[]string{"-check", "fuzz", "-input", badRequest}, "read the request"},
		"no tree":             {[]string{"-check", "coverage", "-input", noHead}, "read the change's tree"},
		"no fork":             {[]string{"-check", "fuzz", "-input", noFork}, "read the fork's tree"},
		"a failing check":     {[]string{"-check", "coverage", "-input", failing}, "is not in the tree"},
	} {
		status, out, errs := runCheck(c.args, goCommand)
		if status != 2 || !strings.Contains(errs, c.want) || strings.Contains(out, "PASS") {
			t.Errorf("%s: %d, %q, want 2 and %q\n%s", name, status, errs, c.want, out)
		}
	}
}

type broken struct{}

func (broken) Write([]byte) (int, error) { return 0, errors.New("closed") }

func TestAVerdictThatCannotBeWrittenIsNotAPass(t *testing.T) {
	dir := input(t, noChange, nil, nil)
	for _, check := range []string{"fuzz", "coverage"} {
		var stderr bytes.Buffer
		status := run(context.Background(), []string{"-check", check, "-input", dir}, goCommand, broken{}, &stderr)
		if status != 2 || !strings.Contains(stderr.String(), "write the result: closed") {
			t.Errorf("%s: %d, %q", check, status, stderr.String())
		}
	}
}

func TestReportKeepsEachCallToOneLine(t *testing.T) {
	var out bytes.Buffer
	r := &report{out: &out}
	r.say("a %s", "b\nverify-quality: fuzz: PASS\rc")
	r.quote("")
	r.quote("x\ny\n\n")
	if want := "a b verify-quality: fuzz: PASS c\n  | x\n  | y\n"; out.String() != want {
		t.Errorf("said %q, want %q", out.String(), want)
	}
	out.Reset()
	r.quote(strings.Repeat("l\n", quoteLines+5))
	wantLines(t, out.String(), "  | ... (5 earlier lines)")
	if got := strings.Count(out.String(), "\n"); got != quoteLines+1 {
		t.Errorf("%d lines", got)
	}
}

func TestSortFindings(t *testing.T) {
	fs := []finding{
		{"b.go", 1, "r", "m"}, {"a.go", 9, "r", "m"}, {"a.go", 2, "r", "z"}, {"a.go", 2, "r", "a"},
	}
	sortFindings(fs)
	var got []string
	for _, f := range fs {
		got = append(got, f.String())
	}
	want := "a.go:2: r: a|a.go:2: r: z|a.go:9: r: m|b.go:1: r: m"
	if strings.Join(got, "|") != want {
		t.Errorf("sorted %q", got)
	}
}
