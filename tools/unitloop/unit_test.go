package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// events writes go test -json events: "Test action" pairs, then any raw lines.
func events(t *testing.T, pairs ...string) string {
	t.Helper()
	var b strings.Builder
	for _, p := range pairs {
		name, action, ok := strings.Cut(p, " ")
		if !ok {
			t.Fatalf("not a pair: %q", p)
		}
		line, err := json.Marshal(map[string]string{"Action": action, "Test": name, "Package": "m/p"})
		if err != nil {
			t.Fatal(err)
		}
		b.Write(line)
		b.WriteString("\n")
	}
	return b.String()
}

func TestReadEventsJudgesEachTopLevelTest(t *testing.T) {
	results, _ := readEvents(events(t,
		"TestPass run", "TestPass pass",
		"TestFail fail",
		"TestSkip skip",
		"TestSubFail/a fail", "TestSubFail pass",
		"TestSubSkip/a/b skip", "TestSubSkip pass",
		"TestOnlySub/a pass",
		"TestRan run",
		"TestFailThenPass fail", "TestFailThenPass pass",
		" fail",
	))
	for name, want := range map[string]string{
		"TestPass":         "",
		"TestFail":         "fails",
		"TestSkip":         "skipped",
		"TestSubFail":      "fails",
		"TestSubSkip":      "skipped",
		"TestOnlySub":      "no result",
		"TestRan":          "no result",
		"TestAbsent":       "no result",
		"TestFailThenPass": "fails",
	} {
		got := results[name].why()
		if (want == "") != (got == "") || !strings.Contains(got, want) {
			t.Errorf("%s: why %q, want %q", name, got, want)
		}
	}
	if _, ok := results[""]; ok {
		t.Error("the package's own events became a test")
	}
}

func TestReadEventsKeepsWhatAReaderNeeds(t *testing.T) {
	output := `# m/p
./a.go:3: undefined: x
{"Action":"build-output","Output":"vet: broken\n"}
{"Action":"output","Test":"TestA","Output":"=== RUN   TestA\n"}
{"Action":"output","Test":"TestA/b","Output":"    --- PASS: TestA/b (0.00s)\n"}
{"Action":"output","Test":"TestA","Output":"    a_test.go:5: wrong\n"}
{"Action":"output","Test":"TestA","Output":"--- FAIL: TestA (0.00s)\n"}
{"not":"an event"}
{broken
{"Action":"pass","Test":"TestPrinted"} trailing
`
	results, printed := readEvents(output)
	want := "# m/p\n./a.go:3: undefined: x\nvet: broken\n    a_test.go:5: wrong\n--- FAIL: TestA (0.00s)\n" +
		"{\"not\":\"an event\"}\n{broken\n{\"Action\":\"pass\",\"Test\":\"TestPrinted\"} trailing\n"
	if printed != want {
		t.Errorf("printed %q, want %q", printed, want)
	}
	if results["TestPrinted"].passed {
		t.Error("a line that is not one event counted as a pass")
	}
}

// FuzzReadEvents: a test is a pass only if some line is a pass event for
// exactly its name.
func FuzzReadEvents(f *testing.F) {
	f.Add(`{"Action":"pass","Test":"TestA"}`)
	f.Add(`{"Action":"pass","Test":"TestA/x"}` + "\n" + `{"Action":"skip","Test":"TestA"}`)
	f.Add("{\n}")
	f.Fuzz(func(t *testing.T, output string) {
		results, _ := readEvents(output)
		for name, r := range results {
			if name == "" || strings.Contains(name, "/") {
				t.Fatalf("a result for %q", name)
			}
			if !r.passed {
				continue
			}
			found := false
			for line := range strings.SplitSeq(output, "\n") {
				var ev struct{ Action, Test string }
				if json.Unmarshal([]byte(line), &ev) == nil && ev.Action == "pass" && ev.Test == name {
					found = true
				}
			}
			if !found {
				t.Fatalf("%q passed with no pass event", name)
			}
		}
	})
}

func files(list ...string) pkgSources {
	src := pkgSources{functions: map[string]bool{}}
	for _, l := range list {
		name, tests, _ := strings.Cut(l, ":")
		src.testFiles = append(src.testFiles, testFile{name: name, tests: strings.Fields(tests)})
	}
	return src
}

func TestPlanTestsLeavesOutFilesOfLaterUnitsOnly(t *testing.T) {
	units := []unit{
		oneUnit("p", "A", "TestA", "FuzzA"),
		oneUnit("q", "Q", "TestC"),
		oneUnit("p", "B", "TestB"),
		oneUnit("p", "C", "TestC", "TestC2"),
	}
	src := files(
		"a_test.go: TestA", "fuzz_test.go: FuzzA", "b_test.go: TestB",
		"c_test.go: TestC", "c2_test.go: TestC2", "helpers_test.go:", "old_test.go: TestOld TestMain ExampleA",
	)
	for k, want := range map[int]plan{
		0: {due: []string{"TestA", "FuzzA"}, excluded: []string{"b_test.go", "c_test.go", "c2_test.go"}},
		2: {due: []string{"TestA", "FuzzA", "TestB"}, excluded: []string{"c_test.go", "c2_test.go"}},
		3: {due: []string{"TestA", "FuzzA", "TestB", "TestC", "TestC2"}},
		1: {due: []string{"TestC"}, excluded: []string(nil)},
	} {
		src := src
		if k == 1 {
			src = files("q_test.go: TestC TestA")
		}
		got, err := planTests(units, k, src)
		if err != nil {
			t.Fatalf("unit %d: %v", k, err)
		}
		if !slices.Equal(got.due, want.due) || !slices.Equal(got.excluded, want.excluded) || len(got.missing) != 0 {
			t.Errorf("unit %d: got %+v, want %+v", k, got, want)
		}
	}
}

func TestPlanTestsNamesTestsThatAreMissing(t *testing.T) {
	units := []unit{oneUnit("p", "A", "TestA"), oneUnit("p", "B", "TestB", "FuzzB"), oneUnit("p", "C", "TestC")}
	got, err := planTests(units, 1, files("b_test.go: TestB"))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"TestA of unit p:A is not declared in a test file of p that is built",
		"FuzzB of unit p:B is not declared in a test file of p that is built",
	}
	if !slices.Equal(got.missing, want) {
		t.Errorf("missing %q, want %q", got.missing, want)
	}
}

func TestPlanTestsRefusesFilesItCannotSort(t *testing.T) {
	units := []unit{oneUnit("p", "A", "TestA"), oneUnit("p", "B", "TestB")}
	for name, c := range map[string]struct {
		src  pkgSources
		want string
	}{
		"mixed": {files("x_test.go: TestA TestB"),
			"p/x_test.go holds TestB, a test of a later unit, and TestA, which is not"},
		"mixed reversed":   {files("x_test.go: TestB TestOld TestA"), "and TestA, which is not"},
		"with an old test": {files("a_test.go: TestA", "x_test.go: TestOld TestB"), "and TestOld, which is not"},
		"with TestMain":    {files("a_test.go: TestA", "x_test.go: TestB TestMain"), "and TestMain, which is not"},
		"with an example":  {files("a_test.go: TestA", "x_test.go: ExampleA TestB"), "and ExampleA, which is not"},
		"declared twice":   {files("x_test.go: TestA", "y_test.go: TestA"), "declared in both"},
		"later twice":      {files("a_test.go: TestA", "x_test.go: TestB", "y_test.go: TestB"), "declared in both"},
	} {
		if _, err := planTests(units, 0, c.src); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %v, want %q", name, err, c.want)
		}
	}
	// The same two units in one file are fine once both are due.
	if _, err := planTests(units, 1, files("x_test.go: TestA TestB")); err != nil {
		t.Errorf("both due: %v", err)
	}
	// A name that no unit owns may be declared twice: go test judges that.
	if _, err := planTests(units, 1, files("a_test.go: TestA TestX", "b_test.go: TestB TestX")); err != nil {
		t.Errorf("unowned twice: %v", err)
	}
}

// fakeGo answers as go test would: it writes the profile where it is told to,
// returns the output and status, and keeps what it was asked.
type fakeGo struct {
	output  string
	status  int
	profile string
	err     error

	calls   [][]string
	dirs    []string
	overlay string
}

func (g *fakeGo) run(_ context.Context, dir string, args ...string) (string, int, error) {
	g.calls = append(g.calls, args)
	g.dirs = append(g.dirs, dir)
	for _, a := range args {
		if name, ok := strings.CutPrefix(a, "-coverprofile="); ok && g.profile != "" {
			if err := os.WriteFile(name, []byte(g.profile), 0o600); err != nil {
				return "", 0, err
			}
		}
		if name, ok := strings.CutPrefix(a, "-overlay="); ok {
			data, err := os.ReadFile(name) //nolint:gosec // G304: the file the check just wrote
			if err != nil {
				return "", 0, err
			}
			g.overlay = string(data)
		}
	}
	return g.output, g.status, g.err
}

func twoUnitTree(t *testing.T) (string, []unit) {
	t.Helper()
	root := writeTree(t, map[string]string{
		"p/a.go":      "package p\n\nfunc A() {}\n\nfunc B() {}\n",
		"p/a_test.go": "package p\n\nimport \"testing\"\n\nfunc TestA(t *testing.T) {}\n",
		"p/b_test.go": "package p\n\nimport \"testing\"\n\nfunc TestB(t *testing.T) {}\n",
	})
	return root, []unit{oneUnit("p", "A", "TestA"), oneUnit("p", "B", "TestB")}
}

func TestUnitRunsThePackageWithTheRaceDetectorAndWithoutLaterTests(t *testing.T) {
	root, units := twoUnitTree(t)
	g := &fakeGo{output: events(t, "TestA pass"), profile: "mode: atomic\n"}
	c := &checker{root: root, units: units, goTool: g.run}
	v, err := c.unit(context.Background(), 0)
	if err != nil {
		t.Fatal(err)
	}
	if !v.finished() || !v.ran || string(v.profile) != "mode: atomic\n" || v.output != "" {
		t.Fatalf("got %+v", v)
	}
	if !slices.Equal(v.passed, []string{"TestA"}) || !slices.Equal(v.excluded, []string{"b_test.go"}) {
		t.Fatalf("passed %v, excluded %v", v.passed, v.excluded)
	}
	if len(g.calls) != 1 || g.dirs[0] != root {
		t.Fatalf("calls %v in %v", g.calls, g.dirs)
	}
	args := g.calls[0]
	for _, want := range []string{"test", "-race", "-count=1", "-json", "-covermode=atomic"} {
		if !slices.Contains(args, want) {
			t.Errorf("go was not given %s: %v", want, args)
		}
	}
	if args[len(args)-1] != "./p" {
		t.Errorf("target %q, want ./p", args[len(args)-1])
	}
	// Nothing narrows which of the built tests run.
	for _, a := range args {
		for _, flag := range []string{"-run", "-skip", "-short", "-failfast"} {
			if a == flag || strings.HasPrefix(a, flag+"=") {
				t.Errorf("go was given %s", a)
			}
		}
	}
	want := `{"Replace":{"` + filepath.Join(root, "p", "b_test.go") + `":""}}`
	if g.overlay != want {
		t.Errorf("overlay %s, want %s", g.overlay, want)
	}
}

func TestUnitNeedsNoOverlayForTheLastUnit(t *testing.T) {
	root, units := twoUnitTree(t)
	g := &fakeGo{output: events(t, "TestA pass", "TestB pass")}
	v, err := (&checker{root: root, units: units, goTool: g.run}).unit(context.Background(), 1)
	if err != nil {
		t.Fatal(err)
	}
	if !v.finished() || v.profile != nil || g.overlay != "" || !slices.Equal(v.passed, []string{"TestA", "TestB"}) {
		t.Fatalf("got %+v, overlay %q", v, g.overlay)
	}
}

func TestUnitIsNotFinished(t *testing.T) {
	root, units := twoUnitTree(t)
	for name, c := range map[string]struct {
		g    fakeGo
		k    int
		want []string
	}{
		"its test fails": {fakeGo{output: events(t, "TestA fail"), status: 1}, 0,
			[]string{"TestA fails", "go test -race of p exited 1"}},
		"its test is skipped":  {fakeGo{output: events(t, "TestA skip")}, 0, []string{"TestA is skipped"}},
		"exit 0 and no result": {fakeGo{output: "ok\n"}, 0, []string{"TestA gave no result"}},
		"another test fails": {fakeGo{output: events(t, "TestA pass", "TestOld fail"), status: 1}, 0,
			[]string{"go test -race of p exited 1"}},
		"an earlier unit fails": {fakeGo{output: events(t, "TestA fail", "TestB pass"), status: 1}, 1,
			[]string{"TestA fails", "go test -race of p exited 1"}},
		"build failure": {fakeGo{output: "a.go:1: undefined\n", status: 1}, 0,
			[]string{"TestA gave no result", "go test -race of p exited 1"}},
	} {
		g := c.g
		v, err := (&checker{root: root, units: units, goTool: g.run}).unit(context.Background(), c.k)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if len(v.reasons) != len(c.want) {
			t.Fatalf("%s: reasons %q, want %q", name, v.reasons, c.want)
		}
		for i, want := range c.want {
			if !strings.Contains(v.reasons[i], want) {
				t.Errorf("%s: reason %q, want %q", name, v.reasons[i], want)
			}
		}
	}
}

func TestUnitIsNotRunWhileSomethingIsNotDeclared(t *testing.T) {
	root := writeTree(t, map[string]string{
		"p/a.go":      "package p\n\nfunc B() {}\n",
		"p/b_test.go": "package p\n\nimport \"testing\"\n\nfunc TestB(t *testing.T) {}\n",
	})
	units := []unit{oneUnit("p", "A", "TestA"), oneUnit("p", "B", "TestB"), oneUnit("none", "N", "TestN")}
	g := &fakeGo{err: errors.New("must not be called")}
	c := &checker{root: root, units: units, goTool: g.run}
	for k, want := range map[int][]string{
		0: {"A is not declared", "TestA of unit p:A is not declared"},
		// An earlier unit of the package is due too.
		1: {"A is not declared", "TestA of unit p:A is not declared"},
		2: {"the package directory none does not exist"},
	} {
		v, err := c.unit(context.Background(), k)
		if err != nil {
			t.Fatalf("unit %d: %v", k, err)
		}
		if v.finished() || v.ran || len(v.reasons) != len(want) {
			t.Fatalf("unit %d: got %+v", k, v)
		}
		for i, w := range want {
			if !strings.Contains(v.reasons[i], w) {
				t.Errorf("unit %d: reason %q, want %q", k, v.reasons[i], w)
			}
		}
	}
	if len(g.calls) != 0 {
		t.Errorf("go was run: %v", g.calls)
	}
}

func TestUnitCannotJudge(t *testing.T) {
	root, units := twoUnitTree(t)
	broken := &fakeGo{err: errors.New("no go command")}
	if _, err := (&checker{root: root, units: units, goTool: broken.run}).unit(context.Background(), 0); err == nil ||
		!strings.Contains(err.Error(), "no go command") {
		t.Errorf("a go command that cannot run: %v", err)
	}
	mixed := []unit{oneUnit("p", "A", "TestA"), oneUnit("p", "B", "TestB", "TestC")}
	if err := os.WriteFile(filepath.Join(root, "p", "a_test.go"),
		[]byte("package p\n\nimport \"testing\"\n\nfunc TestA(t *testing.T) {}\nfunc TestC(t *testing.T) {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	g := &fakeGo{}
	if _, err := (&checker{root: root, units: mixed, goTool: g.run}).unit(context.Background(), 0); err == nil ||
		!strings.Contains(err.Error(), "later unit") || len(g.calls) != 0 {
		t.Errorf("a file of two units: %v", err)
	}
}

func TestCappedKeepsTheStartAndNotesTheRest(t *testing.T) {
	var c capped
	chunk := make([]byte, maxOutput-1)
	if n, err := c.Write(chunk); n != len(chunk) || err != nil || c.over {
		t.Fatalf("under the limit: %d, %v, %v", n, err, c.over)
	}
	if n, err := c.Write([]byte("ab")); n != 2 || err != nil || !c.over || c.buf.Len() != maxOutput {
		t.Fatalf("over the limit: %d, %v, %v, %d", n, err, c.over, c.buf.Len())
	}
}

func TestGoCommandReportsTheStatus(t *testing.T) {
	dir := t.TempDir()
	out, status, err := goCommand(context.Background(), dir, "env", "GOTOOLCHAIN")
	if err != nil || status != 0 || strings.TrimSpace(out) == "" {
		t.Fatalf("go env: %q, %d, %v", out, status, err)
	}
	out, status, err = goCommand(context.Background(), dir, "no-such-command")
	if err != nil || status == 0 || !strings.Contains(out, "unknown command") {
		t.Fatalf("unknown command: %q, %d, %v", out, status, err)
	}
	if _, _, err := goCommand(context.Background(), filepath.Join(dir, "missing"), "env"); err == nil {
		t.Fatal("a command that could not start has a status")
	}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, err := goCommand(cancelled, dir, "env"); err == nil {
		t.Fatal("a cancelled command has a status")
	}
}
