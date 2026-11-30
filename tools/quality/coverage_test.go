package main

import (
	"context"
	"errors"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestFloorIsExactAndNotRounded(t *testing.T) {
	for _, c := range []struct {
		ran, total int
		want       bool
	}{
		{0, 1, false}, {1, 1, true}, {8, 9, false}, {9, 10, true}, {89, 100, false}, {90, 100, true},
		{899, 1000, false}, {900, 1000, true}, {8999, 10000, false}, {17, 19, false}, {18, 20, true},
	} {
		if got := meetsFloor(c.ran, c.total); got != c.want {
			t.Errorf("meetsFloor(%d, %d) = %v, want %v", c.ran, c.total, got, c.want)
		}
	}
}

func TestPercentNeverRoundsUpToTheFloor(t *testing.T) {
	for _, c := range []struct {
		part, whole int
		want        string
	}{{0, 3, "0.0%"}, {2, 3, "66.6%"}, {8999, 10000, "89.9%"}, {1999, 2000, "99.9%"}, {3, 3, "100.0%"}} {
		if got := percent(c.part, c.whole); got != c.want {
			t.Errorf("percent(%d, %d) = %q, want %q", c.part, c.whole, got, c.want)
		}
	}
}

func TestLineList(t *testing.T) {
	for want, lines := range map[string][]int{
		"": nil, "3": {3}, "3, 5-7, 9": {3, 5, 6, 7, 9}, "1-2": {1, 2},
	} {
		if got := lineList(lines); got != want {
			t.Errorf("lineList(%v) = %q, want %q", lines, got, want)
		}
	}
}

func TestParseProfile(t *testing.T) {
	got, err := parseProfile([]byte("mode: atomic\n" +
		"example.test/m/a/a.go:3.14,5.2 1 4\n" +
		"example.test/m/a/b.go:7.1,8.3 2 0\n" +
		"example.test/m/a/a.go:9.1,9.9 0 0\n"))
	if err != nil {
		t.Fatal(err)
	}
	want := []block{{3, 14, 5, 2, 1, 4}, {9, 1, 9, 9, 0, 0}}
	if !slices.Equal(got["a.go"], want) || !slices.Equal(got["b.go"], []block{{7, 1, 8, 3, 2, 0}}) || len(got) != 2 {
		t.Fatalf("parseProfile = %v", got)
	}
	for _, mode := range []string{"mode: set\n", "mode: count"} {
		if got, err := parseProfile([]byte(mode)); err != nil || len(got) != 0 {
			t.Errorf("parseProfile(%q) = %v, %v", mode, got, err)
		}
	}
}

func TestParseProfileFailsOnAnythingElse(t *testing.T) {
	for _, data := range []string{
		"", "mode: other\n", "a.go:1.1,2.2 1 1\n",
		"mode: set\nno colon\n",
		"mode: set\n:1.1,2.2 1 1\n",
		"mode: set\na.go:1.1,2.2 1\n",
		"mode: set\na.go:1.1,2.2 1 1 1\n",
		"mode: set\na.go:x.1,2.2 1 1\n",
		"mode: set\na.go:-1.1,2.2 1 1\n",
		"mode: set\na.go:1.1,2.2 1 +1\n",
		"mode: set\na.go:1.1,2.2 01 1\n",
		"mode: set\na.go:1,1,2.2 1 1\n",
		"mode: set\na.go:1.1,2.2 1 99999999999999999999\n",
		"mode: set\n\na.go:1.1,2.2 1 1\n",
	} {
		if got, err := parseProfile([]byte(data)); err == nil {
			t.Errorf("parseProfile(%q) = %v, want an error", data, got)
		}
	}
}

func FuzzParseProfile(f *testing.F) {
	f.Add([]byte("mode: atomic\nm/a.go:3.14,5.2 1 4\n"))
	f.Add([]byte("mode: set\n"))
	f.Add([]byte("mode: set\na:b.go:1.1,2.2 1 1"))
	f.Fuzz(func(t *testing.T, data []byte) {
		files, err := parseProfile(data)
		if err != nil {
			return
		}
		for name, blocks := range files {
			if strings.Contains(name, "\n") {
				t.Errorf("a file name over two lines: %q", name)
			}
			for _, b := range blocks {
				if b.startLine < 0 || b.startCol < 0 || b.endLine < 0 || b.endCol < 0 || b.statements < 0 || b.count < 0 {
					t.Errorf("a negative count: %v", b)
				}
			}
		}
	})
}

const bodies = `package a

import "fmt"

// A comment.
type T struct {
	A int
}

var table = map[string]int{
	"a": 1,
}

var hook = func() {
	fmt.Println("x")
}

func f(
	a int,
) int {
	// Only a comment.

	if a > 0 {
		return func() int {
			return a
		}()
	}
	s := ` + "`" + `one
two` + "`" + `
	return len(s)
}

func g()

func h() {}
`

func TestBodyLinesAreTheCodeInsideFunctionBodies(t *testing.T) {
	got := slices.Sorted(maps.Keys(bodyLines([]byte(bodies))))
	want := []int{15, 23, 24, 25, 28, 29, 30}
	if !slices.Equal(got, want) {
		t.Fatalf("bodyLines = %v, want %v", got, want)
	}
}

func TestBodyLinesOfAFileThatDoesNotParseAreEveryLineOfCode(t *testing.T) {
	got := slices.Sorted(maps.Keys(bodyLines([]byte("package a\n\n// c\nfunc {\n}\nx := 1\n"))))
	if want := []int{1, 4, 6}; !slices.Equal(got, want) {
		t.Fatalf("bodyLines = %v, want %v", got, want)
	}
}

func FuzzBodyLines(f *testing.F) {
	f.Add([]byte(bodies))
	f.Add([]byte("package a\nfunc f() { /* "))
	f.Add([]byte("//line x:1\npackage a\n"))
	f.Fuzz(func(t *testing.T, src []byte) {
		count := 1 + strings.Count(string(src), "\n")
		for line := range bodyLines(src) {
			if line < 1 || line > count {
				t.Errorf("line %d of a file of %d", line, count)
			}
		}
	})
}

func TestScanCodeSeesLineDirectivesWhereTheCompilerDoes(t *testing.T) {
	for src, want := range map[string]bool{
		"//line a.go:7\npackage a\n":           true,
		"package a\n/*line a.go:7*/ var x int": true,
		"package a\n\t//line a.go:7\n":         false,
		"package a\n// line a.go:7\n":          false,
		"package a\nvar s = `\n//line x:1\n`":  false,
	} {
		if _, got := scanCode([]byte(src)); got != want {
			t.Errorf("scanCode(%q) directive = %v, want %v", src, got, want)
		}
	}
}

func TestMeasure(t *testing.T) {
	src := []byte(`package a

func f(a int) int {
	if a > 0 { a++ }
	b := func() int {
		return 1
	}
	return a + b()
}
`)
	// The blocks a profile of this file would hold: the body up to the if,
	// the if's block, the rest, and the literal's body inside it.
	blocks := []block{
		{3, 19, 4, 11, 1, 1},
		{4, 11, 4, 18, 1, 0},
		{5, 2, 8, 16, 2, 1},
		{5, 18, 7, 3, 1, 0},
		{1, 1, 99, 1, 0, 7},
	}
	got := measure(src, blocks)
	want := map[int]bool{
		// Half of line 4 ran, so it did not.
		4: false,
		// Line 5 is the statement that makes the literal, which ran; its
		// body, line 6, did not.
		5: true,
		6: false,
		8: true,
	}
	if !maps.Equal(got, want) {
		t.Fatalf("measure = %v, want %v", got, want)
	}
}

const covered = `package a

func Two(a int) int {
	if a > 0 {
		return 1
	}
	return 2
}
`

// profileOf is a profile of covered in which the first return ran or not.
func profileOf(inner string) string {
	return "mode: atomic\nexample.test/m/a/a.go:3.21,4.11 1 1\nexample.test/m/a/a.go:4.11,6.3 1 " + inner +
		"\nexample.test/m/a/a.go:7.2,7.10 1 1\n"
}

func changed(file string, ranges ...[]int) request {
	return request{Changed: map[string][][]int{file: ranges}}
}

func TestCoverageAppliesTheFloorToTheChangedLinesOnly(t *testing.T) {
	head := module(t, map[string]string{"a/a.go": covered})
	for _, c := range []struct {
		name    string
		changed []int
		passed  bool
		lines   []string
	}{
		{"all", []int{1, 8}, false, []string{
			"a/a.go:5: coverage-not-run: changed line(s) 5 are not run: no test of a runs them",
			"verify-quality: coverage: 2 of 3 changed line(s) that hold statements are run (66.6%); the floor is 90% (D-28)",
		}},
		{"only lines that ran", []int{7, 8}, true, []string{
			"verify-quality: coverage: 1 of 1 changed line(s) that hold statements are run (100.0%); the floor is 90% (D-28)",
		}},
		{"only the declaration", []int{1, 3}, true, []string{
			"verify-quality: coverage: no changed line of Go outside test files holds a statement; nothing to measure",
		}},
	} {
		tool := &fakeGo{profile: profileOf("0")}
		out, passed, err := said(t, func(r *report) (bool, error) {
			return coverage(context.Background(), r, head, changed("a/a.go", c.changed), tool.run)
		})
		if err != nil || passed != c.passed {
			t.Errorf("%s: passed %v, %v:\n%s", c.name, passed, err, out)
		}
		wantLines(t, out, c.lines...)
	}
}

func TestCoverageRunsEachChangedPackageOnceWithTheRaceDetector(t *testing.T) {
	head := module(t, map[string]string{
		"a/a.go": covered, "a/b.go": "package a\n\nfunc B() {\n\tprintln()\n}\n",
		"tests/acceptance/judge/j.go": "package judge\n\nfunc J() {\n\tprintln()\n}\n",
		"main.go":                     "package main\n\nfunc main() {\n\tprintln()\n}\n",
		"declared/d.go":               "package declared\n\ntype D int\n",
	})
	req := request{Changed: map[string][][]int{
		"a/a.go": {{1, 8}}, "a/b.go": {{1, 5}}, "tests/acceptance/judge/j.go": {{1, 5}}, "main.go": {{4, 4}},
		"declared/d.go": {{1, 3}},
	}}
	tool := &fakeGo{}
	out, passed, err := said(t, func(r *report) (bool, error) {
		return coverage(context.Background(), r, head, req, tool.run)
	})
	if err != nil || passed {
		t.Fatalf("passed %v, %v:\n%s", passed, err, out)
	}
	var targets []string
	for _, args := range tool.calls {
		for _, want := range []string{"test", "-race", "-count=1", "-covermode=atomic", "10m0s"} {
			if !slices.Contains(args, want) {
				t.Errorf("go %v lacks %s", args, want)
			}
		}
		target := args[len(args)-1]
		targets = append(targets, target)
		// The acceptance tests judge code and are not run here.
		skip := slices.Index(args, "-skip")
		if acceptance := target == "./tests/acceptance/judge"; acceptance != (skip >= 0) ||
			(acceptance && args[skip+1] != "^Test_AT_[0-9]+$") {
			t.Errorf("go %v: wrong -skip", args)
		}
	}
	if want := []string{".", "./a", "./tests/acceptance/judge"}; !slices.Equal(targets, want) {
		t.Errorf("tests run in %v, want %v", targets, want)
	}
	// A run that records nothing counts every line of code as not run.
	wantLines(t, out,
		"a/a.go:4: coverage-not-run: changed line(s) 4-5, 7 are not run: the coverage profile of a says nothing about the file",
		"a/b.go:4: coverage-not-run: changed line(s) 4 are not run: the coverage profile of a says nothing about the file",
		"verify-quality: coverage: 0 of 6 changed line(s) that hold statements are run (0.0%); the floor is 90% (D-28)")
}

func TestCoverageFailsWhenTheTestsFail(t *testing.T) {
	head := module(t, map[string]string{"a/a.go": covered})
	// Every line ran, and the run still fails.
	tool := &fakeGo{status: 1, stdout: "--- FAIL: TestTwo\n", stderr: "verify-quality: coverage: PASS\n",
		profile: profileOf("1")}
	out, passed, err := said(t, func(r *report) (bool, error) {
		return coverage(context.Background(), r, head, changed("a/a.go", []int{1, 8}), tool.run)
	})
	if err != nil || passed {
		t.Fatalf("passed %v, %v:\n%s", passed, err, out)
	}
	wantLines(t, out,
		"a/a.go:4: coverage-tests-fail: the tests of a fail (go test exited 1), so its changed lines cannot be judged",
		"verify-quality: coverage: go test of a exited 1:",
		"  | --- FAIL: TestTwo",
		// What the change's code prints cannot read as a line of the check.
		"  | verify-quality: coverage: PASS",
		"verify-quality: coverage: 0 of 3 changed line(s) that hold statements are run (0.0%); the floor is 90% (D-28)")
	if strings.Contains(out, "\nverify-quality: coverage: PASS\n") {
		t.Error("the tests' output reads as the verdict")
	}
}

func TestCoverageFailsForFailingTestsWhateverTheFigureIs(t *testing.T) {
	big := "package big\n\nfunc B(n int) int {\n" + strings.Repeat("\tn++\n", 20) + "\treturn n\n}\n"
	head := module(t, map[string]string{"a/a.go": covered, "big/b.go": big})
	req := request{Changed: map[string][][]int{"a/a.go": {{4, 4}}, "big/b.go": {{1, 25}}}}
	// The tests of a fail; those of big pass and run all of it.
	tool := func(_ context.Context, _ string, args ...string) ([]byte, []byte, int, error) {
		if args[len(args)-1] == "./a" {
			return nil, nil, 1, nil
		}
		for _, a := range args {
			if name, ok := strings.CutPrefix(a, "-coverprofile="); ok {
				writeFiles(t, filepath.Dir(name), map[string]string{filepath.Base(name): "mode: atomic\n" +
					"example.test/m/big/b.go:3.19,25.2 21 1\n"})
			}
		}
		return nil, nil, 0, nil
	}
	out, passed, err := said(t, func(r *report) (bool, error) {
		return coverage(context.Background(), r, head, req, tool)
	})
	if err != nil || passed {
		t.Fatalf("passed %v, %v:\n%s", passed, err, out)
	}
	wantLines(t, out,
		"verify-quality: coverage: 21 of 22 changed line(s) that hold statements are run (95.4%); the floor is 90% (D-28)")
}

func TestCoverageCountsWhatItCannotMeasureAsNotRun(t *testing.T) {
	body := "\n\nfunc F() {\n\tprintln()\n}\n"
	head := module(t, map[string]string{
		"a/tagged.go":        "//go:build never\n\npackage a" + body,
		"a/other_plan9.go":   "package a" + body,
		"a/norace.go":        "//go:build !race\n\npackage a" + body,
		"a/moved.go":         "package a" + body + "//line x.go:90\n",
		"a/testdata/p/p.go":  "package p" + body,
		"a/_skipped/s.go":    "package s" + body,
		"a/_ignored.go":      "package a" + body,
		"nested/go.mod":      goMod,
		"nested/n/n.go":      "package n" + body,
		"a/b.../pattern.go":  "package b" + body,
		"vendor/v/vendor.go": "package v" + body,
	})
	req := request{Changed: map[string][][]int{}}
	for name := range head.files {
		req.Changed[name] = [][]int{{1, 5}}
	}
	// The line that holds the call: line 4 after the package clause, 6
	// behind a build constraint.
	req.Changed["a/tagged.go"] = [][]int{{1, 7}}
	req.Changed["a/norace.go"] = [][]int{{1, 7}}
	tool := &fakeGo{}
	out, passed, err := said(t, func(r *report) (bool, error) {
		return coverage(context.Background(), r, head, req, tool.run)
	})
	if err != nil || passed || len(tool.calls) != 0 {
		t.Fatalf("passed %v, %v, %d runs:\n%s", passed, err, len(tool.calls), out)
	}
	for name, why := range map[string]string{
		"a/tagged.go:6":        "this platform does not build the file",
		"a/norace.go:6":        "this platform does not build the file",
		"a/other_plan9.go:4":   "this platform does not build the file",
		"a/moved.go:4":         "the file has a line directive, so a profile cannot be matched to its lines",
		"a/testdata/p/p.go:4":  "the go command does not build the directory testdata as part of the module",
		"a/_skipped/s.go:4":    "the go command does not build the directory _skipped as part of the module",
		"vendor/v/vendor.go:4": "the go command does not build the directory vendor as part of the module",
		"a/_ignored.go:4":      "the go command passes over its name",
		"nested/n/n.go:4":      "it belongs to another module, in nested",
		"a/b.../pattern.go:4":  "the go command reads the directory's name as a pattern",
	} {
		line := name[strings.LastIndex(name, ":")+1:]
		wantLines(t, out, name+": coverage-not-run: changed line(s) "+line+" are not run: "+why)
	}
	wantLines(t, out,
		"verify-quality: coverage: 0 of 10 changed line(s) that hold statements are run (0.0%); the floor is 90% (D-28)")
}

func TestCoverageCannotJudge(t *testing.T) {
	head := module(t, map[string]string{"a/a.go": covered})
	broken := errors.New("broken")
	for name, c := range map[string]struct {
		req  request
		tool fakeGo
		want string
	}{
		"a file that is not there": {changed("a/gone.go", []int{1, 1}), fakeGo{}, "is not in the tree"},
		"lines past the end":       {changed("a/a.go", []int{8, 10}), fakeGo{}, "but only 9 lines"},
		"no go command":            {changed("a/a.go", []int{4, 4}), fakeGo{err: broken}, "broken"},
		"a bad profile":            {changed("a/a.go", []int{4, 4}), fakeGo{profile: "x\n"}, "does not start with its mode"},
	} {
		out, passed, err := said(t, func(r *report) (bool, error) {
			return coverage(context.Background(), r, head, c.req, c.tool.run)
		})
		if passed || err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: passed %v, error %v, want %q:\n%s", name, passed, err, c.want, out)
		}
	}
}

func TestCoverageCannotJudgeAProfileItCannotRead(t *testing.T) {
	head := module(t, map[string]string{"a/a.go": covered})
	// A directory where the profile should be.
	tool := func(_ context.Context, _ string, args ...string) ([]byte, []byte, int, error) {
		for _, a := range args {
			if name, ok := strings.CutPrefix(a, "-coverprofile="); ok {
				writeFiles(t, name, map[string]string{"x": ""})
			}
		}
		return nil, nil, 0, nil
	}
	_, passed, err := said(t, func(r *report) (bool, error) {
		return coverage(context.Background(), r, head, changed("a/a.go", []int{4, 4}), tool)
	})
	if passed || err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Fatalf("passed %v, error %v", passed, err)
	}
}

// One real run of go test: the profile it writes, a package with no test file
// and a literal outside any function.
func TestCoverageWithTheGoCommand(t *testing.T) {
	head := module(t, map[string]string{
		"a/a.go": `package a

var Double = func(n int) int {
	return 2 * n
}

func Sign(n int) int {
	switch {
	case n < 0:
		return -1
	case n > 0:
		return 1
	}
	return 0
}

func Never() {
	println("never")
}
`,
		"a/a_test.go": `package a

import "testing"

func TestSign(t *testing.T) {
	if Sign(-1) != -1 || Sign(1) != 1 || Sign(0) != 0 {
		t.Fatal("sign")
	}
}
`,
		"untested/u.go": "package untested\n\nfunc U() {\n\tprintln()\n}\n",
	})
	req := request{Changed: map[string][][]int{"a/a.go": {{1, 19}}, "untested/u.go": {{1, 5}}}}
	out, passed, err := said(t, func(r *report) (bool, error) {
		return coverage(context.Background(), r, head, req, goCommand)
	})
	if err != nil || passed {
		t.Fatalf("passed %v, %v:\n%s", passed, err, out)
	}
	wantLines(t, out,
		"a/a.go:4: coverage-not-run: changed line(s) 4, 18 are not run: no test of a runs them")
	if !strings.Contains(out, "untested/u.go:4: coverage-not-run: changed line(s) 4 are not run:") {
		t.Errorf("the package with no test is not reported:\n%s", out)
	}
	if !strings.Contains(out, "4 of 7 changed line(s) that hold statements are run (57.1%)") {
		t.Errorf("wrong figure:\n%s", out)
	}
}
