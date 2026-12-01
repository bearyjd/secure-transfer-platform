package main

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

func TestParseProfileGroupsBlocksByFileName(t *testing.T) {
	got, err := parseProfile([]byte("mode: atomic\n" +
		"example.test/m/p/a.go:5.2,5.23 1 1\n" +
		"example.test/m/p/b.go:9.2,10.11 2 0\n" +
		"example.test/m/p/a.go:7.1,8.2 0 7\n"))
	if err != nil {
		t.Fatal(err)
	}
	a := []block{
		{startLine: 5, startCol: 2, endLine: 5, endCol: 23, statements: 1, count: 1},
		{startLine: 7, startCol: 1, endLine: 8, endCol: 2, statements: 0, count: 7},
	}
	b := []block{{startLine: 9, startCol: 2, endLine: 10, endCol: 11, statements: 2, count: 0}}
	if len(got) != 2 || !slices.Equal(got["a.go"], a) || !slices.Equal(got["b.go"], b) {
		t.Fatalf("got %+v", got)
	}
	for _, mode := range []string{"mode: set", "mode: count\n"} {
		if got, err := parseProfile([]byte(mode)); err != nil || len(got) != 0 {
			t.Errorf("%q: %+v, %v", mode, got, err)
		}
	}
}

func TestParseProfileRefuses(t *testing.T) {
	for name, line := range map[string]string{
		"no file":         "5.2,5.23 1 1",
		"empty file":      ":5.2,5.23 1 1",
		"five numbers":    "a.go:5.2,5.23 1",
		"seven numbers":   "a.go:5.2,5.23 1 1 1",
		"not a number":    "a.go:5.2,5.x 1 1",
		"negative":        "a.go:5.2,5.23 1 -1",
		"signed":          "a.go:+5.2,5.23 1 1",
		"padded":          "a.go:05.2,5.23 1 1",
		"other separator": "a.go:5,2,5.23 1 1",
		"too large":       "a.go:5.2,5.23 1 99999999999999999999",
		"blank":           "",
		"trailing space":  "a.go:5.2,5.23 1 1 ",
	} {
		data := "mode: atomic\n" + line + "\nm/b.go:1.1,2.2 1 1\n"
		if got, err := parseProfile([]byte(data)); err == nil {
			t.Errorf("%s: accepted as %+v", name, got)
		}
	}
	for _, data := range []string{"", "mode: other\n", "m/a.go:1.1,2.2 1 1\n"} {
		if _, err := parseProfile([]byte(data)); err == nil {
			t.Errorf("%q: accepted", data)
		}
	}
}

// FuzzParseProfile: every block accepted is written in the data as it is read.
func FuzzParseProfile(f *testing.F) {
	f.Add([]byte("mode: atomic\nexample.test/m/p/a.go:5.2,5.23 1 1\n"))
	f.Add([]byte("mode: set\n"))
	f.Add([]byte("mode: count\n:::\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		files, err := parseProfile(data)
		if err != nil {
			return
		}
		for name, blocks := range files {
			if strings.Contains(name, "/") && name != "/" {
				t.Fatalf("file name %q keeps a directory", name)
			}
			for _, b := range blocks {
				entry := fmt.Sprintf(":%d.%d,%d.%d %d %d", b.startLine, b.startCol, b.endLine, b.endCol, b.statements, b.count)
				if !strings.Contains(string(data), entry) {
					t.Fatalf("block %q is not in the data", entry)
				}
			}
		}
	})
}

// measured is a source file and the profile go 1.27 wrote for it when only
// A(1) ran.
const measuredSource = `package p

// A returns.
func A(x int) int {
	f := func(y int) int {
		return y + 1
	}
	if x > 0 { return f(x) }
	switch x {
	case 0:
		return 0
	default:
	}

	return x
}

type S[T any] struct{ v []T }

func (s *S[T]) Add(v T) {
	s.v = append(s.v,
		v,
	)
}
func Empty() {}
`

const measuredProfile = `mode: atomic
example.test/m/p/a.go:5.2,5.23 1 1
example.test/m/p/a.go:6.3,7.1 1 1
example.test/m/p/a.go:8.2,8.11 1 1
example.test/m/p/a.go:8.13,8.26 1 1
example.test/m/p/a.go:9.2,9.11 1 0
example.test/m/p/a.go:11.3,11.11 1 0
example.test/m/p/a.go:12.10,12.10 0 0
example.test/m/p/a.go:15.2,15.10 1 0
example.test/m/p/a.go:21.2,24.1 1 0
example.test/m/p/a.go:25.15,25.15 0 0
`

func blocksOf(t *testing.T, profile, file string) []block {
	t.Helper()
	files, err := parseProfile([]byte(profile))
	if err != nil {
		t.Fatal(err)
	}
	return files[file]
}

func TestMeasureCountsTheChangedLinesThatCanRun(t *testing.T) {
	blocks := blocksOf(t, measuredProfile, "a.go")
	got := measure("p/a.go", []byte(measuredSource), blocks, [][]int{{1, 100}})
	// 5, 6 and 8 ran; 9, 11, 15, 21 and 22 did not. Comments, declarations,
	// signatures and lines of brackets alone cannot run.
	if got.unmeasured != "" || got.measured != 8 || !slices.Equal(got.notRun, []int{9, 11, 15, 21, 22}) {
		t.Fatalf("got %+v", got)
	}
	got = measure("p/a.go", []byte(measuredSource), blocks, [][]int{{3, 5}, {9, 10}, {18, 18}, {23, 25}})
	if got.unmeasured != "" || got.measured != 2 || !slices.Equal(got.notRun, []int{9}) {
		t.Fatalf("only changed lines: got %+v", got)
	}
	got = measure("p/a.go", []byte(measuredSource), blocks, nil)
	if got.measured != 0 || got.notRun != nil || got.unmeasured != "" {
		t.Fatalf("nothing changed: got %+v", got)
	}
}

func TestMeasureCountsALineAsRunOnlyIfAllOfItRan(t *testing.T) {
	src := "package p\n\nfunc A(x int) {\n\tif x > 0 { x++ }\n\tif x > 0 { x-- }\n}\n"
	for name, profile := range map[string]string{
		"second part not run": "mode: atomic\nm/a.go:4.2,4.11 1 1\nm/a.go:4.13,4.16 1 0\nm/a.go:5.2,5.11 1 0\nm/a.go:5.13,5.16 1 1\n",
		"in the other order":  "mode: atomic\nm/a.go:5.13,5.16 1 1\nm/a.go:5.2,5.11 1 0\nm/a.go:4.13,4.16 1 0\nm/a.go:4.2,4.11 1 1\n",
	} {
		got := measure("a.go", []byte(src), blocksOf(t, profile, "a.go"), [][]int{{1, 6}})
		if got.measured != 2 || !slices.Equal(got.notRun, []int{4, 5}) {
			t.Errorf("%s: got %+v", name, got)
		}
	}
}

func TestMeasureUsesTheInnermostBlockAndEveryLineOfARawString(t *testing.T) {
	src := "package p\n\nfunc A() {\n\tf := func() {\n\t\tg()\n\t}\n\t_ = `one\ntwo\nthree`\n}\n"
	// An outer block that holds the whole body ran; the inner one did not.
	profile := "mode: atomic\nm/a.go:4.2,9.7 2 1\nm/a.go:5.3,5.6 1 0\n"
	got := measure("a.go", []byte(src), blocksOf(t, profile, "a.go"), [][]int{{1, 10}})
	if got.measured != 5 || !slices.Equal(got.notRun, []int{5}) {
		t.Fatalf("got %+v", got)
	}
	got = measure("a.go", []byte(src), blocksOf(t, profile, "a.go"), [][]int{{8, 8}})
	if got.measured != 1 || got.notRun != nil {
		t.Fatalf("inside the string: got %+v", got)
	}
}

func TestMeasureSaysWhatItCannotMeasure(t *testing.T) {
	body := "package p\n\nfunc A() {\n\tprintln()\n}\n"
	one := []block{{startLine: 4, startCol: 2, endLine: 4, endCol: 11, statements: 1, count: 1}}
	for name, c := range map[string]struct {
		src    string
		blocks []block
		want   string
	}{
		"no profile entry": {body, nil, "says nothing about it"},
		"a function value": {"package p\n\nvar f = func() { println() }\n", nil, "says nothing about it"},
		"does not parse":   {"package p\nfunc {", one, "does not parse"},
		"line directive":   {"package p\n\n//line other.go:90\nfunc A() {\n\tprintln()\n}\n", one, "line directive"},
		"inline directive": {"package p\n\nfunc A() {\n\t/*line o.go:1:1*/ println()\n}\n", one, "line directive"},
	} {
		got := measure("a.go", []byte(c.src), c.blocks, [][]int{{1, 10}})
		if !strings.Contains(got.unmeasured, c.want) || got.measured != 0 {
			t.Errorf("%s: got %+v, want %q", name, got, c.want)
		}
	}
	// A file with nothing to run needs no entry, and a comment that is not a
	// directive moves nothing.
	for name, src := range map[string]string{
		"declarations":     "package p\n\ntype T int\n\nvar x = 1\n\nfunc A() {}\n",
		"indented comment": "package p\n\nfunc A() {\n\t//line is prose here\n}\n",
	} {
		got := measure("a.go", []byte(src), nil, [][]int{{1, 10}})
		if got.unmeasured != "" || got.measured != 0 {
			t.Errorf("%s: got %+v", name, got)
		}
	}
}

func TestLineListAndPercent(t *testing.T) {
	for want, lines := range map[string][]int{
		"": nil, "3": {3}, "3-4": {3, 4}, "1, 3-5, 9": {1, 3, 4, 5, 9},
	} {
		if got := lineList(lines); got != want {
			t.Errorf("lineList(%v) = %q, want %q", lines, got, want)
		}
	}
	for want, v := range map[string][2]int{
		"0.0%": {0, 3}, "66.6%": {2, 3}, "90.0%": {9, 10}, "99.9%": {1999, 2000}, "100.0%": {7, 7},
	} {
		if got := percent(v[0], v[1]); got != want {
			t.Errorf("percent(%d, %d) = %q, want %q", v[0], v[1], got, want)
		}
	}
}

func reported(t *testing.T, root string, changed map[string][][]int, v verdict) string {
	t.Helper()
	var out strings.Builder
	if err := reportCoverage(&report{out: &out}, root, "p", testSHA, changed, v); err != nil {
		t.Fatal(err)
	}
	return out.String()
}

func TestReportCoverageSaysWhichChangedLinesRan(t *testing.T) {
	root := writeTree(t, map[string]string{
		"p/a.go":       measuredSource,
		"p/b.go":       "package p\n\nfunc B() {\n\tprintln()\n}\n",
		"p/a_plan9.go": "package p\n",
	})
	got := reported(t, root, map[string][][]int{
		"p/a.go": {{4, 9}}, "p/b.go": {{3, 5}}, "p/a_plan9.go": {{1, 1}},
		"q/c.go": {{1, 2}}, "d.go": {{5, 5}}, "p/sub/e.go": {{1, 1}}, "q/f.go": {{7, 8}},
	}, verdict{ran: true, profile: []byte(measuredProfile)})
	want := "unit-check: coverage of changed lines in p since " + testSHA + ": 3 of 4 run by this package's tests (75.0%)\n" +
		"unit-check: coverage: 4 changed line(s) of p are not measured\n" +
		"  p/a.go: not run: line(s) 9\n" +
		"  p/a_plan9.go: not measured: it is not built on this platform\n" +
		"  p/b.go: not measured: the coverage profile says nothing about it\n" +
		"unit-check: not measured here: 6 changed line(s) of Go outside p, in: . p/sub q\n"
	if got != want {
		t.Fatalf("got:\n%s\nwant:\n%s", got, want)
	}
}

func TestReportCoverageNeverReadsNothingMeasuredAsAllRun(t *testing.T) {
	root := writeTree(t, map[string]string{"p/a.go": measuredSource})
	changed := map[string][][]int{"p/a.go": {{1, 3}}}
	for name, c := range map[string]struct {
		changed map[string][][]int
		v       verdict
		want    string
	}{
		"no statement": {changed, verdict{ran: true, profile: []byte(measuredProfile)}, "none of them holds a statement"},
		"nothing recorded": {changed, verdict{ran: true, reasons: []string{"x"}, profile: []byte("mode: atomic\n")},
			"the failed run recorded none"},
		"not run":        {changed, verdict{}, "not measured, the tests were not run"},
		"no profile":     {changed, verdict{ran: true}, "not measured, the run wrote no profile"},
		"nothing here":   {map[string][][]int{"q/a.go": {{1, 1}}}, verdict{ran: true}, "no Go source line of p changed"},
		"nothing at all": {map[string][][]int{}, verdict{}, "no Go source line of p changed"},
	} {
		got := reported(t, root, c.changed, c.v)
		if !strings.Contains(got, c.want) || strings.Contains(got, "%") {
			t.Errorf("%s: got %q, want %q and no percentage", name, got, c.want)
		}
	}
}

func TestReportCoverageGivesNoFigureWhenNothingCouldBeMeasured(t *testing.T) {
	root := writeTree(t, map[string]string{"p/b.go": "package p\n\nfunc B() {\n\tprintln()\n}\n"})
	got := reported(t, root, map[string][][]int{"p/b.go": {{3, 5}}}, verdict{ran: true, profile: []byte("mode: atomic\n")})
	want := "unit-check: coverage of changed lines in p since " + testSHA + ": no figure\n" +
		"unit-check: coverage: 3 changed line(s) of p are not measured\n" +
		"  p/b.go: not measured: the coverage profile says nothing about it\n"
	if got != want {
		t.Fatalf("got:\n%s\nwant:\n%s", got, want)
	}
}

func TestReportCoverageFailsOnWhatItCannotRead(t *testing.T) {
	root := writeTree(t, map[string]string{"p/a.go": measuredSource})
	var out strings.Builder
	r := &report{out: &out}
	changed := map[string][][]int{"p/a.go": {{1, 3}}}
	if err := reportCoverage(r, root, "p", testSHA, changed, verdict{ran: true, profile: []byte("junk")}); err == nil {
		t.Error("a broken profile was accepted")
	}
	gone := map[string][][]int{"p/gone.go": {{1, 3}}}
	if err := reportCoverage(r, root, "p", testSHA, gone, verdict{ran: true, profile: []byte("mode: set\n")}); err == nil ||
		!strings.Contains(err.Error(), "not in the tree") {
		t.Errorf("a changed file that is not there: %v", err)
	}
}
