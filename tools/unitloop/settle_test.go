package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math/bits"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// ladder is a tree of units, each with its test in a file of its own, and a
// stand-in for go test that answers each run by the files it was built with.
type ladder struct {
	root  string
	units []unit
	// fails names the tests that fail in any run that builds them.
	fails map[string]bool
	// needs names, for a test, another that must be built with it to pass.
	needs map[string]string
	// odd holds, for a run counted from 1, what it says of a test in place of
	// the above; "" is no result at all. A name that is not a built test, such
	// as a subtest, is said as well.
	odd map[int]map[string]string
	// runs holds, for each run, the package and the tests that were built.
	runs []string
	// broken is the run, counted from 1, at which go cannot be run.
	broken int
}

// newLadder makes one unit for each name, written package:function. A function
// in undeclared has its test but is not written yet.
func newLadder(t *testing.T, names []string, undeclared ...string) *ladder {
	t.Helper()
	files := map[string]string{}
	l := &ladder{fails: map[string]bool{}, needs: map[string]string{}}
	for _, name := range names {
		pkg, function, ok := strings.Cut(name, ":")
		if !ok {
			t.Fatalf("not a unit: %q", name)
		}
		if files[pkg+"/a.go"] == "" {
			files[pkg+"/a.go"] = "package " + pkg + "\n"
		}
		if !slices.Contains(undeclared, name) {
			files[pkg+"/a.go"] += "\nfunc " + function + "() {}\n"
		}
		files[pkg+"/"+function+"_test.go"] = "package " + pkg + "\n\nimport \"testing\"\n\nfunc Test" + function +
			"(t *testing.T) {}\n"
		l.units = append(l.units, oneUnit(pkg, function, "Test"+function))
	}
	l.root = writeTree(t, files)
	return l
}

// ladderOf is n units of one package p, F01 first.
func ladderOf(t *testing.T, n int) *ladder {
	t.Helper()
	var names []string
	for i := 1; i <= n; i++ {
		names = append(names, fmt.Sprintf("p:F%02d", i))
	}
	return newLadder(t, names)
}

func (l *ladder) run(_ context.Context, _ string, args ...string) (string, int, error) {
	pkg := strings.TrimPrefix(args[len(args)-1], "./")
	var overlay struct{ Replace map[string]string }
	for _, a := range args {
		if name, ok := strings.CutPrefix(a, "-overlay="); ok {
			data, err := os.ReadFile(name) //nolint:gosec // G304: the file the check just wrote
			if err != nil {
				return "", 0, err
			}
			if err := json.Unmarshal(data, &overlay); err != nil {
				return "", 0, err
			}
		}
	}
	var built []string
	for _, u := range l.units {
		if u.Package != pkg {
			continue
		}
		if _, hidden := overlay.Replace[filepath.Join(l.root, pkg, u.Function+"_test.go")]; !hidden {
			built = append(built, u.Tests[0])
		}
	}
	l.runs = append(l.runs, pkg+": "+strings.Join(built, " "))
	if len(l.runs) == l.broken {
		return "", 0, errors.New("go is gone")
	}
	var out strings.Builder
	status := 0
	odd := l.odd[len(l.runs)]
	say := func(action, name string) {
		if action == "fail" || action == "" {
			status = 1
		}
		if action != "" {
			fmt.Fprintf(&out, "{\"Action\":%q,\"Test\":%q}\n", action, name)
		}
	}
	for _, name := range slices.Sorted(maps.Keys(odd)) {
		if !slices.Contains(built, name) {
			say(odd[name], name)
		}
	}
	for _, name := range built {
		action := "pass"
		if need := l.needs[name]; l.fails[name] || (need != "" && !slices.Contains(built, need)) {
			action = "fail"
		}
		if other, ok := odd[name]; ok {
			action = other
		}
		say(action, name)
	}
	return out.String(), status, nil
}

// next runs next-unit over the ladder.
func (l *ladder) next(t *testing.T) (int, string, string) {
	t.Helper()
	var units []any
	for _, u := range l.units {
		units = append(units, map[string]any{"package": u.Package, "function": u.Function, "tests": u.Tests})
	}
	doc := map[string]any{"mode": modeNext, "task": "T-020", "units": units, "head": testSHA, "uncommitted": 0}
	var stdout, stderr strings.Builder
	status := run(context.Background(), []string{"-mode", "next", "-root", l.root, "-input", requestFile(t, doc)},
		l.run, &stdout, &stderr)
	return status, stdout.String(), stderr.String()
}

// wantItem checks that next-unit named the unit at position k, with every unit
// before it said to be finished, in order, and none after it spoken of.
func (l *ladder) wantItem(t *testing.T, status int, out string, k int) {
	t.Helper()
	if status != 0 {
		t.Fatalf("status %d:\n%s", status, out)
	}
	if got := lastReport(t, out).Outputs["item"]; got != l.units[k].id() {
		t.Fatalf("item %q, want %q after runs %q:\n%s", got, l.units[k].id(), l.runs, out)
	}
	var want, got []string
	for i := 0; i <= k; i++ {
		state := "is finished"
		if i == k {
			state = "is not finished"
		}
		want = append(want, fmt.Sprintf("next-unit: unit %d of %d: %s %s", i+1, len(l.units), l.units[i].id(), state))
	}
	for line := range strings.SplitSeq(out, "\n") {
		if strings.HasPrefix(line, "next-unit: unit ") {
			got = append(got, line)
		}
	}
	if !slices.Equal(got, want) {
		t.Fatalf("units said:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestNextRunsEachPackageOnceWhenEveryUnitPasses(t *testing.T) {
	l := newLadder(t, []string{"p:A", "q:Q", "p:B", "p:C", "q:R"})
	status, out, errs := l.next(t)
	if status != 0 || errs != "" || lastReport(t, out).Outcome != "empty" {
		t.Fatalf("status %d, stderr %q:\n%s", status, errs, out)
	}
	if want := []string{"p: TestA TestB TestC", "q: TestQ TestR"}; !slices.Equal(l.runs, want) {
		t.Errorf("runs %q, want %q", l.runs, want)
	}
	if n := strings.Count(out, " is finished\n"); n != 5 {
		t.Errorf("%d units said to be finished, want 5:\n%s", n, out)
	}
}

func TestNextRunsTheFurthestDeclaredUnitOnly(t *testing.T) {
	l := newLadder(t, []string{"p:A", "p:B", "p:C", "p:D"}, "p:C", "p:D")
	status, out, _ := l.next(t)
	l.wantItem(t, status, out, 2)
	if want := []string{"p: TestA TestB"}; !slices.Equal(l.runs, want) {
		t.Errorf("runs %q, want %q", l.runs, want)
	}
	if !strings.Contains(out, "next-unit: C is not declared, with a body, in p\n") {
		t.Errorf("no reason given:\n%s", out)
	}
}

// Wherever the first unit that fails is, next-unit names it, from a run of its
// own, in a number of runs that grows with the logarithm of the units.
func TestNextFindsTheFirstFailingUnitInFewRuns(t *testing.T) {
	for _, n := range []int{1, 2, 3, 5, 8, maxUnits} {
		for k := range n {
			// Alone, and with every unit after it failing too, or the last.
			for _, also := range [][2]int{{n, n}, {k + 1, n}, {n - 1, n}} {
				l := ladderOf(t, n)
				l.fails[l.units[k].Tests[0]] = true
				for i := max(also[0], k); i < also[1]; i++ {
					l.fails[l.units[i].Tests[0]] = true
				}
				status, out, _ := l.next(t)
				l.wantItem(t, status, out, k)
				if limit := min(n, 2+bits.Len(uint(n-1))); len(l.runs) > limit {
					t.Fatalf("%d units, unit %d fails: %d runs, at most %d wanted: %q", n, k+1, len(l.runs), limit, l.runs)
				}
				if !strings.Contains(out, fmt.Sprintf("next-unit: %s fails\n", l.units[k].Tests[0])) {
					t.Fatalf("no reason given:\n%s", out)
				}
				// The reasons come from the run of the unit named.
				if k+1 < n && strings.Contains(out, fmt.Sprintf("next-unit: %s fails\n", l.units[k+1].Tests[0])) {
					t.Fatalf("a later unit's failure is shown:\n%s", out)
				}
			}
		}
	}
}

func TestNextNeedsTwoRunsWhenOnlyTheFurthestUnitFails(t *testing.T) {
	l := ladderOf(t, maxUnits)
	l.fails[l.units[maxUnits-1].Tests[0]] = true
	status, out, _ := l.next(t)
	l.wantItem(t, status, out, maxUnits-1)
	if len(l.runs) != 2 {
		t.Errorf("%d runs, want 2: %q", len(l.runs), l.runs)
	}
}

func TestNextNamesAnEarlierPackageUnitBeforeALaterFailure(t *testing.T) {
	l := newLadder(t, []string{"p:A", "q:Q", "p:B"})
	l.fails["TestQ"], l.fails["TestB"] = true, true
	status, out, _ := l.next(t)
	l.wantItem(t, status, out, 1)
}

// A unit is finished by any passing run of its package that covers it, so a
// later unit's run counts, with the later unit's test file built too.
func TestNextCountsALaterRunThatPasses(t *testing.T) {
	l := newLadder(t, []string{"p:A", "p:B"})
	l.needs["TestA"] = "TestB"
	status, out, _ := l.next(t)
	if status != 0 || lastReport(t, out).Outcome != "empty" || len(l.runs) != 1 {
		t.Fatalf("status %d, runs %q:\n%s", status, l.runs, out)
	}
}

// A test that passes in one run and fails in another is failing (AGENTS.md rule
// 5): no run's pass may finish its unit, or drop the failure seen.
func TestNextCannotJudgeATestThatPassesInOnlySomeRuns(t *testing.T) {
	for name, c := range map[string]struct {
		units int
		// fails is a test that fails in every run.
		fails string
		odd   map[int]map[string]string
		test  string
	}{
		"fails in the first run only": {
			units: 2, odd: map[int]map[string]string{1: {"TestF01": "fail"}}, test: "TestF01",
		},
		"skipped in the first run only": {
			units: 2, odd: map[int]map[string]string{1: {"TestF01": "skip"}}, test: "TestF01",
		},
		"a subtest fails in the first run only": {
			units: 2, odd: map[int]map[string]string{1: {"TestF01": "fail", "TestF01/x": "fail"}}, test: "TestF01",
		},
		"a subtest is skipped in the first run only": {
			units: 2, odd: map[int]map[string]string{1: {"TestF01/x": "skip"}}, test: "TestF01",
		},
		"fails after passing": {
			units: 3, fails: "TestF03", odd: map[int]map[string]string{2: {"TestF01": "fail"}}, test: "TestF01",
		},
		"a test no unit lists": {
			units: 2, odd: map[int]map[string]string{1: {"TestOther": "fail"}, 2: {"TestOther": "pass"}}, test: "TestOther",
		},
	} {
		t.Run(name, func(t *testing.T) {
			l := ladderOf(t, c.units)
			l.fails[c.fails], l.odd = true, c.odd
			status, out, errs := l.next(t)
			if status != 2 || !strings.Contains(errs, c.test+" passed in one run") || strings.Contains(out, "outcome") ||
				strings.Contains(out, "finished") {
				t.Errorf("status %d, runs %q, stderr %q:\n%s", status, l.runs, errs, out)
			}
		})
	}
}

// A run that gives no result of a test says nothing against it, and a test that
// no unit lists may be skipped.
func TestNextJudgesWhenNoRunSaysATestFails(t *testing.T) {
	for name, odd := range map[string]map[int]map[string]string{
		"no result in the first run":    {1: {"TestF01": ""}},
		"an unlisted test skipped once": {1: {"TestF02": "fail", "TestOther": "skip"}, 2: {"TestOther": "pass"}},
	} {
		t.Run(name, func(t *testing.T) {
			l := ladderOf(t, 2)
			l.odd = odd
			status, out, errs := l.next(t)
			if errs != "" {
				t.Errorf("stderr %q", errs)
			}
			l.wantItem(t, status, out, 1)
		})
	}
}

func TestNextCannotJudgeWhenARunCannotBeMade(t *testing.T) {
	for broken := 1; broken <= 3; broken++ {
		l := ladderOf(t, 4)
		l.fails["TestF02"], l.broken = true, broken
		status, out, errs := l.next(t)
		if status != 2 || !strings.Contains(errs, "go is gone") || strings.Contains(out, "outcome") ||
			strings.Contains(out, "finished") {
			t.Errorf("run %d broken: status %d, stderr %q:\n%s", broken, status, errs, out)
		}
	}
}

// A file of two units refuses the earlier of them, once the units before it are
// finished and not sooner, and a later unit's run does not get round it.
func TestNextRefusesAFileItCannotSortWhenItReachesTheUnit(t *testing.T) {
	mixed := func(t *testing.T) *ladder {
		t.Helper()
		l := newLadder(t, []string{"p:A", "p:B", "p:C"})
		for name, content := range map[string]string{
			"B_test.go": "package p\n\nimport \"testing\"\n\nfunc TestB(t *testing.T) {}\nfunc TestC(t *testing.T) {}\n",
			"C_test.go": "package p\n",
		} {
			if err := os.WriteFile(filepath.Join(l.root, "p", name), []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		return l
	}
	l := mixed(t)
	status, out, errs := l.next(t)
	if status != 2 || !strings.Contains(errs, "unit p:B") || !strings.Contains(errs, "later unit") ||
		strings.Contains(out, "outcome") {
		t.Fatalf("status %d, stderr %q:\n%s", status, errs, out)
	}
	l = mixed(t)
	l.fails["TestA"] = true
	status, out, _ = l.next(t)
	l.wantItem(t, status, out, 0)
}
