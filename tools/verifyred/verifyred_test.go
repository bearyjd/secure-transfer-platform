package main

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const goMod = "module example.com/m\n\ngo 1.27\n"

// writeTree writes files, keyed by slash-separated path, under a new
// directory and returns it.
func writeTree(t testing.TB, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, body := range files {
		path := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}
	return dir
}

// runSide judges one side with the real go command, without the race
// detector: these tests are about what is judged, and each builds anew.
func runSide(t *testing.T, side, fork, head string) (int, string) {
	t.Helper()
	var out bytes.Buffer
	o := options{side: side, fork: fork, head: head, work: filepath.Join(t.TempDir(), "work"), timeout: testTimeout}
	status, err := judge(t.Context(), o, goCommand, &out)
	if err != nil {
		t.Fatalf("judge %s: %v\n%s", side, err, out.String())
	}
	return status, out.String()
}

// ownLines is the lines the check wrote itself, leaving out quoted output.
func ownLines(output string) []string {
	var lines []string
	for _, l := range strings.Split(strings.TrimRight(output, "\n"), "\n") {
		if !strings.HasPrefix(l, "  | ") {
			lines = append(lines, l)
		}
	}
	return lines
}

// findingLines is the lines that name a rule.
func findingLines(output string) []string {
	found := []string{}
	for _, l := range ownLines(output) {
		if strings.Contains(l, ": red-first-") {
			found = append(found, l)
		}
	}
	return found
}

func wantLines(t *testing.T, got, want []string) {
	t.Helper()
	if !slices.Equal(got, want) {
		t.Fatalf("lines:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func wantContains(t *testing.T, output string, want ...string) {
	t.Helper()
	lines := ownLines(output)
	for _, w := range want {
		if !slices.ContainsFunc(lines, func(l string) bool { return strings.HasPrefix(l, w) }) {
			t.Errorf("no line starts with %q in:\n%s", w, output)
		}
	}
}

const (
	baseGreen    = " is added by the change and passes on base; a new test must fail without the change"
	branchRed    = " is added by the change and fails on the branch; a new test must pass with the change"
	baseSkip     = " is added by the change and is skipped on base; a skip is not a failure"
	branchSkip   = " is added by the change and is skipped on the branch, in whole or in part; a skip is not a pass"
	baseNone     = " is added by the change and gave no result on base; a test must report its own failure"
	branchNone   = " is added by the change and gave no result on the branch; it did not run and pass"
	unjudgedBase = " is added by the change and its package cannot be built on base to judge it"
	twiceDeclare = " is added by the change and its directory declares that name more than once, so a result cannot be told apart"
)

// A change to a module: a fixed function, a new one, a new package, and
// tests that are, and are not, red first.
func changedModule(t *testing.T) (fork, head string) {
	t.Helper()
	forkFiles := map[string]string{
		"go.mod": goMod,
		"a/a.go": `package a

func Double(n int) int { return n + n }

func Clamp(n int) int { return n }
`,
		"a/a_test.go": `package a

import "testing"

func TestDouble(t *testing.T) {
	if Double(2) != 4 {
		t.Fatal("double")
	}
}
`,
		"c/c.go": "package c\n",
		"c/one_test.go": `package c

import "testing"

func TestMoved(t *testing.T) {}
`,
		"tools/test_old.py": "def test_old():\n    pass\n",
	}
	headFiles := map[string]string{
		"go.mod": goMod,
		"a/a.go": `package a

func Double(n int) int { return n + n }

func Clamp(n int) int { return min(n, 10) }

func Triple(n int) int { return 3 * n }

type Count int
`,
		"a/a_test.go": `package a

import (
	"os"
	"testing"
)

func TestDouble(t *testing.T) {
	if Double(2) != 4 {
		t.Fatal("double")
	}
}

func TestClamp(t *testing.T) {
	if got := Clamp(100); got != 10 {
		t.Fatalf("Clamp(100) = %d", got)
	}
}

func TestWrong(t *testing.T) {
	if Double(1) != 3 {
		t.Fatal("wrong on purpose")
	}
}

func TestPanics(t *testing.T) {
	if Clamp(100) != 10 {
		panic("not clamped")
	}
}

func TestSkips(t *testing.T) {
	if Clamp(100) != 10 {
		t.Skip("not clamped yet")
	}
}

func TestSubSkips(t *testing.T) {
	t.Run("later", func(t *testing.T) { t.Skip() })
	if Clamp(100) != 10 {
		t.Fail()
	}
}

func TestExits(t *testing.T) {
	if Clamp(100) != 10 {
		os.Exit(1)
	}
}
`,
		"a/new_test.go": `package a

import (
	"fmt"
	"os"
	"testing"
)

const (
	small = iota + 1
	large
)

var (
	limit   = 10
	tripled = Triple(1)
)

type counted struct{ n Count }

type probe struct{}

// check needs the new function.
func (probe) check(t *testing.T) {
	if Triple(2) != 6 {
		t.Fatal("triple")
	}
}

func checkTriple(t *testing.T) { probe{}.check(t) }

func TestTriple(t *testing.T) {
	if Triple(2) != 6 {
		t.Fatal("triple")
	}
}

func TestViaHelper(t *testing.T) { checkTriple(t) }

func TestType(t *testing.T) { _ = counted{} }

func TestUsesTripled(t *testing.T) { _ = tripled }

// TestVacuous is beside tests that do not compile on base.
func TestVacuous(t *testing.T) {
	if limit != 10 || large != small+1 {
		t.Fatal("limit")
	}
}

func TestReadsData(t *testing.T) {
	if _, err := os.ReadFile("testdata/new.txt"); err != nil {
		t.Fatal(err)
	}
}

func FuzzClamp(f *testing.F) {
	f.Add(100)
	f.Fuzz(func(t *testing.T, n int) {
		if Clamp(n) > 10 {
			t.Fatal("not clamped")
		}
	})
}

func ExampleTriple() {
	fmt.Println(Triple(3))
	// Output: 9
}

func ExampleDouble_compiledOnly() { fmt.Println(Triple(0)) }

func BenchmarkTriple(b *testing.B) {
	for b.Loop() {
		Triple(1)
	}
}

func Testimony(t *testing.T) {}
`,
		"a/testdata/new.txt": "new\n",
		"a/ext_test.go": `package a_test

import (
	"testing"

	"example.com/m/a"
	"example.com/m/fresh"
)

func TestExtTriple(t *testing.T) {
	if a.Triple(1) != 3 {
		t.Fatal("triple")
	}
}

func TestExtImport(t *testing.T) { fresh.F() }

func TestExtVacuous(t *testing.T) {}
`,
		"fresh/fresh.go": "package fresh\n\nfunc F() {}\n",
		"b/b.go":         "package b\n\nfunc B() bool { return true }\n",
		"b/b_test.go": `package b

import "testing"

func TestB(t *testing.T) {
	if !B() {
		t.Fatal("b")
	}
}

func TestBVacuous(t *testing.T) {}
`,
		"b/ext_test.go": `package b_test

import (
	"testing"

	"example.com/m/b"
)

func TestBExt(t *testing.T) {
	if !b.B() {
		t.Fatal("b")
	}
}
`,
		"only/ext_test.go": `package only_test

import (
	"testing"

	"example.com/m/only"
)

func TestOnlyExt(t *testing.T) { only.F() }
`,
		"only/only.go": "package only\n\nfunc F() {}\n",
		"c/c.go":       "package c\n",
		"c/two_test.go": `package c

import "testing"

func TestMoved(t *testing.T) {}
`,
		"d/d.go":      "package d\n",
		"d/d_test.go": "package d\n\nimport \"testing\"\n\nfunc TestTwice(t *testing.T) {}\n",
		"d/x_test.go": "package d_test\n\nimport \"testing\"\n\nfunc TestTwice(t *testing.T) {}\n",
		"w/w.go":      "package w\n",
		"w/w_windows_test.go": `package w

import "testing"

func TestElsewhere(t *testing.T) {}
`,
		"tests/helper/helper.go": `package helper

import "example.com/m/a"

func Triple() int { return a.Triple(1) }

func One() int { return 1 }
`,
		"tests/e2e/e2e_test.go": `package e2e

import (
	"testing"

	"example.com/m/tests/helper"
)

func TestHelperPackage(t *testing.T) {
	if helper.Triple() != 3 {
		t.Fatal("triple")
	}
}

func TestHelperVacuous(t *testing.T) {
	if helper.One() != 1 {
		t.Fatal("one")
	}
}
`,
		"tools/test_old.py": "def test_old():\n    pass\n\n\ndef test_new():\n    pass\n",
	}
	return writeTree(t, forkFiles), writeTree(t, headFiles)
}

func TestBaseSide(t *testing.T) {
	t.Parallel()
	fork, head := changedModule(t)
	status, out := runSide(t, sideBase, fork, head)
	if status != 1 {
		t.Fatalf("status %d, want 1:\n%s", status, out)
	}
	wantLines(t, findingLines(out), []string{
		"a/a_test.go:32: red-first-skipped-on-base: TestSkips" + baseSkip,
		"a/a_test.go:45: red-first-no-result-on-base: TestExits" + baseNone,
		"a/ext_test.go:18: red-first-passes-on-base: TestExtVacuous" + baseGreen,
		"a/new_test.go:45: red-first-passes-on-base: TestVacuous" + baseGreen,
		"a/new_test.go:51: red-first-passes-on-base: TestReadsData" + baseGreen,
		"b/b_test.go:11: red-first-passes-on-base: TestBVacuous" + baseGreen,
		"d/d_test.go:5: red-first-ambiguous: TestTwice" + twiceDeclare,
		"d/x_test.go:5: red-first-ambiguous: TestTwice" + twiceDeclare,
		"tests/e2e/e2e_test.go:15: red-first-passes-on-base: TestHelperVacuous" + baseGreen,
		"w/w_windows_test.go:5: red-first-no-result-on-base: TestElsewhere" + baseNone,
	})
	for _, red := range []string{
		"a: TestClamp fails", "a: TestWrong fails", "a: TestPanics fails", "a: TestSubSkips fails", "a: FuzzClamp fails",
		"a: TestTriple fails: does not build on base: ", "a: TestViaHelper fails: does not build on base: ",
		"a: TestType fails: does not build on base: ", "a: TestUsesTripled fails: does not build on base: ",
		"a: ExampleTriple fails: does not build on base: ", "a: TestExtTriple fails: does not build on base: ",
		"a: TestExtImport fails: does not build on base: ", "b: TestB fails: does not build on base: ",
		"b: TestBExt fails: does not build on base: ", "only: TestOnlyExt fails: does not build on base: ",
		"tests/e2e: TestHelperPackage fails: does not build on base: ",
	} {
		wantContains(t, out, "verify-red: base: "+red)
	}
}

func TestBranchSide(t *testing.T) {
	t.Parallel()
	fork, head := changedModule(t)
	status, out := runSide(t, sideBranch, fork, head)
	if status != 1 {
		t.Fatalf("status %d, want 1:\n%s", status, out)
	}
	wantLines(t, findingLines(out), []string{
		"a/a_test.go:20: red-first-fails-on-branch: TestWrong" + branchRed,
		"a/a_test.go:38: red-first-skipped-on-branch: TestSubSkips" + branchSkip,
		"d/d_test.go:5: red-first-ambiguous: TestTwice" + twiceDeclare,
		"d/x_test.go:5: red-first-ambiguous: TestTwice" + twiceDeclare,
		"tools/test_old.py:5: red-first-not-judged: test_new is a Python test added by the change; verify-red judges Go tests only",
		"w/w_windows_test.go:5: red-first-no-result-on-branch: TestElsewhere" + branchNone,
	})
	wantContains(t, out, "verify-red: branch: a: TestClamp passes", "verify-red: branch: b: TestBVacuous passes",
		"verify-red: branch: 6 finding(s)")
	if strings.Contains(out, "TestMoved") || strings.Contains(out, "TestDouble ") || strings.Contains(out, "Benchmark") ||
		strings.Contains(out, "compiledOnly") || strings.Contains(out, "Testimony") {
		t.Fatalf("judged something the change did not add as a test:\n%s", out)
	}
}

// A change that is red first passes both sides, with the summary lines the
// gate self-test looks for.
func TestRedFirstChangePasses(t *testing.T) {
	t.Parallel()
	fork := writeTree(t, map[string]string{"go.mod": goMod, "a/a.go": "package a\n"})
	head := writeTree(t, map[string]string{
		"go.mod":      goMod,
		"a/a.go":      "package a\n\nfunc F() int { return 1 }\n",
		"a/a_test.go": "package a\n\nimport \"testing\"\n\nfunc TestF(t *testing.T) {\n\tif F() != 1 {\n\t\tt.Fatal(\"f\")\n\t}\n}\n",
	})
	for side, want := range map[string]string{
		sideBranch: "verify-red: branch: 1 added test(s), each passes",
		sideBase:   "verify-red: base: 1 added test(s), each fails",
	} {
		status, out := runSide(t, side, fork, head)
		if status != 0 {
			t.Fatalf("%s: status %d:\n%s", side, status, out)
		}
		wantContains(t, out, want)
	}
}

// What base cannot build outside the branch's test code, or what takes the
// tests' setup with it, judges nothing: that is a failure.
func TestBaseThatCannotBeJudged(t *testing.T) {
	t.Parallel()
	fork := writeTree(t, map[string]string{
		"go.mod":      goMod,
		"main/m.go":   "package m\n",
		"init/i.go":   "package i\n",
		"broken/b.go": "package b\n\nfunc F() int { return missing }\n",
	})
	test := "\nfunc TestIt(t *testing.T) {}\n"
	head := writeTree(t, map[string]string{
		"go.mod":           goMod,
		"main/m.go":        "package m\n\nfunc Setup() {}\n",
		"main/m_test.go":   "package m\n\nimport (\n\t\"os\"\n\t\"testing\"\n)\n\nfunc TestMain(m *testing.M) {\n\tSetup()\n\tos.Exit(m.Run())\n}\n" + test,
		"init/i.go":        "package i\n\nfunc Setup() {}\n",
		"init/i_test.go":   "package i\n\nimport \"testing\"\n\nfunc init() { Setup() }\n" + test,
		"broken/b.go":      "package b\n\nfunc F() int { return 1 }\n",
		"broken/b_test.go": "package b\n\nimport \"testing\"\n" + test,
	})
	status, out := runSide(t, sideBase, fork, head)
	if status != 1 {
		t.Fatalf("status %d, want 1:\n%s", status, out)
	}
	wantLines(t, findingLines(out), []string{
		"broken/b_test.go:5: red-first-base-unjudged: TestIt" + unjudgedBase,
		"init/i_test.go:7: red-first-base-unjudged: TestIt" + unjudgedBase,
		"main/m_test.go:13: red-first-base-unjudged: TestIt" + unjudgedBase,
	})
	wantContains(t, out,
		"verify-red: base: broken cannot be built: base does not build outside the branch's test code: broken/b.go:3:",
		"verify-red: base: init cannot be built: init does not compile on base: ",
		"verify-red: base: main cannot be built: TestMain does not compile on base: ")
}

func TestNoTestsAdded(t *testing.T) {
	t.Parallel()
	files := map[string]string{"go.mod": goMod, "a/a_test.go": "package a\n\nimport \"testing\"\n\nfunc TestA(t *testing.T) {}\n"}
	fork, head := writeTree(t, files), writeTree(t, files)
	for _, side := range []string{sideBranch, sideBase} {
		var out bytes.Buffer
		work := filepath.Join(t.TempDir(), "work")
		status, err := judge(t.Context(), options{side: side, fork: fork, head: head, work: work}, nil, &out)
		if err != nil || status != 0 {
			t.Fatalf("%s: status %d, %v", side, status, err)
		}
		wantLines(t, ownLines(out.String()), []string{
			"verify-red: " + side + ": 0 Go test(s) added by the change",
			"verify-red: " + side + ": no Go tests added by the change; nothing to check",
		})
		if _, err := os.Stat(work); !os.IsNotExist(err) {
			t.Fatalf("%s: a work copy was made: %v", side, err)
		}
	}
}
