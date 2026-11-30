package main

import (
	"context"
	"strings"
	"testing"
)

// These run the real go command on a small module of their own, which needs no
// other module.

const goMod = "module example.test/m\n\ngo 1.27\n"

// judgeReal judges unit k of a tree with the toolchain's go command.
func judgeReal(t *testing.T, root string, units []unit, k int) verdict {
	t.Helper()
	v, err := (&checker{root: root, units: units, goTool: goCommand}).unit(context.Background(), k)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func testFor(name, body string) string {
	return "package p\n\nimport \"testing\"\n\nfunc " + name + "(t *testing.T) {\n" + body + "\n}\n"
}

const doubled = `	if got := Double(2); got != 4 {
		t.Fatal(got)
	}`

func TestRealRunLeavesOutTestsThatDoNotCompileYet(t *testing.T) {
	t.Parallel()
	root := writeTree(t, map[string]string{
		"go.mod": goMod,
		"p/a.go": `package p

type Box struct{ n int }

func Double(n int) int {
	if n < 0 {
		return -1
	}
	return n * 2
}
`,
		"p/a_test.go": testFor("TestDouble", doubled),
		// The tests of the second unit use what is not there yet, one of them
		// from an external test package.
		"p/b_test.go": testFor("TestOpen", "\tvar b Box\n\tif !b.Open() {\n\t\tt.Fatal()\n\t}"),
		"p/c_test.go": "package p_test\n\nimport (\n\t\"testing\"\n\n\t\"example.test/m/p\"\n)\n\n" +
			"func FuzzOpen(f *testing.F) {\n\tf.Fuzz(func(t *testing.T, _ int) { new(p.Box).Open() })\n}\n",
	})
	units := []unit{oneUnit("p", "Double", "TestDouble"), oneUnit("p", "Box.Open", "TestOpen", "FuzzOpen")}
	first := judgeReal(t, root, units, 0)
	if !first.finished() {
		t.Fatalf("unit 1: %v\n%s", first.reasons, first.output)
	}
	var out strings.Builder
	changed := map[string][][]int{"p/a.go": {{1, 10}}}
	if err := reportCoverage(&report{out: &out}, root, "p", testSHA, changed, first); err != nil {
		t.Fatal(err)
	}
	want := "unit-check: coverage of changed lines in p since " + testSHA +
		": 2 of 3 run by this package's tests (66.6%)\n  p/a.go: not run: line(s) 7\n"
	if out.String() != want {
		t.Errorf("coverage:\n%s\nwant:\n%s", out.String(), want)
	}
	second := judgeReal(t, root, units, 1)
	if second.finished() || second.ran || !strings.Contains(strings.Join(second.reasons, "; "), "Box.Open is not declared") {
		t.Fatalf("unit 2: %+v", second)
	}
}

func TestRealRunFinishesAMethodOfAGenericType(t *testing.T) {
	t.Parallel()
	root := writeTree(t, map[string]string{
		"go.mod":      goMod,
		"p/a.go":      "package p\n\ntype Set[T any] struct{ n int }\n\nfunc (s *Set[T]) Add(T) { s.n++ }\n",
		"p/a_test.go": testFor("TestAdd", "\tvar s Set[int]\n\ts.Add(1)\n\tif s.n != 1 {\n\t\tt.Fatal(s.n)\n\t}"),
		"p/f_test.go": "package p\n\nimport \"testing\"\n\nfunc FuzzAdd(f *testing.F) {\n\tf.Add(1)\n" +
			"\tf.Fuzz(func(t *testing.T, n int) { new(Set[int]).Add(n) })\n}\n",
	})
	v := judgeReal(t, root, []unit{oneUnit("p", "Set.Add", "TestAdd", "FuzzAdd")}, 0)
	if !v.finished() || len(v.passed) != 2 || v.profile == nil {
		t.Fatalf("%v\n%s", v.reasons, v.output)
	}
}

func TestRealRunDoesNotFinishAUnit(t *testing.T) {
	t.Parallel()
	const good = "package p\n\nfunc Double(n int) int { return n * 2 }\n"
	units := []unit{oneUnit("p", "Double", "TestDouble")}
	for name, c := range map[string]struct {
		files map[string]string
		want  string
		shown string
	}{
		"the function is a stub": {map[string]string{
			"p/a.go": "package p\n\nfunc Double(int) int { panic(\"not written\") }\n",
		}, "exited 1", "not written"},
		"the function is wrong": {map[string]string{
			"p/a.go": "package p\n\nfunc Double(n int) int { return n }\n",
		}, "TestDouble fails", "a_test.go:7: 2"},
		"the test skips": {map[string]string{
			"p/a_test.go": testFor("TestDouble", "\tt.Skip(\"later\")"),
		}, "TestDouble is skipped", "later"},
		"the test main runs nothing": {map[string]string{
			"p/m_test.go": "package p\n\nimport \"testing\"\n\nfunc TestMain(*testing.M) {}\n",
		}, "TestDouble gave no result", ""},
		// Two writes with nothing that orders them: only the race detector
		// fails this, and it does so on every run.
		"the code races": {map[string]string{
			"p/a.go": "package p\n\nfunc Double(n int) int {\n\ttwice := 0\n\tdone := make(chan struct{})\n" +
				"\tgo func() {\n\t\ttwice = n * 2\n\t\tclose(done)\n\t}()\n\ttwice = n * 2\n\t<-done\n\treturn twice\n}\n",
		}, "TestDouble fails", "WARNING: DATA RACE"},
		"another test of the package fails": {map[string]string{
			"p/old_test.go": testFor("TestOld", "\tt.Fatal(\"old behaviour lost\")"),
		}, "exited 1", "old behaviour lost"},
		"it does not compile": {map[string]string{
			"p/b.go": "package p\n\nfunc Other() { missing() }\n",
		}, "exited 1", "undefined: missing"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			files := map[string]string{"go.mod": goMod, "p/a.go": good, "p/a_test.go": testFor("TestDouble", doubled)}
			for k, v := range c.files {
				files[k] = v
			}
			v := judgeReal(t, writeTree(t, files), units, 0)
			if v.finished() || !strings.Contains(strings.Join(v.reasons, "; "), c.want) {
				t.Fatalf("reasons %q, want %q\n%s", v.reasons, c.want, v.output)
			}
			if !strings.Contains(v.output, c.shown) {
				t.Errorf("output lacks %q:\n%s", c.shown, v.output)
			}
		})
	}
}

// next over a package of its own: the finished unit, the one that is wrong and
// the one not written, with the real go command.
func TestRealNextNamesTheFirstUnfinishedUnit(t *testing.T) {
	t.Parallel()
	root := writeTree(t, map[string]string{
		"go.mod":      goMod,
		"p/a.go":      "package p\n\nfunc Double(n int) int { return n * 2 }\n\nfunc Triple(n int) int { return n }\n",
		"p/a_test.go": testFor("TestDouble", doubled),
		"p/b_test.go": testFor("TestTriple", "\tif got := Triple(2); got != 6 {\n\t\tt.Fatal(got)\n\t}"),
		"p/c_test.go": testFor("TestQuad", "\tif got := Quad(2); got != 8 {\n\t\tt.Fatal(got)\n\t}"),
	})
	units := []unit{
		oneUnit("p", "Double", "TestDouble"), oneUnit("p", "Triple", "TestTriple"), oneUnit("p", "Quad", "TestQuad"),
	}
	c := &checker{root: root, units: units, goTool: goCommand}
	var out strings.Builder
	status, err := next(context.Background(), c, request{Task: "T-020", Head: testSHA, Units: units}, &report{out: &out})
	if err != nil || status != 0 {
		t.Fatalf("status %d: %v\n%s", status, err, out.String())
	}
	if got := lastReport(t, out.String()).Outputs["item"]; got != "p:Triple" {
		t.Fatalf("item %q:\n%s", got, out.String())
	}
	for _, want := range []string{
		"unit 1 of 3: p:Double is finished\n", "next-unit: TestTriple fails\n", "b_test.go:7: 2",
		"left out of the build: c_test.go\n",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output lacks %q:\n%s", want, out.String())
		}
	}
}
