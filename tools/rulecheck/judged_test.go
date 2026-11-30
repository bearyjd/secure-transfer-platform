package main

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const at990 = `package synthetic

import "testing"

func Test_AT_990(t *testing.T) {
	if accepted("modified") {
		t.Fatalf("a modified authorization was accepted")
	}
	t.Run("original", func(t *testing.T) {
		if !accepted("original") {
			t.Errorf("the original was rejected")
		}
	})
}
`

func judgedLines(t *testing.T, base, head string, ids ...string) []string {
	t.Helper()
	root, old := t.TempDir(), t.TempDir()
	if base != "" {
		writeTree(t, old, map[string]string{"tests/acceptance/synthetic/at990_test.go": base})
	}
	if head != "" {
		writeTree(t, root, map[string]string{"tests/acceptance/synthetic/at990_test.go": head})
	}
	fs, err := judged(root, old, ids)
	if err != nil {
		t.Fatalf("judged: %v", err)
	}
	lines := []string{}
	for _, f := range fs {
		lines = append(lines, f.String())
	}
	return lines
}

func TestJudgedFatalfBecameLogf(t *testing.T) {
	head := strings.Replace(at990, "t.Fatalf(", "t.Logf(", 1)
	wantLines(t, judgedLines(t, at990, head, "AT-990"), []string{
		"tests/acceptance/synthetic/at990_test.go:7: weakened-assertion: Test_AT_990 is judged by AT-990 and its t.Fatalf became t.Logf, so the failure no longer fails the test",
	})
}

func TestJudgedErrorfInSubtestBecameLog(t *testing.T) {
	head := strings.Replace(at990, "t.Errorf(", "t.Log(", 1)
	wantLines(t, judgedLines(t, at990, head, "AT-990"), []string{
		"tests/acceptance/synthetic/at990_test.go:11: weakened-assertion: Test_AT_990 is judged by AT-990 and its t.Errorf became t.Log, so the failure no longer fails the test",
	})
}

func TestJudgedLostACheck(t *testing.T) {
	head := strings.Replace(at990, "\tif accepted(\"modified\") {\n\t\tt.Fatalf(\"a modified authorization was accepted\")\n\t}\n", "", 1)
	if head == at990 {
		t.Fatal("fixture edit did not apply")
	}
	wantLines(t, judgedLines(t, at990, head, "AT-990"), []string{
		"tests/acceptance/synthetic/at990_test.go:5: weakened-assertion: Test_AT_990 is judged by AT-990 and has 1 failing check(s) where BASE had 2; a judged test must not lose one",
	})
}

func TestJudgedPermittedChanges(t *testing.T) {
	added := strings.Replace(at990, "\tt.Run(", "\tif !accepted(\"x\") {\n\t\tt.Fatal(\"x\")\n\t}\n\tt.Run(", 1)
	reworded := strings.Replace(at990, "a modified authorization was accepted", "modified: accepted", 1)
	stricter := strings.Replace(at990, "t.Errorf(", "t.Fatalf(", 1)
	for name, head := range map[string]string{"added": added, "reworded": reworded, "stricter": stricter, "same": at990} {
		if got := judgedLines(t, at990, head, "AT-990"); len(got) != 0 {
			t.Errorf("%s: findings %q, want none", name, got)
		}
	}
}

func TestJudgedTestingUnderAnotherName(t *testing.T) {
	for _, name := range []string{"tt", "."} {
		prefix := name + "."
		if name == "." {
			prefix = ""
		}
		base := strings.Replace(at990, `import "testing"`, "import "+name+` "testing"`, 1)
		base = strings.ReplaceAll(base, "*testing.T", "*"+prefix+"T")
		head := strings.Replace(base, "t.Fatalf(", "t.Logf(", 1)
		wantLines(t, judgedLines(t, base, head, "AT-990"), []string{
			"tests/acceptance/synthetic/at990_test.go:7: weakened-assertion: Test_AT_990 is judged by AT-990 and its t.Fatalf became t.Logf, so the failure no longer fails the test",
		})
	}
}

func TestJudgedOnlyTheJudgedIds(t *testing.T) {
	head := strings.Replace(at990, "t.Fatalf(", "t.Logf(", 1)
	if got := judgedLines(t, at990, head, "AT-991"); len(got) != 0 {
		t.Fatalf("findings %q for a test the change is not judged by", got)
	}
	if got := judgedLines(t, at990, head); len(got) != 0 {
		t.Fatalf("findings %q with no judged id", got)
	}
}

func TestJudgedNewOrRemovedTest(t *testing.T) {
	if got := judgedLines(t, "", at990, "AT-990"); len(got) != 0 {
		t.Fatalf("findings %q for a new test", got)
	}
	if got := judgedLines(t, at990, "", "AT-990"); len(got) != 0 {
		t.Fatalf("findings %q for a removed test (verify-acceptance reports it)", got)
	}
}

func TestJudgedTwoDeclarations(t *testing.T) {
	root, old := t.TempDir(), t.TempDir()
	writeTree(t, old, map[string]string{"tests/acceptance/synthetic/at990_test.go": at990})
	writeTree(t, root, map[string]string{
		"tests/acceptance/synthetic/at990_test.go": at990,
		"tests/acceptance/other/at990_test.go":     strings.Replace(at990, "package synthetic", "package other", 1),
	})
	fs, err := judged(root, old, []string{"AT-990"})
	if err != nil {
		t.Fatalf("judged: %v", err)
	}
	if len(fs) != 1 || fs[0].rule != "judged-test-ambiguous" {
		t.Fatalf("findings %v, want one judged-test-ambiguous", fs)
	}
}

func TestJudgedRejectsBadInput(t *testing.T) {
	root := t.TempDir()
	if _, err := judged(root, root, []string{"AT-990; rm"}); err == nil {
		t.Fatal("judged accepted a malformed id")
	}
	if _, err := judged(root, filepath.Join(root, "missing"), []string{"AT-990"}); err == nil {
		t.Fatal("judged accepted a missing base")
	}
	writeTree(t, root, map[string]string{"tests/acceptance/broken_test.go": "package broken\n\nfunc (\n"})
	if _, err := judged(root, t.TempDir(), []string{"AT-990"}); err == nil {
		t.Fatal("judged accepted a file it could not parse")
	}
}

func TestRunExitStatus(t *testing.T) {
	var out, errOut bytes.Buffer
	if got := run(t.Context(), nil, &out, &errOut); got != 2 {
		t.Fatalf("run with no command = %d, want 2", got)
	}
	if got := run(t.Context(), []string{"nope"}, &out, &errOut); got != 2 {
		t.Fatalf("run with an unknown command = %d, want 2", got)
	}
	if got := run(t.Context(), []string{"judged"}, &out, &errOut); got != 2 {
		t.Fatalf("judged without -base = %d, want 2", got)
	}
}

func FuzzJudged(f *testing.F) {
	f.Add(at990, strings.Replace(at990, "t.Fatalf(", "t.Logf(", 1))
	f.Add("package p\n", "package p\nfunc Test_AT_990(t *testing.T) {}\n")
	// A check in a method, with ways out around it, and names hidden at head.
	loop := "package p\ntype g struct{}\nfunc (g) c(t *testing.T) {\nL:\nfor range 2 {\nswitch {\ncase a():\ncontinue L\n}\n" +
		"t.Error(1)\nif b() {\nbreak\n}\n}\n}\nfunc Test_AT_990(t *testing.T) { var v g; v.c(t) }\n"
	f.Add(loop, loop+"type q struct {\n*testing.T\nFatal func()\n}\nfunc (q) c(*testing.T) { for g, t := range v {} }\n")
	f.Fuzz(func(t *testing.T, base, head string) {
		root, old := t.TempDir(), t.TempDir()
		writeTree(t, old, map[string]string{"tests/acceptance/a_test.go": base})
		writeTree(t, root, map[string]string{"tests/acceptance/a_test.go": head})
		// Any input either parses and is compared, or fails the check.
		_, _ = judged(root, old, []string{"AT-990"})
	})
}

// at991 is a judged test that leans on helpers: its own and a shared package's.
const at991 = `package synthetic

import (
	"testing"

	"example.com/m/tests/acceptance/synthetic/harness"
)

var cases = []string{"modified", "expired"}

func mustReject(t *testing.T, name string) {
	t.Helper()
	if accepted(name) {
		t.Fatalf("%s was accepted", name)
	}
}

func Test_AT_991(t *testing.T) {
	for _, c := range cases {
		mustReject(t, c)
	}
	mustReject(t, "unsigned")
	h := harness.New(t)
	h.Rejects("replayed")
	if err := load(); err != nil {
		t.Fatal(err)
	}
}
`

const harness991 = `package harness

import "testing"

type H struct{ testing.TB }

func New(t testing.TB) H { return H{t} }

func (h H) Rejects(name string) {
	if accepted(name) {
		h.Fatalf("%s was accepted", name)
	}
}
`

func TestJudgedAcrossHelpers(t *testing.T) {
	const (
		file    = "tests/acceptance/synthetic/at991_test.go"
		harness = "tests/acceptance/synthetic/harness/harness.go"
		prefix  = ": weakened-assertion: Test_AT_991 is judged by AT-991 and "
		dropped = ", no longer runs as it did (a condition changed, a way out was added or changed, " +
			"or it was dropped); a judged test must not lose one"
	)
	replace := func(s, old, new string) string {
		t.Helper()
		out := strings.Replace(s, old, new, 1)
		if out == s {
			t.Fatalf("fixture edit %q did not apply", old)
		}
		return out
	}
	compare := func(test, helper string) []string {
		t.Helper()
		root, old := t.TempDir(), t.TempDir()
		writeTree(t, old, map[string]string{file: at991, harness: harness991})
		writeTree(t, root, map[string]string{file: test, harness: helper})
		fs, err := judged(root, old, []string{"AT-991"})
		if err != nil {
			t.Fatalf("judged: %v", err)
		}
		sortFindings(fs)
		lines := []string{}
		for _, f := range fs {
			lines = append(lines, f.String())
		}
		return lines
	}
	for name, c := range map[string]struct {
		test, helper string
		want         []string
	}{
		"unchanged": {at991, harness991, nil},
		"helper weakened": {replace(at991, "t.Fatalf(", "t.Logf("), harness991, []string{
			file + ":14" + prefix + "its t.Fatalf became t.Logf, so the failure no longer fails the test"}},
		"shared helper weakened": {at991, replace(harness991, "h.Fatalf(", "h.Logf("), []string{
			harness + ":11" + prefix + "its h.Fatalf became h.Logf, so the failure no longer fails the test"}},
		"shared helper emptied": {at991, replace(harness991, "h.Fatalf(\"%s was accepted\", name)", "_ = name"),
			[]string{file + ":18" + prefix + "has 2 failing check(s) where BASE had 3; a judged test must not lose one"}},
		"swapped for fmt.Errorf": {replace(at991, "t.Fatal(err)", "_ = fmt.Errorf(\"%v\", err)"), harness991,
			[]string{file + ":18" + prefix + "has 2 failing check(s) where BASE had 3; a judged test must not lose one"}},
		"swapped for err.Error": {replace(at991, "t.Fatal(err)", "_ = err.Error()"), harness991,
			[]string{file + ":18" + prefix + "has 2 failing check(s) where BASE had 3; a judged test must not lose one"}},
		"condition changed": {replace(at991, "if accepted(name) {", "if accepted(name) && false {"), harness991,
			[]string{file + ":18" + prefix + `BASE's check "t.Fatalf(\"%s was accepted\", name)", ` +
				`under "if accepted(name)"` + dropped}},
		"returns early": {replace(at991, "\tfor _, c", "\tif accepted(\"x\") {\n\t\treturn\n\t}\n\tfor _, c"),
			harness991, []string{
				file + ":18" + prefix + `BASE's check "mustReject(t, \"unsigned\")", outside any condition` + dropped,
				file + ":18" + prefix + `BASE's check "t.Fatal(err)", under "if err := load(); err != nil"` + dropped,
				file + ":18" + prefix + `BASE's check "mustReject(t, c)", under "range cases"` + dropped,
				file + ":18" + prefix + `BASE's check "harness.New(t)", outside any condition` + dropped,
			}},
		"one call dropped": {replace(at991, "\tmustReject(t, \"unsigned\")\n", ""), harness991, []string{
			file + ":18" + prefix + `BASE's check "mustReject(t, \"unsigned\")", outside any condition` + dropped}},
		"expected value changed": {replace(at991, "\"unsigned\"", "\"signed\""), harness991, []string{
			file + ":18" + prefix + `BASE's check "mustReject(t, \"unsigned\")", outside any condition` + dropped}},
		"check added":            {replace(at991, "\th := ", "\tmustReject(t, \"forged\")\n\th := "), harness991, nil},
		"helper renamed message": {replace(at991, "%s was accepted", "accepted %s"), harness991, nil},
	} {
		t.Run(name, func(t *testing.T) {
			got := compare(c.test, c.helper)
			want := slices.Clone(c.want)
			slices.Sort(want)
			slices.Sort(got)
			if !slices.Equal(got, want) {
				t.Errorf("findings:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
			}
		})
	}
}

// at992 is a judged test whose checks can be made dead or silent without a
// change to their text.
const at992 = `package synthetic

import "testing"

type gate struct{}

func (gate) mustBeHigh(t *testing.T, name string) {
	if route(name) != "high" {
		t.Errorf("%s did not go high", name)
	}
}

type spare struct{}

func (spare) unrelated() {}

type loud struct{ testing.TB }

type counter struct {
	testing.TB
	Failed func() bool
}

func (l loud) Errorf(format string, args ...any) { l.TB.Errorf("loud: "+format, args...) }

func requireHigh(t *testing.T, name string) {
	if route(name) != "high" {
		t.Fatalf("%s did not go high", name)
	}
}

func Test_AT_992(t *testing.T) {
	requireHigh(t, "first")
	var g gate
	g.mustBeHigh(t, "second")
	loud{t}.Errorf("%s", "third")
	ready := true
	for _, name := range names {
		if !ready {
			continue
		}
		if got := route(name); got != "high" {
			t.Errorf("%s went %s", name, got)
		}
	}
}
`

func TestJudgedHiddenChecks(t *testing.T) {
	const quiet = "\ntype quiet struct{ *testing.T }\n\nfunc (quiet) Errorf(string, ...any) {}\n"
	for name, c := range map[string]struct {
		edits [][2]string // replacements in at992, in order
		add   string      // declarations appended
		want  string      // a part of a finding, or "" for no finding
	}{
		"unchanged": {},
		"function field changed": {edits: [][2]string{{"Failed func() bool", "Failed func() int"}},
			want: "its own Failed on counter"},
		"ordinary additions": {edits: [][2]string{
			{"\tready := true\n", "\tready := true\n\textra := route(\"x\")\n\tif extra != \"high\" {\n\t\tt.Error(extra)\n\t}\n"},
		}, add: "\nfunc (spare) helper(name string) string { return name }\n"},
		"local variable hides a helper": {edits: [][2]string{
			{"\trequireHigh(t, \"first\")\n", "\trequireHigh := func(*testing.T, string) {}\n\trequireHigh(t, \"first\")\n"},
		}, add: "\nvar _ = requireHigh\n", want: "declares requireHigh, which hides"},
		"parameter hides a helper": {edits: [][2]string{
			{"\trequireHigh(t, \"first\")\n",
				"\tfunc(requireHigh func(*testing.T, string)) {\n\t\trequireHigh(t, \"first\")\n\t}(func(*testing.T, string) {})\n"},
		}, want: "declares requireHigh, which hides"},
		"constant hides true": {add: "\nconst true = false\n", want: "declares true, which hides"},
		"testing value shadowed by a silent wrapper": {edits: [][2]string{
			{"func Test_AT_992(t *testing.T) {\n", "func Test_AT_992(tt *testing.T) {\n\tt := quiet{tt}\n"},
		}, add: quiet, want: "Errorf"},
		"silent wrapper declared": {add: quiet, want: "its own Errorf on quiet"},
		"silent function field": {add: "\ntype mute struct {\n\t*testing.T\n\tFatalf func(string, ...any)\n}\n",
			want: "its own Fatalf on mute"},
		"silent subtests": {add: "\ntype once struct{ *testing.T }\n\nfunc (once) Run(string, func(*testing.T)) bool { return true }\n",
			want: "its own Run on once"},
		"override emptied": {edits: [][2]string{{`{ l.TB.Errorf("loud: "+format, args...) }`, "{}"}},
			want: "its own Errorf on loud"},
		"testing value replaced": {edits: [][2]string{
			{"\trequireHigh(t, \"first\")\n", "\tt = new(testing.T)\n\trequireHigh(t, \"first\")\n"},
		}, want: "gives the testing value t"},
		"method emptied, a copy kept elsewhere": {edits: [][2]string{
			{"func (gate) mustBeHigh(", "func (gate) mustBeHigh(*testing.T, string) {}\n\nfunc (spare) mustBeHigh("},
		}, add: "\nvar _ = spare.mustBeHigh\n", want: "no longer runs as it did"},
		"helper emptied, a copy kept elsewhere": {edits: [][2]string{
			{"func requireHigh(", "func requireHigh(*testing.T, string) {}\n\nfunc oldRequireHigh("},
			{"\trequireHigh(t, \"first\")\n", "\t_ = oldRequireHigh\n\trequireHigh(t, \"first\")\n"},
		}, want: "no longer runs as it did"},
		"second testing value for a name": {edits: [][2]string{
			{"\tloud{t}.Errorf(\"%s\", \"third\")\n", "\tt := loud{t}\n\tt.Errorf(\"%s\", \"third\")\n"},
		}, want: "gives the testing value t"},
		"package hides a predeclared name by a function": {add: "\nfunc recover() any { return nil }\n",
			want: "declares recover"},
		"dot import": {edits: [][2]string{{`import "testing"`, "import (\n\t. \"strings\"\n\t\"testing\"\n)"}},
			want: "adds a dot import"},
		"loop left by a labelled continue": {edits: [][2]string{
			{"\tfor _, name := range names {\n", "outer:\n\tfor range 1 {\n\tfor _, name := range names {\n"},
			{"\t\t\tt.Errorf(\"%s went %s\", name, got)\n\t\t}\n\t}\n",
				"\t\t\tt.Errorf(\"%s went %s\", name, got)\n\t\t}\n\t\tcontinue outer\n\t}\n\t}\n"},
		}, want: "no longer runs as it did"},
		"another type receives the call": {edits: [][2]string{{"var g gate", "var g spare"}},
			add: "\nfunc (spare) mustBeHigh(*testing.T, string) {}\n", want: "a second method mustBeHigh"},
		"earlier exit inverted": {edits: [][2]string{{"if !ready {", "if ready {"}},
			want: "no longer runs as it did"},
		"loop left after the check": {edits: [][2]string{
			{"\t\t\tt.Errorf(\"%s went %s\", name, got)\n\t\t}\n", "\t\t\tt.Errorf(\"%s went %s\", name, got)\n\t\t}\n\t\tbreak\n"},
		}, want: "no longer runs as it did"},
	} {
		t.Run(name, func(t *testing.T) {
			head := at992
			for _, e := range c.edits {
				next := strings.Replace(head, e[0], e[1], 1)
				if next == head {
					t.Fatalf("fixture edit %q did not apply", e[0])
				}
				head = next
			}
			got := judgedLines(t, at992, head+c.add, "AT-992")
			if c.want == "" {
				if len(got) != 0 {
					t.Fatalf("findings %q, want none", got)
				}
				return
			}
			if !slices.ContainsFunc(got, func(l string) bool {
				return strings.Contains(l, ": weakened-assertion: Test_AT_992 is judged by AT-992 and ") &&
					strings.Contains(l, c.want)
			}) {
				t.Fatalf("findings %q, want one that says %q", got, c.want)
			}
		})
	}
}

func TestJudgedRefusesALink(t *testing.T) {
	root, old := t.TempDir(), t.TempDir()
	writeTree(t, root, map[string]string{"elsewhere/at990_test.go": at990, "tests/acceptance/doc.go": "package a\n"})
	if err := os.Symlink(filepath.Join(root, "elsewhere", "at990_test.go"),
		filepath.Join(root, "tests", "acceptance", "at990_test.go")); err != nil {
		t.Fatalf("link: %v", err)
	}
	if _, err := judged(root, old, []string{"AT-990"}); err == nil {
		t.Fatal("judged accepted a symbolic link under tests/acceptance")
	}
}
