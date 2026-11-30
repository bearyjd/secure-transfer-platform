package main

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strconv"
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
				file + ":18" + prefix + `BASE's check "h.Rejects(\"replayed\")", outside any condition` + dropped,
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
		"wrapper call dropped": {edits: [][2]string{{"\tloud{t}.Errorf(\"%s\", \"third\")\n", "\t_ = loud{t}\n"}},
			want: "failing check(s)"},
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

// at993 is a judged test whose checks run through a closure, a method value
// and values that hold t.
const at993 = `package synthetic

import "testing"

type gate struct{ tb testing.TB }

func (g gate) high(got string) {
	if got != "high" {
		g.tb.Errorf("went %s", got)
	}
}

func requireHigh(t *testing.T, got string) {
	if got != "high" {
		t.Fatalf("went %s", got)
	}
}

func Test_AT_993(t *testing.T) {
	check := func(got string) {
		if got != "high" {
			t.Errorf("went %s", got)
		}
	}
	check(route("closure"))
	g := gate{t}
	g.high(route("method"))
	fail := t.Errorf
	if route("value") != "high" {
		fail("not high")
	}
	each(names, check)
	t.Run("sub", func(t *testing.T) {
		requireHigh(t, route("sub"))
	})
}

func each(names []string, f func(string)) {
	for _, name := range names {
		f(name)
	}
}

type runner struct{}

func (runner) apply(f func(string)) { f(route("applied")) }
`

func TestJudgedIndirectChecks(t *testing.T) {
	const early = "\tif route(\"\") != \"\" {\n\t\treturn\n\t}\n"
	before := func(line string) [][2]string { return [][2]string{{line, early + line}} }
	dropped := func(call string) string { return "BASE's check " + strconv.Quote(call) }
	for name, c := range map[string]struct {
		edits [][2]string // replacements in at993, in order
		add   string      // declarations appended
		want  string      // a part of a finding, or "" for no finding
	}{
		"unchanged":                 {},
		"reworded inside a subtest": {edits: [][2]string{{`t.Fatalf("went %s", got)`, `t.Fatalf("got %s", got)`}}},
		"check added inside a closure": {edits: [][2]string{
			{"\tcheck := func(got string) {\n", "\tcheck := func(got string) {\n\t\tif got == \"\" {\n\t\t\tt.Error(\"empty\")\n\t\t}\n"},
		}},
		"reworded inside a closure": {edits: [][2]string{
			{"\t\t\tt.Errorf(\"went %s\", got)\n", "\t\t\tt.Errorf(\"got %s\", got)\n"},
		}},
		"check added after": {edits: [][2]string{
			{"\teach(names, check)\n", "\teach(names, check)\n\tcheck(route(\"more\"))\n\tg.high(route(\"more\"))\n"},
		}},
		"return before a closure call": {edits: before("\tcheck(route(\"closure\"))\n"),
			want: dropped(`check(route("closure"))`)},
		"closure call dropped": {edits: [][2]string{{"\tcheck(route(\"closure\"))\n", "\t_ = route\n"}},
			want: dropped(`check(route("closure"))`)},
		"closure call under a condition": {edits: [][2]string{
			{"\tcheck(route(\"closure\"))\n", "\tif route(\"\") == \"\" {\n\t\tcheck(route(\"closure\"))\n\t}\n"},
		}, want: dropped(`check(route("closure"))`)},
		"return before a method call": {edits: before("\tg.high(route(\"method\"))\n"),
			want: dropped(`g.high(route("method"))`)},
		"method call replaced by a method value": {edits: [][2]string{{"\tg.high(route(\"method\"))\n", "\t_ = g.high\n"}},
			want: dropped(`g.high(route("method"))`)},
		"return before a method value call": {edits: before("\tif route(\"value\") != \"high\" {\n"),
			want: dropped(`fail("not high")`)},
		"return before a closure handed on": {edits: before("\teach(names, check)\n"),
			want: dropped(`each(names, check)`)},
		"closure not handed on": {edits: [][2]string{{"\teach(names, check)\n", "\teach(names, func(string) {})\n"}},
			want: dropped(`each(names, check)`)},
		"helper stops calling what it is handed": {edits: [][2]string{{"\t\tf(name)\n", "\t\t_ = f\n"}},
			want: dropped(`f(name)`)},
		"helper returns before calling what it is handed": {edits: [][2]string{
			{"\tfor _, name := range names {\n", early + "\tfor _, name := range names {\n"},
		}, want: dropped(`f(name)`)},
		"closure replaced": {edits: [][2]string{
			{"\tcheck(route(\"closure\"))\n", "\tcheck = func(string) {}\n\tcheck(route(\"closure\"))\n"},
		}, want: "gives check"},
		"closure hidden in a block": {edits: [][2]string{
			{"\tcheck(route(\"closure\"))\n", "\t{\n\t\tcheck := func(string) {}\n\t\tcheck(route(\"closure\"))\n\t}\n"},
		}, want: "gives check"},
		"method value replaced": {edits: [][2]string{{"\tif route(\"value\")", "\tfail = t.Logf\n\tif route(\"value\")"}},
			want: "gives fail"},
		"holder built from another value": {edits: [][2]string{{"g := gate{t}", "g := gate{silent}\n\t_ = t"}},
			add: "\nvar silent *testing.T\n", want: "gives g"},
		"holder's value replaced": {edits: [][2]string{{"\tg.high(route", "\tg.tb = silent\n\tg.high(route"}},
			add: "\nvar silent *testing.T\n", want: "gives g"},
		"testing value replaced by a declared one": {edits: [][2]string{
			{"\tcheck := func", "\tt.Helper()\n\tt = silent\n\tcheck := func"},
		}, add: "\nvar silent *testing.T\n\nfunc init() { silent = new(testing.T) }\n",
			want: `gives the testing value t`},
		"testing value replaced by a call's": {edits: [][2]string{{"\tcheck := func", "\tt = quiet()\n\tcheck := func"}},
			add: "\nfunc quiet() (t *testing.T) { return t }\n", want: "gives the testing value t"},
		"testing value shadowed by a declared one": {edits: [][2]string{
			{"\t\trequireHigh(t, route(\"sub\"))\n", "\t\tvar t *testing.T = silent\n\t\trequireHigh(t, route(\"sub\"))\n"},
		}, add: "\nvar silent *testing.T\n", want: "gives the testing value t"},
		"testing value written through": {edits: [][2]string{{"\tcheck := func", "\t*t = *silent\n\tcheck := func"}},
			add: "\nvar silent *testing.T\n", want: "gives the testing value t"},
		"test's parameter renamed, a package variable in its place": {edits: [][2]string{
			{"func Test_AT_993(t *testing.T) {", "func Test_AT_993(_ *testing.T) {"},
		}, add: "\nvar t *testing.T\n", want: "no longer runs as it did"},
		"helper's parameter renamed, a package variable in its place": {edits: [][2]string{
			{"func requireHigh(t *testing.T, got string) {", "func requireHigh(_ *testing.T, got string) {\n\t_ = func(t *testing.T) {}"},
		}, add: "\nvar t *testing.T\n", want: `BASE's check "t.Fatalf(`},
		"method's receiver renamed, a package variable in its place": {edits: [][2]string{
			{"func (g gate) high(got string) {", "func (_ gate) high(got string) {"},
		}, add: "\nvar g gate\n", want: `BASE's check "g.tb.Errorf(`},
		"testing value addressed": {edits: [][2]string{{"\tcheck := func", "\tswap(&t)\n\tcheck := func"}},
			add: "\nfunc swap(**testing.T) {}\n", want: "gives the testing value t"},
	} {
		t.Run(name, func(t *testing.T) {
			judgedCase(t, at993, "AT-993", c.edits, c.add, c.want)
		})
	}
}

// at994 is a judged test with a table of closures and a closure a helper
// returns.
const at994 = `package synthetic

import (
	"strings"
	"testing"
)

type step struct {
	name string
	run  func(*testing.T)
}

func expecter(t *testing.T) func(string) {
	return func(got string) {
		if got != "high" {
			t.Errorf("went %s", got)
		}
	}
}

func Test_AT_994(t *testing.T) {
	steps := []step{
		{name: "first", run: func(t *testing.T) {
			if route("first") != "high" {
				t.Error("first")
			}
		}},
	}
	for _, s := range steps {
		t.Log(strings.ToUpper("step"), s.name)
		t.Run(s.name, s.run)
	}
	expect := expecter(t)
	expect(route("returned"))
	err := visit(func() {
		if route("visited") != "high" {
			t.Error("visited")
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	var later []func()
	later = append(later, func() { t.Error("later") })
	for _, run := range later {
		run()
	}
}
`

func TestJudgedTablesAndReturnedClosures(t *testing.T) {
	for name, c := range map[string]struct {
		edits [][2]string
		add   string
		want  string
	}{
		"unchanged": {},
		"case added": {edits: [][2]string{{"\t\t{name: \"first\"",
			"\t\t{name: \"zeroth\", run: func(*testing.T) {}},\n\t\t{name: \"first\""}}},
		"message reworded in a table": {edits: [][2]string{{`t.Error("first")`, `t.Error("first step")`}}},
		"log reworded":                {edits: [][2]string{{`t.Log(strings.ToUpper("step"), s.name)`, `t.Log("next", s.name)`}}},
		"return before a returned closure's call": {edits: [][2]string{
			{"\texpect(route(", "\tif route(\"\") != \"\" {\n\t\treturn\n\t}\n\texpect(route("},
		}, want: `BASE's check "expect(route(\"returned\"))"`},
		"returned closure replaced": {edits: [][2]string{
			{"\texpect(route(", "\texpect = func(string) {}\n\texpect(route("},
		}, want: "gives expect"},
		"subtest of a table dropped": {edits: [][2]string{{"\t\tt.Run(s.name, s.run)\n", ""}},
			want: `BASE's check "t.Run(s.name, s.run)"`},
		"table emptied, a copy kept elsewhere": {edits: [][2]string{
			{"\tsteps := []step{\n", "\tsteps := []step{{name: \"first\", run: func(*testing.T) {}}}\n\t_ = []step{\n"},
		}, want: "no longer runs as it did"},
		"a call's result given again": {edits: [][2]string{
			{"\tvar later []func()\n", "\terr = load()\n\tif err != nil {\n\t\tt.Fatal(err)\n\t}\n\tvar later []func()\n"},
		}},
		"return before an appended closure's call": {edits: [][2]string{
			{"\t\trun()\n", "\t\tif route(\"\") != \"\" {\n\t\t\treturn\n\t\t}\n\t\trun()\n"},
		}, want: `BASE's check "run()"`},
		"table replaced": {edits: [][2]string{{"\tfor _, s := range steps {\n", "\tsteps = nil\n\tfor _, s := range steps {\n"}},
			want: "gives steps"},
	} {
		t.Run(name, func(t *testing.T) {
			judgedCase(t, at994, "AT-994", c.edits, c.add, c.want)
		})
	}
}

// judgedCase edits a base test, and wants no finding, or one that says want.
func judgedCase(t *testing.T, base, id string, edits [][2]string, add, want string) {
	t.Helper()
	head := base
	for _, e := range edits {
		next := strings.Replace(head, e[0], e[1], 1)
		if next == head {
			t.Fatalf("fixture edit %q did not apply", e[0])
		}
		head = next
	}
	got := judgedLines(t, base, head+add, id)
	if want == "" {
		if len(got) != 0 {
			t.Fatalf("findings %q, want none", got)
		}
		return
	}
	name := "Test_" + strings.ReplaceAll(id, "-", "_")
	if !slices.ContainsFunc(got, func(l string) bool {
		return strings.Contains(l, ": weakened-assertion: "+name+" is judged by "+id+" and ") &&
			strings.Contains(l, want)
	}) {
		t.Fatalf("findings %q, want one that says %q", got, want)
	}
}

// A directory holds a package and its external test package. A helper kept in
// the one, where nothing calls it, does not stand for an emptied helper of the
// same name in the other.
func TestJudgedAcrossTestPackages(t *testing.T) {
	const (
		dir    = "tests/acceptance/synthetic/"
		doc    = "package synthetic\n"
		test   = "package synthetic\n\nimport \"testing\"\n\nfunc Test_AT_990(t *testing.T) { requireHigh(t); gate{}.high(t); verify(t) }\n"
		helper = `

import "testing"

type gate struct{}

func (gate) high(t *testing.T) {
	if route() != "high" {
		t.Errorf("not high")
	}
}

func requireHigh(t *testing.T) {
	if route() != "high" {
		t.Fatalf("not high")
	}
}

var verify = func(t *testing.T) {
	if route() != "high" {
		t.Error("not high")
	}
}
`
		empty = "package synthetic\n\nimport \"testing\"\n\ntype gate struct{}\n\nfunc (gate) high(*testing.T) {}\n\n" +
			"func requireHigh(*testing.T) {}\n\nvar verify = func(*testing.T) {}\n"
	)
	compare := func(head map[string]string) []string {
		t.Helper()
		root, old := t.TempDir(), t.TempDir()
		writeTree(t, old, map[string]string{
			dir + "doc.go": doc, dir + "at_test.go": test, dir + "h_test.go": "package synthetic" + helper})
		writeTree(t, root, head)
		fs, err := judged(root, old, []string{"AT-990"})
		if err != nil {
			t.Fatalf("judged: %v", err)
		}
		lines := []string{}
		for _, f := range fs {
			lines = append(lines, f.String())
		}
		return lines
	}
	moved := compare(map[string]string{
		dir + "doc.go": doc, dir + "at_test.go": test, dir + "n_test.go": empty,
		dir + "h_test.go": "package synthetic_test" + helper + "\nvar _ = requireHigh\n",
	})
	if !slices.ContainsFunc(moved, func(l string) bool {
		return strings.Contains(l, "failing check(s) where BASE had 3")
	}) {
		t.Errorf("helpers moved to the external test package: findings %q, want lost checks", moved)
	}
	// An external test package beside an unchanged helper changes nothing.
	beside := compare(map[string]string{
		dir + "doc.go": doc, dir + "at_test.go": test, dir + "h_test.go": "package synthetic" + helper,
		dir + "x_test.go": "package synthetic_test\n\nfunc requireHigh() {}\n",
	})
	if len(beside) != 0 {
		t.Errorf("an unrelated external helper: findings %q, want none", beside)
	}
}

// A helper package may have another name than its directory, and be dot
// imported; its checks are compared all the same.
func TestJudgedImportedUnderAnotherName(t *testing.T) {
	const (
		test   = "tests/acceptance/synthetic/at990_test.go"
		helper = "tests/acceptance/synthetic/harness/harness.go"
		body   = "package h\n\nimport \"testing\"\n\nfunc Require(t *testing.T) {\n\tif route() != \"high\" {\n" +
			"\t\tt.Fatal(\"not high\")\n\t}\n}\n"
	)
	for name, call := range map[string]struct{ imported, call string }{
		"package name": {"", "h.Require(t)"},
		"dot import":   {". ", "Require(t)"},
	} {
		src := "package synthetic\n\nimport (\n\t\"testing\"\n\n\t" + call.imported +
			"\"example.com/m/tests/acceptance/synthetic/harness\"\n)\n\nfunc Test_AT_990(t *testing.T) { " + call.call + " }\n"
		root, old := t.TempDir(), t.TempDir()
		writeTree(t, old, map[string]string{test: src, helper: body})
		writeTree(t, root, map[string]string{test: src, helper: strings.Replace(body, "t.Fatal(", "t.Log(", 1)})
		fs, err := judged(root, old, []string{"AT-990"})
		if err != nil {
			t.Fatalf("%s: judged: %v", name, err)
		}
		if len(fs) != 1 || !strings.Contains(fs[0].msg, "its t.Fatal became t.Log") {
			t.Errorf("%s: findings %v, want the weakened t.Fatal", name, fs)
		}
	}
}

// A closure that holds a check may come from a helper package, imported by name
// or by a dot, or from a generic helper.
func TestJudgedClosuresReturnedByHelpers(t *testing.T) {
	const (
		test    = "tests/acceptance/synthetic/at995_test.go"
		harness = "tests/acceptance/synthetic/harness/harness.go"
		path    = "example.com/m/tests/acceptance/synthetic/harness"
		body    = "package harness\n\nimport \"testing\"\n\nfunc Checker(t *testing.T) func(string) {\n" +
			"\treturn func(got string) {\n\t\tif got != \"high\" {\n\t\t\tt.Errorf(\"not high\")\n\t\t}\n\t}\n}\n"
		generic = "\nfunc mk[S ~string](t *testing.T) func(S) {\n\treturn func(got S) {\n" +
			"\t\tif got != \"high\" {\n\t\t\tt.Errorf(\"not high\")\n\t\t}\n\t}\n}\n"
	)
	for name, c := range map[string]struct{ imported, call, local string }{
		"another package's":  {"\"" + path + "\"", "harness.Checker(t)", ""},
		"a dot imported one": {". \"" + path + "\"", "Checker(t)", ""},
		"a generic helper's": {"", "mk[string](t)", generic},
	} {
		t.Run(name, func(t *testing.T) {
			imports := "import (\n\t\"testing\"\n"
			if c.imported != "" {
				imports += "\n\t" + c.imported + "\n"
			}
			base := "package synthetic\n\n" + imports + ")\n\nfunc Test_AT_995(t *testing.T) {\n\tcheck := " +
				c.call + "\n\tcheck(route())\n}\n" + c.local
			skipped := strings.Replace(base, "\tcheck(route())\n",
				"\tif route() != \"\" {\n\t\treturn\n\t}\n\tcheck(route())\n", 1)
			for label, head := range map[string]string{"unchanged": base, "return before the call": skipped} {
				root, old := t.TempDir(), t.TempDir()
				writeTree(t, old, map[string]string{test: base, harness: body})
				writeTree(t, root, map[string]string{test: head, harness: body})
				fs, err := judged(root, old, []string{"AT-995"})
				if err != nil {
					t.Fatalf("%s: judged: %v", label, err)
				}
				if head == base {
					if len(fs) != 0 {
						t.Errorf("%s: findings %v, want none", label, fs)
					}
					continue
				}
				if !slices.ContainsFunc(fs, func(f finding) bool {
					return strings.Contains(f.msg, `BASE's check "check(route())"`)
				}) {
					t.Errorf("%s: findings %v, want the lost check", label, fs)
				}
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
