package main

import (
	"context"
	"errors"
	"go/token"
	"go/types"
	"slices"
	"strings"
	"testing"
)

// judged runs the fuzz check with the go command.
func judged(t testing.TB, fork, head tree) (string, bool) {
	t.Helper()
	out, passed, err := said(t, func(r *report) (bool, error) {
		return fuzzRequired(context.Background(), r, fork, head, goCommand)
	})
	if err != nil {
		t.Fatalf("cannot judge: %v\n%s", err, out)
	}
	return out, passed
}

// findings is the functions a run found without a fuzz target.
func findings(output string) []string {
	var names []string
	for line := range strings.SplitSeq(output, "\n") {
		if _, rest, ok := strings.Cut(line, ": fuzz-required: "); ok {
			name, _, _ := strings.Cut(rest, " ")
			names = append(names, name)
		}
	}
	slices.Sort(names)
	return names
}

// reachSources declares functions that take outside input. Those named Hit...
// are reached by a fuzz target in one of the ways the check follows; those
// named Miss... are not.
const reachSources = `package r

type T struct{}

func (T) HitMethod(b []byte)         {}
func (*T) HitPointerMethod(b []byte) {}
func (T) HitExpression(b []byte)     {}
func (T) HitMethodValue(b []byte)    {}
func (T) HitPromoted(b []byte)       {}

type U struct{}

func (U) HitPromoted(b []byte) {}

type V struct{ T }

type G[K any] struct{}

func (G[K]) HitGenericMethod(b []byte) {}
func HitGeneric[K any](b []byte)       {}
func HitGenericInferred[K any](k K, b []byte) {}
func HitDirect(b []byte)               {}
func HitHelper(b []byte)               {}
func HitHandedOn(b []byte)             {}
func HitNamedCallback(b []byte)        {}
func HitCallbackVariable(b []byte)     {}
func HitCallbackMaker(b []byte)        {}
func HitFromHelperTarget(b []byte)     {}
func HitVariable(b []byte)             {}
func HitExternal(b []byte)             {}
func MissThroughAlias(b []byte)        {}
func HitDeferred(b []byte)             {}

var HitHook = func(b []byte) {}
var HitExternalHook = func(b []byte) {}
var MissHook = func(b []byte) {}

func MissUncalled(b []byte)      {}
func MissOutsideFuzz(b []byte)   {}
func MissInUnitTest(b []byte)    {}
func MissOnlyNamed(b []byte)     {}
func MissThroughCode(b []byte)   {}
func MissThroughIface(b []byte)  {}
func MissNotATarget(b []byte)    {}
func MissOtherSignature(b []byte) {}
func MissShadowed(b []byte)      {}
func MissSeed(b []byte) []byte    { return b }
func MissFixture(b []byte) []byte { return b }
func MissPrepared(b []byte) []byte { return b }
func MissFromTable(b []byte)       {}
func MissAdded(b []byte) []byte    { return b }
func MissOtherFuzz(b []byte)       {}

// HitThroughCode is called by a target; what it calls is not thereby called by
// one.
func HitThroughCode(b []byte) { MissThroughCode(b) }

type Parser struct{}

func (Parser) MissThroughIface(b []byte) {}
`

const reachInternalTests = `package r

import "testing"

var ExportedForTest = MissThroughAlias

type iface interface{ MissThroughIface(b []byte) }

func through(i iface, b []byte) { i.MissThroughIface(b) }

func helper(t *testing.T, b []byte) { HitHelper(b) }

func apply(b []byte, f func([]byte)) { f(b) }

func named(t *testing.T, b []byte) { HitNamedCallback(b) }

func makes() func(*testing.T, []byte) {
	return func(t *testing.T, b []byte) { HitCallbackMaker(b) }
}

func register(f *testing.F) {
	f.Fuzz(func(t *testing.T, b []byte) { HitFromHelperTarget(b) })
}

func FuzzDirect(f *testing.F) {
	MissOutsideFuzz(nil)
	f.Fuzz(func(t *testing.T, b []byte) {
		HitDirect(b)
		helper(t, b)
		apply(b, HitHandedOn)
		T{}.HitMethod(b)
		(&T{}).HitPointerMethod(b)
		T.HitExpression(T{}, b)
		apply(b, T{}.HitMethodValue)
		V{}.HitPromoted(b)
		G[int]{}.HitGenericMethod(b)
		HitGeneric[int](b)
		HitGenericInferred(1, b)
		HitHook(b)
		HitThroughCode(b)
		through(Parser{}, b)
		defer HitDeferred(b)
		_ = MissOnlyNamed
		{
			MissShadowed := func([]byte) {}
			MissShadowed(b)
		}
	})
}

func FuzzNamed(f *testing.F) { f.Fuzz(named) }

type runner struct{}

func (runner) Fuzz(f func()) { f() }

// Neither a seed nor a method of that name on another type is the fuzzed
// function.
func FuzzOtherCalls(f *testing.F) {
	f.Add(MissAdded(nil))
	runner{}.Fuzz(func() { MissOtherFuzz(nil) })
	f.Fuzz(func(t *testing.T, b []byte) {})
}

var fixture = MissFixture(nil)

var targets = map[string]func([]byte){"table": MissFromTable}

// What these make once, before the fuzzing, the fuzzed function only reads.
func FuzzPrepared(f *testing.F) {
	seed := MissSeed(nil)
	var prepared []byte
	prepared = MissPrepared(seed)
	f.Add(seed)
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(seed)+len(fixture)+len(prepared) > len(b) {
			t.Log(b)
		}
		targets["table"](b)
	})
}

func FuzzVariable(f *testing.F) {
	check := func(t *testing.T, b []byte) { HitCallbackVariable(b) }
	f.Fuzz(check)
}

func FuzzMaker(f *testing.F) { f.Fuzz(makes()) }

func FuzzHelperTarget(f *testing.F) { register(f) }

func FuzzLocalAlias(f *testing.F) {
	var table []func([]byte)
	parse := func(b []byte) { HitVariable(b) }
	table = append(table, parse)
	f.Fuzz(func(t *testing.T, b []byte) { table[0](b); parse(b) })
}

func TestUnit(t *testing.T) { MissInUnitTest(nil) }

// Not targets: go test runs neither.
func Fuzzy(f *testing.F)              { f.Fuzz(func(t *testing.T, b []byte) { MissNotATarget(b) }) }
func FuzzTwo(f *testing.F, extra int) { f.Fuzz(func(t *testing.T, b []byte) { MissOtherSignature(b) }) }
`

const reachExternalTests = `package r_test

import (
	"testing"

	"example.test/m/r"
)

func FuzzExternal(f *testing.F) {
	f.Fuzz(func(t *testing.T, b []byte) {
		r.HitExternal(b)
		r.HitExternalHook(b)
		r.ExportedForTest(b)
	})
}
`

func TestAFuzzTargetCounts(t *testing.T) {
	fork := module(t, nil)
	head := module(t, map[string]string{
		"r/r.go": reachSources, "r/r_test.go": reachInternalTests, "r/x_test.go": reachExternalTests,
		// A target elsewhere is not this package's.
		"s/s_test.go": "package s_test\n\nimport (\n\t\"testing\"\n\n\t\"example.test/m/r\"\n)\n\n" +
			"func FuzzElsewhere(f *testing.F) {\n\tf.Fuzz(func(t *testing.T, b []byte) { r.MissUncalled(b) })\n}\n",
	})
	out, passed := judged(t, fork, head)
	// FuzzTwo makes go vet unhappy, not the type checker. V embeds T, so the
	// call on a V is a call of T's method, and U's of the same name has none.
	want := []string{
		"MissAdded", "MissFixture", "MissFromTable", "MissHook", "MissInUnitTest", "MissNotATarget", "MissOnlyNamed", "MissOtherFuzz", "MissOtherSignature",
		"MissOutsideFuzz", "MissPrepared", "MissSeed", "MissShadowed", "MissThroughAlias", "MissThroughCode",
		"MissThroughIface", "MissUncalled", "Parser.MissThroughIface", "U.HitPromoted",
	}
	if got := findings(out); passed || !slices.Equal(got, want) {
		t.Fatalf("passed %v, without a target: %q, want %q\n%s", passed, got, want, out)
	}
}

func TestFuzzRequiredReports(t *testing.T) {
	fork := module(t, map[string]string{"p/p.go": "package p\n"})
	untargeted := "package p\n\nfunc ParseJob(line string) (int, error) { return len(line), nil }\n\n" +
		"func Header(job int, title string) string { return title }\n"
	head := module(t, map[string]string{"p/p.go": untargeted})
	out, passed := judged(t, fork, head)
	if passed {
		t.Error("passed without a fuzz target")
	}
	wantLines(t, out,
		"p/p.go:3: fuzz-required: ParseJob is exported, takes input that can come from outside (line string), "+
			"and no fuzz target of p calls it",
		"verify-quality: fuzz: 1 finding(s)")

	head = module(t, map[string]string{"p/p.go": untargeted, "p/p_test.go": "package p\n\nimport \"testing\"\n\n" +
		"func FuzzParseJob(f *testing.F) {\n\tf.Fuzz(func(t *testing.T, s string) { _, _ = ParseJob(s) })\n}\n"})
	out, passed = judged(t, fork, head)
	if !passed {
		t.Errorf("failed with a fuzz target:\n%s", out)
	}
	wantLines(t, out, "verify-quality: fuzz: 1 exported function(s) that take outside input, each called by a fuzz target")
}

func TestFuzzRequiredRejectsARemovedTarget(t *testing.T) {
	source := "package p\n\nfunc ParseJob(line string) (int, error) { return len(line), nil }\n"
	target := "package p\n\nimport \"testing\"\n\n" +
		"func FuzzParseJob(f *testing.F) {\n\tf.Fuzz(func(t *testing.T, s string) { _, _ = ParseJob(s) })\n}\n"
	fork := module(t, map[string]string{"p/p.go": source, "p/p_test.go": target})
	for name, tests := range map[string]string{
		"the file is emptied": "package p\n",
		"the call is taken out": "package p\n\nimport \"testing\"\n\n" +
			"func FuzzParseJob(f *testing.F) {\n\tf.Fuzz(func(t *testing.T, s string) {})\n}\n",
	} {
		head := module(t, map[string]string{"p/p.go": source, "p/p_test.go": tests})
		out, passed := judged(t, fork, head)
		if got := findings(out); passed || !slices.Equal(got, []string{"ParseJob"}) {
			t.Errorf("%s: passed %v, findings %q:\n%s", name, passed, got, out)
		}
	}
	// The target moves to a new name and file: the function keeps one.
	head := module(t, map[string]string{"p/p.go": source,
		"p/other_test.go": strings.Replace(target, "FuzzParseJob", "FuzzJobs", 1)})
	if out, passed := judged(t, fork, head); !passed {
		t.Errorf("a moved target is rejected:\n%s", out)
	}
}

func TestFuzzRequiredRejectsARemovedTargetThatNamedALocalLikeATestingValue(t *testing.T) {
	source := "package p\n\ntype Job struct{}\n\n" +
		"func (Job) Parse(line string) (int, error) { return len(line), nil }\n"
	target := "package p\n\nimport \"testing\"\n\n" +
		"func FuzzParseJob(f *testing.F) {\n\tf.Fuzz(func(t *testing.T, s string) {\n" +
		"\t\tf := Job{}\n\t\t_, _ = f.Parse(s)\n\t})\n}\n"
	fork := module(t, map[string]string{"p/p.go": source, "p/p_test.go": target})
	head := module(t, map[string]string{"p/p.go": source, "p/p_test.go": "package p\n"})
	out, passed := judged(t, fork, head)
	if got := findings(out); passed || !slices.Equal(got, []string{"Job.Parse"}) {
		t.Errorf("passed %v, findings %q:\n%s", passed, got, out)
	}
}

func TestAFuzzTargetInTheExternalTestPackageAloneCounts(t *testing.T) {
	head := module(t, map[string]string{
		"p/p.go": "package p\n\nfunc Parse(b []byte) error { return nil }\n",
		"p/x_test.go": "package p_test\n\nimport (\n\t\"testing\"\n\n\t\"example.test/m/p\"\n)\n\n" +
			"func FuzzParse(f *testing.F) {\n\tf.Fuzz(func(t *testing.T, b []byte) { _ = p.Parse(b) })\n}\n",
	})
	if out, passed := judged(t, module(t, nil), head); !passed {
		t.Errorf("the target is not counted:\n%s", out)
	}
}

func TestFuzzRequiredNeedsNoGoCommandForAChangeWithNothingToCheck(t *testing.T) {
	fork := module(t, map[string]string{"p/p.go": "package p\n"})
	head := module(t, map[string]string{"p/p.go": "package p\n\nfunc private(s string) {}\n\nfunc Exported() {}\n"})
	tool := &fakeGo{err: errors.New("must not run")}
	out, passed, err := said(t, func(r *report) (bool, error) {
		return fuzzRequired(context.Background(), r, fork, head, tool.run)
	})
	if err != nil || !passed || len(tool.calls) != 0 {
		t.Fatalf("passed %v, %v, %d calls:\n%s", passed, err, len(tool.calls), out)
	}
	wantLines(t, out, "verify-quality: fuzz: the change adds or changes no exported function that takes outside input")
}

func TestAFunctionThisPlatformDoesNotBuildCannotHaveATarget(t *testing.T) {
	fork := module(t, nil)
	head := module(t, map[string]string{
		"p/p.go":      "package p\n",
		"p/hidden.go": "//go:build never\n\npackage p\n\nfunc Parse(b []byte) {}\n\nfunc Quiet() {}\n\ntype T struct{}\n\nfunc (T) Done() {}\n",
	})
	out, passed := judged(t, fork, head)
	if passed {
		t.Error("passed")
	}
	wantLines(t, out,
		"p/hidden.go:5: fuzz-required-unjudged: Parse is exported and takes parameters in a file this platform "+
			"does not build, so no fuzz target can be shown to call it",
		"verify-quality: fuzz: 1 finding(s)")
}

// The tests are run with the race detector, so a file that only that build
// has is judged, and one that only the other builds have cannot be.
func TestFuzzRequiredBuildsAsTheTestsAreRun(t *testing.T) {
	head := module(t, map[string]string{
		"p/p.go":      "package p\n",
		"p/race.go":   "//go:build race\n\npackage p\n\nfunc ParseRaced(b []byte) error { return nil }\n",
		"p/norace.go": "//go:build !race\n\npackage p\n\nfunc ParseUnraced(b []byte) error { return nil }\n",
		// The target is in a file of that build too.
		"q/q.go": "//go:build race\n\npackage q\n\nfunc Parse(b []byte) error { return nil }\n",
		"q/q_test.go": "//go:build race\n\npackage q\n\nimport \"testing\"\n\n" +
			"func FuzzParse(f *testing.F) {\n\tf.Fuzz(func(t *testing.T, b []byte) { _ = Parse(b) })\n}\n",
	})
	out, passed := judged(t, module(t, nil), head)
	if got := findings(out); passed || !slices.Equal(got, []string{"ParseRaced"}) {
		t.Errorf("passed %v, findings %q:\n%s", passed, got, out)
	}
	wantLines(t, out,
		"p/norace.go:5: fuzz-required-unjudged: ParseUnraced is exported and takes parameters in a file this "+
			"platform does not build, so no fuzz target can be shown to call it",
		"verify-quality: fuzz: 2 finding(s)")
}

// Raw memory and a C type tell this check nothing, so a value of either is
// taken to carry input.
func TestAParameterOfACTypeOrOfRawMemoryCounts(t *testing.T) {
	head := module(t, map[string]string{
		"c/c.go": "package c\n\n// typedef struct { char *at; } view;\nimport \"C\"\n\n" +
			"func ReadPointer(p *C.char, n int) int { return n }\n\n" +
			"func ReadList(b []C.uchar) int { return len(b) }\n\n" +
			"func ReadStruct(v C.view) int { return 0 }\n\n" +
			"func Count(n int) int { return n }\n",
		"u/u.go": "package u\n\nimport \"unsafe\"\n\nfunc ReadAt(p unsafe.Pointer, n int) int { return n }\n",
	})
	out, passed := judged(t, module(t, nil), head)
	want := []string{"ReadAt", "ReadList", "ReadPointer", "ReadStruct"}
	if got := findings(out); passed || !slices.Equal(got, want) {
		t.Fatalf("passed %v, findings %q, want %q:\n%s", passed, got, want, out)
	}
	wantLines(t, out,
		"c/c.go:6: fuzz-required: ReadPointer is exported, takes input that can come from outside (p C type), "+
			"and no fuzz target of c calls it")
}

func TestFuzzRequiredInACommand(t *testing.T) {
	fork := module(t, nil)
	head := module(t, map[string]string{
		"main.go": "package main\n\nfunc main() {}\n\ntype w struct{}\n\nfunc (w) Write(p []byte) (int, error) { return 0, nil }\n",
	})
	out, passed := judged(t, fork, head)
	if got := findings(out); passed || !slices.Equal(got, []string{"w.Write"}) {
		t.Fatalf("passed %v, findings %q:\n%s", passed, got, out)
	}
}

func TestFuzzRequiredCannotJudge(t *testing.T) {
	fork := module(t, nil)
	for name, c := range map[string]struct {
		files map[string]string
		want  string
	}{
		"code that does not type-check": {map[string]string{"p/p.go": "package p\n\nfunc Parse(b []byte) { missing() }\n"},
			"cannot be built"},
		"tests that do not type-check": {map[string]string{"p/p.go": "package p\n\nfunc Parse(b []byte) {}\n",
			"p/p_test.go": "package p\n\nfunc helper() { missing() }\n"}, "type-check example.test/m/p"},
		"external tests that do not type-check": {map[string]string{"p/p.go": "package p\n\nfunc Parse(b []byte) {}\n",
			"p/x_test.go": "package p_test\n\nfunc helper() { missing() }\n"}, "type-check example.test/m/p_test"},
	} {
		_, passed, err := said(t, func(r *report) (bool, error) {
			return fuzzRequired(context.Background(), r, fork, module(t, c.files), goCommand)
		})
		if passed || err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: passed %v, error %v, want %q", name, passed, err, c.want)
		}
	}
}

func TestGoListFails(t *testing.T) {
	head := module(t, map[string]string{"p/p.go": "package p\n\nfunc Parse(b []byte) {}\n"})
	broken := errors.New("broken")
	for name, c := range map[string]struct {
		tool fakeGo
		want string
	}{
		"no go command":     {fakeGo{err: broken}, "broken"},
		"a failing go list": {fakeGo{status: 1, stderr: "no module\n"}, "go list exited 1: no module"},
		"output cut short":  {fakeGo{stdout: `{"ImportPath":`}, "go list output"},
		"no package":        {fakeGo{stdout: `{"ImportPath":"x","Dir":""}`}, "go list names no package"},
		"a directory that is not there": {fakeGo{stdout: `{"ImportPath":"x","Dir":"/nonexistent","Module":{"Main":true}}`},
			"/nonexistent"},
	} {
		_, passed, err := said(t, func(r *report) (bool, error) {
			return fuzzRequired(context.Background(), r, module(t, nil), head, c.tool.run)
		})
		if passed || err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: passed %v, error %v, want %q", name, passed, err, c.want)
		}
	}
}

func TestTypeCheckFails(t *testing.T) {
	head := module(t, map[string]string{"p/p.go": "package p\n\nimport \"strings\"\n\nvar _ = strings.TrimSpace\n"})
	if _, err := typeCheck(nil, "p", "p", head.root+"/p", []string{"gone.go"}); err == nil {
		t.Error("a missing file type-checks")
	}
	_, err := typeCheck(map[string]*listPackage{}, "p", "p", head.root+"/p", []string{"p.go"})
	if err == nil || !strings.Contains(err.Error(), "no export data for strings") {
		t.Errorf("an import with no export data: %v", err)
	}
}

func TestObjectNameNamesOnlyPackageLevelThings(t *testing.T) {
	pkg := types.NewPackage("m/p", "p")
	local := types.NewVar(token.NoPos, pkg, "v", types.Typ[types.Int])
	field := types.NewField(token.NoPos, pkg, "f", types.Typ[types.Int], false)
	top := types.NewVar(token.NoPos, pkg, "V", types.Typ[types.Int])
	pkg.Scope().Insert(top)
	unnamed := types.NewSignatureType(types.NewVar(token.NoPos, pkg, "r", types.Typ[types.Int]), nil, nil, nil, nil, false)
	for want, obj := range map[string]types.Object{
		"m/p V": top,
		"":      local,
	} {
		if got := objectName(obj); got != want {
			t.Errorf("objectName(%v) = %q, want %q", obj, got, want)
		}
	}
	for _, obj := range []types.Object{
		nil, field, types.Universe.Lookup("len"), types.NewFunc(token.NoPos, pkg, "M", unnamed),
		types.NewTypeName(token.NoPos, pkg, "T", nil),
	} {
		if got := objectName(obj); got != "" {
			t.Errorf("objectName(%v) = %q, want none", obj, got)
		}
	}
}

// onceSources declares functions that a fuzz target reaches, if at all, through
// what makes the function it fuzzes with. Those named Hit... are run for the
// inputs; those named Miss... are called once, to make something.
const onceSources = `package o

func MissConfig(raw []byte) func(byte) bool           { return nil }
func MissPackageConfig(raw []byte) func(byte) bool    { return nil }
func MissParseSeed(raw []byte) (int, error)           { return 0, nil }
func MissSeedConfig(raw []byte) func(byte) bool       { return nil }
func MissInMaker(raw []byte)                          {}
func MissInInvoked(raw []byte)                        {}
func MissInBuilder(raw []byte)                        {}
func MissInMethodMaker(raw []byte)                    {}
func MissCounted(raw []byte)                          {}
func MissUnreturned(raw []byte)                       {}
func MissNestedReturn(raw []byte)                     {}

func HitFromMaker(raw []byte)       {}
func HitFromInvoked(raw []byte)     {}
func HitFromBuilder(raw []byte)     {}
func HitFromBuilt(raw []byte)       {}
func HitFromMethodMaker(raw []byte) {}
func HitNamedResult(raw []byte)     {}
func HitReturnedVariable(raw []byte) {}
func HitAdapted(raw []byte)         {}
func HitAdaptedTwice(raw []byte)    {}
func HitConverted(raw []byte)       {}
func HitInAList(raw []byte)         {}
func HitMadeInCallback(raw []byte) func(byte) bool { return nil }
`

const onceTests = `package o

import "testing"

type callback = func(*testing.T, []byte)

type named func(*testing.T, []byte)

type harness struct{}

func (harness) callback() callback {
	MissInMethodMaker(nil)
	return func(t *testing.T, b []byte) { HitFromMethodMaker(b) }
}

func wrap(int, error) callback { return func(*testing.T, []byte) {} }

func sized(int) callback { return func(*testing.T, []byte) {} }

func count(f func([]byte)) int { return 0 }

func adapt(f func([]byte)) func([]byte) { return func(b []byte) { f(b) } }

func maker() callback {
	MissInMaker(nil)
	unused := func() { MissUnreturned(nil) }
	_ = unused
	sort := func() int {
		return func() int { MissNestedReturn(nil); return 0 }()
	}
	_ = sort
	return func(t *testing.T, b []byte) { HitFromMaker(b) }
}

func namedResult() (c callback) {
	c = func(t *testing.T, b []byte) { HitNamedResult(b) }
	return
}

func returnedVariable() callback {
	c := func(t *testing.T, b []byte) { HitReturnedVariable(b) }
	return c
}

var packageMatch = MissPackageConfig(nil)

func FuzzConfig(f *testing.F) {
	match := MissConfig([]byte("a"))
	f.Fuzz(func(t *testing.T, b []byte) { match(0); packageMatch(0) })
}

func FuzzSeed(f *testing.F)       { f.Fuzz(wrap(MissParseSeed([]byte("constant")))) }
func FuzzCounted(f *testing.F)    { f.Fuzz(sized(count(MissCounted))) }
func FuzzMaker(f *testing.F)      { f.Fuzz(maker()) }
func FuzzMethod(f *testing.F)     { f.Fuzz(harness{}.callback()) }
func FuzzNamedOne(f *testing.F)   { f.Fuzz(namedResult()) }
func FuzzReturned(f *testing.F)   { f.Fuzz(returnedVariable()) }
func FuzzConverted(f *testing.F)  { f.Fuzz(named(func(t *testing.T, b []byte) { HitConverted(b) })) }

func FuzzSetup(f *testing.F) {
	seeded := adapt(MissSeedConfigAdapter())
	invoked := func() func([]byte) {
		MissInInvoked(nil)
		return func(b []byte) { HitFromInvoked(b) }
	}()
	build := func() func([]byte) {
		MissInBuilder(nil)
		return func(b []byte) { HitFromBuilder(b) }
	}
	built := build()
	again := func() func([]byte) { return HitFromBuiltBody }
	other := again()
	adapted := adapt(HitAdapted)
	twice := adapt(adapt(HitAdaptedTwice))
	list := []func([]byte){adapt(HitInAList)}
	f.Fuzz(func(t *testing.T, b []byte) {
		seeded(b)
		invoked(b)
		built(b)
		other(b)
		adapted(b)
		twice(b)
		list[0](b)
		check := HitMadeInCallback(b)
		check(0)
	})
}

func MissSeedConfigAdapter() func([]byte) {
	MissSeedConfig(nil)
	return func([]byte) {}
}

func HitFromBuiltBody(b []byte) { HitFromBuilt(b) }
`

// The call that made what the fuzzing runs happened once. It is not a call the
// fuzzing makes, even when what it made is a function.
func TestACallThatOnlyMadeTheFuzzedFunctionDoesNotCount(t *testing.T) {
	head := module(t, map[string]string{"o/o.go": onceSources, "o/o_test.go": onceTests})
	out, passed := judged(t, module(t, nil), head)
	want := []string{
		"MissConfig", "MissCounted", "MissInBuilder", "MissInInvoked", "MissInMaker", "MissInMethodMaker",
		"MissNestedReturn", "MissPackageConfig", "MissParseSeed", "MissSeedConfig", "MissUnreturned",
	}
	if got := findings(out); passed || !slices.Equal(got, want) {
		t.Fatalf("passed %v, without a target: %q, want %q\n%s", passed, got, want, out)
	}
}

// shapeSources declares functions each reached through one way of writing the
// fuzzed function, or what makes it. Those named Miss... are not run for the
// inputs.
const shapeSources = `package s

func HitMethodValue(b []byte)  {}
func HitElement(b []byte)      {}
func HitSliced(b []byte)       {}
func HitPointed(b []byte)      {}
func HitBoxed(b []byte)        {}
func HitGenericValue(b []byte) {}
func HitGenericPair(b []byte)  {}
func HitGenericMade(b []byte)  {}
func HitGenericTwo(b []byte)   {}
func HitFirstOfTwo(b []byte)   {}
func HitSecondOfTwo(b []byte)  {}
func HitKeyed(b []byte)        {}
func HitHandedBack(b []byte)   {}

func MissIndex(b []byte) int     { return 0 }
func MissByPair(b []byte)        {}
func MissByNumbers(b []byte)     {}
func MissByGenericMaker(b []byte) {}
`

const shapeTests = `package s

import "testing"

type callback = func(*testing.T, []byte)

type harness struct{}

func (harness) check(t *testing.T, b []byte) { HitMethodValue(b) }

func value[T any](t *testing.T, b []byte) { HitGenericValue(b) }

func pair[T, U any](t *testing.T, b []byte) { HitGenericPair(b) }

func made[T any]() callback {
	MissByGenericMaker(nil)
	return func(t *testing.T, b []byte) { HitGenericMade(b) }
}

func madeOfTwo[T, U any]() callback {
	return func(t *testing.T, b []byte) { HitGenericTwo(b) }
}

func two() (callback, callback) {
	MissByPair(nil)
	return func(t *testing.T, b []byte) { HitFirstOfTwo(b) },
		func(t *testing.T, b []byte) { HitSecondOfTwo(b) }
}

func numbers(func([]byte)) (int, int) { return 0, 0 }

func FuzzMethodValue(f *testing.F) { f.Fuzz(harness{}.check) }

func FuzzElement(f *testing.F) {
	list := []callback{func(t *testing.T, b []byte) { HitElement(b) }}
	f.Fuzz(list[MissIndex(nil)])
}

func FuzzSliced(f *testing.F) {
	list := []callback{func(t *testing.T, b []byte) { HitSliced(b) }}
	rest := list[0:]
	f.Fuzz(rest[0])
}

func FuzzPointed(f *testing.F) {
	check := callback(func(t *testing.T, b []byte) { HitPointed(b) })
	f.Fuzz(*&check)
}

func FuzzBoxed(f *testing.F) {
	f.Fuzz(any(func(t *testing.T, b []byte) { HitBoxed(b) }).(callback))
}

func FuzzGenericValue(f *testing.F) { f.Fuzz(value[int]) }
func FuzzGenericPair(f *testing.F)  { f.Fuzz(pair[int, string]) }
func FuzzGenericMade(f *testing.F)  { f.Fuzz(made[int]()) }
func FuzzGenericTwo(f *testing.F)   { f.Fuzz(madeOfTwo[int, string]()) }

func FuzzTwoResults(f *testing.F) {
	first, second := two()
	one, other := numbers(MissByNumbers)
	f.Fuzz(func(t *testing.T, b []byte) {
		first(t, b)
		second(t, b)
		_, _ = one, other
	})
}

func keyed(m map[string]func([]byte)) callback {
	return func(t *testing.T, b []byte) { m["a"](b) }
}

func FuzzKeyed(f *testing.F) {
	f.Fuzz(keyed(map[string]func([]byte){"a": func(b []byte) { HitKeyed(b) }}))
}

func back(c callback) callback { return c }

func FuzzHandedBack(f *testing.F) {
	f.Fuzz(back(func(t *testing.T, b []byte) { HitHandedBack(b) }))
}
`

func TestTheFuzzedFunctionIsFollowedHoweverItIsWritten(t *testing.T) {
	head := module(t, map[string]string{"s/s.go": shapeSources, "s/s_test.go": shapeTests})
	out, passed := judged(t, module(t, nil), head)
	want := []string{"MissByGenericMaker", "MissByNumbers", "MissByPair", "MissIndex"}
	if got := findings(out); passed || !slices.Equal(got, want) {
		t.Fatalf("passed %v, without a target: %q, want %q\n%s", passed, got, want, out)
	}
}

// What gives or makes a function may name itself. The check ends, and counts
// nothing for it.
func TestFollowingTheFuzzedFunctionEnds(t *testing.T) {
	head := module(t, map[string]string{
		"c/c.go": "package c\n\nfunc MissUncalled(b []byte) {}\n",
		"c/c_test.go": `package c

import "testing"

type callback = func(*testing.T, []byte)

var one, other callback

func init() { one = other; other = one }

func again() callback { return again() }

func FuzzCycles(f *testing.F) {
	var list []callback
	list = append(list, list...)
	var build func() callback
	build = func() callback { return build() }
	f.Fuzz(one)
	f.Fuzz(again())
	f.Fuzz(list[0])
	f.Fuzz(build())
}
`,
	})
	out, passed := judged(t, module(t, nil), head)
	if got := findings(out); passed || !slices.Equal(got, []string{"MissUncalled"}) {
		t.Fatalf("passed %v, findings %q:\n%s", passed, got, out)
	}
}
