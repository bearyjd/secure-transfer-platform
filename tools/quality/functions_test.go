package main

import (
	"maps"
	"slices"
	"strings"
	"testing"
)

func code(src string) string { return codeText([]byte(src), 0, len(src)) }

func TestCodeTextIgnoresCommentsAndLayoutOnly(t *testing.T) {
	base := "func F(a int) int {\n\tif a > 0 {\n\t\treturn a\n\t}\n\tb()\n\treturn 0\n}"
	for _, same := range []string{
		"func F(a int) int {\n\t// new\n\tif a > 0 { /* c */ return a }\n\n\n\tb(); return 0 }",
		"func F(a int) int {\n\tif a > 0 {\n\t\treturn a;\n\t};\n\tb();\n\treturn 0;\n}",
		"func   F(a int)   int { if a > 0 { return a }; b(); return 0 }",
	} {
		if code(same) != code(base) {
			t.Errorf("%q reads as another function", same)
		}
	}
	for _, other := range []string{
		"func F(a int) int {\n\tif a > 1 {\n\t\treturn a\n\t}\n\tb()\n\treturn 0\n}",
		"func F(a uint) int {\n\tif a > 0 {\n\t\treturn a\n\t}\n\tb()\n\treturn 0\n}",
		"func F(a int) int {\n\tif a > 0 {\n\t\treturn\n\t\ta\n\t}\n\tb()\n\treturn 0\n}",
		"func F(a int) int {\n\tif a > 0 {\n\t\treturn a\n\t}\n\treturn 0\n}",
	} {
		if code(other) == code(base) {
			t.Errorf("%q reads as the same function", other)
		}
	}
	// A semicolon between statements is part of the code.
	if code("a\n(b)") == code("a(b)") {
		t.Error("two statements read as one call")
	}
	if code("return x") == code("returnx") {
		t.Error("two words read as one")
	}
	if code(`"a b"`) == code(`"a  b"`) {
		t.Error("the text of a string is lost")
	}
}

func TestDeclarationsListsWhatAnExportedNameCanCall(t *testing.T) {
	got, err := declarations("a/b.go", []byte(`package a

type T[K any] struct{}

func Exported(s string)       {}
func unexported(s string)     {}
func NoParams()               {}
func NoParamsError() error    { return nil }
func (t *T[K]) Method()       {}
func (t T[K]) Rejects() bool  { return false }
func (t T[K]) hidden() error  { return nil }

var (
	Hook    func([]byte) error
	Literal = func(s string) {}
	Empty   func()
	Alias   = unexported
	quiet   = func(s string) {}
	Number, other = 1, 2
)

const Constant = 1

//line elsewhere.go:90
func After(s string) {}
`))
	if err != nil {
		t.Fatal(err)
	}
	var listed []string
	for _, d := range got {
		if d.dir != "a" || d.file != "a/b.go" {
			t.Errorf("%s is listed in %s, %s", d.full(), d.dir, d.file)
		}
		takes := ""
		if d.takes {
			takes = " takes"
		}
		listed = append(listed, d.full()+takes)
		if d.name == "After" && d.line != 25 {
			t.Errorf("After is on line %d, want its line in the file, 25", d.line)
		}
	}
	want := []string{
		"Exported takes", "T.Method", "T.Rejects takes", "Hook takes", "Literal takes", "Empty", "Alias", "Number",
		"After takes",
	}
	if !slices.Equal(listed, want) {
		t.Fatalf("declarations = %q, want %q", listed, want)
	}
	if _, err := declarations("a.go", []byte("package a\nfunc {")); err == nil {
		t.Error("a file that does not parse is listed")
	}
}

func FuzzDeclarations(f *testing.F) {
	f.Add([]byte("package a\nfunc F(s string) {}\nvar V = func(b []byte) {}\n"))
	f.Add([]byte("package a\nfunc (*T[A, B]) M() error { return nil }\n"))
	f.Add([]byte("//line x:1\npackage a\nfunc F(x int) {\n"))
	f.Fuzz(func(t *testing.T, src []byte) {
		decls, err := declarations("a/a.go", src)
		if err != nil {
			return
		}
		for _, d := range decls {
			if d.name == "" || d.text == "" || d.line < 1 || d.line > 1+strings.Count(string(src), "\n") {
				t.Errorf("declaration %+v of %q", d, src)
			}
		}
	})
}

func TestFuzzNamesFollowsTheTestFiles(t *testing.T) {
	got := fuzzNames("example.test/m/a", map[string]string{
		"a/a_test.go": `package a

import (
	"bytes"
	"testing"

	other "example.test/m/b"
	tested "example.test/m/a"
	"example.test/m/c/a"
)

func FuzzA(f *testing.F) {
	f.Add([]byte("x"))
	f.Fuzz(func(t *testing.T, b []byte) {
		t.Errorf("x", bytes.Equal(b, b), other.Elsewhere(b))
		tested.FromTested(b)
		a.FromSameSuffix(b)
		check(t, b)
		pkg.Qualified(b)
		Generic[int](b)
		Generic2[int, string](b)
		(Parenthesised)(b)
		run(Handed, x.Method)
		table[0](b)
	})
}

func TestNotATarget(t *testing.T) { Ignored() }

type helper struct{}

func (helper) FuzzNot() { AlsoIgnored() }
`,
		"a/b_test.go": `package a

func check(t *testing.T, b []byte) { Deep(b); later.apply(b) }

var later = wrapper{FromVariable()}

func (w wrapper) apply(b []byte) { FromMethod(b) }
`,
		"a/broken_test.go": "package a\nfunc FuzzBroken(",
	})
	for _, name := range []string{
		"check", "Qualified", "Generic", "Generic2", "Parenthesised", "Handed", "Method", "table", "Deep",
		"apply", "FromVariable", "FromMethod", "FromTested",
	} {
		if !got[name] {
			t.Errorf("%s is not among %v", name, slices.Sorted(maps.Keys(got)))
		}
	}
	// Methods of testing's values and functions of other packages are not the
	// package's.
	for _, name := range []string{
		"Ignored", "AlsoIgnored", "TestNotATarget", "Add", "Errorf", "Equal", "Elsewhere", "FromSameSuffix",
	} {
		if got[name] {
			t.Errorf("%s is no fuzz target's", name)
		}
	}
}

// Only the parameter itself is a testing value: whatever else a test file
// declares under the same name, or under an import's, has calls of its own.
func TestFuzzNamesKeepsTheCallsOfWhatOnlySharesAName(t *testing.T) {
	got := fuzzNames("example.test/m/a", map[string]string{
		"a/a_test.go": `package a

import (
	"testing"

	"example.test/m/b"
	"example.test/m/c"
)

func FuzzA(f *testing.F) {
	f.Add("x")
	f.Fuzz(func(t *testing.T, s string) {
		t.Log(s)
		{
			f := newFilter()
			f.Defined(s)
			f.Run(s)
		}
		var t2 = func(t parser) { t.Parameter(s) }
		if f := newFilter(); f != nil {
			f.InStatement(s)
		}
		for _, t := range parsers {
			t.Ranged(s)
		}
		switch f := value(s).(type) {
		case parser:
			f.Switched(s)
		}
		select {
		case f := <-queue:
			f.Received(s)
		}
		var f filter
		f.Declared(s)
		b := newFilter()
		b.NamedAsImport(s)
		b.Generic[int](s)
		c.OfAnImport(s)
		t.Helper()
		t2(nil)
	})
	f.Cleanup(nil)
}

func check(c filter, s string) { c.ParameterNamedAsImport(s) }

func FuzzB(f *testing.F) { check(nil, "") }
`,
		"a/b_test.go": `package a

import testing "example.test/m/fake"

func FuzzC(f *testing.F) { f.OfAnotherTesting() }
`,
	})
	for _, name := range []string{
		"Defined", "Run", "Parameter", "InStatement", "Ranged", "Switched", "Received", "Declared",
		"NamedAsImport", "Generic", "ParameterNamedAsImport", "OfAnotherTesting",
	} {
		if !got[name] {
			t.Errorf("%s is not among %v", name, slices.Sorted(maps.Keys(got)))
		}
	}
	for _, name := range []string{"Add", "Fuzz", "Log", "Helper", "Cleanup", "OfAnImport"} {
		if got[name] {
			t.Errorf("%s is no call of the package's", name)
		}
	}
}

// The parser gives up resolving names in a file nested past its limit. Such a
// file is still read, and no call in it is left out.
func TestFuzzNamesReadsAFileTooDeepToResolve(t *testing.T) {
	const depth = 1100
	got := fuzzNames("example.test/m/a", map[string]string{
		"a/a_test.go": "package a\n\nimport \"testing\"\n\nfunc FuzzDeep(f *testing.F) {\n" +
			strings.Repeat("{\n", depth) + "f := newFilter()\nf.Deep()\n" + strings.Repeat("}\n", depth) + "}\n",
	})
	if !got["Deep"] {
		t.Errorf("Deep is not among %v", slices.Sorted(maps.Keys(got)))
	}
}

func required(fork, head tree) (names []string, unparsed []string) {
	decls, found := toCheck(fork, head)
	for _, d := range decls {
		names = append(names, d.dir+" "+d.full())
	}
	for _, f := range found {
		unparsed = append(unparsed, f.String())
	}
	return names, unparsed
}

func TestToCheckIsWhatTheChangeAddsOrChanges(t *testing.T) {
	fork := module(t, map[string]string{
		"a/a.go": `package a

func Same(s string)    {}
func Moved(s string)   {}
func Changed(s string) {}
func Gone(s string)    {}

type T struct{}

func (T) Same() error  { return nil }

var Hook = func(s string) {}
`,
		"a/a_windows.go":    "package a\n\nfunc Port(s string) { println(1) }\n",
		"a/a_plan9.go":      "package a\n\nfunc Port(s string) { println(2) }\n",
		"broken/b.go":       "package broken\nfunc {",
		"wasbroken/w.go":    "package wasbroken\nfunc {",
		"a/testdata/t.go":   "package t\n",
		"other/other.go":    "package other\n\nfunc Changed(s string) {}\n",
		"a/a_test.go":       "package a\n",
		"a/stays_broken.go": "package a\nfunc (",
	})
	head := module(t, map[string]string{
		"a/a.go": `package a

// Same has a new comment.
func Same(s string) {
}
func Changed(s string) { println(s) }
func Added(s string)   {}

type T struct{}
type U struct{}

func (T) Same() error { return nil }
func (U) Same() error { return nil }

var Hook = func(s string) { println(s) }
`,
		"a/moved.go":        "package a\n\nfunc Moved(s string) {}\n",
		"a/a_windows.go":    "package a\n\nfunc Port(s string) { println(1) }\n",
		"a/a_plan9.go":      "package a\n\nfunc Port(s string) { println(2) }\n",
		"broken/b.go":       "package broken\nfunc { // changed",
		"wasbroken/w.go":    "package wasbroken\n\nfunc Fixed(s string) {}\n",
		"new/n.go":          "package new\nfunc (",
		"a/testdata/t.go":   "package t\n\nfunc InTestdata(s string) {}\n",
		"a/new_test.go":     "package a\n\nfunc Helper(s string) {}\n",
		"other/other.go":    "package other\n\nfunc Changed(s string) {}\n",
		"moved/other.go":    "package moved\n\nfunc Changed(s string) {}\n",
		"a/stays_broken.go": "package a\nfunc (",
	})
	names, unparsed := required(fork, head)
	want := []string{
		"a Changed", "a Added", "a U.Same", "a Hook", "moved Changed", "wasbroken Fixed",
	}
	if !slices.Equal(names, want) {
		t.Errorf("to check: %q, want %q", names, want)
	}
	wantUnparsed := []string{
		"broken/b.go:1: fuzz-required-unjudged: the file does not parse, so its exported functions cannot be listed",
		"new/n.go:1: fuzz-required-unjudged: the file does not parse, so its exported functions cannot be listed",
	}
	if !slices.Equal(unparsed, wantUnparsed) {
		t.Errorf("unparsed: %q, want %q", unparsed, wantUnparsed)
	}
}

func TestToCheckAsksForWhatTheChangeStartsToBuild(t *testing.T) {
	hidden := "//go:build never\n\npackage a\n\nfunc Parse(b []byte) {}\n"
	shown := "package a\n\nfunc Parse(b []byte) {}\n"
	for name, c := range map[string]struct {
		fork, head string
		want       []string
	}{
		"stays unbuilt":   {hidden, hidden, nil},
		"stays built":     {shown, shown, nil},
		"stops building":  {shown, hidden, nil},
		"starts to build": {hidden, shown, []string{"a Parse"}},
	} {
		names, _ := required(module(t, map[string]string{"a/a.go": c.fork}), module(t, map[string]string{"a/a.go": c.head}))
		if !slices.Equal(names, c.want) {
			t.Errorf("%s: %q, want %q", name, names, c.want)
		}
	}
}

func TestToCheckAsksAgainForWhatLostItsFuzzTarget(t *testing.T) {
	source := "package a\n\nfunc Kept(s string)    {}\nfunc Dropped(s string) {}\nfunc Never(s string)   {}\n"
	target := func(name string) string {
		return "package a\n\nfunc Fuzz" + name + "(f *testing.F) {\n\tf.Fuzz(func(t *testing.T, s string) { " +
			name + "(s) })\n}\n"
	}
	fork := module(t, map[string]string{
		"a/a.go": source, "a/kept_test.go": target("Kept"), "a/dropped_test.go": target("Dropped"),
		"b/b.go": "package b\n\nfunc Dropped(s string) {}\n", "b/b_test.go": "package b\n",
	})
	// Nothing changed: nothing is asked.
	if names, _ := required(fork, fork); len(names) != 0 {
		t.Errorf("an unchanged tree asks for %q", names)
	}
	// The target's file is removed.
	head := module(t, map[string]string{
		"a/a.go": source, "a/kept_test.go": target("Kept"),
		"b/b.go": "package b\n\nfunc Dropped(s string) {}\n", "b/b_test.go": "package b\n",
	})
	// Kept is asked for too: the directory's tests changed, so the check
	// looks again at every function a target of the fork called there.
	if names, _ := required(fork, head); !slices.Equal(names, []string{"a Kept", "a Dropped"}) {
		t.Errorf("after the target was removed: %q", names)
	}
}
