package main

import (
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

func changedNames(fork, head tree) ([]string, []string) {
	changed, unjudged := changedFunctions(fork, head)
	var names, findings []string
	for _, f := range changed {
		name := f.file + ":" + strconv.Itoa(f.line) + ":" + f.name
		if f.unseen != "" {
			name += " (" + f.unseen + ")"
		}
		names = append(names, name)
	}
	for _, f := range unjudged {
		findings = append(findings, f.String())
	}
	return names, findings
}

func TestChangedFunctions(t *testing.T) {
	fork := module(t, map[string]string{
		"p/p.go": `package p

func Same(a int) int { return a }

func Layout(a int) int { return a }

func Edited(a int) int { return a }

type T struct{}

func (T) Method()  {}
func (*T) Same()   {}

func init() { println(1) }

var table = func() {}

var other = func() {}

func Moved() {}
`,
		"q/q.go":      "package q\n\nfunc Elsewhere() {}\n",
		"p/p_test.go": "package p\n\nfunc helper() {}\n",
	})
	head := module(t, map[string]string{
		"p/p.go": `package p

func Same(a int) int { return a }

// Layout says what it does now.
func Layout(a int) int {
	return a // as before
}

func Edited(a int) int { return a + 1 }

type T struct{}

func (T) Method()  {}
func (*T) Same()   {}
func (T) Added()   {}

func init() { println(1) }
func init() { println(2) }

var table = func() {}

var other, another = func() {}, 2

var plain = 3

const c = 4

func declaredElsewhere()
`,
		// The same package, another file: not a change.
		"p/moved.go": "package p\n\nfunc Moved() {}\n",
		// Another package: new there.
		"r/r.go":      "package r\n\nfunc Elsewhere() {}\n",
		"p/p_test.go": "package p\n\nfunc helper() { println() }\n\nfunc TestNew() {}\n",
	})
	got, findings := changedNames(fork, head)
	wanted := []string{
		"p/p.go:10:Edited", "p/p.go:16:T.Added", "p/p.go:19:init", "p/p.go:23:other,another", "r/r.go:3:Elsewhere",
	}
	if !slices.Equal(got, wanted) || findings != nil {
		t.Errorf("changed %q, findings %q, want %q", got, findings, wanted)
	}
}

// A function no test run can see an edit of is still a changed function, and
// says why it cannot be seen. One the change brings into the build is changed.
func TestChangedFunctionsThatNoRunSees(t *testing.T) {
	tagged := "//go:build never\n\npackage p\n\nfunc Tagged() {}\n"
	fork := module(t, map[string]string{"p/a.go": tagged, "p/b.go": "//go:build never\n\npackage p\n\nfunc Brought() {}\n"})
	head := module(t, map[string]string{
		"p/a.go":              tagged,
		"p/b.go":              "package p\n\nfunc Brought() {}\n",
		"p/c.go":              "//go:build never\n\npackage p\n\nfunc New() {}\n",
		"p/blank.go":          "package p\n\nfunc _() {}\n",
		"p/testdata/d.go":     "package d\n\nfunc Data() {}\n",
		"p/_e.go":             "package p\n\nfunc Hidden() {}\n",
		"nested/go.mod":       goMod,
		"nested/deep/n.go":    "package deep\n\nfunc Nested() {}\n",
		"odd.../o.go":         "package o\n\nfunc Odd() {}\n",
		"p/race.go":           "//go:build race\n\npackage p\n\nfunc OnlyWithRace() {}\n",
		"p/x_windows.go":      "package p\n\nfunc Elsewhere() {}\n",
		".hidden/h.go":        "package h\n\nfunc H() {}\n",
		"vendor/v/v.go":       "package v\n\nfunc V() {}\n",
		"_skipped/s.go":       "package s\n\nfunc S() {}\n",
		"p/ignored_test.go":   "package p\n\nfunc T() {}\n",
		"p/testdata/x.txt.go": "package d\n",
	})
	got, findings := changedNames(fork, head)
	built := " (the tests run here do not build the file)"
	skips := func(dir string) string {
		return " (the go command does not build the directory " + dir + " as part of the module)"
	}
	wanted := []string{
		".hidden/h.go:3:H" + skips(".hidden"),
		"_skipped/s.go:3:S" + skips("_skipped"),
		"nested/deep/n.go:3:Nested (the file belongs to another module, in nested)",
		"odd.../o.go:3:Odd (the go command reads the directory's name as a pattern)",
		"p/_e.go:3:Hidden (the go command passes over the file's name)",
		"p/b.go:3:Brought",
		"p/blank.go:3:_ (a function named _ is never run)",
		"p/c.go:5:New" + built,
		"p/race.go:5:OnlyWithRace" + built,
		"p/testdata/d.go:3:Data" + skips("testdata"),
		"p/x_windows.go:3:Elsewhere" + built,
		"vendor/v/v.go:3:V" + skips("vendor"),
	}
	if !slices.Equal(got, wanted) || findings != nil {
		t.Errorf("changed:\n%s\nwant:\n%s\n%q", strings.Join(got, "\n"), strings.Join(wanted, "\n"), findings)
	}
}

func TestAChangedFileThatDoesNotParseIsAFinding(t *testing.T) {
	broken := "//go:build never\n\npackage p\n\nfunc {\n"
	fork := module(t, map[string]string{"p/old.go": broken, "p/was.go": broken})
	head := module(t, map[string]string{"p/old.go": broken, "p/was.go": broken + "}\n", "p/new.go": broken})
	got, findings := changedNames(fork, head)
	why := ":1: mutation-unjudged: the file does not parse, so its functions cannot be listed"
	if got != nil || !slices.Equal(findings, []string{"p/new.go" + why, "p/was.go" + why}) {
		t.Errorf("changed %q, findings %q", got, findings)
	}
	// A function that was only in a file of the fork that did not parse is new.
	got, findings = changedNames(fork, module(t, map[string]string{"p/old.go": "package p\n\nfunc F() {}\n"}))
	if !slices.Equal(got, []string{"p/old.go:3:F"}) || findings != nil {
		t.Errorf("changed %q, findings %q", got, findings)
	}
}

func TestPositionsAreThoseOfTheFile(t *testing.T) {
	head := module(t, map[string]string{"p/p.go": "package p\n\n//line other.go:100\nfunc F() {}\n"})
	got, _ := changedNames(module(t, nil), head)
	if !slices.Equal(got, []string{"p/p.go:4:F"}) {
		t.Errorf("changed %q", got)
	}
}

func TestReceiverNames(t *testing.T) {
	head := module(t, map[string]string{"p/p.go": `package p

type A[T any] struct{}

type B[K, V any] struct{}

func (A[T]) One()       {}
func (*B[K, V]) Two()   {}
func (a *(A[T])) Three() {}
`})
	got, _ := changedNames(module(t, nil), head)
	if !slices.Equal(got, []string{"p/p.go:7:A.One", "p/p.go:8:B.Two", "p/p.go:9:A.Three"}) {
		t.Errorf("changed %q", got)
	}
	if receiverName(nil) != "" {
		t.Error("a receiver of no known form has a name")
	}
}

func TestReadTreeRefusesWhatItCannotRead(t *testing.T) {
	empty := t.TempDir()
	link := t.TempDir()
	writeFiles(t, link, map[string]string{"go.mod": goMod})
	if err := os.Symlink("go.mod", filepath.Join(link, "p.go")); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(link, "go.mod")
	large := t.TempDir()
	writeFiles(t, large, map[string]string{"go.mod": goMod, "p.go": strings.Repeat("/", maxSource+1)})
	closed := t.TempDir()
	writeFiles(t, closed, map[string]string{"go.mod": goMod, "p/p.go": "package p\n"})
	closeDir(t, filepath.Join(closed, "p"))
	for name, c := range map[string]struct{ root, why string }{
		"cannot be read":  {closed, "permission denied"},
		"no go.mod":       {empty, "has no go.mod"},
		"a link":          {link, "p.go is not a regular file"},
		"not a directory": {file, "is not a directory"},
		"not there":       {filepath.Join(empty, "gone"), "no such file"},
		"too large":       {large, "over the size limit"},
	} {
		if _, err := readTree(c.root); err == nil || !strings.Contains(err.Error(), c.why) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestHasTests(t *testing.T) {
	head := module(t, map[string]string{
		"a/a_test.go": "package a\n", "b/b.go": "package b\n", "c/c_test.go": "//go:build never\n\npackage c\n",
		"d/e/e_test.go": "package e\n",
	})
	for dir, wanted := range map[string]bool{"a": true, "b": false, "c": false, "d": false, "d/e": true} {
		if head.hasTests(dir) != wanted {
			t.Errorf("hasTests(%s) = %t", dir, !wanted)
		}
	}
}

// Two texts are equal only if the compiler reads the same tokens: layout and
// comments are nothing, and the end of a line that ends a statement is a token.
func TestCodeText(t *testing.T) {
	for _, c := range [][2]string{
		{"func f() { a(); b() }", "func f() {\n\ta() // first\n\n\t/* then */ b();\n}\n"},
		{"var x = []int{1, 2}", "var x = []int{1, 2}\n"},
		{"var (\n\tx = 1\n)", "var (x = 1;)"},
	} {
		if codeText([]byte(c[0])) != codeText([]byte(c[1])) {
			t.Errorf("%q and %q differ", c[0], c[1])
		}
	}
	for _, c := range [][2]string{
		{"func f() { return\ng() }", "func f() { return g() }"},
		{"func f() { x\n++y }", "func f() { x++\ny }"},
		{"func f() { a(); b() }", "func f() { a() b() }"},
		{`var x = "a"`, `var x = "b"`},
		{"var x = 1", "var y = 1"},
		{"var x = a < b", "var x = a <= b"},
		{"var x = ab", "var x = a.b"},
		{"func f() { return x }", "func f() { returnx }"},
	} {
		if codeText([]byte(c[0])) == codeText([]byte(c[1])) {
			t.Errorf("%q and %q are the same", c[0], c[1])
		}
	}
}

// What is passed over does not end the reading of what comes after it.
func TestWhatIsPassedOverDoesNotHideWhatFollows(t *testing.T) {
	fork := module(t, map[string]string{"p/a.go": "package p\n\nfunc {\n", "p/b.go": "package p\n\nfunc Same() {}\n",
		"p/a_test.go": "package p\n"})
	head := module(t, map[string]string{
		"p/a_test.go": "package p\n",
		"p/b.go": `package p

func Same() {}

func asm()

const c = 1

var plain = 2

var (
	other = 3
	hook  = func() {}
)

func After() {}
`,
		"q/a.go":      "package q\n\nfunc {\n",
		"q/a_test.go": "package q\n",
		"q/b.go":      "package q\n\nfunc Later() {}\n",
	})
	got, findings := changedNames(fork, head)
	wanted := []string{"p/b.go:13:hook", "p/b.go:16:After", "q/b.go:3:Later"}
	if !slices.Equal(got, wanted) || len(findings) != 1 {
		t.Errorf("changed %q, findings %q, want %q", got, findings, wanted)
	}
}
