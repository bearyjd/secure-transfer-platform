package main

import (
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestInspectListsFunctionsAndTestsOfTheBuiltFiles(t *testing.T) {
	root := writeTree(t, map[string]string{
		"p/a.go": `package p

func Plain() {}

type T struct{}

func (T) Value()     {}
func (t *T) Pointer() {}
func (t (T)) Paren()  {}

type G[K comparable, V any] struct{}

func (g *G[K, V]) Two() {}

type H[K any] struct{}

func (H[K]) One() {}

func NoBody()
`,
		"p/race.go":     "//go:build race\n\npackage p\n\nfunc OnlyWithRace() {}\n",
		"p/norace.go":   "//go:build !race\n\npackage p\n\nfunc OnlyWithoutRace() {}\n",
		"p/a_plan9.go":  "package p\n\nfunc OnlyPlan9() {}\n",
		"p/_hidden.go":  "package p\n\nfunc Hidden() {}\n",
		"p/.dot.go":     "package p\n\nfunc Dot() {}\n",
		"p/notes.txt":   "func Text() {}",
		"p/sub/b.go":    "package sub\n\nfunc Nested() {}\n",
		"p/x_test.go":   "package p_test\n\nimport \"testing\"\n\nfunc FuzzX(f *testing.F) {}\n",
		"p/other.go":    "package p\n\nfunc TestNotInATestFile() {}\n",
		"p/off_test.go": "//go:build never\n\npackage p\n\nimport \"testing\"\n\nfunc TestOff(t *testing.T) {}\n",
		"p/a_test.go": `package p

import "testing"

type s struct{}

func (s) TestMethod(t *testing.T) {}
func TestA(t *testing.T)          {}
func Test(t *testing.T)           {}
func Test_b(t *testing.T)         {}
func Testify()                    {}
func Fuzzy()                      {}
func BenchmarkA(b *testing.B)     {}
func ExampleT()                   {}
func helper()                     {}
`,
	})
	got, err := inspect(root, "p")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"G.Two", "H.One", "OnlyWithRace", "Plain", "T.Paren", "T.Pointer", "T.Value", "TestNotInATestFile"}
	if names := slices.Sorted(maps.Keys(got.functions)); !slices.Equal(names, want) {
		t.Errorf("functions %v, want %v", names, want)
	}
	var tests []string
	for _, f := range got.testFiles {
		tests = append(tests, f.name+": "+strings.Join(f.tests, " "))
	}
	wantTests := []string{"a_test.go: TestA Test Test_b ExampleT", "x_test.go: FuzzX"}
	if !slices.Equal(tests, wantTests) {
		t.Errorf("test files %q, want %q", tests, wantTests)
	}
}

func TestInspectReadsTheRootPackage(t *testing.T) {
	root := writeTree(t, map[string]string{"a.go": "package p\n\nfunc A() {}\n"})
	got, err := inspect(root, ".")
	if err != nil || !got.functions["A"] {
		t.Fatalf("got %+v, %v", got, err)
	}
}

func TestInspectSaysWhatTheBuilderHasToPutRight(t *testing.T) {
	root := writeTree(t, map[string]string{
		"bad/a.go":          "package bad\n\nfunc (\n",
		"badtest/a.go":      "package badtest\n",
		"badtest/a_test.go": "package badtest\n\nfunc TestA( {\n",
	})
	for pkg, want := range map[string]string{
		"missing":    "does not exist",
		"bad/deeper": "does not exist",
		"bad":        "does not parse",
		"badtest":    "does not parse",
	} {
		_, err := inspect(root, pkg)
		var u unreadable
		if !errors.As(err, &u) || !strings.Contains(u.why, want) {
			t.Errorf("%s: got %v, want it unreadable: %q", pkg, err, want)
		}
	}
}

func TestInspectRefusesLinksAndWhatIsNotADirectory(t *testing.T) {
	root := writeTree(t, map[string]string{"p/a.go": "package p\n", "file": "x", "q/b.go": "package q\n"})
	if err := os.Symlink(filepath.Join(root, "p", "a.go"), filepath.Join(root, "q", "link.go")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(root, "p"), filepath.Join(root, "linked")); err != nil {
		t.Fatal(err)
	}
	for pkg, want := range map[string]string{
		"q":      "not a regular file",
		"linked": "not a directory",
		"file":   "not a directory",
	} {
		_, err := inspect(root, pkg)
		var u unreadable
		if err == nil || errors.As(err, &u) || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: got %v, want an error holding %q that stops the judgement", pkg, err, want)
		}
	}
}
