package main

import (
	"context"
	"fmt"
	"go/token"
	"go/types"
	"strings"
	"testing"
)

// Edits that turn a refusal into an acceptance can leave an import or a local
// variable with no use, which is not a program. The tests are run against them
// all the same, however the function is spelt.
func TestEditsThatLeaveANameUnusedAreJudged(t *testing.T) {
	verify := "package p\n\nfunc verify(sig []byte) error {\n\t_ = sig\n\treturn nil\n}\n"
	status, out, errs := realRun(t, map[string]string{"p/verify.go": verify}, map[string]string{
		"p/verify.go": verify,
		"p/p.go": `package p

import "errors"

func Check(ok bool) error {
	if !ok {
		return errors.New("bad signature")
	}
	return nil
}
`,
		"p/q.go": `package p

func Accept(sig []byte) error {
	err := verify(sig)
	return err
}
`,
		"p/p_test.go": `package p

import "testing"

func TestAccepting(t *testing.T) {
	if Check(true) != nil || Accept(nil) != nil {
		t.Fatal("refused")
	}
}
`,
	})
	if status != 1 || errs != "" {
		t.Fatalf("status %d\n%s%s", status, out, errs)
	}
	wantLines(t, out,
		`p/p.go:7: mutant-survived: Check: column 3: block-removal: removed "return errors.New(\"bad signature\")": the tests pass`,
		`p/p.go:7: mutant-survived: Check: column 10: return-error: "errors.New(\"bad signature\")" became "nil": the tests pass`,
		`p/q.go:5: mutant-survived: Accept: column 9: return-error: "err" became "nil": the tests pass`,
		"verify-mutation: p/p.go:5: Check: 1 of 3 mutant(s) killed",
		"verify-mutation: p/q.go:3: Accept: 0 of 1 mutant(s) killed",
		"verify-mutation: 3 edit(s) leave a name or a label unused and are run with a blank use of it, "+
			"a blank import or without the label",
		"verify-mutation: 1 of 4 mutant(s) are killed (25.0%), 0 of them by running out of time; "+
			"the floor is 70% (D-29)",
		"verify-mutation: mutants: FAIL")
	if strings.Contains(out, "no mutant of it can be made") || strings.Contains(out, "rejects are not counted") {
		t.Errorf("%s", out)
	}
}

// A function whose every edit the type checker rejects is not passed in
// silence: it counts as one survivor.
func TestAFunctionWhoseEveryEditIsRejectedSurvives(t *testing.T) {
	status, out, _ := realRun(t, nil, map[string]string{
		"p/p.go":      "package p\n\nfunc Join[S ~string](a, b S) S { return a + b }\n",
		"p/p_test.go": "package p\n",
	})
	if status != 1 {
		t.Fatalf("status %d\n%s", status, out)
	}
	wantLines(t, out,
		"verify-mutation: p/p.go:3: Join: no mutant of it can be made",
		"p/p.go:3: mutant-survived: Join: column 1: no-edit: nothing here can be edited: "+
			"the type checker rejects every edit of it",
		"verify-mutation: p/p.go:3: Join: 0 of 1 mutant(s) killed",
		"verify-mutation: mutants: FAIL")
}

// editOf is the mutant of p.go that puts with where old stands in src.
func editOf(t *testing.T, src, old, with string) mutant {
	t.Helper()
	if strings.Count(src, old) != 1 {
		t.Fatalf("%q is not once in:\n%s", old, src)
	}
	at := strings.Index(src, old)
	return mutant{file: "p.go", start: at, end: at + len(old), with: with, kind: opReturnZero}
}

// Each edit leaves a name unused. The use is written where the name is seen,
// no line is added, and the go command builds the result.
func TestWhereAUseIsWritten(t *testing.T) {
	files := map[string]string{}
	for i, c := range []struct{ name, src, old, with, want string }{
		{"after the declaration",
			"func f(n int) int {\n\tx := n // x\n\treturn x\n}", "return x", "return 0",
			"x := n;_ = x // x\n\treturn 0"},
		{"after a var",
			"func f(n int) int {\n\tvar x int = n\n\treturn x\n}", "return x", "return 0",
			"var x int = n;_ = x\n\treturn 0"},
		{"two names of one declaration",
			"func f(n int) int {\n\ta, b := n, n\n\treturn a + b\n}", "return a + b", "return 0",
			"a, b := n, n;_ = a;_ = b\n"},
		{"in a clause",
			"func f(n int) int {\n\tswitch n {\n\tcase 1:\n\t\tx := n\n\t\treturn x\n\t}\n\treturn n\n}",
			"return x", "return 0", "x := n;_ = x\n"},
		{"in a clause of a select",
			"func f(c chan int) int {\n\tselect {\n\tdefault:\n\t\tx := 1\n\t\treturn x\n\t}\n}",
			"return x", "return 0", "x := 1;_ = x\n"},
		{"received",
			"func f(c chan int) int {\n\tselect {\n\tcase x := <-c:\n\t\treturn x\n\t}\n}",
			"return x", "return 0", "case x := <-c:_ = x;\n"},
		{"labelled",
			"func f(n int) int {\nagain:\n\tx := n\n\tif n > 0 {\n\t\tn--\n\t\tgoto again\n\t}\n\treturn x\n}",
			"return x", "return 0", "x := n;_ = x\n"},
		{"declared by if",
			"func f(n int) int {\n\tif x := n; n > 0 {\n\t\treturn x\n\t}\n\treturn n\n}",
			"return x", "return 0", "n > 0 {_ = x;\n"},
		{"declared by for",
			"func f(n int) int {\n\tfor x := n; n > 0; {\n\t\treturn x\n\t}\n\treturn n\n}",
			"return x", "return 0", "n > 0; {_ = x;\n"},
		{"ranged over",
			"func f(s []int) int {\n\tfor _, x := range s {\n\t\treturn x\n\t}\n\treturn 1\n}",
			"return x", "return 0", "range s {_ = x;\n"},
		{"declared by switch",
			"func f(n int) int {\n\tswitch x := n; {\n\tcase n > 0:\n\t\treturn x\n\t}\n\treturn n\n}",
			"return x", "return 0", "case n > 0:_ = x;\n"},
		{"declared by a switch without a clause",
			"func f(n int) int {\n\tswitch x := n; x {\n\t}\n\treturn n\n}",
			"x {", "n {", "n {default: _ = x;\n"},
		{"guarding a type switch",
			"func f(v any) any {\n\tswitch x := v.(type) {\n\tcase int:\n\t\treturn x\n\t}\n\treturn v\n}",
			"return x", "return nil", "case int:_ = x;\n"},
		{"guarding a type switch without a clause",
			"func f(v any) any {\n\tswitch x := v.(type) {\n\tcase int:\n\t\treturn x\n\t}\n\treturn v\n}",
			"\n\tcase int:\n\t\treturn x\n\t", "", "v.(type) {default: _ = x;}"},
		{"declared before a type switch",
			"func f(v any) any {\n\tswitch x := 1; y := v.(type) {\n\tcase int:\n\t\treturn x + y\n\t}\n\treturn v\n}",
			"return x + y", "return y", "case int:_ = x;\n"},
		{"in a function literal",
			"var f = func(n int) int {\n\tx := n\n\treturn x\n}", "return x", "return 0", "x := n;_ = x\n"},
		{"a label",
			"func f(n int) {\nouter:\n\tfor {\n\t\tfor {\n\t\t\tbreak outer\n\t\t}\n\t}\n}",
			"break outer", "break", " \n\tfor {"},
		{"an import",
			"import \"unsafe\"\n\nfunc f(n int) uintptr { return unsafe.Sizeof(n) }",
			"return unsafe.Sizeof(n)", "return 0", "import _ \"unsafe\"\n"},
		{"an import with a name",
			"import u \"unsafe\"\n\nfunc f(n int) uintptr { return u.Sizeof(n) }",
			"return u.Sizeof(n)", "return 0", "import _ \"unsafe\"\n"},
	} {
		src := "package p\n\n" + c.src + "\n"
		l := typed(t, src)
		m := editOf(t, src, c.old, c.with)
		if l.accepts(m) {
			t.Errorf("%s: the edit alone leaves nothing unused", c.name)
		}
		built, fit := l.buildable(m)
		got := string(built.apply([]byte(src)))
		if fit != runnable || !strings.Contains(got, c.want) {
			t.Errorf("%s: %d, want %q in:\n%s", c.name, fit, c.want, got)
			continue
		}
		if lines := strings.Count(string(m.apply([]byte(src))), "\n"); strings.Count(got, "\n") != lines {
			t.Errorf("%s: %d lines became:\n%s", c.name, lines, got)
		}
		files[fmt.Sprintf("c%d/p.go", i)] = got
	}
	built := module(t, files)
	stdout, stderr, status, err := goCommand(context.Background(), built.root, nil, "build", "./...")
	if err != nil || status != 0 {
		t.Errorf("%d, %v\n%s%s", status, err, stdout, stderr)
	}
}

// What the check cannot write so that it builds is not left out of the figure,
// and what is no program for another reason is.
func TestEditsThatCannotBeRepaired(t *testing.T) {
	src := "package p\n\nfunc f(n int) int {\n\tx := n\n\tx = 2\n\treturn x\n}\n"
	l := typed(t, src)
	for _, c := range []struct {
		old, with string
		want      fitness
	}{
		{"return x", "return n", runnable},
		// A soft fault that is none of the unused names.
		{"x = 2", "x := 2", unrepairable},
		{"return x", `return "x"`, notAProgram},
		// An unused name beside a fault of another kind.
		{"x = 2\n\treturn x", `return "x"`, notAProgram},
		{"return x", "return (", notAProgram},
	} {
		m := editOf(t, src, c.old, c.with)
		built, fit := l.buildable(m)
		if fit != c.want || (fit != runnable && built != m) {
			t.Errorf("%q: %d, %+v", c.with, fit, built)
		}
	}
}

// A shape for which no use is written counts as a survivor.
func TestAnUnrepairedEditSurvives(t *testing.T) {
	status, out, _ := realRun(t, nil, map[string]string{
		"p/p.go": `package p

func F(n int) int {
first:
second:
	x := 7
	if n > 1 {
		n--
		goto first
	}
	if n > 0 {
		n--
		goto second
	}
	return x
}
`,
		"p/p_test.go": "package p\n",
	})
	if status != 1 {
		t.Fatalf("status %d\n%s", status, out)
	}
	wantLines(t, out, `p/p.go:15: mutant-survived: F: column 9: return-zero: "x" became "0": `+
		"the check cannot write it so that it builds")
}

// Only the faults that name an unused variable, import or label are answered.
func TestFaultsThatAreNotRepaired(t *testing.T) {
	src := "package p\n\nimport \"unsafe\"\n\nfunc f(n int) uintptr {\n\tx := n\n\treturn unsafe.Sizeof(x)\n}\n"
	l := typed(t, src)
	file := l.files["p.go"]
	at := func(text string) token.Pos { return file.FileStart + token.Pos(strings.Index(src, text)) }
	for _, c := range []struct {
		file, where, msg string
	}{
		{"q.go", "x :=", "declared and not used: x"},
		{"p.go", ":= n", "declared and not used: x"},
		{"p.go", "x :=", "something else about x"},
		{"p.go", "x :=", "label x declared and not used"},
		{"p.go", `"unsafe"`, "something else about an import"},
		// A parameter is declared by no statement.
		{"p.go", "n int", "declared and not used: n"},
	} {
		fault := types.Error{Fset: l.fset, Pos: at(c.where), Msg: c.msg, Soft: true}
		if got, ok := l.repair(file, c.file, fault); ok {
			t.Errorf("%s at %q of %s: %+v", c.msg, c.where, c.file, got)
		}
	}
}

func TestPatched(t *testing.T) {
	got := patched([]byte("abcdef"), []patch{{4, 5, "E"}, {1, 1, "1"}, {1, 1, "2"}, {2, 3, ""}})
	if string(got) != "a12bdEf" {
		t.Errorf("%q", got)
	}
}
