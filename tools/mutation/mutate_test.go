package main

import (
	"slices"
	"strings"
	"testing"
)

// mutantsOf is the mutants of every declaration of a source file, as shown.
// Each must also apply to a package the type checker accepts, unless rejected
// lists it.
func mutantsOf(t *testing.T, src string, rejected ...string) []string {
	t.Helper()
	l := typed(t, src)
	var found, refused []string
	for _, d := range declarationsOf(l.fset, l.files["p.go"], l.src["p.go"]) {
		for _, m := range generate(l.fset, "p.go", l.src["p.go"], d, l.info) {
			if !l.accepts(m) {
				refused = append(refused, shown(m))
				continue
			}
			found = append(found, shown(m))
		}
	}
	slices.Sort(refused)
	slices.Sort(rejected)
	if !slices.Equal(refused, rejected) {
		t.Errorf("rejected by the type checker:\n%s\nwant:\n%s", strings.Join(refused, "\n"), strings.Join(rejected, "\n"))
	}
	slices.Sort(found)
	return found
}

func want(t *testing.T, got []string, lines ...string) {
	t.Helper()
	slices.Sort(lines)
	if !slices.Equal(got, lines) {
		t.Errorf("mutants:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(lines, "\n"))
	}
}

func TestComparisons(t *testing.T) {
	got := mutantsOf(t, `package p

func f(a, b int) {
	_ = a < b
	_ = a <= b
	_ = a > b
	_ = a >= b
	_ = a == b
	_ = a != b
}
`)
	want(t, got,
		"conditional-boundary: a < b => a <= b", "conditional-negation: a < b => a >= b",
		"conditional-boundary: a <= b => a < b", "conditional-negation: a <= b => a > b",
		"conditional-boundary: a > b => a >= b", "conditional-negation: a > b => a <= b",
		"conditional-boundary: a >= b => a > b", "conditional-negation: a >= b => a < b",
		"conditional-negation: a == b => a != b",
		"conditional-negation: a != b => a == b",
	)
}

func TestArithmeticAndLogic(t *testing.T) {
	got := mutantsOf(t, `package p

func f(a, b int, x, y bool) {
	_ = a + b
	_ = a - b
	_ = a * b
	_ = a / b
	_ = a % b
	_ = a & b
	_ = a | b
	_ = a ^ b
	_ = a &^ b
	_ = a << b
	_ = a >> b
	_ = x && y
	_ = x || y
}
`)
	want(t, got,
		"arithmetic: a + b => a - b", "arithmetic: a - b => a + b", "arithmetic: a * b => a / b",
		"arithmetic: a / b => a * b", "arithmetic: a % b => a * b", "arithmetic: a & b => a | b",
		"arithmetic: a | b => a & b", "arithmetic: a ^ b => a & b", "arithmetic: a &^ b => a & b",
		"arithmetic: a << b => a >> b", "arithmetic: a >> b => a << b",
		"logical: x && y => x || y", "logical: x || y => x && y",
	)
}

// An operator that is put in must not regroup the operands around it.
func TestAReplacedOperatorKeepsTheOperandsGrouped(t *testing.T) {
	l := typed(t, "package p\n\nfunc f(a, b, c bool) bool {\n\treturn a || b &&\n\t\tc\n}\n")
	d := declarationsOf(l.fset, l.files["p.go"], l.src["p.go"])[0]
	var edited []string
	for _, m := range generate(l.fset, "p.go", l.src["p.go"], d, l.info) {
		edited = append(edited, string(m.apply(l.src["p.go"])))
	}
	for _, body := range []string{
		"return ((a) && (b &&\n\t\tc))",
		"return a || ((b) ||\n\t\t(c))",
	} {
		if !slices.ContainsFunc(edited, func(s string) bool { return strings.Contains(s, body) }) {
			t.Errorf("no edit gives %q:\n%s", body, strings.Join(edited, "\n---\n"))
		}
	}
}

func TestUnaryAndConditions(t *testing.T) {
	got := mutantsOf(t, `package p

func g() bool { return false }

func f(a int, x bool, c chan int, p *int) {
	_ = !x
	_ = -a
	_ = ^a
	_ = +a
	_ = &a
	_ = *p
	_ = <-c
	if x {
	}
	for g() {
	}
	switch {
	case x, g():
	case a == 1:
	case !x:
	}
	switch x {
	case g():
	}
	for {
	}
}
`)
	want(t, got,
		"boolean-literal: false => true",
		"unary-removal: !x => x", "unary-removal: -a => +a", "unary-removal: ^a => a",
		"condition-negation: x => !(x)", "condition-negation: g() => !(g())",
		"condition-negation: x => !(x)", "condition-negation: g() => !(g())",
		"conditional-negation: a == 1 => a != 1",
		"unary-removal: !x => x",
	)
}

func TestBooleansIncrementsAssignmentsAndLoopControl(t *testing.T) {
	got := mutantsOf(t, `package p

func f(a, b int, x bool) {
	x = true
	a++
	b--
	a += b
	a -= b
	a *= b
	a /= b
	a %= b
	a &= b
	a |= b
	a ^= b
	a &^= b
	a <<= b
	a >>= b
	for {
		if x {
			break
		}
		continue
	}
	{
		true := 1
		_ = true
	}
}
`)
	want(t, got,
		"store-removal: x = true => _ = true", "boolean-literal: true => false",
		"increment: a++ => a--", "increment: b-- => b++",
		"assignment: a += b => a -= b", "assignment: a -= b => a += b", "assignment: a *= b => a /= b",
		"assignment: a /= b => a *= b", "assignment: a %= b => a *= b", "assignment: a &= b => a |= b",
		"assignment: a |= b => a &= b", "assignment: a ^= b => a &= b", "assignment: a &^= b => a &= b",
		"assignment: a <<= b => a >>= b", "assignment: a >>= b => a <<= b",
		"condition-negation: x => !(x)", "block-removal: break => ",
		"loop-control: break => continue", "loop-control: continue => break",
	)
}

func TestReturnedValues(t *testing.T) {
	got := mutantsOf(t, `package p

import "unsafe"

type failure struct{}

func (failure) Error() string { return "no" }

type wider interface {
	error
	More()
}

type s struct{ n int }

type number float64

func f(n int, x number, text string, ok bool, err error, w wider, p *int, l []int, m map[int]int,
	c chan int, fn func(), v any, u unsafe.Pointer, st s, ar [1]int) (int, number, string, bool, error, wider,
	*int, []int, map[int]int, chan int, func(), any, unsafe.Pointer, s, [1]int) {
	return n, x, text, ok, err, w, p, l, m, c, fn, v, u, st, ar
}

func zeros() (int, number, string, bool, error, *int, any) {
	return 0, 0.0, "", false, nil, nil, nil
}

func values() (int, string, bool, error) {
	return 7, "seven", true, failure{}
}
`)
	want(t, got,
		`return-zero: "no" => ""`,
		"return-zero: n => 0", "return-zero: x => 0", `return-zero: text => ""`, "return-bool: ok => !(ok)",
		"return-error: err => nil", "return-error: w => nil", "return-zero: p => nil", "return-zero: l => nil",
		"return-zero: m => nil", "return-zero: c => nil", "return-zero: fn => nil", "return-zero: v => nil",
		"return-zero: u => nil",
		"boolean-literal: false => true",
		"return-zero: 7 => 0", `return-zero: "seven" => ""`, "boolean-literal: true => false",
		"return-error: failure{} => nil",
	)
}

// A return is judged by the signature of the function it leaves, which for one
// in a literal is the literal's.
func TestReturnsFollowTheNearestFunction(t *testing.T) {
	got := mutantsOf(t, `package p

func pair() (int, int) { return 1, 2 }

func f(n int, ok bool) error {
	_ = func() int { return n }
	_ = func() (int, int) { return pair() }
	return func() error { return nil }()
}

func g[T any](v T) (T, int) { return v, 1 }
`)
	want(t, got,
		"return-zero: 1 => 0", "return-zero: 2 => 0",
		"return-zero: n => 0",
		"return-error: func() error { return nil }() => nil",
		"return-zero: 1 => 0",
	)
}

func TestStatementsStoresAndBlocks(t *testing.T) {
	got := mutantsOf(t, `package p

type t struct{ n int }

func (t) m() {}

func g() int { return 1 }

func f(a, b int, v t, c chan int, l []int) {
	g()
	(g())
	v.m()
	defer v.m()
	go v.m()
	<-c
	c <- a
	x := 1
	x = 2
	a, b = b, a
	v.n = a
	l[0] = b
	_ = x
	_, _ = a, b
	a, _ = g(), 1
	if a > 0 {
		v.m()
	} else if b > 0 {
	} else {
		v.m()
	}
	switch a {
	case 1:
		v.m()
	default:
	}
	select {
	case <-c:
		v.m()
	default:
	}
}
`)
	want(t, got,
		"return-zero: 1 => 0",
		"statement-removal: g() => ", "statement-removal: (g()) => ", "statement-removal: v.m() => ",
		"statement-removal: defer v.m() => ", "statement-removal: go v.m() => ",
		"store-removal: x = 2 => _ = 2", "store-removal: a, b = b, a => _, _ = b, a",
		"store-removal: v.n = a => _ = a", "store-removal: l[0] = b => _ = b",
		"store-removal: a, _ = g(), 1 => _, _ = g(), 1",
		"conditional-boundary: a > 0 => a >= 0", "conditional-negation: a > 0 => a <= 0",
		"conditional-boundary: b > 0 => b >= 0", "conditional-negation: b > 0 => b <= 0",
		"block-removal: v.m() => ", "statement-removal: v.m() => ",
		"block-removal: v.m() => ", "statement-removal: v.m() => ",
		"block-removal: v.m() => ", "statement-removal: v.m() => ",
		"block-removal: v.m() => ", "statement-removal: v.m() => ",
	)
}

// An edit that leaves a name unused, or a function without its return, does not
// build, and the type checker says so.
func TestEditsThatDoNotCompileAreRejected(t *testing.T) {
	got := mutantsOf(t, `package p

func f(ok bool) string {
	s := "a"
	_ = s
	if ok {
		return s + "b"
	} else {
		return ""
	}
}
`,
		"arithmetic: s + \"b\" => s - \"b\"",
		"block-removal: return s + \"b\" => ",
		"block-removal: return \"\" => ",
	)
	want(t, got, "condition-negation: ok => !(ok)", `return-zero: s + "b" => ""`)
}

// Only values are edited: the types of a signature or of a constraint, and
// what is outside the declaration, stay.
func TestOnlyTheCodeOfAFunctionIsEdited(t *testing.T) {
	got := mutantsOf(t, `package p

const limit = 1 + 2

var size = 3 * 4

func f(a [2 + 2]int) (out [1 + 1]int) {
	type number interface{ int | float64 }
	return out
}

var check = func(n int) bool { return n > 1 }

var table = map[int]func(int) int{
	1 + 1: func(n int) int {
		n++
		return n
	},
	2 + 2: nil,
}

func asm(n int) int
`)
	want(t, got,
		"conditional-boundary: n > 1 => n >= 1", "conditional-negation: n > 1 => n <= 1",
		"increment: n++ => n--", "return-zero: n => 0",
	)
}

// Without types the edits that need none are made, so that the mutants of a
// file that cannot be built are still counted.
func TestGenerationWithoutTypes(t *testing.T) {
	l := typed(t, `package p

func f(a int, ok bool) (bool, error) {
	a++
	if ok {
		return true, nil
	}
	return a > 0, nil
}
`)
	var got []string
	for _, d := range declarationsOf(l.fset, l.files["p.go"], l.src["p.go"]) {
		for _, m := range generate(l.fset, "p.go", l.src["p.go"], d, nil) {
			got = append(got, shown(m))
		}
	}
	slices.Sort(got)
	want(t, got,
		"increment: a++ => a--", "condition-negation: ok => !(ok)", "block-removal: return true, nil => ",
		"boolean-literal: true => false", "conditional-boundary: a > 0 => a >= 0",
		"conditional-negation: a > 0 => a <= 0",
	)
}

func TestMutantPositionsOrderAndDescription(t *testing.T) {
	l := typed(t, "package p\n\nfunc f(a int) bool {\n\treturn a < 1\n}\n")
	d := declarationsOf(l.fset, l.files["p.go"], l.src["p.go"])[0]
	found := generate(l.fset, "p.go", l.src["p.go"], d, l.info)
	if len(found) != 2 {
		t.Fatalf("%d mutants", len(found))
	}
	for _, m := range found {
		if m.line != 4 || m.column != 11 || m.file != "p.go" || m.function != "f" {
			t.Errorf("%+v", m)
		}
	}
	long := strings.Repeat("x", snippetRunes+1)
	for m, wanted := range map[mutant]string{
		{kind: opNegation, column: 3, was: "a\n\t== b", now: "a != b"}: `column 3: conditional-negation: "a == b" became "a != b"`,
		{kind: opStatement, column: 1, was: "g(\"\x1b\")"}:             "column 1: statement-removal: removed \"g(\\\"\\x1b\\\")\"",
		{kind: opNone, column: 1}:                                      "column 1: no-edit: nothing here can be edited",
		{kind: opStatement, column: 2, was: long}:                      `column 2: statement-removal: removed "` + long[:snippetRunes] + `..."`,
	} {
		if got := m.describe(); got != wanted {
			t.Errorf("describe() = %s, want %s", got, wanted)
		}
	}
}
