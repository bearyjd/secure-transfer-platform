package main

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

// retryHelpers is what the retry cases call. Nothing runs them.
const retryHelpers = `package r

import (
	"errors"
	"os"
)

var (
	ErrBusy = errors.New("busy")
	ErrEnd  = errors.New("end")
)

type TempError struct{}

func (*TempError) Error() string { return "temporary" }

type result struct{ Err error }

type scanner struct{ n int }

func (s *scanner) Scan() bool           { s.n--; return s.n > 0 }
func (s *scanner) Text() string         { return "" }
func (s *scanner) More() bool           { return s.n > 0 }
func (s *scanner) Decode(v *int) error  { *v = s.n; return nil }
func (s *scanner) Next() (int, error)   { s.n--; return s.n, nil }
func (s *scanner) Line() (string, error) { return "", nil }

func (s *scanner) Advance()              { s.n-- }

type node struct{ next *node }

func (n *node) check() error { return nil }

func try() error                      { return nil }
func tryN(int) error                  { return nil }
func parse(string) (int, error)       { return 0, nil }
func get() (result, error)            { return result{}, nil }
func getInto(*result) error           { return nil }
func ready() bool                     { return true }
func step(*result)                    {}
func tryResult(result) error          { return nil }
func attempts(n int) func(func(int) bool) {
	return func(yield func(int) bool) {
		for i := range n {
			if !yield(i) {
				return
			}
		}
	}
}
func values(s []string) func(func(string) bool) {
	return func(yield func(string) bool) {
		for _, v := range s {
			if !yield(v) {
				return
			}
		}
	}
}

var (
	_ = os.IsNotExist
	_ = errors.Is
)
`

type retryCase struct {
	name string
	body string // the body of func(t *testing.T, xs []string, ch chan error, sc *scanner, head *node)
	want string // the findings' descriptions, one a line, or "" for none
}

// retries are loops that try the same thing until it works.
var retries = []retryCase{
	{"count break", `
	var err error
	for range 3 {
		if err = try(); err == nil {
			break
		}
	}
	_ = err`, "err == nil ends the loop"},
	{"count return", `
	for i := 0; i < 3; i++ {
		if err := try(); err == nil {
			return
		}
	}`, "err == nil ends the loop"},
	{"continue then return", `
	for {
		err := try()
		if err != nil {
			continue
		}
		return
	}`, "err != nil goes round the loop again"},
	{"continue then break", `
	for range 3 {
		if err := try(); err != nil {
			t.Log(err)
			continue
		}
		break
	}`, "err != nil goes round the loop again"},
	{"condition and counter", `
	err := try()
	for i := 0; i < 3 && err != nil; i++ {
		err = try()
	}`, "the loop goes on while err != nil"},
	{"condition only", `
	err := try()
	for err != nil {
		err = try()
	}`, "the loop goes on while err != nil"},
	{"condition in three clauses", `
	for err := try(); err != nil; err = try() {
	}`, "the loop goes on while err != nil"},
	{"condition on a flag", `
	for ok := false; !ok; {
		ok = try() == nil
	}`, "the loop goes on while !ok"},
	{"condition calls", `
	for try() != nil {
	}`, "the loop goes on while try() != nil"},
	{"condition on errors.Is", `
	err := try()
	for errors.Is(err, ErrBusy) {
		err = try()
	}`, "the loop goes on while errors.Is(err, ErrBusy)"},
	{"compound exit", `
	for range 3 {
		v, err := parse("1")
		if err == nil && v > 0 {
			break
		}
	}`, "err == nil ends the loop"},
	{"either exit", `
	for i := range 3 {
		err := try()
		if err == nil || i == 2 {
			break
		}
	}`, "err == nil ends the loop"},
	{"empty failure branch", `
	for range 3 {
		if err := try(); err != nil {
		} else {
			break
		}
	}`, "err == nil ends the loop"},
	{"failure branch logs", `
	for range 3 {
		if err := try(); err != nil {
			t.Log(err)
		} else {
			return
		}
	}`, "err == nil ends the loop"},
	{"negated failure", `
	for range 3 {
		err := try()
		if !(err != nil) {
			break
		}
	}`, "err == nil ends the loop"},
	{"nil first", `
	for range 3 {
		if err := try(); nil == err {
			break
		}
	}`, "err == nil ends the loop"},
	{"switch case nil", `
	for range 3 {
		err := try()
		switch {
		case err == nil:
			return
		}
	}`, "err == nil ends the loop"},
	{"switch default", `
	for range 3 {
		err := try()
		switch {
		case err != nil:
			continue
		default:
			return
		}
	}`, "err != nil goes round the loop again\nerr == nil ends the loop"},
	{"switch tag", `
	for range 3 {
		switch try() {
		case nil:
			return
		}
	}`, "try() == nil ends the loop"},
	{"type switch", `
	for range 3 {
		err := try()
		switch err.(type) {
		case nil:
			return
		}
	}`, "err == nil ends the loop"},
	{"flag in if", `
	var ok bool
	for range 3 {
		if ok = try() == nil; ok {
			break
		}
	}
	_ = ok`, "ok ends the loop"},
	{"flag from an error", `
	for range 3 {
		err := try()
		failed := err != nil
		if !failed {
			break
		}
	}`, "!failed ends the loop"},
	{"flag compared", `
	for range 3 {
		ok := try() == nil
		if ok == true {
			break
		}
	}`, "ok ends the loop"},
	{"not that error", `
	for range 3 {
		err := try()
		if !errors.Is(err, ErrBusy) {
			break
		}
	}`, "!errors.Is(err, ErrBusy) ends the loop"},
	{"not that value", `
	for range 3 {
		err := try()
		if err != ErrBusy {
			break
		}
	}`, "err != ErrBusy ends the loop"},
	{"that error goes round", `
	for range 3 {
		err := try()
		if errors.Is(err, ErrBusy) {
			continue
		}
		return
	}`, "errors.Is(err, ErrBusy) goes round the loop again"},
	{"break inside if", `
	for range 3 {
		err := try()
		if err == nil {
			if ready() {
				break
			}
		}
	}`, "err == nil ends the loop"},
	{"if inside if", `
	for range 3 {
		err := try()
		if ready() {
			if err == nil {
				break
			}
		}
	}`, "err == nil ends the loop"},
	{"iterator", `
	for range attempts(3) {
		if err := try(); err == nil {
			break
		}
	}`, "err == nil ends the loop"},
	{"iterator with its number unused by the call", `
	for n := range attempts(3) {
		t.Log(n)
		if err := try(); err == nil {
			break
		}
	}`, "err == nil ends the loop"},
	{"schedule", `
	for _, wait := range []int{1, 2, 4} {
		t.Log(wait)
		if err := try(); err == nil {
			break
		}
	}`, "err == nil ends the loop"},
	{"constant argument", `
	for range 3 {
		if _, err := parse("1"); err == nil {
			break
		}
	}`, "err == nil ends the loop"},
	{"backoff that the call does not take", `
	wait := 1
	for {
		if err := try(); err == nil {
			break
		}
		wait *= 2
		t.Log(wait)
	}`, "err == nil ends the loop"},
	{"countdown", `
	for left := 3; left > 0; left-- {
		if err := try(); err != nil {
			continue
		}
		return
	}`, "err != nil goes round the loop again"},
	{"until a deadline", `
	ctx := t.Context()
	for ctx.Err() == nil {
		if err := try(); err == nil {
			return
		}
	}`, "err == nil ends the loop"},
	{"connect then use", `
	for range 3 {
		r, err := get()
		if err != nil {
			continue
		}
		if err := getInto(&r); err != nil {
			continue
		}
		return
	}`, "err != nil goes round the loop again\nerr != nil goes round the loop again"},
	{"wrapped error", `
	for i := range 3 {
		err := try()
		if err != nil {
			err = fmt.Errorf("attempt %d: %w", i, err)
			t.Log(err)
		}
		if err == nil {
			break
		}
	}`, "err == nil ends the loop"},
	{"field of the result", `
	for range 3 {
		r, _ := get()
		if r.Err == nil {
			break
		}
	}`, "r.Err == nil ends the loop"},
	{"result through a pointer", `
	for range 3 {
		var r result
		err := getInto(&r)
		if err == nil {
			break
		}
	}`, "err == nil ends the loop"},
	{"labelled break from a switch", `
	var err error
again:
	for range 3 {
		err = try()
		switch {
		case err == nil:
			break again
		}
	}
	_ = err`, "err == nil ends the loop"},
	{"select on a ticker", `
	tick := make(chan int)
	for {
		select {
		case <-tick:
			if err := try(); err == nil {
				return
			}
		case <-ch:
			t.Fatal("gave up")
		}
	}`, "err == nil ends the loop"},
	{"final failure after the last attempt", `
	for i := 0; ; i++ {
		if err := try(); err == nil {
			break
		} else if i == 3 {
			t.Fatal(err)
		}
	}`, "err == nil ends the loop"},
	{"outer loop around an inner search", `
	for range 3 {
		for _, x := range xs {
			if _, err := parse(x); err != nil {
				t.Log(err)
			}
		}
		if err := try(); err == nil {
			return
		}
	}`, "err == nil ends the loop"},
	{"declared by the loop and never changed", `
	for c, i := (&scanner{}), 0; i < 5; i++ {
		if _, err := c.Line(); err == nil {
			return
		}
	}
	t.Fatal("never")`, "err == nil ends the loop"},
}

// ordinary are loops that look a little like retries and are not.
var ordinary = []retryCase{
	{"past bad input", `
	for i := 0; i < len(xs); i++ {
		v, err := parse(xs[i])
		if err != nil {
			continue
		}
		t.Log(v)
		return
	}`, ""},
	{"counted search", `
	for i := range 100 {
		if err := tryN(i); err == nil {
			return
		}
	}`, ""},
	{"search by a derived name", `
	for i := range 100 {
		name := fmt.Sprintf("n%d", i)
		if _, err := parse(name); err == nil {
			break
		}
	}`, ""},
	{"declared by the loop and advanced by the body", `
	for s := (&scanner{}); ; {
		s.Advance()
		if _, err := s.Line(); err == nil {
			return
		}
	}`, ""},
	{"declared by the loop and advanced after each round", `
	for s := (&scanner{}); ready(); s.Advance() {
		if _, err := s.Line(); err == nil {
			return
		}
	}`, ""},
	{"declared by the loop and replaced", `
	for n := head; n != nil; {
		if err := n.check(); err == nil {
			return
		}
		n = n.next
	}`, ""},
	{"declared by the loop and filled by a call", `
	for r, i := (result{}), 0; i < 5; i++ {
		step(&r)
		if err := tryResult(r); err == nil {
			return
		}
	}`, ""},
	{"elements", `
	for _, x := range xs {
		if _, err := parse(x); err != nil {
			continue
		}
		return
	}`, ""},
	{"iterator over values", `
	for x := range values(xs) {
		if _, err := parse(x); err == nil {
			return
		}
	}`, ""},
	{"errors in a slice", `
	for _, err := range []error{try()} {
		if err == nil {
			return
		}
	}`, ""},
	{"scanner", `
	for sc.Scan() {
		if _, err := parse(sc.Text()); err != nil {
			continue
		}
		return
	}`, ""},
	{"decoder", `
	for sc.More() {
		var v int
		if err := sc.Decode(&v); err != nil {
			continue
		}
		if err := tryN(v); err == nil {
			return
		}
	}`, ""},
	{"stream that skips", `
	for {
		v, err := sc.Next()
		if errors.Is(err, ErrEnd) {
			break
		}
		if err != nil {
			continue
		}
		if err := tryN(v); err == nil {
			return
		}
	}`, ""},
	{"linked list", `
	for n := head; n != nil; n = n.next {
		if err := n.check(); err == nil {
			return
		}
	}`, ""},
	{"queue", `
	for len(xs) > 0 {
		x := xs[0]
		xs = xs[1:]
		if _, err := parse(x); err == nil {
			return
		}
	}`, ""},
	{"walk up to a root", `
	dir := "a/b/c"
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			break
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("no root")
		}
		dir = parent
	}`, ""},
	{"pages", `
	token := "first"
	for {
		n, err := parse(token)
		if err == nil && n == 0 {
			break
		}
		token = fmt.Sprint(n)
	}`, ""},
	{"error chain", `
	for err := try(); err != nil; err = errors.Unwrap(err) {
		t.Log(err)
	}`, ""},
	{"channel of errors", `
	for err := range ch {
		if err == nil {
			return
		}
	}`, ""},
	{"receive", `
	for {
		err := <-ch
		if err == nil {
			return
		}
	}`, ""},
	{"until it fails", `
	for {
		if err := try(); err != nil {
			break
		}
	}`, ""},
	{"while it works", `
	var err error
	for err == nil {
		err = try()
	}`, ""},
	{"every time must work", `
	for range 3 {
		if err := try(); err != nil {
			t.Fatal(err)
		}
	}`, ""},
	{"every time must fail", `
	for range 3 {
		if err := try(); err == nil {
			t.Error("accepted")
			break
		}
	}`, ""},
	{"failure ends the test", `
	for {
		if err := try(); err != nil {
			t.Fatal(err)
		} else if ready() {
			break
		}
	}`, ""},
	{"failure leaves", `
	for {
		if err := try(); err != nil {
			return
		} else if ready() {
			break
		}
	}`, ""},
	{"failure first in a switch", `
	for {
		err := try()
		switch {
		case err != nil:
			t.Fatal(err)
		case ready():
			return
		}
	}`, ""},
	{"failed and not the expected one", `
	for {
		if err := try(); err != nil && !errors.Is(err, ErrEnd) {
			t.Fatal(err)
		}
		if ready() {
			break
		}
	}`, ""},
	{"reported failure goes round", `
	for range 3 {
		if err := try(); err != nil {
			t.Error(err)
			continue
		}
		if ready() {
			return
		}
	}`, ""},
	{"expected failures", `
	for range 3 {
		if err := try(); err != nil {
			continue
		}
		t.Fatal("accepted")
	}`, ""},
	{"error from before the loop", `
	err := try()
	for range 3 {
		if err == nil && ready() {
			break
		}
	}`, ""},
	{"break leaves only the switch", `
	for range 3 {
		err := try()
		switch {
		case err == nil:
			break
		}
	}`, ""},
	{"function literal", `
	for range 3 {
		f := func() {
			if err := try(); err == nil {
				return
			}
		}
		f()
	}`, ""},
	{"no error at all", `
	for i := range 3 {
		if i == 2 && ready() {
			break
		}
	}`, ""},
}

func TestRetryTable(t *testing.T) {
	var src strings.Builder
	src.WriteString("package r\n\nimport (\n\t\"errors\"\n\t\"fmt\"\n\t\"os\"\n\t\"path/filepath\"\n" +
		"\t\"testing\"\n)\n\n" +
		"var (\n\t_ = errors.Is\n\t_ = fmt.Sprint\n\t_ = os.Stat\n\t_ = filepath.Join\n)\n")
	all := slices.Concat(retries, ordinary)
	first := make([]int, len(all)+1)
	line := func() int { return strings.Count(src.String(), "\n") + 1 }
	for i, c := range all {
		first[i] = line()
		fmt.Fprintf(&src, "\nfunc Test%d(t *testing.T) {\n"+
			"\tvar xs []string\n\tvar ch chan error\n\tvar sc *scanner\n\tvar head *node\n"+
			"\t_, _, _, _ = xs, ch, sc, head\n%s\n}\n", i, c.body)
	}
	first[len(all)] = line()
	dir := t.TempDir()
	writeTree(t, dir, map[string]string{"go.mod": goMod, "r/r.go": retryHelpers, "r/r_test.go": src.String()})
	found, err := lint(t.Context(), dir)
	if err != nil {
		t.Fatalf("lint: %v", err)
	}
	sortFindings(found)
	const suffix = " in a test; a test that passes sometimes is failing, so fix the cause, do not retry"
	for i, c := range all {
		var got []string
		for _, f := range found {
			if f.line >= first[i] && f.line < first[i+1] {
				got = append(got, f.rule+": "+strings.TrimSuffix(f.msg, suffix))
			}
		}
		var want []string
		if c.want != "" {
			for _, w := range strings.Split(c.want, "\n") {
				want = append(want, "test-retry: "+w)
			}
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s: findings %q, want %q", c.name, got, want)
		}
	}
}
