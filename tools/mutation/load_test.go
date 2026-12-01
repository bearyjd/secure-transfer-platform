package main

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestDecodeList(t *testing.T) {
	target, exports, err := decodeList([]byte(`{"ImportPath":"a","Export":"/x","DepOnly":true}
{"ImportPath":"b","GoFiles":["b.go"]}`))
	if err != nil || target.ImportPath != "b" || exports["a"] != "/x" || len(exports) != 2 {
		t.Errorf("%+v, %v, %v", target, exports, err)
	}
	for name, c := range map[string]struct{ data, why string }{
		"nothing":    {"", "named 0 packages"},
		"two":        {`{"ImportPath":"a"}{"ImportPath":"b"}`, "named 2 packages"},
		"only deps":  {`{"ImportPath":"a","DepOnly":true}`, "named 0 packages"},
		"not JSON":   {`{"ImportPath":"a"}x`, "decode the output of go list"},
		"cut short":  {`{"ImportPath":"a"`, "decode the output of go list"},
		"wrong type": {`{"ImportPath":1}`, "decode the output of go list"},
	} {
		if _, _, err := decodeList([]byte(c.data)); err == nil || !strings.Contains(err.Error(), c.why) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestPattern(t *testing.T) {
	if pattern(".") != "." || pattern("a/b") != "./a/b" {
		t.Errorf("%q %q", pattern("."), pattern("a/b"))
	}
}

func TestLoad(t *testing.T) {
	head := module(t, map[string]string{
		"root.go": "package root\n\nfunc F() {}\n",
		"p/p.go": "package p\n\nimport (\n\t\"strings\"\n\n\troot \"example.test/m\"\n)\n\n" +
			"func G() bool { root.F(); return strings.Contains(\"a\", \"b\") }\n",
		"p/q.go":      "//go:build never\n\npackage p\n",
		"p/p_test.go": "package p\n",
	})
	pkg, problem, err := load(context.Background(), goCommand, head, "p")
	if err != nil || problem != "" || pkg.info == nil || pkg.path != "example.test/m/p" || pkg.goVersion != "go1.27.0" ||
		len(pkg.names) != 1 || pkg.names[0] != "p/p.go" {
		t.Fatalf("%+v, %q, %v", pkg, problem, err)
	}
	if pkg, problem, err = load(context.Background(), goCommand, head, "."); err != nil || problem != "" ||
		pkg.names[0] != "root.go" {
		t.Errorf("%q, %v", problem, err)
	}
	if _, problem, err = load(context.Background(), goCommand, head, "gone"); err != nil ||
		!strings.HasPrefix(problem, "go list exited ") {
		t.Errorf("%q, %v", problem, err)
	}
}

// listing is a go command that prints the same for every call.
func listing(out string, status int, err error) goRunner {
	return func(context.Context, string, []string, ...string) ([]byte, []byte, int, error) {
		return []byte(out), []byte("why"), status, err
	}
}

func TestLoadOfWhatGoListSays(t *testing.T) {
	head := module(t, map[string]string{"p/p.go": "package p\n\nimport _ \"strings\"\n", "p/bad.go": "package"})
	ask := func(g goRunner) (*loaded, string, error) { return load(context.Background(), g, head, "p") }
	if _, _, err := ask(listing("", 0, errors.New("broken"))); err == nil || !strings.Contains(err.Error(), "broken") {
		t.Errorf("%v", err)
	}
	if _, problem, err := ask(listing("", 1, nil)); err != nil || problem != "go list exited 1: why" {
		t.Errorf("%q, %v", problem, err)
	}
	if _, _, err := ask(listing("", 0, nil)); err == nil || !strings.Contains(err.Error(), "named 0 packages") {
		t.Errorf("%v", err)
	}
	if _, _, err := ask(listing(`{"ImportPath":"p","GoFiles":["gone.go"]}`, 0, nil)); err == nil ||
		!strings.Contains(err.Error(), "p/gone.go, which the tree does not hold") {
		t.Errorf("%v", err)
	}
	if _, problem, err := ask(listing(`{"ImportPath":"p","GoFiles":["bad.go"]}`, 0, nil)); err != nil || problem == "" {
		t.Errorf("%q, %v", problem, err)
	}
	// Without export data an import cannot be read.
	if _, problem, err := ask(listing(`{"ImportPath":"p","GoFiles":["p.go"],"ImportMap":{"strings":"other"}}`, 0, nil)); err != nil || !strings.Contains(problem, `no export data for "other"`) {
		t.Errorf("%q, %v", problem, err)
	}
	pkg, problem, err := ask(listing(`{"ImportPath":"p","GoFiles":["p.go"],"CgoFiles":["c.go"]}`, 0, nil))
	if err != nil || problem != "" || pkg.info != nil || len(pkg.files) != 0 {
		t.Errorf("%+v, %q, %v", pkg, problem, err)
	}
}

func TestAccepts(t *testing.T) {
	src := "package p\n\nfunc f(a int) int { return a }\n"
	l := typed(t, src)
	at := strings.LastIndex(src, "a }")
	for with, want := range map[string]bool{"0": true, "a + 1": true, `"s"`: false, "b": false, "(": false} {
		if got := l.accepts(mutant{file: "p.go", start: at, end: at + 1, with: with}); got != want {
			t.Errorf("%q: %t", with, got)
		}
	}
}
