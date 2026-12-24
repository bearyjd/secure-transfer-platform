package main

import (
	"context"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	goMod  = "module example.test/m\n\ngo 1.27.0\n"
	forkID = "1111111111111111111111111111111111111111"
	headID = "2222222222222222222222222222222222222222"
	asked  = `{"base":"origin/main","fork":"` + forkID + `","head":"` + headID + `","uncommitted":0,"changed":{}}`
)

// Events as go test -json of one package prints them.
const (
	eventStart = `{"Action":"start","Package":"example.test/m/p"}` + "\n"
	eventPass  = eventStart + `{"Action":"pass","Package":"example.test/m/p","Elapsed":0.25}` + "\n"
	eventFail  = eventStart + `{"Action":"fail","Package":"example.test/m/p","Elapsed":0.25}` + "\n"
	eventLate  = eventStart +
		`{"Action":"output","Package":"example.test/m/p","Test":"TestX","Output":"panic: test timed out after 1m0s\n"}` + "\n" +
		`{"Action":"fail","Package":"example.test/m/p","Elapsed":60}` + "\n"
	eventUnbuilt = `{"ImportPath":"example.test/m/p","Action":"build-output","Output":"p.go:3: broken\n"}` + "\n" +
		`{"ImportPath":"example.test/m/p","Action":"build-fail"}` + "\n" + eventStart +
		`{"Action":"fail","Package":"example.test/m/p","Elapsed":0,"FailedBuild":"example.test/m/p"}` + "\n"
)

// writeFiles writes files, by slash-separated path, under dir.
func writeFiles(t testing.TB, dir string, files map[string]string) {
	t.Helper()
	for name, text := range files {
		path := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// module reads a tree holding go.mod and files.
func module(t testing.TB, files map[string]string) tree {
	t.Helper()
	dir := t.TempDir()
	writeFiles(t, dir, map[string]string{"go.mod": goMod})
	writeFiles(t, dir, files)
	read, err := readTree(dir)
	if err != nil {
		t.Fatal(err)
	}
	return read
}

// input writes an input directory: the request and the two trees.
func input(t testing.TB, request string, fork, head map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	writeFiles(t, dir, map[string]string{"request.json": request, "fork/go.mod": goMod, "head/go.mod": goMod})
	for side, files := range map[string]map[string]string{"fork": fork, "head": head} {
		for name, text := range files {
			writeFiles(t, dir, map[string]string{side + "/" + name: text})
		}
	}
	return dir
}

// typed is a package of one file, without imports, with its types.
func typed(t testing.TB, src string) *loaded {
	t.Helper()
	l := &loaded{fset: token.NewFileSet(), path: "example.test/m/p", names: []string{"p.go"},
		files: map[string]*ast.File{}, src: map[string][]byte{"p.go": []byte(src)},
		// For "unsafe" alone: no source here imports another package.
		imp: importer.Default()}
	f, err := parser.ParseFile(l.fset, "p.go", src, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	l.files["p.go"] = f
	l.info = &types.Info{Types: map[ast.Expr]types.TypeAndValue{}, Defs: map[*ast.Ident]types.Object{},
		Uses: map[*ast.Ident]types.Object{}}
	if err := l.check([]*ast.File{f}, l.info); err != nil {
		t.Fatal(err)
	}
	return l
}

// shown writes a mutant as its kind and what it changes.
func shown(m mutant) string {
	return fmt.Sprintf("%s: %s => %s", m.kind, squeeze(m.was), squeeze(m.now))
}

func squeeze(s string) string { return strings.Join(strings.Fields(s), " ") }

// goCall is one use of the go command.
type goCall struct {
	args []string
	env  []string
	// file is the path, in the tree, of the file an overlay replaces, and
	// edited its contents; "" without an overlay.
	file, edited string
}

func (c goCall) has(arg string) bool {
	for _, a := range c.args {
		if a == arg {
			return true
		}
	}
	return false
}

// fakeTests stands in for go test, and lets go list through to the go
// command. answer says what a run prints and how it exits, given the call and
// how many runs without an edit came before it.
type fakeTests struct {
	t      testing.TB
	root   string
	answer func(c goCall, baselines int) (string, int, error)

	mu        sync.Mutex
	calls     []goCall
	baselines int
}

func (f *fakeTests) run(ctx context.Context, dir string, env []string, args ...string) ([]byte, []byte, int, error) {
	if args[0] == "list" {
		return goCommand(ctx, dir, env, args...)
	}
	c := goCall{args: args, env: env}
	for _, a := range args {
		name, ok := strings.CutPrefix(a, "-overlay=")
		if !ok {
			continue
		}
		data, err := os.ReadFile(name) //nolint:gosec // G304: the overlay the tool just wrote
		if err != nil {
			return nil, nil, 0, err
		}
		var overlay struct{ Replace map[string]string }
		if err := json.Unmarshal(data, &overlay); err != nil {
			return nil, nil, 0, err
		}
		for original, replacement := range overlay.Replace {
			rel, err := filepath.Rel(dir, original)
			if err != nil {
				return nil, nil, 0, err
			}
			edited, err := os.ReadFile(replacement) //nolint:gosec // G304: the file the overlay names
			if err != nil {
				return nil, nil, 0, err
			}
			c.file, c.edited = filepath.ToSlash(rel), string(edited)
		}
	}
	f.mu.Lock()
	f.calls = append(f.calls, c)
	before := f.baselines
	if c.file == "" {
		f.baselines++
	}
	f.mu.Unlock()
	out, status, err := f.answer(c, before)
	return []byte(out), nil, status, err
}

// clock gives the times it was made with, one at each call.
func clock(after ...time.Duration) func() time.Time {
	start := time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)
	i := -1
	return func() time.Time {
		i++
		if i == 0 || len(after) == 0 {
			return start
		}
		return start.Add(after[min(i-1, len(after)-1)])
	}
}

// wantLines fails the test unless each line is a whole line of output.
func wantLines(t testing.TB, output string, lines ...string) {
	t.Helper()
	have := map[string]bool{}
	for line := range strings.SplitSeq(output, "\n") {
		have[line] = true
	}
	for _, line := range lines {
		if !have[line] {
			t.Errorf("missing line %q in:\n%s", line, output)
		}
	}
}

// closeDir makes dir unreadable until the test ends.
func closeDir(t *testing.T, dir string) {
	t.Helper()
	if err := os.Chmod(dir, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.Chmod(dir, 0o700); err != nil { //nolint:gosec // G302: a directory of the test, so that it can be removed
			t.Error(err)
		}
	})
}
