package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// requestWith is noChange with one part of it replaced.
func requestWith(old, new string) string { return strings.Replace(noChange, old, new, 1) }

func TestParseRequest(t *testing.T) {
	r, err := parseRequest([]byte(requestWith(`"changed":{}`, `"changed":{"a/b.go":[[1,1],[3,9]]}`) + "\n"))
	if err != nil {
		t.Fatal(err)
	}
	if r.Base != "origin/main" || r.Fork != forkID || r.Head != headID || len(r.Changed["a/b.go"]) != 2 {
		t.Fatalf("parseRequest = %+v", r)
	}
	long := strings.Repeat("a", 64)
	if _, err := parseRequest([]byte(requestWith(headID, long))); err != nil {
		t.Errorf("a SHA-256 commit: %v", err)
	}
}

func TestParseRequestFailsOnAnythingElse(t *testing.T) {
	changed := func(v string) string { return requestWith(`"changed":{}`, `"changed":`+v) }
	for _, data := range []string{
		"", "{}", "[]", "null", noChange + "{}", noChange + "x",
		requestWith(`"base"`, `"extra":1,"base"`),
		requestWith("origin/main", ""),
		requestWith(forkID, "main"),
		requestWith(headID, strings.Repeat("g", 40)),
		requestWith(headID, strings.Repeat("a", 41)),
		requestWith(`"uncommitted":0`, `"uncommitted":-1`),
		requestWith(`,"changed":{}`, ``),
		changed(`null`),
		changed(`{"a.txt":[[1,1]]}`),
		changed(`{"a_test.go":[[1,1]]}`),
		changed(`{"../a.go":[[1,1]]}`),
		changed(`{"/a.go":[[1,1]]}`),
		changed(`{"a/../b.go":[[1,1]]}`),
		changed(`{"a//b.go":[[1,1]]}`),
		changed(`{"a\\b.go":[[1,1]]}`),
		changed("{\"a\\u0000.go\":[[1,1]]}"),
		changed(`{".":[[1,1]]}`),
		changed(`{"a.go":[]}`),
		changed(`{"a.go":[[1]]}`),
		changed(`{"a.go":[[1,2,3]]}`),
		changed(`{"a.go":[[0,1]]}`),
		changed(`{"a.go":[[2,1]]}`),
		changed(`{"a.go":[[1,8388609]]}`),
		changed(`{"a.go":[["1",1]]}`),
	} {
		if r, err := parseRequest([]byte(data)); err == nil {
			t.Errorf("parseRequest(%q) = %+v, want an error", data, r)
		}
	}
}

func FuzzParseRequest(f *testing.F) {
	f.Add([]byte(noChange))
	f.Add([]byte(requestWith(`"changed":{}`, `"changed":{"a.go":[[1,2]]}`)))
	f.Add([]byte(`{"changed":{"a.go":[[1e9,1]]}}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		r, err := parseRequest(data)
		if err != nil {
			return
		}
		for name, ranges := range r.Changed {
			if !isSource(name) || len(ranges) == 0 {
				t.Errorf("accepted %q %v", name, ranges)
			}
			for _, lines := range ranges {
				if len(lines) != 2 || lines[0] < 1 || lines[1] < lines[0] || lines[1] > maxRequest {
					t.Errorf("accepted the range %v", lines)
				}
			}
		}
	})
}

func TestReadCapped(t *testing.T) {
	dir := t.TempDir()
	writeFiles(t, dir, map[string]string{"f": "12345"})
	file := filepath.Join(dir, "f")
	if data, err := readCapped(file, 5); err != nil || string(data) != "12345" {
		t.Errorf("readCapped = %q, %v", data, err)
	}
	if _, err := readCapped(file, 4); err == nil || !strings.Contains(err.Error(), "over the size limit") {
		t.Errorf("a file over the limit: %v", err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(file, link); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{link, dir, filepath.Join(dir, "gone"), os.DevNull} {
		if _, err := readCapped(name, 100); err == nil {
			t.Errorf("read %s", name)
		}
	}
}

func TestReadTreeSaysWhatEachFileIs(t *testing.T) {
	read := module(t, map[string]string{
		"a/a.go": "package a\n", "a/a_test.go": "package a\n", "a/race.go": "//go:build race\n\npackage a\n",
		"a/never.go": "//go:build never\n\npackage a\n", "a/testdata/d.go": "package d\n",
		"b/go.mod": goMod, "b/c/d.go": "package d\n", "notes.txt": "",
	})
	for name, want := range map[string]struct{ outside, built bool }{
		"a/a.go": {false, true}, "a/a_test.go": {false, true}, "a/race.go": {false, true},
		"a/never.go": {false, false}, "a/testdata/d.go": {true, false}, "b/c/d.go": {true, false},
	} {
		f, ok := read.files[name]
		if !ok || (f.outside != "") != want.outside || f.built != want.built {
			t.Errorf("%s: %+v, %v", name, f, ok)
		}
	}
	if len(read.files) != 6 {
		t.Errorf("%d files", len(read.files))
	}
}

func TestReadTreeFailsClosed(t *testing.T) {
	dir := func(files map[string]string) string {
		d := t.TempDir()
		writeFiles(t, d, files)
		return d
	}
	linked := dir(map[string]string{"go.mod": goMod, "a.go": "package a\n"})
	if err := os.Symlink("a.go", filepath.Join(linked, "b.go")); err != nil {
		t.Fatal(err)
	}
	// A link that is not a Go file is refused all the same.
	aside := dir(map[string]string{"go.mod": goMod})
	if err := os.Symlink("go.mod", filepath.Join(aside, "link")); err != nil {
		t.Fatal(err)
	}
	big := dir(map[string]string{"go.mod": goMod, "a.go": "package a\n//" + strings.Repeat("x", maxSource)})
	badConstraint := dir(map[string]string{"go.mod": goMod, "a.go": "package a\n"})
	if err := os.WriteFile(filepath.Join(badConstraint, "b.go"), []byte("//go:build &&\n\npackage a\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	closed := dir(map[string]string{"go.mod": goMod, "a/a.go": "package a\n"})
	closeDir(t, filepath.Join(closed, "a"))
	for name, root := range map[string]string{
		"a directory that cannot be read": closed,
		"gone":                            filepath.Join(t.TempDir(), "gone"), "a file": filepath.Join(linked, "a.go"), "a link": linked, "a link beside the code": aside,
		"no go.mod": dir(map[string]string{"a.go": "package a\n"}), "a big file": big,
		"a file whose constraints cannot be read": badConstraint,
	} {
		if _, err := readTree(root); err == nil {
			t.Errorf("%s: read", name)
		}
	}
}

func TestModulePath(t *testing.T) {
	for goModFile, want := range map[string]string{
		goMod: "example.test/m",
		"// a comment\nmodule \"example.test/q\" // why\r\ngo 1.27.0\r\n": "example.test/q",
		"go 1.27.0\n":                     "",
		"module (\n\texample.test/m\n)\n": "",
	} {
		if got := modulePath([]byte(goModFile)); got != want {
			t.Errorf("modulePath(%q) = %q, want %q", goModFile, got, want)
		}
	}
	read := module(t, nil)
	if got := read.packagePath("a/b"); got != "example.test/m/a/b" {
		t.Errorf("packagePath = %q", got)
	}
	if got := read.packagePath("."); got != "example.test/m" {
		t.Errorf("packagePath of the root = %q", got)
	}
	if got := (tree{}).packagePath("a"); got != "" {
		t.Errorf("packagePath with no module = %q", got)
	}
}

func FuzzModulePath(f *testing.F) {
	f.Add([]byte(goMod))
	f.Add([]byte("module \"x\""))
	f.Fuzz(func(t *testing.T, data []byte) {
		if got := modulePath(data); strings.ContainsAny(got, " \t\r\n\"") {
			t.Errorf("modulePath(%q) = %q", data, got)
		}
	})
}

func TestIsTestName(t *testing.T) {
	for name, want := range map[string]bool{
		"Fuzz": true, "FuzzX": true, "Fuzz_x": true, "Fuzz9": true, "Fuzzy": false, "Test": false, "fuzzX": false,
	} {
		if got := isTestName(name, "Fuzz"); got != want {
			t.Errorf("isTestName(%q) = %v", name, got)
		}
	}
}

func TestGoCommand(t *testing.T) {
	dir := t.TempDir()
	stdout, _, status, err := goCommand(context.Background(), dir, "env", "GOTOOLCHAIN")
	if err != nil || status != 0 || strings.TrimSpace(string(stdout)) == "" {
		t.Errorf("go env: %q, %d, %v", stdout, status, err)
	}
	_, stderr, status, err := goCommand(context.Background(), dir, "no-such-command")
	if err != nil || status == 0 || len(stderr) == 0 {
		t.Errorf("a failing command: %q, %d, %v", stderr, status, err)
	}
	if _, _, _, err := goCommand(context.Background(), filepath.Join(dir, "gone"), "env"); err == nil {
		t.Error("ran in a directory that is not there")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, _, err := goCommand(ctx, dir, "env"); err == nil {
		t.Error("ran after it was cancelled")
	}
}

func TestCappedWriteKeepsTheLimit(t *testing.T) {
	var c capped
	chunk := bytes.Repeat([]byte("x"), 1<<20)
	for range maxOutput / len(chunk) {
		if n, err := c.Write(chunk); n != len(chunk) || err != nil {
			t.Fatalf("Write = %d, %v", n, err)
		}
	}
	if c.over || c.buf.Len() != maxOutput {
		t.Fatalf("at the limit: over %v, %d bytes", c.over, c.buf.Len())
	}
	if n, err := c.Write([]byte("y")); n != 1 || err != nil || !c.over || c.buf.Len() != maxOutput {
		t.Fatalf("past the limit: %d, %v, over %v, %d bytes", n, err, c.over, c.buf.Len())
	}
}

func FuzzCappedWrite(f *testing.F) {
	f.Add([]byte("one"), []byte("two"))
	f.Fuzz(func(t *testing.T, first, second []byte) {
		var c capped
		for _, p := range [][]byte{first, second} {
			if n, err := c.Write(p); n != len(p) || err != nil {
				t.Errorf("Write(%q) = %d, %v", p, n, err)
			}
		}
		if want := append(append([]byte{}, first...), second...); !bytes.Equal(c.buf.Bytes(), want) || c.over {
			t.Errorf("kept %q, want %q", c.buf.Bytes(), want)
		}
	})
}
