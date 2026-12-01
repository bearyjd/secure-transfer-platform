package main

import (
	"archive/tar"
	"bytes"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// exportRepo is a repository of its own that holds a copy of
// scripts/export-tree.py, which reads the repository it is part of.
type exportRepo struct {
	t   *testing.T
	dir string
}

func newExportRepo(t *testing.T) exportRepo {
	t.Helper()
	script, err := os.ReadFile(filepath.Join("..", "..", "scripts", "export-tree.py"))
	if err != nil {
		t.Fatalf("read the export script: %v", err)
	}
	r := exportRepo{t: t, dir: writeTree(t, map[string]string{"scripts/export-tree.py": string(script)})}
	r.git("", "init", "-q")
	return r
}

// git runs git in the repository, with no configuration but the repository's,
// and returns what it printed, without the last newline.
func (r exportRepo) git(stdin string, args ...string) string {
	r.t.Helper()
	cmd := exec.CommandContext(r.t.Context(), "git", args...) //nolint:gosec // G204: the program is fixed; the arguments are the test's own
	cmd.Dir = r.dir
	cmd.Env = append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL="+os.DevNull,
		"GIT_AUTHOR_NAME=a", "GIT_AUTHOR_EMAIL=",
		"GIT_COMMITTER_NAME=c", "GIT_COMMITTER_EMAIL=")
	cmd.Stdin = strings.NewReader(stdin)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		r.t.Fatalf("git %v: %v\n%s", args, err, stderr.String())
	}
	return strings.TrimSuffix(string(out), "\n")
}

// commit commits what the index holds and returns the commit's id.
func (r exportRepo) commit() string {
	r.t.Helper()
	r.git("", "commit", "-q", "--allow-empty", "-m", "c")
	return r.git("", "rev-parse", "HEAD")
}

// export runs the script and returns what it wrote to each output and its exit
// status.
func (r exportRepo) export(args ...string) (stdout []byte, stderr string, status int) {
	r.t.Helper()
	argv := append([]string{"-I", filepath.Join(r.dir, "scripts", "export-tree.py")}, args...)
	cmd := exec.CommandContext(r.t.Context(), "python3", argv...) //nolint:gosec // G204: the program is fixed; the arguments are the test's own
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	err := cmd.Run()
	var exit *exec.ExitError
	switch {
	case err == nil:
	case errors.As(err, &exit) && exit.ExitCode() > 0:
		status = exit.ExitCode()
	default:
		r.t.Fatalf("run the export script: %v\n%s", err, errOut.String())
	}
	return out.Bytes(), errOut.String(), status
}

type exported struct {
	body string
	mode int64
}

// readStream reads an export: the entries by name, and the names in order.
func readStream(t *testing.T, stream []byte) (map[string]exported, []string) {
	t.Helper()
	entries, names := map[string]exported{}, []string{}
	tr := tar.NewReader(bytes.NewReader(stream))
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return entries, names
		}
		if err != nil {
			t.Fatalf("read the stream: %v", err)
		}
		if h.Typeflag != tar.TypeReg {
			t.Fatalf("%s is not a regular file: type %c", h.Name, h.Typeflag)
		}
		body, err := io.ReadAll(tr)
		if err != nil {
			t.Fatalf("read %s: %v", h.Name, err)
		}
		entries[h.Name] = exported{body: string(body), mode: h.Mode}
		names = append(names, h.Name)
	}
}

// Each commit's files come out as git holds them, whatever its attributes or a
// replace ref say, whatever the working tree holds, and the mark of a whole
// stream comes last.
func TestExportTree(t *testing.T) {
	t.Parallel()
	r := newExportRepo(t)
	write := func(name, body string, mode os.FileMode) {
		t.Helper()
		path := filepath.Join(r.dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		if err := os.WriteFile(path, []byte(body), mode); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}
	write("a/kept_test.go", "package a\n", 0o600)
	r.git("", "add", "-A")
	first := r.commit()
	write(".gitattributes", "a/hidden_test.go export-ignore\n*.txt text eol=crlf\n*.id ident\n", 0o600)
	write("a/hidden_test.go", "package a\n", 0o600)
	write("a/lines.txt", "one\ntwo\n", 0o600)
	write("a/x.id", "$Id$\n", 0o600)
	write("a/run.sh", "#!/bin/sh\n", 0o700)
	write("a/empty", "", 0o600)
	write("a/spa ce and \u00e9", "\x00\xff\n", 0o600)
	r.git("", "add", "-A")
	second := r.commit()
	// Neither a replace ref nor an uncommitted change shows.
	original := r.git("", "rev-parse", second+":a/lines.txt")
	other := r.git("forged\n", "hash-object", "-w", "--stdin")
	r.git("", "replace", original, other)
	write("a/lines.txt", "uncommitted\n", 0o600)
	write("a/untracked_test.go", "package a\n", 0o600)

	stream, stderr, status := r.export("fork="+first, "head="+second)
	if status != 0 {
		t.Fatalf("status %d:\n%s", status, stderr)
	}
	got, names := readStream(t, stream)
	script := got["fork/scripts/export-tree.py"].body
	want := map[string]exported{
		"fork/scripts/export-tree.py": {script, 0o644},
		"fork/a/kept_test.go":         {"package a\n", 0o644},
		"head/scripts/export-tree.py": {script, 0o644},
		"head/.gitattributes":         {"a/hidden_test.go export-ignore\n*.txt text eol=crlf\n*.id ident\n", 0o644},
		"head/a/kept_test.go":         {"package a\n", 0o644},
		"head/a/hidden_test.go":       {"package a\n", 0o644},
		"head/a/lines.txt":            {"one\ntwo\n", 0o644},
		"head/a/x.id":                 {"$Id$\n", 0o644},
		"head/a/run.sh":               {"#!/bin/sh\n", 0o755},
		"head/a/empty":                {"", 0o644},
		"head/a/spa ce and \u00e9":    {"\x00\xff\n", 0o644},
		"complete":                    {"", 0o644},
	}
	for name, w := range want {
		if g, ok := got[name]; !ok || g != w {
			t.Errorf("%s: %+v, present %t; want %+v", name, g, ok, w)
		}
	}
	if len(names) != len(want) || names[len(names)-1] != "complete" {
		t.Fatalf("entries %q, want %d with complete last", names, len(want))
	}
	for _, line := range []string{
		"verify-red: fork is " + first + ", 2 file(s)",
		"verify-red: head is " + second + ", 9 file(s)",
	} {
		if !strings.Contains(stderr, line+"\n") {
			t.Errorf("no line %q in:\n%s", line, stderr)
		}
	}
}

// What cannot be exported whole is not exported at all: nothing is written,
// even when an earlier commit of the same run is good.
func TestExportTreeRefuses(t *testing.T) {
	t.Parallel()
	r := newExportRepo(t)
	r.git("", "add", "-A")
	good := r.commit()
	blob := r.git("x\n", "hash-object", "-w", "--stdin")
	// withEntry commits the good tree with one more entry in the index.
	withEntry := func(mode, object, path string) string {
		t.Helper()
		r.git("", "read-tree", good)
		r.git("", "update-index", "--add", "--cacheinfo", mode+","+object+","+path)
		return r.commit()
	}
	link := withEntry("120000", blob, "a/link")
	module := withEntry("160000", good, "sub")
	// The index refuses a path through .git; a tree object can still name one.
	inner := r.git("100644 blob "+blob+"\tconfig\n", "mktree")
	dotGit := r.git("", "commit-tree", "-m", "c", r.git("040000 tree "+inner+"\t.GIT\n", "mktree"))
	empty := r.git("", "commit-tree", "-m", "c", r.git("", "mktree"))
	tree := r.git("", "rev-parse", good+"^{tree}")

	for name, c := range map[string]struct {
		args   []string
		status int
		why    string
	}{
		"no arguments":          {nil, 2, "usage:"},
		"no commit":             {[]string{"fork"}, 2, "usage:"},
		"an empty commit name":  {[]string{"fork="}, 2, "usage:"},
		"a name twice":          {[]string{"fork=" + good, "fork=" + good}, 1, "must be distinct plain words"},
		"the name of the mark":  {[]string{"complete=" + good}, 1, "must be distinct plain words"},
		"a name that is a path": {[]string{"../x=" + good}, 1, "must be distinct plain words"},
		"no such commit":        {[]string{"fork=" + good, "head=nothing"}, 1, "could not export"},
		"an option as a commit": {[]string{"fork=--all"}, 1, "could not export"},
		"a range":               {[]string{"fork=" + good + ".." + link}, 1, "could not export"},
		"a tree":                {[]string{"fork=" + tree}, 1, "could not export"},
		"a blob":                {[]string{"fork=" + blob}, 1, "could not export"},
		"a link":                {[]string{"fork=" + good, "head=" + link}, 1, "'a/link' is not a regular file (mode 120000)"},
		"a submodule":           {[]string{"fork=" + good, "head=" + module}, 1, "'sub' is not a regular file (mode 160000)"},
		"a path through .git":   {[]string{"fork=" + good, "head=" + dotGit}, 1, "'.GIT/config' is not a plain path"},
		"a commit of no files":  {[]string{"fork=" + good, "head=" + empty}, 1, "holds no files"},
	} {
		stream, stderr, status := r.export(c.args...)
		if status != c.status || len(stream) != 0 || !strings.Contains(stderr, c.why) {
			t.Errorf("%s: status %d, %d bytes written, want status %d, none and %q; stderr:\n%s",
				name, status, len(stream), c.status, c.why, stderr)
		}
	}
}
