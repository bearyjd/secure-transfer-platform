package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const (
	goMod    = "module example.test/m\n\ngo 1.27.0\n"
	forkID   = "1111111111111111111111111111111111111111"
	headID   = "2222222222222222222222222222222222222222"
	noChange = `{"base":"origin/main","fork":"` + forkID + `","head":"` + headID + `","uncommitted":0,"changed":{}}`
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

// fakeGo stands in for the go command: it records what it was asked and
// answers with what it is given. Asked for a coverage profile, it writes
// profile there, unless that is empty.
type fakeGo struct {
	calls   [][]string
	stdout  string
	stderr  string
	status  int
	err     error
	profile string
}

func (f *fakeGo) run(_ context.Context, _ string, args ...string) ([]byte, []byte, int, error) {
	f.calls = append(f.calls, args)
	for _, a := range args {
		if name, ok := strings.CutPrefix(a, "-coverprofile="); ok && f.profile != "" {
			if err := os.WriteFile(name, []byte(f.profile), 0o600); err != nil {
				return nil, nil, 0, err
			}
		}
	}
	return []byte(f.stdout), []byte(f.stderr), f.status, f.err
}

// onceGo runs the go command once for each tree and package asked for, and
// answers the same question again with what that run printed and recorded: the
// cases of a test judge different changes of the same trees.
func onceGo(t testing.TB) goRunner {
	t.Helper()
	type answer struct {
		stdout, stderr, profile []byte
		status                  int
	}
	answers := map[string]answer{}
	return func(ctx context.Context, dir string, args ...string) ([]byte, []byte, int, error) {
		question := []string{dir}
		profile := ""
		for _, a := range args {
			if name, ok := strings.CutPrefix(a, "-coverprofile="); ok {
				profile = name
			} else {
				question = append(question, a)
			}
		}
		if profile == "" {
			return nil, nil, 0, errors.New("onceGo answers only for a coverage run")
		}
		key := strings.Join(question, "\x00")
		if a, ok := answers[key]; ok {
			return a.stdout, a.stderr, a.status, os.WriteFile(profile, a.profile, 0o600)
		}
		stdout, stderr, status, err := goCommand(ctx, dir, args...)
		if err != nil {
			return nil, nil, 0, err
		}
		recorded, err := os.ReadFile(profile)
		if err != nil {
			return nil, nil, 0, err
		}
		answers[key] = answer{stdout: stdout, stderr: stderr, status: status, profile: recorded}
		return stdout, stderr, status, nil
	}
}

// said runs check with a report and returns what it printed.
func said(t testing.TB, check func(r *report) (bool, error)) (string, bool, error) {
	t.Helper()
	var out bytes.Buffer
	r := &report{out: &out}
	passed, err := check(r)
	if r.err != nil {
		t.Fatal(r.err)
	}
	return out.String(), passed, err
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
