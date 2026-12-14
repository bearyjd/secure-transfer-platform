package judge_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/judge"
)

const probePackage = "./tests/acceptance/fake/probe"

func TestMain(m *testing.M) {
	code := m.Run()
	if err := judge.Cleanup(); err != nil {
		os.Exit(1)
	}
	os.Exit(code)
}

func probe(t testing.TB) judge.Program { return judge.Build(t, probePackage) }

func TestInvokeAccepts(t *testing.T) {
	t.Parallel()
	p := probe(t)
	for _, c := range []struct {
		name   string
		args   []string
		status int
		want   map[string]any
	}{
		{"accepted", []string{"answer", "0", "{\"a\":\"b\"}\n"}, 0, map[string]any{"a": "b"}},
		{"refused", []string{"answer", "3", "{\"code\":\"X\"}\n"}, 3, map[string]any{"code": "X"}},
		{"white space and order are free", []string{"answer", "0", " { \"b\" : 2 ,\t\"a\" : [ ] }\r\n"}, 0,
			map[string]any{"a": []any{}, "b": 2}},
		{"exactly the longest line", []string{"long", "1048576"}, 0,
			map[string]any{"a": strings.Repeat("x", judge.MaxOutput-9)}},
		{"a child it waited for", []string{"child", "waited"}, 0, map[string]any{}},
		{"a file in TMPDIR", []string{"write", "tmp"}, 0, map[string]any{}},
		{"much on standard error", []string{"chatter", "100000"}, 0, map[string]any{}},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			result := p.Run(t, c.args...)
			if err := result.Expect(c.status, c.want); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// TestInvokeFails shows that every way of breaking a common rule is a failure
// and never an answer.
func TestInvokeFails(t *testing.T) {
	t.Parallel()
	p := probe(t)
	for _, c := range []struct {
		name     string
		args     []string
		deadline time.Duration
		want     string
	}{
		{"status 1", []string{"answer", "1", "{}\n"}, 0, "only exit status 0"},
		{"status 2", []string{"answer", "2", "{}\n"}, 0, "only exit status 0"},
		{"status 4", []string{"answer", "4", "{}\n"}, 0, "only exit status 0"},
		{"killed by a signal", []string{"kill"}, 0, "only exit status 0"},
		{"panic", []string{"panic"}, 0, "only exit status 0"},
		{"data race then acceptance", []string{"race", "0"}, 0, "data race"},
		{"data race then refusal", []string{"race", "3"}, 0, "data race"},
		{"a race report with status 0", []string{"report"}, 0, "data race"},
		{"never exits", []string{"hang"}, time.Second, "had not exited after 1s"},
		{"leaves a child holding the output", []string{"child", "held"}, 0, "left a process running"},
		{"leaves a detached child", []string{"child", "detached"}, 0, "left a process running"},
		{"writes in the working directory", []string{"write", "cwd"}, 0, "in its working directory"},
		{"writes in HOME", []string{"write", "home"}, 0, "in its HOME"},
		{"removes the working directory", []string{"remove-cwd"}, 0, "removed its working directory"},
		{"too long", []string{"long", "1048577"}, 0, "longer than"},
		{"no output", []string{"answer", "0", ""}, 0, "nothing was written"},
		{"refusal with no output", []string{"answer", "3", ""}, 0, "nothing was written"},
		{"no newline", []string{"answer", "0", "{}"}, 0, "no newline"},
		{"two lines", []string{"answer", "0", "{}\n{}\n"}, 0, "more than one line"},
		{"an empty line before", []string{"answer", "0", "\n{}\n"}, 0, "more than one line"},
		{"text after the object", []string{"answer", "0", "{} x\n"}, 0, "follows"},
		{"two objects", []string{"answer", "0", "{}{}\n"}, 0, "follows"},
		{"an array", []string{"answer", "0", "[]\n"}, 0, "not a JSON object"},
		{"a duplicate member", []string{"answer", "0", "{\"a\":1,\"a\":1}\n"}, 0, "appears twice"},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			q := p
			q.Deadline = c.deadline
			if c.name == "leaves a child holding the output" {
				// The probe's child holds the output until it is killed.
				q.Drain = time.Second
			}
			result, err := q.Invoke(t.Context(), c.args...)
			if err == nil {
				t.Fatalf("answered %d %v, want a failure", result.Status, result.Line)
			}
			if !strings.Contains(err.Error(), c.want) {
				t.Fatalf("failed with %q, want a failure saying %q", err, c.want)
			}
		})
	}
}

func TestInvokeRefusesARelativePath(t *testing.T) {
	t.Parallel()
	if _, err := (judge.Program{Path: "probe"}).Invoke(t.Context()); err == nil {
		t.Fatal("a relative program path ran")
	}
	missing := judge.Program{Path: filepath.Join(t.TempDir(), "no-such-program")}
	if _, err := missing.Invoke(t.Context()); err == nil || !strings.Contains(err.Error(), "cannot be started") {
		t.Fatalf("a missing program: %v", err)
	}
}

func TestEnvironmentArgumentsAndDirectories(t *testing.T) {
	t.Parallel()
	result := probe(t).Run(t, "describe", "verify", "--a", "b c", "", "--now", "0")
	line := result.Line
	args, ok := line["args"].([]any)
	if !ok || !slices.Equal(args, []any{"verify", "--a", "b c", "", "--now", "0"}) {
		t.Fatalf("arguments reached the program as %v", line["args"])
	}
	env, ok := line["env"].([]any)
	if !ok || len(env) != 3 {
		t.Fatalf("environment: %v", line["env"])
	}
	directories, ok := line["directories"].([]any)
	if !ok || len(directories) != 3 {
		t.Fatalf("directories: %v", line["directories"])
	}
	work, home, tmp := directories[0], directories[1], directories[2]
	if work == home || work == tmp || home == tmp {
		t.Fatalf("working directory %v, HOME %v and TMPDIR %v must differ", work, home, tmp)
	}
	wantEnv := []string{"GORACE=halt_on_error=1 exitcode=66 atexit_sleep_ms=0"}
	for _, name := range []struct {
		name string
		dir  any
	}{{"HOME", home}, {"TMPDIR", tmp}} {
		dir, ok := name.dir.(string)
		if !ok {
			t.Fatalf("%s is %v", name.name, name.dir)
		}
		wantEnv = append(wantEnv, name.name+"="+dir)
		if _, err := os.Stat(dir); !os.IsNotExist(err) {
			t.Fatalf("%s %s is still there after the run: %v", name.name, dir, err)
		}
	}
	var got []string
	for _, e := range env {
		s, ok := e.(string)
		if !ok {
			t.Fatalf("environment: %v", env)
		}
		got = append(got, s)
	}
	slices.Sort(got)
	slices.Sort(wantEnv)
	if !slices.Equal(got, wantEnv) {
		t.Fatalf("environment %q, want %q", got, wantEnv)
	}
	for name, want := range map[string]string{"stdin": "0", "entries": "0", "leader": "1"} {
		if n, ok := line[name].(json.Number); !ok || n.String() != want {
			t.Fatalf("%s is %v, want %s", name, line[name], want)
		}
	}
}

func TestBuildFailureFailsTheTest(t *testing.T) {
	t.Parallel()
	verdict := judge.Record(t, func(r testing.TB) {
		judge.Build(r, "./tests/acceptance/fake/there-is-no-such-program")
		r.Error("the build went on")
	})
	if !verdict.Failed || len(verdict.Messages) != 1 {
		t.Fatalf("verdict %+v", verdict)
	}
	for _, want := range []string{"go build -race", "there-is-no-such-program", "directory not found"} {
		if !strings.Contains(verdict.Text(), want) {
			t.Errorf("the failure does not show %q:\n%s", want, verdict.Text())
		}
	}
	// A package that is not a program builds into something that cannot run.
	p := judge.Build(t, "./tests/acceptance/judge")
	if _, err := p.Invoke(t.Context()); err == nil {
		t.Fatal("a package that is not package main answered")
	}
}

func TestBuildIsMadeOnce(t *testing.T) {
	t.Parallel()
	first, second := probe(t), probe(t)
	if first.Path != second.Path || !filepath.IsAbs(first.Path) {
		t.Fatalf("builds at %q and %q", first.Path, second.Path)
	}
}

func TestModuleRoot(t *testing.T) {
	t.Parallel()
	root, err := judge.ModuleRoot()
	if err != nil {
		t.Fatal(err)
	}
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if cwd != filepath.Join(root, "tests", "acceptance", "judge") {
		t.Fatalf("module root %q from %q", root, cwd)
	}
}
