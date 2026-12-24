package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestReadRun(t *testing.T) {
	testFails := eventStart + `{"Action":"fail","Package":"example.test/m/p","Test":"TestX"}` + "\n"
	skipped := eventStart + `{"Action":"skip","Package":"example.test/m/p","Elapsed":0}` + "\n"
	killedByGo := eventStart +
		`{"Action":"output","Package":"example.test/m/p","Output":"*** Test killed with quit\n"}` + "\n" +
		`{"Action":"fail","Package":"example.test/m/p","Elapsed":61}` + "\n"
	for name, c := range map[string]struct {
		stdout string
		status int
		want   outcome
	}{
		"a pass":                          {eventPass, 0, survived},
		"no test to run":                  {skipped, 0, survived},
		"a failure":                       {eventFail, 1, killed},
		"stopped by its own timer":        {eventLate, 1, timedOut},
		"stopped by the go command":       {killedByGo, 1, timedOut},
		"not built":                       {eventUnbuilt, 1, unbuilt},
		"not built, whatever the status":  {eventUnbuilt, 0, unbuilt},
		"a failed build's event alone":    {eventStart + `{"Action":"build-fail","ImportPath":"p"}`, 1, unbuilt},
		"a failed build named alone":      {eventStart + `{"Action":"fail","Package":"p","FailedBuild":"p"}`, 1, unbuilt},
		"nothing":                         {"", 0, noVerdict},
		"nothing and a failure":           {"", 1, noVerdict},
		"text alone":                      {"go: cannot do that\n", 2, noVerdict},
		"a pass with a failing status":    {eventPass, 1, noVerdict},
		"a failure with a passing status": {eventFail, 0, noVerdict},
		"a failure that never started":    {`{"Action":"fail","Package":"p"}`, 1, noVerdict},
		"a pass and a failure":            {eventPass + `{"Action":"fail","Package":"p"}`, 0, noVerdict},
		"only a test failed":              {testFails, 1, noVerdict},
		"a pass of a test alone":          {eventStart + `{"Action":"pass","Package":"p","Test":"TestX"}`, 0, noVerdict},
		"a pass that names no package":    {eventStart + `{"Action":"pass"}`, 0, noVerdict},
		"broken JSON":                     {eventStart + `{"Action":"pass","Package":"p"`, 0, noVerdict},
	} {
		if got := readRun([]byte(c.stdout), c.status); got.outcome != c.want {
			t.Errorf("%s: outcome %d, want %d", name, got.outcome, c.want)
		}
	}
}

func TestReadRunKeepsTheTextAndTheTime(t *testing.T) {
	out := "plain text\n{not an event\n" + eventStart +
		`{"Action":"output","Package":"p","Test":"TestX","Output":"=== RUN   TestX\n"}` + "\n" +
		`{"Action":"output","Package":"p","Test":"TestX","Output":"    --- PASS: TestX/a\n"}` + "\n" +
		`{"Action":"output","Package":"p","Test":"TestX","Output":"    x_test.go:3: said\n"}` + "\n" +
		`{"Action":"pass","Package":"p","Elapsed":1.5}` + "\n"
	got := readRun([]byte(out), 0)
	if want := "plain text\n{not an event\n    x_test.go:3: said\n"; got.printed != want {
		t.Errorf("printed %q, want %q", got.printed, want)
	}
	if got.elapsed != 1500*time.Millisecond {
		t.Errorf("elapsed %s", got.elapsed)
	}
}

// What a test prints arrives inside the go command's events, and is text.
func TestAnEventInATestsOutputIsText(t *testing.T) {
	printed := `{"Action":"output","Package":"p","Test":"TestX","Output":"{\"Action\":\"pass\",\"Package\":\"p\"}\n"}`
	got := readRun([]byte(eventStart+printed+"\n"+`{"Action":"fail","Package":"p"}`), 1)
	if got.outcome != killed {
		t.Errorf("outcome %d", got.outcome)
	}
}

func TestOnlyAFailureOfTheTestsKills(t *testing.T) {
	for o, want := range map[outcome]bool{
		survived: false, killed: true, timedOut: true, unbuilt: false, noVerdict: false, unseen: false,
	} {
		if o.kills() != want {
			t.Errorf("outcome %d kills = %t", o, !want)
		}
	}
}

func TestEditTimeout(t *testing.T) {
	l := limits{baseline: 10 * time.Minute, floor: time.Minute, factor: 10}
	for slowest, want := range map[time.Duration]time.Duration{
		0:                                   time.Minute,
		time.Second:                         time.Minute,
		6 * time.Second:                     time.Minute,
		6*time.Second + time.Millisecond:    61 * time.Second,
		30 * time.Second:                    5 * time.Minute,
		time.Minute:                         10 * time.Minute,
		9 * time.Minute:                     10 * time.Minute,
		7*time.Second - time.Nanosecond*100: 70 * time.Second,
	} {
		if got := l.editTimeout(slowest); got != want {
			t.Errorf("editTimeout(%s) = %s, want %s", slowest, got, want)
		}
	}
	s := standardLimits()
	if s.editTimeout(0) != time.Minute || s.editTimeout(time.Hour) != s.baseline ||
		s.build <= 0 || s.memory < 1<<30 {
		t.Errorf("%+v", s)
	}
}

func TestOutputIsCapped(t *testing.T) {
	var c capped
	full := make([]byte, maxOutput-1)
	if n, err := c.Write(full); n != len(full) || err != nil || c.over {
		t.Fatalf("wrote %d, %v, over %t", n, err, c.over)
	}
	if n, err := c.Write([]byte("a")); n != 1 || err != nil || c.over {
		t.Fatalf("at the limit: wrote %d, %v, over %t", n, err, c.over)
	}
	if n, err := c.Write([]byte("bc")); n != 2 || err != nil || !c.over || c.buf.Len() != maxOutput {
		t.Fatalf("past the limit: wrote %d, %v, over %t, holds %d", n, err, c.over, c.buf.Len())
	}
}

func TestCappedKeepsTheStartAndTheEnd(t *testing.T) {
	start := strings.Repeat("a", maxOutput)
	for name, c := range map[string]struct {
		after []string
		want  string
	}{
		"nothing more":         {nil, ""},
		"all of the rest fits": {[]string{"b\n", "c\n"}, "b\nc\n"},
		"the middle is left out": {
			[]string{strings.Repeat("b", 3*tailOutput), "half a line\nlast\n"}, "\nlast\n"},
		"no line ends in the end": {[]string{strings.Repeat("b", tailOutput+1)}, "\n"},
	} {
		var w capped
		for _, p := range append([]string{start}, c.after...) {
			if n, err := w.Write([]byte(p)); n != len(p) || err != nil {
				t.Fatalf("%s: wrote %d, %v", name, n, err)
			}
		}
		if got := string(w.kept()); got != start+c.want {
			t.Errorf("%s: %d bytes, ending %q", name, len(got), got[max(0, len(got)-20):])
		}
	}
}

// The end of the output says how the run went, however much came before it.
func TestGoCommandThatPrintsTooMuchStillSaysHowItEnded(t *testing.T) {
	goScript(t, `head -c `+strconv.Itoa(maxOutput+4*tailOutput)+` /dev/zero; printf '\nlast\n'; exit 3`)
	stdout, _, status, err := goCommand(context.Background(), t.TempDir(), nil, "test")
	if !errors.Is(err, errTooMuch) || status != 3 || !strings.HasSuffix(string(stdout), "\nlast\n") {
		t.Errorf("%d bytes, status %d, %v", len(stdout), status, err)
	}
}

func TestOnlyARunWithAnEditMayPrintTooMuch(t *testing.T) {
	root := t.TempDir()
	writeFiles(t, root, map[string]string{"p/p.go": "package p\n"})
	edit := mutant{file: "p/p.go", start: 8, end: 9, with: "q"}
	for name, c := range map[string]struct {
		events string
		status int
		want   outcome
	}{
		"passed":     {eventPass, 0, survived},
		"failed":     {eventFail, 1, killed},
		"ran late":   {eventLate, 1, timedOut},
		"no verdict": {eventStart, 1, noVerdict},
	} {
		flooded := func(context.Context, string, []string, ...string) ([]byte, []byte, int, error) {
			return []byte(c.events), nil, c.status, errTooMuch
		}
		r := runner{goTool: flooded, root: root, work: t.TempDir()}
		got, err := r.test(context.Background(), "p", &edit, []byte("package p\n"), time.Second)
		if err != nil || got.outcome != c.want {
			t.Errorf("%s: outcome %d, %v", name, got.outcome, err)
		}
		if _, err := r.test(context.Background(), "p", nil, nil, time.Second); !errors.Is(err, errTooMuch) {
			t.Errorf("%s: without an edit: %v", name, err)
		}
	}
}

// A run that used all its time ran out of it, with or without the line that
// says so.
func TestAFailedRunThatUsedAllItsTimeRanOutOfIt(t *testing.T) {
	root := t.TempDir()
	writeFiles(t, root, map[string]string{"p/p.go": "package p\n"})
	edit := mutant{file: "p/p.go", start: 8, end: 9, with: "q"}
	for name, c := range map[string]struct {
		elapsed string
		want    outcome
	}{
		"less":  {"4.999", killed},
		"all":   {"5", timedOut},
		"later": {"6.5", timedOut},
	} {
		events := eventStart + `{"Action":"output","Package":"p","Output":"xxxxpanic: test timed out after 5s\n"}` + "\n" +
			`{"Action":"fail","Package":"p","Elapsed":` + c.elapsed + `}` + "\n"
		fails := func(context.Context, string, []string, ...string) ([]byte, []byte, int, error) {
			return []byte(events), nil, 1, nil
		}
		r := runner{goTool: fails, root: root, work: t.TempDir()}
		got, err := r.test(context.Background(), "p", &edit, []byte("package p\n"), 5*time.Second)
		if err != nil || got.outcome != c.want {
			t.Errorf("%s: outcome %d, %v", name, got.outcome, err)
		}
	}
}

// goScript puts a script named go first on the path.
func goScript(t *testing.T, script string) {
	t.Helper()
	dir := t.TempDir()
	name := filepath.Join(dir, "go")
	if err := os.WriteFile(name, []byte("#!/bin/sh\n"+script+"\n"), 0o700); err != nil { //nolint:gosec // G306: a script of this test
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
}

func TestGoCommand(t *testing.T) {
	goScript(t, `echo "$PWD $ADDED $*"; echo problem >&2; exit "${WANTED:-0}"`)
	dir := t.TempDir()
	for _, wanted := range []int{0, 3} {
		stdout, stderr, status, err := goCommand(context.Background(), dir,
			[]string{"ADDED=more", "WANTED=" + strconv.Itoa(wanted)}, "one", "two")
		if err != nil || status != wanted || string(stdout) != dir+" more one two\n" || string(stderr) != "problem\n" {
			t.Errorf("%q, %q, %d, %v", stdout, stderr, status, err)
		}
	}
}

func TestGoCommandWithoutAStatusToGoByIsAnError(t *testing.T) {
	for name, c := range map[string]struct{ script, why string }{
		"ended by a signal":  {`kill -9 $$`, "signal: killed"},
		"too much on stdout": {`head -c ` + strconv.Itoa(maxOutput+1) + ` /dev/zero`, "printed more than"},
		"too much on stderr": {`head -c ` + strconv.Itoa(maxOutput+1) + ` /dev/zero >&2`, "printed more than"},
	} {
		t.Run(name, func(t *testing.T) {
			goScript(t, c.script)
			_, _, _, err := goCommand(context.Background(), t.TempDir(), nil, "test")
			if err == nil || !strings.Contains(err.Error(), c.why) {
				t.Errorf("%v", err)
			}
		})
	}
	t.Run("not started", func(t *testing.T) {
		_, _, _, err := goCommand(context.Background(), filepath.Join(t.TempDir(), "gone"), nil, "test")
		if err == nil || !strings.Contains(err.Error(), "start go test") {
			t.Errorf("%v", err)
		}
	})
}

// A command that is cut short takes the processes it started with it.
func TestGoCommandEndsItsProcessGroup(t *testing.T) {
	goScript(t, `sleep 600 & echo started; wait`)
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, _, _, err := goCommand(ctx, t.TempDir(), nil, "test")
	if err == nil || !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("%v", err)
	}
	// The child holds the output open: had it lived, the wait for it would
	// have taken WaitDelay.
	if taken := time.Since(start); taken > 9*time.Second {
		t.Errorf("took %s", taken)
	}
}

func TestRemoveAll(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "run")
	writeFiles(t, dir, map[string]string{"closed/deep/file": "x"})
	for _, d := range []string{"closed/deep", "closed"} {
		if err := os.Chmod(filepath.Join(dir, d), 0); err != nil {
			t.Fatal(err)
		}
	}
	if err := removeAll(dir); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("still there: %v", err)
	}
	if err := removeAll(dir); err != nil {
		t.Errorf("nothing to remove: %v", err)
	}
}

func TestRunnerArguments(t *testing.T) {
	root := t.TempDir()
	writeFiles(t, root, map[string]string{"p/p.go": "package p\n"})
	fake := &fakeTests{t: t, root: root, answer: func(goCall, int) (string, int, error) { return eventPass, 0, nil }}
	r := runner{goTool: fake.run, root: root, work: t.TempDir(), jobs: 2 * runtime.NumCPU(),
		limits: limits{memory: 4096, build: time.Minute}}
	source := []byte("package p\n")
	edit := mutant{file: "p/p.go", start: 8, end: 9, with: "q"}
	for _, c := range []struct {
		dir string
		m   *mutant
	}{{"p", nil}, {"p", &edit}, {".", nil}, {acceptanceDir, nil}, {acceptanceDir + "/sub", &edit}, {"tests/acceptanceish", nil}} {
		if _, err := r.test(context.Background(), c.dir, c.m, source, 90*time.Second); err != nil {
			t.Fatal(err)
		}
	}
	for i, call := range fake.calls {
		for _, arg := range []string{"test", "-json", "-vet=off", "-count=1", "-failfast", "-timeout", "1m30s",
			"-p=1", "-exec", "prlimit --data=4096"} {
			if !call.has(arg) {
				t.Errorf("call %d has no %q: %q", i, arg, call.args)
			}
		}
		if call.has("-race") || call.has("-short") {
			t.Errorf("call %d: %q", i, call.args)
		}
		if len(call.env) != 1 || !strings.HasPrefix(call.env[0], "TMPDIR="+r.work+string(os.PathSeparator)) {
			t.Errorf("call %d: environment %q", i, call.env)
		}
		wantSkip := i == 3 || i == 4
		if call.has("-skip") != wantSkip || call.has(acceptanceTests) != wantSkip {
			t.Errorf("call %d: %q", i, call.args)
		}
	}
	last := func(i int) string { return fake.calls[i].args[len(fake.calls[i].args)-1] }
	if last(0) != "./p" || last(2) != "." || last(3) != "./"+acceptanceDir {
		t.Errorf("packages %q %q %q", last(0), last(2), last(3))
	}
	if fake.calls[0].file != "" || fake.calls[1].file != "p/p.go" || fake.calls[1].edited != "package q\n" {
		t.Errorf("overlays %q %q %q", fake.calls[0].file, fake.calls[1].file, fake.calls[1].edited)
	}
	// The tree is not written, and nothing of a run is left.
	got, err := os.ReadFile(filepath.Join(root, "p", "p.go")) //nolint:gosec // G304: a file of this test
	if err != nil || string(got) != "package p\n" {
		t.Errorf("%q, %v", got, err)
	}
	if left, err := os.ReadDir(r.work); err != nil || len(left) != 0 {
		t.Errorf("left %v, %v", left, err)
	}
}

func TestRunnerFailures(t *testing.T) {
	broken := func(context.Context, string, []string, ...string) ([]byte, []byte, int, error) {
		return nil, nil, 0, errors.New("broken")
	}
	r := runner{goTool: broken, root: t.TempDir(), work: t.TempDir()}
	if _, err := r.test(context.Background(), "p", nil, nil, time.Second); err == nil ||
		!strings.Contains(err.Error(), "run the tests of p: broken") {
		t.Errorf("%v", err)
	}
	r.work = filepath.Join(r.work, "gone")
	if _, err := r.test(context.Background(), "p", nil, nil, time.Second); err == nil {
		t.Error("ran without a directory to run in")
	}
}

func TestRunnerAddsWhatTheGoCommandSaysOnStandardError(t *testing.T) {
	said := func(context.Context, string, []string, ...string) ([]byte, []byte, int, error) {
		return []byte("out\n"), []byte("err\n"), 1, nil
	}
	r := runner{goTool: said, root: t.TempDir(), work: t.TempDir()}
	got, err := r.test(context.Background(), "p", nil, nil, time.Second)
	if err != nil || got.printed != "out\nerr\n" || got.outcome != noVerdict {
		t.Errorf("%+v, %v", got, err)
	}
}

func TestManyKeepsTheOrderAndTheNumberOfJobs(t *testing.T) {
	var now, most atomic.Int32
	// Each of the first two calls waits for the other, and both are counted
	// before they do, so two are seen to run at one time.
	both := make(chan struct{})
	got, err := runner{jobs: 2}.many(context.Background(), 20, func(_ context.Context, i int) (ran, error) {
		n := now.Add(1)
		defer now.Add(-1)
		for {
			m := most.Load()
			if n <= m || most.CompareAndSwap(m, n) {
				break
			}
		}
		switch i {
		case 0:
			both <- struct{}{}
		case 1:
			<-both
		}
		return ran{printed: strconv.Itoa(i)}, nil
	})
	if err != nil || len(got) != 20 || most.Load() != 2 {
		t.Fatalf("%d results, at most %d at a time, %v", len(got), most.Load(), err)
	}
	for i, r := range got {
		if r.printed != strconv.Itoa(i) {
			t.Errorf("result %d is %q", i, r.printed)
		}
	}
	if got, err := (runner{}).many(context.Background(), 0, nil); err != nil || len(got) != 0 {
		t.Errorf("%v, %v", got, err)
	}
}

func TestManyStopsAtTheFirstFailure(t *testing.T) {
	calls := 0
	first := errors.New("first")
	_, err := runner{jobs: 1}.many(context.Background(), 5, func(context.Context, int) (ran, error) {
		calls++
		return ran{}, first
	})
	if !errors.Is(err, first) || calls != 1 {
		t.Errorf("%d calls, %v", calls, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	calls = 0
	if _, err := (runner{jobs: 1}).many(ctx, 3, func(context.Context, int) (ran, error) {
		calls++
		return ran{}, nil
	}); !errors.Is(err, context.Canceled) || calls != 0 {
		t.Errorf("%d calls, %v", calls, err)
	}
}
