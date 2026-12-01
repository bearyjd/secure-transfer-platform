package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	// maxOutput is the most one go command may print.
	maxOutput = 32 << 20
	// acceptanceDir holds the acceptance tests, and acceptanceTests names
	// them, as the Makefile's ACCEPTANCE_TESTS does: they judge code and
	// fail until it lands, so only make verify-acceptance runs them.
	acceptanceDir   = "tests/acceptance"
	acceptanceTests = "^Test_AT_[0-9]+$"
)

// limits bounds one run of a package's tests.
type limits struct {
	// baseline is the longest the tests of a package may take as it is.
	baseline time.Duration
	// A run with an edit may take factor times as long as the slowest run
	// without one, at least floor and at most baseline.
	floor  time.Duration
	factor int
	// build is allowed beyond the tests' own time, for building them and for
	// the go command to stop a test that does not stop itself.
	build time.Duration
	// memory is the most data, in bytes, a test binary and each process it
	// starts may map, so that an edit that allocates without end fails its run
	// and does not take the machine with it.
	memory uint64
}

func standardLimits() limits {
	return limits{
		baseline: 10 * time.Minute, floor: time.Minute, factor: 10, build: 6 * time.Minute, memory: 4 << 30,
	}
}

// editTimeout is how long the tests may run with an edit, in whole seconds,
// given the longest they ran without one.
func (l limits) editTimeout(slowest time.Duration) time.Duration {
	allowed := max(l.floor, time.Duration(l.factor)*slowest)
	if rest := allowed % time.Second; rest != 0 {
		allowed += time.Second - rest
	}
	return min(l.baseline, allowed)
}

// goRunner runs the go command in dir, with env added to the environment, and
// returns what it printed on standard output, then on standard error, and its
// exit status. An error means there is no status to go by.
type goRunner func(ctx context.Context, dir string, env []string, args ...string) (stdout, stderr []byte, status int, err error)

// capped keeps the first maxOutput bytes written to it and notes that there
// were more.
type capped struct {
	buf  bytes.Buffer
	over bool
}

func (c *capped) Write(p []byte) (int, error) {
	if room := maxOutput - c.buf.Len(); len(p) > room {
		c.over = true
		c.buf.Write(p[:room])
	} else {
		c.buf.Write(p)
	}
	return len(p), nil
}

// goCommand runs the toolchain's go command in a process group of its own,
// and ends whatever is left of the group when it is done: a test that was cut
// short may leave processes behind.
func goCommand(ctx context.Context, dir string, env []string, args ...string) ([]byte, []byte, int, error) {
	cmd := exec.CommandContext(ctx, "go", args...) //nolint:gosec // G204: the program is fixed; the arguments are built here, no shell
	cmd.Dir = dir
	cmd.Env = append(cmd.Environ(), env...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	endGroup := func() error {
		// The group has the number of its first process.
		if err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL); err != nil && !errors.Is(err, syscall.ESRCH) {
			return fmt.Errorf("end the process group: %w", err)
		}
		return nil
	}
	cmd.Cancel = endGroup
	// A process a test leaves behind must not hold the output open for ever.
	cmd.WaitDelay = 10 * time.Second
	var stdout, stderr capped
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Start(); err != nil {
		return nil, nil, 0, fmt.Errorf("start go %s: %w", strings.Join(args, " "), err)
	}
	err := cmd.Wait()
	if kerr := endGroup(); kerr != nil {
		return nil, nil, 0, kerr
	}
	if ctx.Err() != nil {
		return nil, nil, 0, fmt.Errorf("go %s did not finish: %w", strings.Join(args, " "), ctx.Err())
	}
	if stdout.over || stderr.over {
		return nil, nil, 0, fmt.Errorf("go %s printed more than %d bytes", strings.Join(args, " "), maxOutput)
	}
	var exit *exec.ExitError
	switch {
	case err == nil, errors.Is(err, exec.ErrWaitDelay):
		// With ErrWaitDelay the command itself exited with status 0.
		return stdout.buf.Bytes(), stderr.buf.Bytes(), 0, nil
	case errors.As(err, &exit) && exit.ExitCode() > 0:
		return stdout.buf.Bytes(), stderr.buf.Bytes(), exit.ExitCode(), nil
	}
	return nil, nil, 0, fmt.Errorf("go %s: %w", strings.Join(args, " "), err)
}

// outcome is what a run of a package's tests, or the lack of one, says about
// an edit.
type outcome int

const (
	// survived: the tests ran and passed.
	survived outcome = iota
	// killed: the test binary was run and failed.
	killed
	// timedOut: the test binary was run and stopped for running too long,
	// which is a failure too.
	timedOut
	// unbuilt: the tests did not build.
	unbuilt
	// noVerdict: neither a pass nor a failure of the tests can be read.
	noVerdict
	// unseen: nothing was run, since no run could have told the difference.
	unseen
)

// kills reports whether the outcome counts the edit as killed.
func (o outcome) kills() bool { return o == killed || o == timedOut }

// ran is what one run said.
type ran struct {
	outcome outcome
	// elapsed is how long the tests ran, if they passed.
	elapsed time.Duration
	// printed is the text a reader wants to see.
	printed string
}

// readRun reads what go test -json of one package printed on standard output,
// with its exit status. Only the go command's own events decide: what a test
// prints arrives inside them, as text.
func readRun(stdout []byte, status int) ran {
	var started, passed, failed, broken, timeout bool
	var r ran
	var printed strings.Builder
	for line := range strings.SplitSeq(string(stdout), "\n") {
		var ev struct {
			Action, Package, Test, Output, FailedBuild string
			Elapsed                                    float64
		}
		if !strings.HasPrefix(line, "{") || json.Unmarshal([]byte(line), &ev) != nil || ev.Action == "" {
			if line != "" {
				printed.WriteString(line + "\n")
			}
			continue
		}
		// The lines that say a test started or passed are left out.
		if text := strings.TrimLeft(ev.Output, " "); !strings.HasPrefix(text, "=== ") && !strings.HasPrefix(text, "--- PASS") {
			printed.WriteString(ev.Output)
		}
		// The two ways a test that ran too long is stopped: by its own
		// timer, and by the go command's.
		timeout = timeout || strings.HasPrefix(ev.Output, "panic: test timed out after ") ||
			strings.HasPrefix(ev.Output, "*** Test killed")
		broken = broken || ev.Action == "build-fail" || ev.FailedBuild != ""
		if ev.Test != "" || ev.Package == "" {
			continue
		}
		switch ev.Action {
		case "start":
			started = true
		case "pass", "skip":
			// A package is skipped when it has no test to run.
			passed = true
			r.elapsed = time.Duration(ev.Elapsed * float64(time.Second))
		case "fail":
			failed = true
		}
	}
	r.printed = printed.String()
	switch {
	case broken:
		r.outcome = unbuilt
	case status == 0 && passed && !failed:
		r.outcome = survived
	case status != 0 && started && failed && !passed:
		r.outcome = killed
		if timeout {
			r.outcome = timedOut
		}
	default:
		r.outcome = noVerdict
	}
	return r
}

// runner runs the tests of packages of the tree at root, with or without an
// edit, in directories under work.
type runner struct {
	goTool     goRunner
	root, work string
	jobs       int
	limits     limits
}

// removeAll removes a directory, whatever permissions a test left on the
// directories in it.
func removeAll(dir string) error {
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || !d.IsDir() {
			return nil //nolint:nilerr // what cannot be read here, RemoveAll reports
		}
		return os.Chmod(p, 0o700) //nolint:gosec // G302: a directory of this run, for its owner only
	})
	if err != nil {
		return fmt.Errorf("make %s removable: %w", dir, err)
	}
	if err := os.RemoveAll(dir); err != nil {
		return fmt.Errorf("remove %s: %w", dir, err)
	}
	return nil
}

// test runs the tests of the package in dir once, allowed the given time, with
// the edit m made if it is not nil. The edited file is put over the original
// for the build alone (go test -overlay), so the tree is not written. Each run
// has a temporary directory of its own, removed after it.
func (r runner) test(ctx context.Context, dir string, m *mutant, source []byte, allowed time.Duration) (result ran, err error) {
	// The names are short: a test that makes a socket in its temporary
	// directory has little room for the path.
	run, err := os.MkdirTemp(r.work, "r")
	if err != nil {
		return ran{}, fmt.Errorf("create a directory to run in: %w", err)
	}
	defer func() {
		if rerr := removeAll(run); rerr != nil && err == nil {
			result, err = ran{}, rerr
		}
	}()
	tmp := filepath.Join(run, "t")
	if err := os.Mkdir(tmp, 0o700); err != nil {
		return ran{}, fmt.Errorf("create a temporary directory: %w", err)
	}
	// Runs side by side share the processors, so that their builds together
	// stay within the container's limit on processes: a thread that cannot be
	// started would read as a failing test.
	args := []string{"test", "-json", "-vet=off", "-count=1", "-failfast", "-timeout", allowed.String(),
		fmt.Sprintf("-p=%d", max(1, runtime.NumCPU()/max(1, r.jobs))),
		"-exec", fmt.Sprintf("prlimit --data=%d", r.limits.memory)}
	if m != nil {
		edited := filepath.Join(run, path.Base(m.file))
		if err := os.WriteFile(edited, m.apply(source), 0o600); err != nil {
			return ran{}, fmt.Errorf("write the edited file: %w", err)
		}
		data, err := json.Marshal(map[string]any{
			"Replace": map[string]string{filepath.Join(r.root, filepath.FromSlash(m.file)): edited},
		})
		if err != nil {
			return ran{}, fmt.Errorf("encode the build overlay: %w", err)
		}
		overlay := filepath.Join(run, "overlay.json")
		if err := os.WriteFile(overlay, data, 0o600); err != nil {
			return ran{}, fmt.Errorf("write the build overlay: %w", err)
		}
		args = append(args, "-overlay="+overlay)
	}
	if dir == acceptanceDir || strings.HasPrefix(dir, acceptanceDir+"/") {
		args = append(args, "-skip", acceptanceTests)
	}
	ctx, cancel := context.WithTimeout(ctx, allowed+r.limits.build)
	defer cancel()
	stdout, stderr, status, err := r.goTool(ctx, r.root, []string{"TMPDIR=" + tmp}, append(args, pattern(dir))...)
	if err != nil {
		return ran{}, fmt.Errorf("run the tests of %s: %w", dir, err)
	}
	result = readRun(stdout, status)
	result.printed += string(stderr)
	return result, nil
}

// many calls f for each number under n, at most jobs at a time, and returns
// the results in order. The first failure stops the calls still to come.
func (r runner) many(ctx context.Context, n int, f func(ctx context.Context, i int) (ran, error)) ([]ran, error) {
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	results := make([]ran, n)
	next := make(chan int)
	var wg sync.WaitGroup
	for range max(1, min(r.jobs, n)) {
		wg.Go(func() {
			for i := range next {
				if ctx.Err() != nil {
					continue
				}
				result, err := f(ctx, i)
				if err != nil {
					// Only the first cause is kept.
					cancel(err)
					continue
				}
				results[i] = result
			}
		})
	}
	for i := range n {
		next <- i
	}
	close(next)
	wg.Wait()
	if err := context.Cause(ctx); err != nil {
		return nil, err
	}
	return results, nil
}
