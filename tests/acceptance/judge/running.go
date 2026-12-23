package judge

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// This file judges the two kinds of run that are not run-once to their end: a
// service, which says when it is ready and ends when it is told to
// (docs/ACCEPTANCE.md section 2.4), and a run that is killed, by the judge or by
// the program at a crash point (sections 5.5 and 6.5). Everything else holds for
// them as for any run: the environment, the process group, no race report, and
// nothing written in the working directory or HOME.

// Running is a program that was started and has not been judged to its end.
type Running struct {
	name    string
	cmd     *exec.Cmd
	scratch string
	stdout  *lineWatch
	stderr  *raceWatch
	limit   time.Duration
	left    func(home, tmp string) error // Program.Left
	heard   streams                      // searched for Program.Secrets

	exited  chan struct{} // closed when the program has ended
	waitErr error         // set before exited is closed

	mu    sync.Mutex
	ended bool // the run has been judged
}

// lineWatch keeps standard output and says when its first line is complete.
type lineWatch struct {
	mu    sync.Mutex
	buf   boundedBuffer
	first chan struct{}
	told  bool
}

func (w *lineWatch) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	n, err := w.buf.Write(p)
	if !w.told && bytes.IndexByte(p, '\n') >= 0 {
		w.told = true
		close(w.first)
	}
	return n, err
}

func (w *lineWatch) bytes() ([]byte, bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return bytes.Clone(w.buf.buf.Bytes()), w.buf.overflowed
}

// Spawn starts the program with exactly the arguments given, as
// docs/ACCEPTANCE.md section 2.2 says a program is run, and returns while it
// runs. The test must end the run with Terminate, Kill or Crashed; a run it does
// not end is killed when the test ends.
func (p Program) Spawn(t testing.TB, args ...string) *Running {
	t.Helper()
	r, err := p.launch(args...)
	if err != nil {
		t.Fatalf("starting %s %s: %v", filepath.Base(p.Path), strings.Join(args, " "), err)
		return nil
	}
	// After abandon, so that every run is searched whole, also one the test did
	// not end.
	t.Cleanup(func() { r.tellsNothing(t, "the end of the test") })
	t.Cleanup(r.abandon)
	return r
}

func (p Program) launch(args ...string) (*Running, error) {
	if !filepath.IsAbs(p.Path) {
		return nil, fmt.Errorf("program path %q is not absolute", p.Path)
	}
	scratch, err := os.MkdirTemp("", "judge-")
	if err != nil {
		return nil, fmt.Errorf("scratch directory: %w", err)
	}
	work, home, tmp := filepath.Join(scratch, "work"), filepath.Join(scratch, "home"), filepath.Join(scratch, "tmp")
	for _, dir := range []string{work, home, tmp} {
		if err := os.Mkdir(dir, 0o700); err != nil {
			return nil, errors.Join(fmt.Errorf("scratch directory: %w", err), os.RemoveAll(scratch))
		}
	}
	limit := p.Deadline
	if limit == 0 {
		limit = RunDeadline
	}
	proc := &Running{
		name: filepath.Base(p.Path) + " " + strings.Join(args, " "), scratch: scratch, limit: limit, left: p.Left,
		stdout: &lineWatch{buf: boundedBuffer{limit: MaxOutput}, first: make(chan struct{})},
		stderr: &raceWatch{}, exited: make(chan struct{}),
	}
	// The judge ends the process itself; no context does.
	proc.cmd = exec.CommandContext(context.Background(), p.Path, args...) //nolint:gosec // Running the program under test is this package's purpose.
	proc.cmd.Dir = work
	proc.cmd.Env = []string{"HOME=" + home, "TMPDIR=" + tmp, "GORACE=" + RaceSettings}
	proc.cmd.Stdout = proc.stdout
	proc.cmd.Stderr = proc.stderr
	proc.cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	proc.cmd.WaitDelay = p.Drain
	if proc.cmd.WaitDelay == 0 {
		proc.cmd.WaitDelay = pipeDelay
	}
	proc.searchFor(p.Secrets)
	if err := proc.cmd.Start(); err != nil {
		return nil, errors.Join(fmt.Errorf("the program cannot be started: %w", err), os.RemoveAll(scratch))
	}
	go func() {
		proc.waitErr = proc.cmd.Wait()
		close(proc.exited)
	}()
	return proc, nil
}

// signal sends a signal to the program, or with group to its process group.
func (r *Running) signal(sig syscall.Signal, group bool) error {
	pid := r.cmd.Process.Pid
	if group {
		pid = -pid
	}
	if err := syscall.Kill(pid, sig); err != nil && !errors.Is(err, syscall.ESRCH) {
		return err
	}
	return nil
}

// await waits for the program to end, under the run's deadline.
func (r *Running) await() error {
	ctx, cancel := context.WithTimeout(context.Background(), r.limit)
	defer cancel()
	select {
	case <-r.exited:
		return nil
	case <-ctx.Done():
		return fmt.Errorf("the program had not exited after %s", r.limit)
	}
}

// abandon kills what a test left running and removes its directories. It judges
// nothing.
func (r *Running) abandon() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.ended {
		return
	}
	r.ended = true
	// The test has already failed or is not interested; what cannot be removed
	// is left for the test directory's own cleanup.
	_ = r.signal(syscall.SIGKILL, true)
	_ = r.await()
	_ = os.RemoveAll(r.scratch)
}

// finish checks the rules every run keeps, once the program has ended, and
// removes its directories. It reports what broke, if anything did.
func (r *Running) finish() (err error) {
	defer func() {
		if leaked := r.heard.leak(); leaked != nil {
			err = leaked
		}
	}()
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.ended {
		return errors.New("the run has been judged already")
	}
	r.ended = true
	defer func() {
		if rmErr := removeScratch(r.scratch); rmErr != nil && err == nil {
			err = fmt.Errorf("remove scratch directory: %w", rmErr)
		}
	}()
	group := r.cmd.Process.Pid
	leftBehind := syscall.Kill(-group, 0) == nil
	if leftBehind {
		if err := r.signal(syscall.SIGKILL, true); err != nil {
			return fmt.Errorf("kill what the program left behind: %w", err)
		}
	}
	switch {
	case r.stderr.raced:
		return fmt.Errorf("the race detector reported a data race (%s)", r.cmd.ProcessState)
	case leftBehind:
		return errors.New("the program left a process running when it exited")
	case errors.Is(r.waitErr, exec.ErrWaitDelay):
		return errors.New("something still held the program's output open after it exited")
	}
	for _, dir := range []string{"work", "home"} {
		entries, err := os.ReadDir(filepath.Join(r.scratch, dir))
		if err != nil {
			return fmt.Errorf("the program's %s directory: %w", dir, err)
		}
		if len(entries) != 0 {
			return fmt.Errorf("the program wrote %q in its %s directory; it may write only to the paths it is "+
				"given and TMPDIR", entries[0].Name(), dir)
		}
	}
	if r.left != nil {
		if err := r.left(filepath.Join(r.scratch, "home"), filepath.Join(r.scratch, "tmp")); err != nil {
			return fmt.Errorf("what the program left: %w", err)
		}
	}
	return nil
}

// killedBySIGKILL reports whether the program ended by that signal.
func (r *Running) killedBySIGKILL() bool {
	status, ok := r.cmd.ProcessState.Sys().(syscall.WaitStatus)
	return ok && status.Signaled() && status.Signal() == syscall.SIGKILL
}

// searchFor has the streams of a run that has not started searched.
func (r *Running) searchFor(secrets *Secrets) { r.heard.listen(secrets, &r.stdout.buf, r.stderr) }

// tellsNothing fails the test if the run has written a secret so far.
func (r *Running) tellsNothing(t testing.TB, label string) {
	t.Helper()
	if leaked := r.heard.leak(); leaked != nil {
		t.Fatalf("%s: %s: %v", label, r.name, leaked)
	}
}

// said is what the program wrote, for a failure message. The program has ended.
func (r *Running) said() (text string) {
	defer func() {
		if leaked := r.heard.leak(); leaked != nil {
			text = leaked.Error()
		}
	}()
	out, _ := r.stdout.bytes()
	return fmt.Sprintf("standard output: %s\nstandard error: %s", shorten(out), r.stderr.text())
}

func (r *Running) fatal(t testing.TB, label string, err error) {
	t.Helper()
	select {
	case <-r.exited:
		t.Fatalf("%s: %s: %v\n%s", label, r.name, err, r.said())
	default:
		t.Fatalf("%s: %s: %v", label, r.name, err)
	}
}

// Ready waits for a service's readiness line (section 2.4): the first thing on
// standard output, one line holding a JSON object whose member "ready" is true.
// It returns the line.
func (r *Running) Ready(t testing.TB, label string) map[string]any {
	t.Helper()
	line, err := r.ready()
	// The error, or the caller, may show the line.
	r.tellsNothing(t, label)
	if err != nil {
		r.fatal(t, label, err)
	}
	return line
}

func (r *Running) ready() (map[string]any, error) {
	ctx, cancel := context.WithTimeout(context.Background(), r.limit)
	defer cancel()
	select {
	case <-r.stdout.first:
	case <-r.exited:
	case <-ctx.Done():
		return nil, fmt.Errorf("no readiness line within %s", r.limit)
	}
	select {
	case <-r.exited:
		if r.stderr.raced {
			return nil, fmt.Errorf("the race detector reported a data race (%s)", r.cmd.ProcessState)
		}
	default:
	}
	select {
	case <-r.stdout.first:
	default:
		return nil, fmt.Errorf("the program ended (%s) before it said it was ready", r.cmd.ProcessState)
	}
	out, _ := r.stdout.bytes()
	end := bytes.IndexByte(out, '\n')
	line, err := parseReady(out[:end+1])
	if err != nil {
		return nil, fmt.Errorf("the first line of standard output %s is not a readiness line: %w",
			shorten(out[:end+1]), err)
	}
	return line, nil
}

// parseReady reads a readiness line. Its member "ready" is the one value of a
// line that is not a string, an integer, an array or an object.
func parseReady(line []byte) (map[string]any, error) {
	const member = `"ready"`
	text := string(line)
	i := strings.Index(text, member)
	if i < 0 {
		return nil, errors.New(`no member "ready"`)
	}
	rest := strings.TrimLeft(text[i+len(member):], " \t\r")
	rest, ok := strings.CutPrefix(rest, ":")
	if !ok {
		return nil, errors.New(`no member "ready"`)
	}
	rest = strings.TrimLeft(rest, " \t\r")
	value, ok := strings.CutPrefix(rest, "true")
	if !ok {
		return nil, errors.New(`"ready" is not true`)
	}
	// With the value written as a string the line is read by the rules of any
	// other line.
	object, err := ParseLine([]byte(text[:len(text)-len(rest)] + `"true"` + value))
	if err != nil {
		return nil, err
	}
	if object["ready"] != "true" {
		return nil, errors.New(`"ready" is not a member of the object`)
	}
	object["ready"] = true
	return object, nil
}

// Terminate ends a service as section 2.4 says: it sends SIGTERM and expects
// exit status 0, nothing on standard output after the readiness line, and the
// common rules kept.
func (r *Running) Terminate(t testing.TB, label string) {
	t.Helper()
	if err := r.terminate(); err != nil {
		r.fatal(t, label, err)
	}
}

func (r *Running) terminate() error {
	select {
	case <-r.exited:
		return fmt.Errorf("the program ended on its own (%s) while it should have served", r.cmd.ProcessState)
	default:
	}
	if err := r.signal(syscall.SIGTERM, false); err != nil {
		return fmt.Errorf("send SIGTERM: %w", err)
	}
	if err := r.await(); err != nil {
		return err
	}
	status := r.cmd.ProcessState.ExitCode()
	out, overflowed := r.stdout.bytes()
	if err := r.finish(); err != nil {
		return err
	}
	switch {
	case status != Accepted:
		return fmt.Errorf("after SIGTERM the program ended with %s, want exit status 0", r.cmd.ProcessState)
	case overflowed || bytes.Count(out, []byte("\n")) != 1 || out[len(out)-1] != '\n':
		return errors.New("something follows the readiness line on standard output")
	}
	return nil
}

// Kill kills the program's process group with SIGKILL while it runs: the death
// the judge brings about. A program that had ended by itself fails the test.
func (r *Running) Kill(t testing.TB, label string) {
	t.Helper()
	if err := r.kill(); err != nil {
		r.fatal(t, label, err)
	}
}

func (r *Running) kill() error {
	select {
	case <-r.exited:
		return fmt.Errorf("the program ended on its own (%s) before the judge could kill it", r.cmd.ProcessState)
	default:
	}
	if err := r.signal(syscall.SIGKILL, true); err != nil {
		return fmt.Errorf("kill the program: %w", err)
	}
	if err := r.await(); err != nil {
		return err
	}
	if !r.killedBySIGKILL() {
		return fmt.Errorf("the program ended on its own (%s) before the judge could kill it", r.cmd.ProcessState)
	}
	return r.finish()
}

// Crashed runs the program with the arguments and expects it to end by SIGKILL
// of its own, as a crash point does (section 6.5): no output and nothing else.
func (p Program) Crashed(t testing.TB, label string, args ...string) {
	t.Helper()
	r := p.Spawn(t, args...)
	if err := r.crashed(); err != nil {
		r.fatal(t, label, err)
	}
}

func (r *Running) crashed() error {
	if err := r.await(); err != nil {
		return err
	}
	killed := r.killedBySIGKILL()
	out, overflowed := r.stdout.bytes()
	if err := r.finish(); err != nil {
		return err
	}
	switch {
	case !killed:
		return fmt.Errorf("the program ended with %s; at its crash point it kills itself with SIGKILL",
			r.cmd.ProcessState)
	case overflowed || len(out) != 0:
		return errors.New("a program that stops at a crash point writes nothing, but this one wrote output")
	}
	return nil
}
