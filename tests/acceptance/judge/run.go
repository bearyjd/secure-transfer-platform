package judge

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

const (
	// RaceSettings is the GORACE every program runs under (docs/ACCEPTANCE.md
	// section 2.2): a data race ends the program with status 66, and a program
	// that exits with status 0 does not wait a second first.
	RaceSettings = "halt_on_error=1 exitcode=66 atexit_sleep_ms=0"
	// RunDeadline is how long a run-once invocation may take.
	RunDeadline = 60 * time.Second
	// MaxOutput is the most a program may write to standard output.
	MaxOutput = 1 << 20

	// Accepted and Refused are the only two exit statuses that are answers.
	Accepted = 0
	Refused  = 3

	// pipeDelay is how long after the program has exited something may still
	// hold its output open before the run fails for it.
	pipeDelay = 10 * time.Second
	// raceMarker is how the race detector starts a report.
	raceMarker = "WARNING: DATA RACE"
	// stderrKept is how much of each end of standard error is kept for
	// failure messages.
	stderrKept = 8 << 10
)

// Program is an executable that is judged from outside.
type Program struct {
	// Path is the executable, absolute.
	Path string
	// Deadline is how long one run may take; zero means RunDeadline. Drain is
	// how long after the program has exited something may still hold its output
	// open before the run fails for it; zero means pipeDelay. Only the judge's
	// own tests shorten them.
	Deadline time.Duration
	Drain    time.Duration
	// Left, when set, is shown the HOME and TMPDIR of a run that has ended and
	// kept the common rules, a killed one included, before they are removed. An
	// error fails the run.
	Left func(home, tmp string) error
	// Secrets are what the program may not write to standard output or standard
	// error, whole: a run that does fails, however it ends. Build makes an empty
	// set for each call, which a test adds to before a run can see a secret.
	Secrets *Secrets
}

// Result is an answer: a run that kept every common rule.
type Result struct {
	// Status is Accepted or Refused.
	Status int
	// Line is the one JSON object on standard output.
	Line map[string]any
	// Stderr is what the program wrote there, shortened. Nothing in it is
	// judged but a race report and the program's secrets; it is kept for
	// failure messages.
	Stderr string
}

// Run runs the program once with exactly the arguments given and returns its
// answer. A run that breaks a common rule fails the test: it is never a
// refusal.
func (p Program) Run(t testing.TB, args ...string) Result {
	t.Helper()
	result, err := p.Invoke(t.Context(), args...)
	if err != nil {
		t.Fatalf("running %s %s: %v", filepath.Base(p.Path), strings.Join(args, " "), err)
	}
	return result
}

// Invoke runs the program once, as docs/ACCEPTANCE.md section 2.2 says: in a
// new empty working directory, with empty standard input and exactly HOME,
// TMPDIR and GORACE in its environment, in a process group of its own. It
// returns the answer, or an error saying which common rule the run broke.
func (p Program) Invoke(ctx context.Context, args ...string) (result Result, err error) {
	if !filepath.IsAbs(p.Path) {
		return Result{}, fmt.Errorf("program path %q is not absolute", p.Path)
	}
	scratch, err := os.MkdirTemp("", "judge-")
	if err != nil {
		return Result{}, fmt.Errorf("scratch directory: %w", err)
	}
	defer func() {
		if rmErr := removeScratch(scratch); rmErr != nil && err == nil {
			result, err = Result{}, fmt.Errorf("remove scratch directory: %w", rmErr)
		}
	}()
	work, home, tmp := filepath.Join(scratch, "work"), filepath.Join(scratch, "home"), filepath.Join(scratch, "tmp")
	for _, dir := range []string{work, home, tmp} {
		if err := os.Mkdir(dir, 0o700); err != nil {
			return Result{}, fmt.Errorf("scratch directory: %w", err)
		}
	}

	limit := p.Deadline
	if limit == 0 {
		limit = RunDeadline
	}
	runCtx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()

	stdout := &boundedBuffer{limit: MaxOutput}
	stderr := &raceWatch{}
	cmd := exec.CommandContext(runCtx, p.Path, args...) //nolint:gosec // Running the program under test is this package's purpose.
	cmd.Dir = work
	cmd.Env = []string{"HOME=" + home, "TMPDIR=" + tmp, "GORACE=" + RaceSettings}
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = p.Drain
	if cmd.WaitDelay == 0 {
		cmd.WaitDelay = pipeDelay
	}

	var heard streams
	heard.listen(p.Secrets, stdout, stderr)
	defer func() {
		// Whatever else is wrong, which may be shown with the streams.
		if leaked := heard.leak(); leaked != nil {
			result, err = Result{}, leaked
		}
	}()
	if err := cmd.Start(); err != nil {
		return Result{}, fmt.Errorf("the program cannot be started: %w", err)
	}
	waitErr := cmd.Wait()
	// A process of the group that is still there would do work after the run:
	// a run-once program has finished everything when it exits.
	group := cmd.Process.Pid
	leftBehind := syscall.Kill(-group, 0) == nil
	if leftBehind {
		if err := syscall.Kill(-group, syscall.SIGKILL); err != nil && !errors.Is(err, syscall.ESRCH) {
			return Result{}, fmt.Errorf("kill what the program left behind: %w", err)
		}
	}

	said := stderr.text()
	fail := func(format string, a ...any) (Result, error) {
		return Result{}, fmt.Errorf("%s\nstandard output: %s\nstandard error: %s",
			fmt.Sprintf(format, a...), shorten(stdout.buf.Bytes()), said)
	}
	switch {
	case stderr.raced:
		return fail("the race detector reported a data race (%s)", cmd.ProcessState)
	case ctx.Err() != nil:
		return fail("the test ended while the program ran: %v", ctx.Err())
	case errors.Is(runCtx.Err(), context.DeadlineExceeded):
		return fail("the program had not exited after %s", limit)
	case leftBehind:
		return fail("the program left a process running when it exited")
	case errors.Is(waitErr, exec.ErrWaitDelay):
		return fail("something still held the program's output open %s after it exited", cmd.WaitDelay)
	}
	var exit *exec.ExitError
	if waitErr != nil && !errors.As(waitErr, &exit) {
		return fail("waiting for the program: %v", waitErr)
	}
	status := cmd.ProcessState.ExitCode()
	if status != Accepted && status != Refused {
		return fail("the program ended with %s; only exit status 0 (accepted) and 3 (refused) are answers", cmd.ProcessState)
	}
	if stdout.overflowed {
		return fail("standard output is longer than %d bytes", MaxOutput)
	}
	line, err := ParseLine(stdout.buf.Bytes())
	if err != nil {
		return fail("exit status %d, but standard output is not the one line expected: %v", status, err)
	}
	for _, dir := range []struct{ name, path string }{{"working directory", work}, {"HOME", home}} {
		entries, err := os.ReadDir(dir.path)
		if errors.Is(err, fs.ErrNotExist) {
			return fail("the program removed its %s", dir.name)
		}
		if err != nil {
			return Result{}, fmt.Errorf("read the program's %s: %w", dir.name, err)
		}
		if len(entries) != 0 {
			return fail("the program wrote %q in its %s; it may write only to the paths it is given and TMPDIR",
				entries[0].Name(), dir.name)
		}
	}
	if p.Left != nil {
		if err := p.Left(home, tmp); err != nil {
			return fail("what the program left: %v", err)
		}
	}
	return Result{Status: status, Line: line, Stderr: said}, nil
}

// removeScratch removes a run's directories. They are usually empty, which is
// quickest to remove one by one.
func removeScratch(scratch string) error {
	for _, dir := range []string{"work", "home", "tmp", ""} {
		if err := syscall.Rmdir(filepath.Join(scratch, dir)); err != nil {
			return os.RemoveAll(scratch)
		}
	}
	return nil
}

// boundedBuffer keeps up to limit bytes and remembers whether there were more.
type boundedBuffer struct {
	buf        bytes.Buffer
	limit      int
	overflowed bool
	heard      *overheard // is told everything, if set
}

func (b *boundedBuffer) Write(p []byte) (int, error) {
	b.heard.hear(p)
	n := len(p)
	if room := b.limit - b.buf.Len(); n > room {
		b.overflowed = true
		p = p[:max(room, 0)]
	}
	if _, err := b.buf.Write(p); err != nil {
		return 0, err
	}
	return n, nil
}

// raceWatch reads standard error, however long: it notes a race report wherever
// it is, also across two writes, and keeps the start and the end.
type raceWatch struct {
	head, tail []byte
	carry      []byte
	total      int
	raced      bool
	heard      *overheard // is told everything, if set
}

func (w *raceWatch) Write(p []byte) (int, error) {
	w.heard.hear(p)
	if !w.raced {
		joined := append(append([]byte(nil), w.carry...), p...)
		w.raced = bytes.Contains(joined, []byte(raceMarker))
		w.carry = append(w.carry[:0], joined[max(len(joined)-len(raceMarker)+1, 0):]...)
	}
	w.total += len(p)
	rest := p
	if room := stderrKept - len(w.head); room > 0 {
		take := min(room, len(rest))
		w.head = append(w.head, rest[:take]...)
		rest = rest[take:]
	}
	w.tail = append(w.tail, rest...)
	if len(w.tail) > stderrKept {
		w.tail = append(w.tail[:0], w.tail[len(w.tail)-stderrKept:]...)
	}
	return len(p), nil
}

func (w *raceWatch) text() string {
	if w.total == 0 {
		return "(empty)"
	}
	if w.total > len(w.head)+len(w.tail) {
		return string(w.head) + "\n[...]\n" + string(w.tail)
	}
	return string(w.head) + string(w.tail)
}

// shorten renders output for a failure message.
func shorten(b []byte) string {
	const most = 2000
	if len(b) == 0 {
		return "(empty)"
	}
	if len(b) > most {
		return fmt.Sprintf("%q... (%d bytes)", b[:most], len(b))
	}
	return fmt.Sprintf("%q", b)
}
