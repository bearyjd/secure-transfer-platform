// Command verifyred checks that the tests a change adds are red first: each
// must fail on base and pass on the branch (make verify-red).
//
//	verifyred -side branch|base -fork DIR -head DIR -work DIR
//
// DIR of -fork holds the tree where the change left base, DIR of -head the
// branch's tree, and -work a directory that does not exist yet, for the copy
// the tests run in. Each side runs on its own, so that nothing the branch
// side builds or writes is seen by the base side when make runs them in
// separate containers.
//
// A test the change adds is a Test or Fuzz function, or an Example with an
// output comment, in a _test.go file, that the same package of the same
// directory did not have at the fork. A test moved between files of one
// package is not added; a renamed one, or one moved to another directory, is.
// Benchmarks and TestMain are not tests that pass or fail, and are not
// judged.
//
//   - branch: the copy is the branch's tree. Each added test is run on its
//     own and must report a pass, with nothing in it failing or skipped.
//   - base: the copy is the fork's tree with the branch's test code in place
//     of its own: every _test.go file, everything under a testdata/
//     directory and everything under tests/. Each added test must report a
//     failure, or not compile there. Where a package does not compile, the
//     declarations of the branch's test code that the compiler reports are
//     taken out, and the imports of packages that are not there, until it
//     compiles; so a test that would pass on base cannot hide behind another
//     that does not compile. A test is "does not build on base" only if it
//     was itself taken out.
//
// Anything else fails: a skip, no result at all (an exit, a timeout, a panic
// outside the test's goroutine), a TestMain or init that does not compile on
// base, a build error outside the branch's test code, one name declared by
// both packages of a directory, and a Python test the change adds, which this
// check cannot judge.
//
// This reads results from a process that runs the change's own code, so it
// finds mistakes, not a change that sets out to forge its results (decision
// D-32). A test that does not compile on base counts as failing there however
// little it asserts.
//
// Each finding is one line, "<file>:<line>: <rule>: <message>", with <file>
// relative to the repository root. The exit status is 0 when there is no
// finding, 1 when there is one, and 2 when the check could not run: a check
// that cannot run fails, it never passes.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"
)

const (
	sideBranch = "branch"
	sideBase   = "base"
)

// testTimeout is the longest one added test may run. A test that is still
// running then has no result.
const testTimeout = 5 * time.Minute

// options is what one run is asked to do.
type options struct {
	side, fork, head, work string
	// race runs the tests with the race detector, as make verify does.
	race    bool
	timeout time.Duration
}

// finding is one reason the change is not red first, at one place.
type finding struct {
	file string
	line int
	rule string
	msg  string
}

func (f finding) String() string {
	return fmt.Sprintf("%s:%d: %s: %s", f.file, f.line, f.rule, f.msg)
}

// report writes the run's output and keeps its findings. The first write
// that fails is kept: a verdict that cannot be written is not a pass.
type report struct {
	out      io.Writer
	err      error
	findings []finding
}

func (r *report) say(format string, a ...any) {
	if r.err == nil {
		_, r.err = fmt.Fprintf(r.out, format+"\n", a...)
	}
}

// quoteLines is how much of a command's output is shown with a finding.
const quoteLines = 40

// quote shows the end of what a command printed. Every line is marked, so
// that nothing the change's code prints can read as a line of this check's.
func (r *report) quote(text string) {
	lines := strings.Split(strings.TrimRight(text, "\n"), "\n")
	if len(lines) > quoteLines {
		r.say("  | ...")
		lines = lines[len(lines)-quoteLines:]
	}
	for _, l := range lines {
		r.say("  | %s", strings.ReplaceAll(l, "\r", " "))
	}
}

func (r *report) find(t testDecl, rule, msg string) {
	r.findings = append(r.findings, finding{file: t.file, line: t.line, rule: rule, msg: t.name + " " + msg})
}

func main() {
	os.Exit(run(context.Background(), os.Args[1:], os.Stdout, os.Stderr))
}

// run parses the command line, judges one side and returns the exit status.
func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	o := options{race: true, timeout: testTimeout}
	flags := flag.NewFlagSet("verifyred", flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.StringVar(&o.side, "side", "", "branch or base")
	flags.StringVar(&o.fork, "fork", "", "directory holding the tree where the change left base")
	flags.StringVar(&o.head, "head", "", "directory holding the branch's tree")
	flags.StringVar(&o.work, "work", "", "directory to create and run the tests in")
	if err := flags.Parse(args); err != nil {
		return 2
	}
	var status int
	var err error
	if flags.NArg() > 0 {
		err = fmt.Errorf("unexpected argument %q", flags.Arg(0))
	} else {
		status, err = judge(ctx, o, goCommand, stdout)
	}
	if err != nil {
		// The status is 2 whether or not this can be written.
		_, _ = fmt.Fprintf(stderr, "verify-red: cannot run: %v\n", err)
		return 2
	}
	return status
}

// judge judges one side: 0 when every added test did what that side asks, 1
// when there is a finding, and an error when it could not tell.
func judge(ctx context.Context, o options, goTool goRunner, stdout io.Writer) (int, error) {
	if o.side != sideBranch && o.side != sideBase {
		return 2, fmt.Errorf("-side must be %s or %s, not %q", sideBranch, sideBase, o.side)
	}
	if o.fork == "" || o.head == "" || o.work == "" {
		return 2, errors.New("usage: verifyred -side branch|base -fork DIR -head DIR -work DIR")
	}
	fork, err := discover(o.fork, o.race)
	if err != nil {
		return 2, fmt.Errorf("read the fork's tests: %w", err)
	}
	head, err := discover(o.head, o.race)
	if err != nil {
		return 2, fmt.Errorf("read the branch's tests: %w", err)
	}
	added := addedTests(fork.tests, head.tests)
	r := &report{out: stdout}
	if o.side == sideBranch {
		// Reported once, by one side.
		for _, p := range addedPython(fork.python, head.python) {
			r.findings = append(r.findings, finding{file: p.file, line: p.line, rule: "red-first-not-judged",
				msg: p.name + " is a Python test added by the change; verify-red judges Go tests only"})
		}
	}
	r.say("verify-red: %s: %d Go test(s) added by the change", o.side, len(added))
	if len(added) > 0 {
		if err := buildWork(o); err != nil {
			return 2, fmt.Errorf("make the %s copy: %w", o.side, err)
		}
		s := &session{options: o, goTool: goTool, report: r, removed: map[string]map[string]string{}}
		if err := s.run(ctx, added, ambiguous(head.tests)); err != nil {
			return 2, err
		}
	}
	slices.SortStableFunc(r.findings, func(a, b finding) int {
		if c := strings.Compare(a.file, b.file); c != 0 {
			return c
		}
		return a.line - b.line
	})
	for _, f := range r.findings {
		r.say("%s", f)
	}
	switch {
	case len(r.findings) > 0:
		r.say("verify-red: %s: %d finding(s)", o.side, len(r.findings))
	case len(added) == 0:
		r.say("verify-red: %s: no Go tests added by the change; nothing to check", o.side)
	case o.side == sideBranch:
		r.say("verify-red: %s: %d added test(s), each passes", o.side, len(added))
	default:
		r.say("verify-red: %s: %d added test(s), each fails", o.side, len(added))
	}
	if r.err != nil {
		return 2, fmt.Errorf("write the result: %w", r.err)
	}
	if len(r.findings) > 0 {
		return 1, nil
	}
	return 0, nil
}
