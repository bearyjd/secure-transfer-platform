// Command mutation is the mutation check of a change (make verify-mutation).
//
//	mutation -input DIR [-jobs N]
//
// DIR holds what scripts/quality-input.py wrote on the host: fork/, the tree
// where the change left base, head/, the tree of the change's commit, and
// request.json, which names the two commits.
//
// A mutant is a copy of the change's code with one small edit (mutate.go lists
// the edits). The tests of the edited function's own package are run against
// each: a mutant they fail on is killed, one they pass on survives. At least
// killFloor percent of the mutants of the functions the change adds or changes
// must be killed (decision D-29, provisional, ADR 0013). The figure is one for
// the whole change. Every surviving mutant is printed.
//
// Which functions count is in changed.go, and how a run is judged in run.go. In
// short:
//
//   - a function or method with a body, and a package variable holding a
//     function literal, that the fork did not have with the same code,
//     comments and layout apart, in a file that is not a test file;
//   - an edit that is faulted only for leaving a local variable, an import or
//     a label unused is run with a blank use of the variable, a blank import or
//     without the label (repair.go); one with only such soft faults that cannot
//     be written so that it builds survives;
//   - any other edit that does not parse or that the type checker rejects is
//     not a mutant and is not counted. A function of which no mutant can be
//     made is named; if it had edits and all were rejected, or its package has
//     no test, it counts as one survivor, and if there was nothing in it to
//     edit and its package has a test, it is not counted;
//   - a mutant that runs out of time is killed, and is printed;
//   - a run with an edit that prints more than maxOutput is judged by the start
//     and the end of what it printed; a run without an edit that does, is an
//     error;
//   - a mutant that does not build all the same, that gives no verdict, or that
//     no test run could see (its file is not built here, its package uses cgo
//     or has no test) survives;
//   - the tests run without the race detector, and the Test_AT_NN functions
//     under tests/acceptance/ are not run: make verify-acceptance runs the
//     required ones.
//
// The check runs the change's own code, many times over, each time with an edit
// that can make it do what its author never meant. It belongs in the toolchain
// image, without a network and with the checkout read-only, which is how make
// runs it. It does not prove that a test is honest. It is known not to see:
//
//   - results forged by the change's code, which runs in the same container as
//     the check (D-32, open);
//   - a test that fails now and then: such a failure kills a mutant that no
//     test checks;
//   - tests of another package, and programs that a test builds and starts:
//     both see code without the edit, or are not run, so the mutant survives;
//   - kinds of mistake that no edit here makes, and changes to code outside
//     functions (constants, types, tables of data);
//   - tests that a change removes or weakens for a function it leaves alone;
//   - another copy of a function that may be declared twice (init, _) with the
//     code of one the fork had;
//   - a failure that comes from the run and not from the edit, such as a full
//     disk while a test runs, which kills a mutant;
//   - code that is not Go.
//
// Some mutants behave as the original does, so no test can kill them; that is
// why the floor is under 100%.
//
// A finding is one line, "<file>:<line>: <rule>: <message>", with <file>
// relative to the repository root. The exit status is 0 when the check passes,
// 1 when it does not, and 2 when it could not judge: a check that cannot run
// fails, it never passes.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
	"unicode"
)

// maxJobs bounds the number of test runs at one time that are chosen by
// default; -jobs may ask for more, up to jobLimit.
const (
	maxJobs  = 8
	jobLimit = 64
)

// defaultJobs is half the processors, since each run builds and tests with
// several: at least one, at most maxJobs.
func defaultJobs(processors int) int {
	return max(1, min(maxJobs, processors/2))
}

// report writes the run's output. The first write that fails is kept: a
// verdict that cannot be written is not a pass.
type report struct {
	out io.Writer
	err error
}

// say writes one line. Nothing in a value can start a line of its own or send
// a terminal a control sequence.
func (r *report) say(format string, a ...any) {
	if r.err != nil {
		return
	}
	line := strings.Map(func(c rune) rune {
		if c != '\t' && unicode.IsControl(c) {
			return ' '
		}
		return c
	}, fmt.Sprintf(format, a...))
	_, r.err = fmt.Fprintln(r.out, line)
}

// quoteLines is how much of a command's output is shown with a finding.
const quoteLines = 60

// quote shows the end of what a command printed. Every line is marked, so that
// nothing the change's code prints can read as a line of this check's.
func (r *report) quote(text string) {
	text = strings.TrimRight(text, "\n")
	if text == "" {
		return
	}
	lines := strings.Split(text, "\n")
	if len(lines) > quoteLines {
		r.say("  | ... (%d earlier lines)", len(lines)-quoteLines)
		lines = lines[len(lines)-quoteLines:]
	}
	for _, l := range lines {
		r.say("  | %s", l)
	}
}

// environment is what the check takes from outside: the go command and the
// clock.
type environment struct {
	goTool goRunner
	now    func() time.Time
	limits limits
}

func main() {
	env := environment{goTool: goCommand, now: time.Now, limits: standardLimits()}
	os.Exit(run(context.Background(), os.Args[1:], env, os.Stdout, os.Stderr))
}

// run parses the command line, runs the check and returns the exit status.
func run(ctx context.Context, args []string, env environment, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("mutation", flag.ContinueOnError)
	flags.SetOutput(stderr)
	input := flags.String("input", "", "directory holding request.json, fork/ and head/")
	jobs := flags.Int("jobs", 0, "test runs at one time; 0 chooses half the processors")
	if err := flags.Parse(args); err != nil {
		return 2
	}
	passed, err := judge(ctx, *input, *jobs, flags.Args(), env, stdout)
	switch {
	case err != nil:
		// The status is 2 whether or not this can be written.
		_, _ = fmt.Fprintf(stderr, "verify-mutation: cannot judge: %v\n", err)
		return 2
	case !passed:
		return 1
	}
	return 0
}

// judge checks the input directory: whether it passes, or an error when no
// judgement could be made.
func judge(ctx context.Context, input string, jobs int, extra []string, env environment, stdout io.Writer) (passed bool, err error) {
	if input == "" || len(extra) > 0 {
		return false, errors.New("usage: mutation -input DIR [-jobs N]")
	}
	if jobs < 0 || jobs > jobLimit {
		return false, fmt.Errorf("-jobs must be between 0 and %d, not %d", jobLimit, jobs)
	}
	if jobs == 0 {
		jobs = defaultJobs(runtime.NumCPU())
	}
	// The go command and its overlay name files by absolute path.
	input, err = filepath.Abs(input)
	if err != nil {
		return false, fmt.Errorf("find the input directory: %w", err)
	}
	data, err := readCapped(filepath.Join(input, "request.json"), maxRequest)
	if err != nil {
		return false, fmt.Errorf("read the request: %w", err)
	}
	req, err := parseRequest(data)
	if err != nil {
		return false, fmt.Errorf("read the request: %w", err)
	}
	head, err := readTree(filepath.Join(input, "head"))
	if err != nil {
		return false, fmt.Errorf("read the change's tree: %w", err)
	}
	fork, err := readTree(filepath.Join(input, "fork"))
	if err != nil {
		return false, fmt.Errorf("read the fork's tree: %w", err)
	}
	work, err := os.MkdirTemp("", "m")
	if err != nil {
		return false, fmt.Errorf("create a directory to run in: %w", err)
	}
	defer func() {
		if rerr := removeAll(work); rerr != nil && err == nil {
			passed, err = false, rerr
		}
	}()
	r := &report{out: stdout}
	r.say("verify-mutation: judging %s, which left %s at %s", req.Head, req.Base, req.Fork)
	if req.Uncommitted > 0 {
		r.say("verify-mutation: %d uncommitted path(s) are not judged", req.Uncommitted)
	}
	c := &checker{head: head, report: r, now: env.now,
		runner: runner{goTool: env.goTool, root: head.root, work: work, jobs: jobs, limits: env.limits}}
	passed, err = c.check(ctx, fork)
	if err != nil {
		return false, err
	}
	verdict := "FAIL"
	if passed {
		verdict = "PASS"
	}
	r.say("verify-mutation: mutants: %s", verdict)
	if r.err != nil {
		return false, fmt.Errorf("write the result: %w", r.err)
	}
	return passed, nil
}
