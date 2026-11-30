// Command quality holds the two quality checks of a change (make
// verify-quality).
//
//	quality -check fuzz|coverage -input DIR
//
// DIR holds what scripts/quality-input.py wrote on the host: fork/, the tree
// where the change left base, head/, the tree of the change's commit, and
// request.json, which names the two commits and the lines of Go the change
// added or changed.
//
// coverage: at least coverageFloor percent of the changed lines of Go that
// hold statements must be run by the tests of their own package, built with
// the race detector (decision D-28, provisional, ADR 0012). The figure is one
// for the whole change. Test files are not measured. A line of a case, in a
// switch or a select, is run if the body of that case is entered; the profile
// has nothing over the line itself, nor over some other code, and coverage.go
// says how each is judged. A changed line that cannot be measured counts as not
// run: one in a file this platform does not build, in a directory the go
// command passes over, in another module, in a file with a line directive or in
// a function named _, and a label at the end of a block. The Test_AT_NN
// functions under tests/acceptance/ are not run: make verify-acceptance runs
// the required ones.
//
// fuzz: every exported function that the change adds or changes, and that
// takes input that can come from outside, must be called by a fuzz target of
// its package: inside the function given to (*testing.F).Fuzz, or in a
// function of the package's test files that it uses, or in what a variable
// there that holds functions is given (fuzz.go, signature.go). A call that
// only makes the fuzzed function, or a function or a value that it uses, does
// not count: it happens once. A function handed to such a call does count, when
// what the call returns holds functions. A function whose fuzz target the
// change took away needs one too. Every exported name counts, in package main
// and on unexported types too, and so does a package variable of a function
// type. This check reads source and types; it runs none of the change's tests.
//
// The checks read source and run tests. They do not prove that a test is
// honest. They are known not to see:
//
//   - coverage: that a line ran says nothing about whether a test checked
//     what it did (D-29 is about that); the profile is written by a process
//     that runs the change's code, which can forge it (D-32, open); lines
//     the change did not touch that its removals leave untested; a change of
//     braces or of the word else alone, which holds no statement and can
//     still move statements into another branch; a value of a case that no
//     test uses, when another value or a fallthrough enters its body; code
//     that is not Go, C in a cgo preamble and assembly included; the figure
//     being one for the whole change, tested lines can make up for untested
//     ones;
//   - fuzz: whether the fuzzed values reach the call; a call that never
//     happens, behind a condition; a call that happens once, in a function
//     literal handed to a call that makes what is fuzzed; a function handed to
//     such a call that does not keep it; input that arrives other than as a
//     parameter or a receiver of text or bytes: in a field of a struct, from a
//     function, in a value of type any, or read from something the value
//     holds; a function that takes text, returns only text or bytes and is not
//     named as a parser; a function that is unchanged and now takes outside
//     input because a type it names changed; files in directories the go
//     command passes over, and in other modules.
//
// They also report some code that is tested well enough:
//
//   - coverage: lines run only by the tests of another package, or by a
//     program that a test starts;
//   - fuzz: a function a fuzz target reaches only through other code of its
//     package, through an interface, through a function it was not handed to
//     directly, or through a value that is not a function and that a call made
//     from it; an exported function that no outside input ever reaches.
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
	"slices"
	"strings"
)

const (
	checkFuzz     = "fuzz"
	checkCoverage = "coverage"
)

// finding is one reason the change does not pass, at one place.
type finding struct {
	file string
	line int
	rule string
	msg  string
}

func (f finding) String() string {
	return fmt.Sprintf("%s:%d: %s: %s", f.file, f.line, f.rule, f.msg)
}

func sortFindings(fs []finding) {
	slices.SortFunc(fs, func(a, b finding) int {
		if c := strings.Compare(a.file, b.file); c != 0 {
			return c
		}
		if a.line != b.line {
			return a.line - b.line
		}
		return strings.Compare(a.String(), b.String())
	})
}

// report writes the run's output. The first write that fails is kept: a
// verdict that cannot be written is not a pass.
type report struct {
	out io.Writer
	err error
}

func (r *report) say(format string, a ...any) {
	if r.err != nil {
		return
	}
	// One call, one line: nothing in a value can start a line of its own.
	line := strings.NewReplacer("\n", " ", "\r", " ").Replace(fmt.Sprintf(format, a...))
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

func main() {
	os.Exit(run(context.Background(), os.Args[1:], goCommand, os.Stdout, os.Stderr))
}

// run parses the command line, runs one check and returns the exit status.
func run(ctx context.Context, args []string, goTool goRunner, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("quality", flag.ContinueOnError)
	flags.SetOutput(stderr)
	check := flags.String("check", "", "fuzz or coverage")
	input := flags.String("input", "", "directory holding request.json, fork/ and head/")
	if err := flags.Parse(args); err != nil {
		return 2
	}
	passed, err := judge(ctx, *check, *input, flags.Args(), goTool, stdout)
	switch {
	case err != nil:
		// The status is 2 whether or not this can be written.
		_, _ = fmt.Fprintf(stderr, "verify-quality: %s: cannot judge: %v\n", *check, err)
		return 2
	case !passed:
		return 1
	}
	return 0
}

// judge runs the named check on the input directory: whether it passes, or an
// error when no judgement could be made.
func judge(ctx context.Context, check, input string, extra []string, goTool goRunner, stdout io.Writer) (bool, error) {
	if check != checkFuzz && check != checkCoverage {
		return false, fmt.Errorf("-check must be %s or %s, not %q", checkFuzz, checkCoverage, check)
	}
	if input == "" || len(extra) > 0 {
		return false, errors.New("usage: quality -check fuzz|coverage -input DIR")
	}
	// go list and the coverage run name directories by absolute path.
	input, err := filepath.Abs(input)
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
	r := &report{out: stdout}
	r.say("verify-quality: %s: judging %s, which left %s at %s", check, req.Head, req.Base, req.Fork)
	if req.Uncommitted > 0 {
		r.say("verify-quality: %s: %d uncommitted path(s) are not judged", check, req.Uncommitted)
	}
	var passed bool
	if check == checkCoverage {
		passed, err = coverage(ctx, r, head, req, goTool)
	} else {
		var fork tree
		fork, err = readTree(filepath.Join(input, "fork"))
		if err != nil {
			return false, fmt.Errorf("read the fork's tree: %w", err)
		}
		passed, err = fuzzRequired(ctx, r, fork, head, goTool)
	}
	if err != nil {
		return false, err
	}
	verdict := "FAIL"
	if passed {
		verdict = "PASS"
	}
	r.say("verify-quality: %s: %s", check, verdict)
	if r.err != nil {
		return false, fmt.Errorf("write the result: %w", r.err)
	}
	return passed, nil
}
