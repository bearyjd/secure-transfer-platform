// Command unitloop is the quick check of the unit loop, in which a task is
// built one function at a time (make unit-check, make next-unit).
//
//	unitloop -mode check|next -root DIR -input FILE
//
// DIR holds the tree to judge and FILE the request that scripts/unit-input.py
// wrote on the host: the task's unit spec, an ordered list of functions, each
// with the package that holds it and the tests that say it is done.
//
// A unit is finished when its function is declared, with a body, in a file
// this platform builds, every test it lists is declared, and one run of its
// package's tests with the race detector exits 0 with each of those tests, and
// each test of an earlier unit of the package, reporting a pass with nothing in
// it failing or skipped. That run is the unit's own, described here; next may
// instead count the run of a later unit of the package. Test files that hold
// tests of later units of the package are left out of that build, so that a
// test written for a function that does not exist yet does not stop the units
// before it. Every other test file is built, and every test in it runs and must
// not fail. Each unit's tests therefore need a file of their own, holding no
// other test, and helpers that several units share belong in a test file that
// holds no unit's test.
//
//   - check: judge one unit, say which of the changed lines of its package the
//     run reached, and exit 0 if it is finished, 1 if it is not. The coverage
//     is reported only: no floor is applied here.
//   - next: judge the units in order and name the first that is not finished.
//     A run for one unit builds and passes the tests of the earlier units of
//     its package too, so next judges a package's units together: it runs the
//     furthest one that can be run, and a pass finishes every unit up to it,
//     with the test files of all of those units built. Only when that run fails
//     are earlier units run. A test that passes in one of these runs and fails
//     in another leaves next with no judgement (a skip of a unit's test counts
//     as a failure). The last line of output is a playbook script
//     report, with the outcome "item" or "empty", and the exit status is 0 for
//     both.
//
// The exit status is 2 when no judgement could be made. This is feedback for
// whoever is building, not a gate: it reads results from a process that runs
// the change's own code (decision D-32), and scripts/gate.sh alone decides.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"strings"
)

const (
	modeCheck = "check"
	modeNext  = "next"
)

// report writes the run's output. The first write that fails is kept: a result
// that cannot be written is not a result.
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

// quoteLines is how much of a command's output is shown with a unit that is
// not finished.
const quoteLines = 120

// quote shows the end of what a command printed. Every line is marked, so that
// nothing the change's code prints can read as a line of this check's, or as a
// playbook report.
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

// playbookReport is the last line a playbook script step prints
// (docs/spikes/factory.md).
type playbookReport struct {
	Outcome string            `json:"outcome"`
	Summary string            `json:"summary"`
	Outputs map[string]string `json:"outputs"`
}

func main() {
	os.Exit(run(context.Background(), os.Args[1:], goCommand, os.Stdout, os.Stderr))
}

// run parses the command line, judges and returns the exit status.
func run(ctx context.Context, args []string, goTool goRunner, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("unitloop", flag.ContinueOnError)
	flags.SetOutput(stderr)
	mode := flags.String("mode", "", "check or next")
	root := flags.String("root", "", "directory of the tree to judge")
	input := flags.String("input", "", "file holding the request")
	if err := flags.Parse(args); err != nil {
		return 2
	}
	status, err := judge(ctx, *mode, *root, *input, flags.Args(), goTool, stdout)
	if err != nil {
		// The status is 2 whether or not this can be written.
		_, _ = fmt.Fprintf(stderr, "unitloop: cannot judge: %v\n", err)
		return 2
	}
	return status
}

func judge(ctx context.Context, mode, root, input string, extra []string, goTool goRunner, stdout io.Writer) (int, error) {
	if mode != modeCheck && mode != modeNext {
		return 0, fmt.Errorf("-mode must be %s or %s, not %q", modeCheck, modeNext, mode)
	}
	if root == "" || input == "" || len(extra) > 0 {
		return 0, errors.New("usage: unitloop -mode check|next -root DIR -input FILE")
	}
	// The build overlay names files by absolute path.
	root, err := filepath.Abs(root)
	if err != nil {
		return 0, fmt.Errorf("find the tree: %w", err)
	}
	data, err := readCapped(input, maxRequest)
	if err != nil {
		return 0, fmt.Errorf("read the request: %w", err)
	}
	req, err := parseRequest(data, mode)
	if err != nil {
		return 0, fmt.Errorf("read the request: %w", err)
	}
	c := &checker{root: root, units: req.Units, goTool: goTool}
	r := &report{out: stdout}
	var status int
	if mode == modeCheck {
		status, err = check(ctx, c, req, r)
	} else {
		status, err = next(ctx, c, req, r)
	}
	if err != nil {
		return 0, err
	}
	if r.err != nil {
		return 0, fmt.Errorf("write the result: %w", r.err)
	}
	return status, nil
}

// explain says why a unit is not finished.
func explain(r *report, prefix string, v verdict) {
	for _, why := range v.reasons {
		r.say("%s: %s", prefix, why)
	}
	if len(v.excluded) > 0 {
		r.say("%s: test files of later units, left out of the build: %s", prefix, strings.Join(v.excluded, " "))
	}
	r.quote(v.output)
}

func check(ctx context.Context, c *checker, req request, r *report) (int, error) {
	k := req.index(req.Unit)
	u := req.Units[k]
	r.say("unit-check: %s unit %d of %d: %s", req.Task, k+1, len(req.Units), u.id())
	v, err := c.unit(ctx, k)
	if err != nil {
		return 0, err
	}
	if v.finished() {
		for _, name := range v.passed {
			r.say("unit-check: %s passes", name)
		}
		if len(v.excluded) > 0 {
			r.say("unit-check: test files of later units, left out of the build: %s", strings.Join(v.excluded, " "))
		}
	} else {
		explain(r, "unit-check", v)
	}
	if err := reportCoverage(r, c.root, u.Package, req.Base, req.Changed, v); err != nil {
		return 0, err
	}
	if !v.finished() {
		r.say("unit-check: FAIL %s", u.id())
		return 1, nil
	}
	r.say("unit-check: PASS %s", u.id())
	return 0, nil
}

func next(ctx context.Context, c *checker, req request, r *report) (int, error) {
	r.say("next-unit: %s at %s, %d unit(s)", req.Task, req.Head, len(req.Units))
	if req.Uncommitted > 0 {
		r.say("next-unit: %d uncommitted change(s) are not judged; commit them to have them count", req.Uncommitted)
	}
	result := playbookReport{
		Outcome: "empty",
		Summary: fmt.Sprintf("all %d unit(s) of %s are finished", len(req.Units), req.Task),
		Outputs: map[string]string{"item": "none", "package": "none", "function": "none", "tests": "none"},
	}
	// The verdicts reached so far: one run can judge several units.
	verdicts := map[int]verdict{}
	for k, u := range req.Units {
		v, ok := verdicts[k]
		if !ok {
			reached, err := c.settle(ctx, k)
			if err != nil {
				return 0, err
			}
			maps.Copy(verdicts, reached)
			v = verdicts[k]
		}
		if v.finished() {
			r.say("next-unit: unit %d of %d: %s is finished", k+1, len(req.Units), u.id())
			continue
		}
		r.say("next-unit: unit %d of %d: %s is not finished", k+1, len(req.Units), u.id())
		explain(r, "next-unit", v)
		result = playbookReport{
			Outcome: "item",
			Summary: fmt.Sprintf("next unit %s (%d of %d)", u.id(), k+1, len(req.Units)),
			Outputs: map[string]string{
				"item": u.id(), "package": u.Package, "function": u.Function, "tests": strings.Join(u.Tests, ","),
			},
		}
		break
	}
	line, err := json.Marshal(result)
	if err != nil {
		return 0, fmt.Errorf("encode the report: %w", err)
	}
	r.say("%s", line)
	return 0, nil
}
