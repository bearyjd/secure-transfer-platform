package main

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

const (
	// testTimeout is the longest one run of a package's tests may take.
	testTimeout = 2 * time.Minute
	// maxOutput is the most one go command may print.
	maxOutput = 16 << 20
)

// goRunner runs the go command in dir and returns what it printed, standard
// error included, and its exit status. An error means there is no status to go
// by.
type goRunner func(ctx context.Context, dir string, args ...string) (string, int, error)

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

// goCommand runs the toolchain's go command.
func goCommand(ctx context.Context, dir string, args ...string) (string, int, error) {
	cmd := exec.CommandContext(ctx, "go", args...) //nolint:gosec // G204: the program is fixed; the arguments are built here, no shell
	cmd.Dir = dir
	// A process a test leaves behind must not hold the output open for ever.
	cmd.WaitDelay = 10 * time.Second
	var out capped
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	if out.over {
		return "", 0, fmt.Errorf("go %s printed more than %d bytes", strings.Join(args, " "), maxOutput)
	}
	var exit *exec.ExitError
	switch {
	case err == nil:
		return out.buf.String(), 0, nil
	case errors.As(err, &exit) && exit.ExitCode() > 0:
		return out.buf.String(), exit.ExitCode(), nil
	}
	return "", 0, fmt.Errorf("go %s: %w", strings.Join(args, " "), err)
}

// result is what go test -json said about one test.
type result struct {
	passed, failed, skipped bool
	// subFailed and subSkipped are about the test's subtests.
	subFailed, subSkipped bool
}

// why says what keeps a result from being a pass, or "" if it is one.
func (r result) why() string {
	switch {
	case r.failed || r.subFailed:
		return "fails"
	case r.skipped || r.subSkipped:
		return "is skipped, in whole or in part; a skip is not a pass"
	case !r.passed:
		return "gave no result; it did not run and pass"
	}
	return ""
}

// readEvents reads the output of go test -json: what it says about each
// top-level test, and the text a reader wants to see.
func readEvents(output string) (map[string]result, string) {
	results := map[string]result{}
	var printed strings.Builder
	for line := range strings.SplitSeq(output, "\n") {
		var ev struct{ Action, Test, Output string }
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
		name, _, sub := strings.Cut(ev.Test, "/")
		if name == "" {
			continue
		}
		r := results[name]
		switch {
		case ev.Action == "pass" && !sub:
			r.passed = true
		case ev.Action == "fail" && !sub:
			r.failed = true
		case ev.Action == "skip" && !sub:
			r.skipped = true
		case ev.Action == "fail":
			r.subFailed = true
		case ev.Action == "skip":
			r.subSkipped = true
		}
		results[name] = r
	}
	return results, printed.String()
}

// verdict is the judgement of one unit.
type verdict struct {
	// reasons is why the unit is not finished; empty if it is.
	reasons []string
	// passed names the unit's tests and those of the earlier units of its
	// package, once each has passed.
	passed []string
	// excluded names the test files left out of the build.
	excluded []string
	// results is what the run said of each test.
	results map[string]result
	// output is what the run printed.
	output string
	// ran is whether the tests were run, and profile the coverage profile the
	// run wrote, nil if it wrote none.
	ran     bool
	profile []byte
}

func (v verdict) finished() bool { return len(v.reasons) == 0 }

// checker judges the units of one spec in the tree at root.
type checker struct {
	root   string
	units  []unit
	goTool goRunner
}

// plan is how the tests of one unit's package are to be built and which of
// them must pass.
type plan struct {
	due      []string
	excluded []string
	missing  []string
}

// planTests sorts the package's test files for unit k: those that hold tests
// of later units are left out. A file may be left out only if nothing that has
// to run goes with it, so it fails if such a file also holds a test of unit k
// or of an earlier one, or one that no unit lists (TestMain and examples
// included), which the unit spec or the tests have to put right.
func planTests(units []unit, k int, src pkgSources) (plan, error) {
	pkg := units[k].Package
	owner := map[string]int{}
	for i, u := range units {
		if u.Package != pkg {
			continue
		}
		for _, t := range u.Tests {
			owner[t] = i
		}
	}
	var p plan
	declared := map[string]string{}
	for _, f := range src.testFiles {
		due, later, unlisted := "", "", ""
		for _, t := range f.tests {
			i, owned := owner[t]
			if !owned {
				unlisted = t
				continue
			}
			if other, ok := declared[t]; ok {
				return plan{}, fmt.Errorf("%s: %s is declared in both %s and %s, so a result cannot be told apart", pkg, t, other, f.name)
			}
			declared[t] = f.name
			if i <= k {
				due = t
			} else {
				later = t
			}
		}
		switch {
		case later == "":
		case due != "" || unlisted != "":
			return plan{}, fmt.Errorf("%s/%s holds %s, a test of a later unit, and %s, which is not; "+
				"give each unit's tests a file of their own", pkg, f.name, later, cmp.Or(due, unlisted))
		default:
			p.excluded = append(p.excluded, f.name)
		}
	}
	for i := 0; i <= k; i++ {
		if units[i].Package != pkg {
			continue
		}
		for _, t := range units[i].Tests {
			p.due = append(p.due, t)
			if _, ok := declared[t]; !ok {
				p.missing = append(p.missing,
					fmt.Sprintf("%s of unit %s is not declared in a test file of %s that is built", t, units[i].id(), pkg))
			}
		}
	}
	return p, nil
}

// prepare judges what it can of unit k without a run: whether everything the
// unit needs is declared. A verdict with no reason says only that the unit can
// be run, with the plan returned. An error means no judgement could be made.
func (c *checker) prepare(k int) (plan, verdict, error) {
	u := c.units[k]
	src, err := inspect(c.root, u.Package)
	var bad unreadable
	switch {
	case errors.As(err, &bad):
		return plan{}, verdict{reasons: []string{bad.why}}, nil
	case err != nil:
		return plan{}, verdict{}, err
	}
	p, err := planTests(c.units, k, src)
	if err != nil {
		return plan{}, verdict{}, err
	}
	v := verdict{excluded: p.excluded}
	for i := 0; i <= k; i++ {
		if e := c.units[i]; e.Package == u.Package && !src.functions[e.Function] {
			v.reasons = append(v.reasons, fmt.Sprintf("%s is not declared, with a body, in %s", e.Function, e.Package))
		}
	}
	v.reasons = append(v.reasons, p.missing...)
	return p, v, nil
}

// unit judges unit k by its own run. An error means no judgement could be made.
func (c *checker) unit(ctx context.Context, k int) (verdict, error) {
	p, v, err := c.prepare(k)
	if err != nil || !v.finished() {
		return v, err
	}
	if err := c.runTests(ctx, c.units[k].Package, p, &v); err != nil {
		return verdict{}, err
	}
	return v, nil
}

// candidate is a unit that can be run.
type candidate struct {
	k       int
	plan    plan
	verdict verdict
}

// settle judges unit k, and the later units of its package that can be run, in
// few runs. The run for a unit builds the tests of every earlier unit of its
// package and needs them to pass, so one that passes finishes all of those
// units too. The furthest unit is run first; only if that fails is the one
// before it run, and only if that fails as well are the rest searched by
// halves. It returns verdicts by unit: a finished one for each unit up to the
// furthest run that passed and, if units are left over, that of the first of
// them, which its own run did not finish. There is always one for unit k. An
// error means no judgement could be made, as when a test passed in one of the
// runs and failed in another.
func (c *checker) settle(ctx context.Context, k int) (map[int]verdict, error) {
	pkg := c.units[k].Package
	var ready []candidate
	for j := k; j < len(c.units); j++ {
		if c.units[j].Package != pkg {
			continue
		}
		p, v, err := c.prepare(j)
		if j == k {
			if err != nil {
				return nil, fmt.Errorf("unit %s: %w", c.units[k].id(), err)
			}
			if !v.finished() {
				return map[int]verdict{k: v}, nil
			}
		} else if err != nil || !v.finished() {
			// The units before this one are judged first. It is judged
			// again, and any error reported, if they are all finished.
			break
		}
		ready = append(ready, candidate{k: j, plan: p, verdict: v})
	}
	// ready[:passed] are finished. If failed is less than len(ready),
	// ready[failed] was run, did not finish, and why is its verdict.
	passed, failed := 0, len(ready)
	var why verdict
	var runs []map[string]result
	for i := len(ready) - 1; passed < failed; {
		v := ready[i].verdict
		if err := c.runTests(ctx, pkg, ready[i].plan, &v); err != nil {
			return nil, fmt.Errorf("unit %s: %w", c.units[ready[i].k].id(), err)
		}
		runs = append(runs, v.results)
		first := failed == len(ready)
		if v.finished() {
			passed = i + 1
		} else {
			failed, why = i, v
		}
		if first && failed > passed {
			// Most often the furthest unit is the only one unfinished.
			i = failed - 1
		} else {
			i = passed + (failed-passed)/2
		}
	}
	listed := map[string]bool{}
	for _, u := range c.units {
		if u.Package == pkg {
			for _, t := range u.Tests {
				listed[t] = true
			}
		}
	}
	if names := sometimes(runs, listed); len(names) > 0 {
		return nil, fmt.Errorf("%s: %s passed in one run and failed or was skipped in another; "+
			"a test that passes only sometimes is failing, and one whose result depends on "+
			"which test files are built cannot be judged here", pkg, strings.Join(names, ", "))
	}
	verdicts := map[int]verdict{}
	for _, r := range ready[:passed] {
		verdicts[r.k] = verdict{}
	}
	if failed < len(ready) {
		verdicts[ready[failed].k] = why
	}
	return verdicts, nil
}

// sometimes names, in order, the tests that passed in one of the runs and
// failed in another. A skip of a test that a unit lists counts as a failure, as
// it does within one run. A run that gave no result of a test says nothing of
// it.
func sometimes(runs []map[string]result, listed map[string]bool) []string {
	passed, failed := map[string]bool{}, map[string]bool{}
	for _, results := range runs {
		for name, r := range results {
			switch {
			case r.failed || r.subFailed || (listed[name] && (r.skipped || r.subSkipped)):
				failed[name] = true
			case r.passed:
				passed[name] = true
			}
		}
	}
	var names []string
	for _, name := range slices.Sorted(maps.Keys(failed)) {
		if passed[name] {
			names = append(names, name)
		}
	}
	return names
}

// runTests runs the package's tests once and adds what it learns to v.
func (c *checker) runTests(ctx context.Context, pkg string, p plan, v *verdict) (err error) {
	tmp, err := os.MkdirTemp("", "unitloop-")
	if err != nil {
		return fmt.Errorf("create a temporary directory: %w", err)
	}
	defer func() {
		if rerr := os.RemoveAll(tmp); rerr != nil && err == nil {
			err = fmt.Errorf("remove %s: %w", tmp, rerr)
		}
	}()
	profile := filepath.Join(tmp, "cover.out")
	args := []string{"test", "-race", "-count=1", "-json", "-timeout", testTimeout.String(),
		"-covermode=atomic", "-coverprofile=" + profile}
	if len(p.excluded) > 0 {
		// An overlay entry with no replacement hides the file from the build.
		replace := map[string]string{}
		for _, name := range p.excluded {
			replace[filepath.Join(c.root, filepath.FromSlash(pkg), name)] = ""
		}
		data, err := json.Marshal(map[string]any{"Replace": replace})
		if err != nil {
			return fmt.Errorf("encode the build overlay: %w", err)
		}
		overlay := filepath.Join(tmp, "overlay.json")
		if err := os.WriteFile(overlay, data, 0o600); err != nil {
			return fmt.Errorf("write the build overlay: %w", err)
		}
		args = append(args, "-overlay="+overlay)
	}
	target := "."
	if pkg != "." {
		target = "./" + path.Clean(pkg)
	}
	// Beyond the test's own limit, for a build that hangs.
	ctx, cancel := context.WithTimeout(ctx, testTimeout+3*time.Minute)
	defer cancel()
	output, status, err := c.goTool(ctx, c.root, append(args, target)...)
	if err != nil {
		return fmt.Errorf("run the tests of %s: %w", pkg, err)
	}
	v.ran = true
	results, printed := readEvents(output)
	v.results = results
	due := slices.Clone(p.due)
	slices.Sort(due)
	for _, name := range due {
		if why := results[name].why(); why != "" {
			v.reasons = append(v.reasons, name+" "+why)
		} else {
			v.passed = append(v.passed, name)
		}
	}
	if status != 0 {
		v.reasons = append(v.reasons, fmt.Sprintf("go test -race of %s exited %d", pkg, status))
	}
	if !v.finished() {
		v.output = printed
	}
	data, err := readCapped(profile, maxOutput)
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return fmt.Errorf("read the coverage profile of %s: %w", pkg, err)
	default:
		v.profile = data
	}
	return nil
}
