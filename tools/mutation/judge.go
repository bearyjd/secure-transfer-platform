package main

import (
	"cmp"
	"context"
	"fmt"
	"go/parser"
	"go/token"
	"maps"
	"path"
	"slices"
	"time"
)

// killFloor is D-29 (provisional, ADR 0013): the least percentage of the
// mutants of the changed functions that tests must kill. Nothing outside this
// file sets it.
const killFloor = 70

// meetsFloor reports whether dead of total mutants reach the floor, without
// rounding.
func meetsFloor(dead, total int) bool { return dead*100 >= killFloor*total }

// percent writes part of whole to one decimal, rounded down, so that only all
// of it reads as 100.0%, and nothing under the floor reads as the floor.
func percent(part, whole int) string {
	tenths := part * 1000 / whole
	return fmt.Sprintf("%d.%d%%", tenths/10, tenths%10)
}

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

// judged is one mutant and what became of it.
type judged struct {
	mutant
	// declaredAt is the line of the declaration the mutant is of.
	declaredAt int
	outcome    outcome
	// why says why a mutant that survived did.
	why string
}

// checker judges the changed functions of the change's tree.
type checker struct {
	head   tree
	report *report
	now    func() time.Time
	runner runner

	results []judged
	// rejected counts the edits the type checker would not take, and repaired
	// those that are run with an unused name put to use (repair.go).
	rejected, repaired int
	// failed is whether a finding fails the check whatever the figure is.
	failed bool
}

// find reports one reason the change does not pass.
func (c *checker) find(f finding) {
	c.failed = true
	c.report.say("%s", f)
}

// unrunnable counts the mutants of a function that no test run could see: all
// survive. It goes by the source alone, so some of them may not compile, and a
// function with nothing to edit counts as one.
func (c *checker) unrunnable(f function, why string) error {
	src := c.head.files[f.file].src
	fset := token.NewFileSet()
	parsed, err := parser.ParseFile(fset, f.file, src, parser.SkipObjectResolution)
	if err != nil {
		return fmt.Errorf("parse %s: %w", f.file, err)
	}
	var found []mutant
	for _, d := range declarationsOf(fset, parsed, src) {
		if d.offset == f.offset {
			found = generate(fset, f.file, src, d, nil)
		}
	}
	if len(found) == 0 {
		found = []mutant{nothingToEdit(f)}
	}
	for _, m := range found {
		c.results = append(c.results, judged{mutant: m, declaredAt: f.line, outcome: unseen, why: why})
	}
	return nil
}

// nothingToEdit stands for a function of which no edit can be tried.
func nothingToEdit(f function) mutant {
	return mutant{file: f.file, function: f.name, kind: opNone, line: f.line, column: 1,
		start: f.offset, end: f.offset}
}

// candidate is a mutant that can be run, of a declaration at a line.
type candidate struct {
	mutant
	declaredAt int
}

// candidates is the mutants the tests of a loaded package can be run against.
// The functions whose files the package is not built from are counted as
// unseen, as is each function of a package without a test that has no mutant,
// whether or not there was anything in it to edit.
func (c *checker) candidates(pkg *loaded, funcs []function) ([]candidate, error) {
	var found []candidate
	for _, f := range funcs {
		parsed, ok := pkg.files[f.file]
		if !ok {
			why := "the go command does not build the file into its package"
			if pkg.info == nil {
				why = "its package uses cgo, whose types cannot be read here"
			}
			if err := c.unrunnable(f, why); err != nil {
				return nil, err
			}
			continue
		}
		for _, d := range declarationsOf(pkg.fset, parsed, pkg.src[f.file]) {
			if d.offset != f.offset {
				continue
			}
			before := len(found) + len(c.results)
			made := generate(pkg.fset, f.file, pkg.src[f.file], d, pkg.info)
			for _, m := range made {
				switch built, fit := pkg.buildable(m); fit {
				case notAProgram:
					c.rejected++
				case unrepairable:
					c.results = append(c.results, judged{mutant: m, declaredAt: f.line, outcome: unseen,
						why: "the check cannot write it so that it builds"})
				case runnable:
					if built.repairs != nil {
						c.repaired++
					}
					found = append(found, candidate{mutant: built, declaredAt: f.line})
				}
			}
			if len(found)+len(c.results) > before {
				continue
			}
			// Said out loud: no edit of this function is tried. It does not
			// pass for want of them if no test is there to run, or if there
			// were edits to try.
			c.report.say("verify-mutation: %s:%d: %s: no mutant of it can be made", f.file, f.line, f.name)
			why := ""
			switch {
			case !c.head.hasTests(path.Dir(f.file)):
				why = "the package has no test"
			case len(made) > 0:
				why = "the type checker rejects every edit of it"
			default:
				continue
			}
			c.results = append(c.results, judged{mutant: nothingToEdit(f), declaredAt: f.line, outcome: unseen, why: why})
		}
	}
	return found, nil
}

// testsFail reports a package whose tests do not pass as the change has them.
func (c *checker) testsFail(dir string, at function, r ran) {
	c.find(finding{file: at.file, line: at.line, rule: "mutation-tests-fail",
		msg: fmt.Sprintf("the tests of %s do not pass without any edit, so its mutants cannot be judged", dir)})
	c.report.quote(r.printed)
}

// directory judges the changed functions of the package in dir. An error means
// no judgement could be made.
func (c *checker) directory(ctx context.Context, dir string, funcs []function) error {
	baseline := func(ctx context.Context) (ran, error) {
		return c.runner.test(ctx, dir, nil, nil, c.runner.limits.baseline)
	}
	tested := c.head.hasTests(dir)
	var first ran
	if tested {
		var err error
		if first, err = baseline(ctx); err != nil {
			return err
		}
		if first.outcome != survived {
			c.testsFail(dir, funcs[0], first)
			return nil
		}
	}
	pkg, problem, err := load(ctx, c.runner.goTool, c.head, dir)
	if err != nil {
		return err
	}
	if problem != "" {
		c.find(finding{file: funcs[0].file, line: funcs[0].line, rule: "mutation-unjudged",
			msg: fmt.Sprintf("the package in %s cannot be built, so its functions cannot be mutated", dir)})
		c.report.quote(problem)
		return nil
	}
	found, err := c.candidates(pkg, funcs)
	if err != nil {
		return err
	}
	if !tested {
		for _, m := range found {
			c.results = append(c.results, judged{mutant: m.mutant, declaredAt: m.declaredAt, outcome: unseen,
				why: "the package has no test"})
		}
		return nil
	}
	if len(found) == 0 {
		return nil
	}
	// The runs that judge the edits are side by side, so the tests must pass
	// that way without an edit: a failure that comes from the company would
	// count as a kill. These runs also give the time the tests take then.
	slowest := first.elapsed
	if together := min(c.runner.jobs, len(found)); together > 1 {
		runs, err := c.runner.many(ctx, together, func(ctx context.Context, _ int) (ran, error) { return baseline(ctx) })
		if err != nil {
			return err
		}
		for _, r := range runs {
			if r.outcome != survived {
				c.report.quote(r.printed)
				return fmt.Errorf("the tests of %s pass alone and not when %d runs are side by side, "+
					"so a failure there says nothing about an edit (make verify-mutation MUTATION_JOBS=1 runs them one at a time)",
					dir, together)
			}
			slowest = max(slowest, r.elapsed)
		}
	}
	allowed := c.runner.limits.editTimeout(slowest)
	c.report.say("verify-mutation: %s: %d mutant(s), up to %d at a time; the tests may run %s for each",
		dir, len(found), c.runner.jobs, allowed)
	runs, err := c.runner.many(ctx, len(found), func(ctx context.Context, i int) (ran, error) {
		return c.runner.test(ctx, dir, &found[i].mutant, pkg.src[found[i].file], allowed)
	})
	if err != nil {
		return err
	}
	// If the tests no longer pass without an edit, something outside the
	// edits changed under the runs, and any of the failures may be its.
	last, err := baseline(ctx)
	if err != nil {
		return err
	}
	if last.outcome != survived {
		c.report.quote(last.printed)
		return fmt.Errorf("the tests of %s passed without an edit before the mutants ran and not after them, "+
			"so the results cannot be trusted", dir)
	}
	why := map[outcome]string{
		survived:  "the tests pass",
		unbuilt:   "it did not build, though its types check",
		noVerdict: "the run gave no verdict",
	}
	for i, m := range found {
		c.results = append(c.results, judged{mutant: m.mutant, declaredAt: m.declaredAt, outcome: runs[i].outcome,
			why: why[runs[i].outcome]})
	}
	return nil
}

// summary prints the mutants that survived, those that ran out of time, the
// count for each function and the figure for the change, and reports whether
// the figure reaches the floor.
func (c *checker) summary() bool {
	slices.SortStableFunc(c.results, func(a, b judged) int {
		return cmp.Or(cmp.Compare(a.file, b.file), cmp.Compare(a.start, b.start), cmp.Compare(a.end, b.end),
			cmp.Compare(a.with, b.with))
	})
	dead, late := 0, 0
	for _, r := range c.results {
		if r.outcome.kills() {
			dead++
			continue
		}
		c.report.say("%s", finding{file: r.file, line: r.line, rule: "mutant-survived",
			msg: fmt.Sprintf("%s: %s: %s", r.function, r.describe(), r.why)})
	}
	for _, r := range c.results {
		if r.outcome == timedOut {
			late++
			c.report.say("%s", finding{file: r.file, line: r.line, rule: "mutant-timed-out",
				msg: fmt.Sprintf("%s: %s: counted as killed", r.function, r.describe())})
		}
	}
	// The results of one declaration are next to each other.
	for from := 0; from < len(c.results); {
		first := c.results[from]
		to, killedHere := from, 0
		for ; to < len(c.results) && c.results[to].file == first.file && c.results[to].declaredAt == first.declaredAt &&
			c.results[to].function == first.function; to++ {
			if c.results[to].outcome.kills() {
				killedHere++
			}
		}
		c.report.say("verify-mutation: %s:%d: %s: %d of %d mutant(s) killed",
			first.file, first.declaredAt, first.function, killedHere, to-from)
		from = to
	}
	if c.repaired > 0 {
		c.report.say("verify-mutation: %d edit(s) leave a name or a label unused and are run with a blank use of it, "+
			"a blank import or without the label", c.repaired)
	}
	if c.rejected > 0 {
		c.report.say("verify-mutation: %d edit(s) that the type checker rejects are not counted", c.rejected)
	}
	total := len(c.results)
	if total == 0 {
		c.report.say("verify-mutation: no mutant to judge")
		return true
	}
	c.report.say("verify-mutation: %d of %d mutant(s) are killed (%s), %d of them by running out of time; "+
		"the floor is %d%% (D-29)", dead, total, percent(dead, total), late, killFloor)
	return meetsFloor(dead, total)
}

// check judges the functions the change adds or changes, compared with the
// fork, and reports whether enough of their mutants are killed.
func (c *checker) check(ctx context.Context, fork tree) (bool, error) {
	start := c.now()
	changed, unjudged := changedFunctions(fork, c.head)
	for _, f := range unjudged {
		c.find(f)
	}
	c.report.say("verify-mutation: %d changed function(s) to mutate", len(changed))
	byDir := map[string][]function{}
	for _, f := range changed {
		if f.unseen != "" {
			if err := c.unrunnable(f, f.unseen); err != nil {
				return false, err
			}
			continue
		}
		byDir[path.Dir(f.file)] = append(byDir[path.Dir(f.file)], f)
	}
	for _, dir := range slices.Sorted(maps.Keys(byDir)) {
		if err := c.directory(ctx, dir, byDir[dir]); err != nil {
			return false, err
		}
	}
	enough := c.summary()
	c.report.say("verify-mutation: took %s", c.now().Sub(start).Round(time.Second))
	return enough && !c.failed, nil
}
