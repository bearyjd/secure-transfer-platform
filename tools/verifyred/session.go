package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// maxOutput is the most one go command may print.
const maxOutput = 16 << 20

// goRunner runs the go command in dir and returns what it printed, standard
// error included, and its exit status. An error means there is no status to
// go by.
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
	cmd.WaitDelay = time.Minute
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
	ran, passed, failed, skipped bool
	// subFailed and subSkipped are about the test's subtests.
	subFailed, subSkipped bool
	// printed is the output of the events, and every line that was not one.
	printed string
}

// readEvents reads the events of go test -json about the test called name.
func readEvents(output, name string) result {
	var r result
	var printed strings.Builder
	for _, line := range strings.Split(output, "\n") {
		var ev struct{ Action, Test, Output string }
		if !strings.HasPrefix(line, "{") || json.Unmarshal([]byte(line), &ev) != nil || ev.Action == "" {
			if line != "" {
				printed.WriteString(line + "\n")
			}
			continue
		}
		printed.WriteString(ev.Output)
		switch {
		case ev.Test == name:
			r.ran = r.ran || ev.Action == "run"
			r.passed = r.passed || ev.Action == "pass"
			r.failed = r.failed || ev.Action == "fail"
			r.skipped = r.skipped || ev.Action == "skip"
		case strings.HasPrefix(ev.Test, name+"/"):
			r.subFailed = r.subFailed || ev.Action == "fail"
			r.subSkipped = r.subSkipped || ev.Action == "skip"
		}
	}
	r.printed = printed.String()
	return r
}

// session judges the added tests of one side in its work copy.
type session struct {
	options
	goTool goRunner
	report *report
	// removed names, by file, the functions pruning took out of the base
	// copy and why.
	removed map[string]map[string]string
}

// flags are the build flags of every go test: no vet, which make verify runs
// and which has no say in whether a test passes.
func (s *session) flags() []string {
	f := []string{"test", "-vet=off"}
	if s.race {
		f = append(f, "-race")
	}
	return f
}

// run judges every added test, package by package.
func (s *session) run(ctx context.Context, added []testDecl, twice map[[2]string]bool) error {
	var dirs []string
	byDir := map[string][]testDecl{}
	for _, t := range added {
		if twice[[2]string{t.dir, t.name}] {
			s.report.find(t, "red-first-ambiguous",
				"is added by the change and its directory declares that name more than once, so a result cannot be told apart")
			continue
		}
		if _, ok := byDir[t.dir]; !ok {
			dirs = append(dirs, t.dir)
		}
		byDir[t.dir] = append(byDir[t.dir], t)
	}
	// Every package of the base copy is made to build before any test runs,
	// so that none of the change's code has run when a diagnostic is read.
	unjudged := map[string]bool{}
	if s.side == sideBase {
		bin, err := os.MkdirTemp("", "verifyred-bin-")
		if err != nil {
			return fmt.Errorf("create a directory for test binaries: %w", err)
		}
		defer func() {
			if err := os.RemoveAll(bin); err != nil {
				s.report.say("verify-red: left behind %s: %v", bin, err)
			}
		}()
		for _, dir := range dirs {
			ok, err := s.makeBuild(ctx, dir, filepath.Join(bin, "pkg.test"), byDir[dir])
			if err != nil {
				return err
			}
			unjudged[dir] = !ok
		}
	}
	for _, dir := range dirs {
		if unjudged[dir] {
			continue
		}
		for _, t := range byDir[dir] {
			if why, ok := s.removed[t.file][t.name]; ok {
				s.report.say("verify-red: base: %s: %s fails: does not build on base: %s", t.dir, t.name, why)
				continue
			}
			if err := s.runTest(ctx, t); err != nil {
				return err
			}
		}
	}
	return nil
}

// makeBuild prunes the base copy until the test binary of dir builds. When it
// cannot, each test of tests is reported as not judged.
func (s *session) makeBuild(ctx context.Context, dir, bin string, tests []testDecl) (bool, error) {
	args := append(s.flags(), "-c", "-o", bin, "./"+dir)
	// Every pass but the last takes something out of the copy, so this ends.
	for {
		output, status, err := s.goTool(ctx, s.work, args...)
		if err != nil {
			return false, fmt.Errorf("build the tests of %s on base: %w", dir, err)
		}
		if status == 0 {
			return true, nil
		}
		err = s.prune(parseCompileErrors(output))
		var cannot cannotPrune
		switch {
		case errors.As(err, &cannot):
			s.report.say("verify-red: base: %s cannot be built: %s", dir, cannot.why)
			s.report.quote(output)
			for _, t := range tests {
				s.report.find(t, "red-first-base-unjudged",
					"is added by the change and its package cannot be built on base to judge it")
			}
			return false, nil
		case err != nil:
			return false, err
		}
	}
}

// runTest runs one added test alone, once, and judges its result.
func (s *session) runTest(ctx context.Context, t testDecl) error {
	args := append(s.flags(), "-json", "-count=1", "-timeout", s.timeout.String(), "-run", "^"+t.name+"$", "./"+t.dir)
	output, status, err := s.goTool(ctx, s.work, args...)
	if err != nil {
		return fmt.Errorf("run %s of %s on %s: %w", t.name, t.dir, s.side, err)
	}
	r := readEvents(output, t.name)
	before := len(s.report.findings)
	if s.side == sideBranch {
		switch {
		case r.failed || r.subFailed || (r.passed && status != 0):
			s.report.find(t, "red-first-fails-on-branch",
				"is added by the change and fails on the branch; a new test must pass with the change")
		case r.skipped || r.subSkipped:
			s.report.find(t, "red-first-skipped-on-branch",
				"is added by the change and is skipped on the branch, in whole or in part; a skip is not a pass")
		case !r.passed:
			s.report.find(t, "red-first-no-result-on-branch",
				"is added by the change and gave no result on the branch; it did not run and pass")
		default:
			s.report.say("verify-red: branch: %s: %s passes", t.dir, t.name)
		}
	} else {
		switch {
		case r.passed:
			s.report.find(t, "red-first-passes-on-base",
				"is added by the change and passes on base; a new test must fail without the change")
		case r.failed && status != 0:
			s.report.say("verify-red: base: %s: %s fails", t.dir, t.name)
		case r.skipped:
			s.report.find(t, "red-first-skipped-on-base",
				"is added by the change and is skipped on base; a skip is not a failure")
		default:
			s.report.find(t, "red-first-no-result-on-base",
				"is added by the change and gave no result on base; a test must report its own failure")
		}
	}
	if len(s.report.findings) > before {
		s.report.say("verify-red: %s: %s: %s, go test exited %d:", s.side, t.dir, t.name, status)
		s.report.quote(r.printed)
	}
	return nil
}
