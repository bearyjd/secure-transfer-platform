// Command rulecheck mechanizes AGENTS.md rules 3 to 7.
//
//	rulecheck lint                    in the module at the current directory
//	rulecheck judged -base DIR ID...  compare judged tests with BASE's copy
//
// lint reports, in every test file of the main module, a skip (rule 5), a
// sleep (rule 5), a loop that tries again until an error is nil (rule 5) and
// a call that uses the network (rule 6); and, in every Go file outside
// internal/crypto/, an import of a cryptography package (rule 7).
//
// judged reports a test the change is judged by, under tests/acceptance/,
// whose failing checks became non-failing ones or were dropped, compared with
// the copy of tests/acceptance/ under DIR (rule 3).
//
// Each finding is one line, "<file>:<line>: <rule>: <message>", with <file>
// relative to the repository root. The exit status is 0 when there is no
// finding, 1 when there is one, and 2 when the check could not run: a check
// that cannot run fails, it never passes.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"sort"
)

// finding is one rule violation at one place.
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
	sort.SliceStable(fs, func(i, j int) bool {
		if fs[i].file != fs[j].file {
			return fs[i].file < fs[j].file
		}
		if fs[i].line != fs[j].line {
			return fs[i].line < fs[j].line
		}
		return fs[i].rule < fs[j].rule
	})
}

func main() {
	os.Exit(run(context.Background(), os.Args[1:], os.Stdout, os.Stderr))
}

// run runs one command and returns the exit status. Output that cannot be
// written fails the command.
func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	var lines []string
	status := runCommand(ctx, args, stderr, &lines)
	for _, l := range lines {
		if _, err := fmt.Fprintln(stdout, l); err != nil {
			return 2
		}
	}
	return status
}

func runCommand(ctx context.Context, args []string, stderr io.Writer, lines *[]string) int {
	say := func(status int, format string, a ...any) int {
		if _, err := fmt.Fprintf(stderr, format+"\n", a...); err != nil {
			return 2
		}
		return status
	}
	if len(args) == 0 {
		return say(2, "usage: rulecheck lint | rulecheck judged -base DIR ID...")
	}
	root, err := os.Getwd()
	if err != nil {
		return say(2, "rulecheck: %v", err)
	}
	var fs []finding
	switch args[0] {
	case "lint":
		if len(args) != 1 {
			return say(2, "usage: rulecheck lint")
		}
		fs, err = lint(ctx, root)
	case "judged":
		flags := flag.NewFlagSet("judged", flag.ContinueOnError)
		flags.SetOutput(stderr)
		base := flags.String("base", "", "directory holding BASE's tests/acceptance/")
		if err := flags.Parse(args[1:]); err != nil {
			return 2
		}
		if *base == "" {
			return say(2, "usage: rulecheck judged -base DIR ID...")
		}
		fs, err = judged(root, *base, flags.Args())
	default:
		return say(2, "rulecheck: unknown command %q", args[0])
	}
	if err != nil {
		return say(2, "rulecheck %s: %v", args[0], err)
	}
	sortFindings(fs)
	for _, f := range fs {
		*lines = append(*lines, f.String())
	}
	if len(fs) > 0 {
		return say(1, "rulecheck %s: %d finding(s)", args[0], len(fs))
	}
	return say(0, "rulecheck %s: ok", args[0])
}
