// Command rulecheck mechanizes AGENTS.md rules 3 to 7.
//
//	rulecheck lint                    in the module at the current directory
//	rulecheck judged -base DIR ID...  compare judged tests with BASE's copy
//
// lint reports, in every test file of the main module and in the files that
// help tests (everything under tests/, and a file that takes a testing value):
//
//   - test-skip (rule 5): t.Skip, Skipf and SkipNow, also through an
//     interface; runtime.Goexit; reaching go test's own flags, through
//     flag.CommandLine, flag.Visit or VisitAll, or flag.Set or Lookup of a
//     test.* name, of a name that is not a constant, or as a value; changing
//     os.Args, which they are read from, outside a helper process's branch; a
//     TestMain, or a function handed its *testing.M, that is not written in one
//     of the few shapes that always run the tests and keep their result
//     (testmain.go); an exit in init or in a package variable; a test file with
//     a build constraint, or a name that limits what builds it;
//   - test-sleep (rule 5): time.Sleep, time.AfterFunc and syscall.Nanosleep,
//     and a receive from a timer or ticker that waits for nothing else;
//   - test-retry (rule 5): a loop that repeats the same operation until its
//     error says it worked (retry.go);
//   - test-network (rule 6): dialling, listening and name lookup in net,
//     net/http, httptest's loopback servers and the other standard clients,
//     http.DefaultClient and DefaultTransport, a request through an
//     http.RoundTripper, and raw sockets. A server made by
//     httptest.NewTestServer is in memory: write <server>.Client().Get (or Do,
//     Head, Post, PostForm) and <server>.Client().Transport.RoundTrip where
//     the request is made.
//
// And, in every Go file outside internal/crypto/, crypto-outside-internal-crypto
// (rule 7): an import of crypto/..., golang.org/x/crypto or a known library of
// primitives.
//
// And, in every Go file that is not a test file, shipped-build-differs
// (shipped.go): a build constraint outside a short list, a name that limits
// what builds it, an import of "C"; and assembly or object files. The gate
// builds with cgo and the images are built without it.
//
// tests/acceptance/ has two exceptions, approved with the acceptance test
// design (docs/requests/T-040.md): test-network is not reported there, and
// the standard library's crypto may be imported. A third, so that the tests
// can decrypt packages (docs/requests/T-012.md): filippo.io/age may be
// imported there too, that package and none below it; lint does not check what
// a test does with it. make runs the checks only where loopback is the one
// network interface; lint does not check addresses.
//
// judged reports a test the change is judged by, under tests/acceptance/,
// which compared with the copy of tests/acceptance/ under DIR lost a failing
// check (rule 3): one became a call that does not fail, was dropped, or no
// longer runs as it did, in the test or in what it reaches (judged.go),
// including a call of or with something that holds a check, such as a closure
// or a method of a value built around the testing value (holding.go); and an
// addition that can give a check's text another meaning (hidden.go). One edit is
// let pass: a netkit.ForDrop argument added, last, to a call of Client on a
// netkit.Authority (fordrop.go).
//
// These checks read source. They do not prove that a test is honest. They are
// known not to see:
//
//   - retries: by recursion or goto; in a helper, a library (an "eventually"
//     function) or a closure that sets the error it checks; of an operation
//     that reports success by a boolean or a status, not an error; ended by a
//     flag set inside a branch; run a fixed number of times and passed if the
//     successes counted are enough; of an operation that is given the attempt
//     number (or a value computed from it) or its own previous result, or is
//     a method named like a stream's next item (Next, Read, Recv, Scan,
//     Decode, ...);
//   - skips: a test that returns early on a condition, or that was deleted,
//     renamed or moved where the go command does not look; an exit in a
//     function that TestMain or init calls without handing it the *testing.M;
//     a third-party function handed the *testing.M; a helper process's
//     variable that the package sets for itself; os.Args changed through
//     another slice of the same array or by a function that is handed it; and
//     production code, a file the test rules do not read, that exits or changes
//     os.Args or go test's flags;
//   - sleeps: waiting on a timer kept in a variable, on a context deadline, in
//     a select whose other cases never happen, or in another program;
//   - network: through a method on an interface of the test's own, through a
//     real transport wrapped in the test's own RoundTripper, through an
//     in-memory server's client whose Transport the test replaced, through
//     production code, a helper under tests/acceptance/ or a third-party
//     library, or through another program;
//   - crypto: an unlisted library, cgo, go:linkname, or a helper under
//     tests/acceptance/ that code elsewhere imports;
//   - the shipped build: a module that go.mod or a go.work replaces with one in
//     a directory the walk passes over; and code that asks at run time how it
//     was built;
//   - judged tests: changed data (a table, an expected value held in a
//     variable, a testdata file), a changed stand-in, including which of two
//     types BASE already has a value is of, a package variable that holds a
//     helper or a testing value and is assigned elsewhere, helpers outside
//     tests/acceptance/, assertion libraries not handed the testing value, a
//     testing value this check cannot name, a failure made by a panic or an
//     exit, or a check held in a way holding.go does not follow: by a closure
//     that is returned by a method or by a function whose result is not written
//     as a function type, wrapped by another call that is only handed it as a
//     literal, handed to another closure, received on a channel, or assigned in
//     a function the judged test does not reach. Nor do they see a testing value
//     replaced inside a helper: written by a new function or method, or
//     returned by a changed one.
//
// They also report some code that breaks no rule:
//
//   - retries: a loop that reads a stream through a function or a method with
//     another name, and goes past a bad item or stops at the end of it, looks
//     the same as one that tries again; so does waiting in a loop, on a ticker
//     and a deadline, for another program's file to appear;
//   - skips: any other shape of TestMain, such as one that runs the tests in a
//     function literal (use a named function that takes *testing.M); a helper
//     process opened by anything but if os.Getenv("..HELPER..") == "<value>";
//     flag.Lookup of a test.* name only to read it, any other use of
//     flag.CommandLine, flag.Visit or flag.VisitAll, and os.Args changed to
//     test a command's main outside a helper process's branch;
//     a test file for a build tag, as integration/cds/mock's cdsmock would be
//     (test the mock from an untagged test that builds it with -tags cdsmock);
//   - network: a request test code makes through an in-memory server's client
//     that it kept in a variable or was handed, a client or transport with a
//     stand-in of the test's own, and loopback and unix sockets;
//   - judged tests: a test may not be reorganised, so moving a check to another
//     function or to other conditions is reported even when it is as strict;
//     so is a new local that has the name of a package-level declaration or an
//     import, a new or changed fake with its own Error or Fatal method,
//     whether or not a check goes through it, another value given to a name a
//     check is made through, and a changed call that only has the name of a
//     method that holds a check.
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
		if err == nil {
			var differ []finding
			differ, err = shippedFindings(ctx, root)
			fs = append(fs, differ...)
		}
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
