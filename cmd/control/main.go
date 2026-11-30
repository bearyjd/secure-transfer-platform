// Command control is the program of the CONTROL appliance. It issues transfer
// authorizations (docs/ACCEPTANCE.md section 9.1) and draws their labels:
//
//	control issue --appliance <file> --signing-key <file> --state <dir> --route <route>
//	              --valid-for <seconds> --provenance <file> --out <file>
//	              [--operator <id>] [--now <seconds>]
//	control label --appliance <file> --state <dir> --transfer-id <id> --out <file>
//	              [--now <seconds>]
//
// issue makes a new authorization, signs it, records it under the state
// directory and writes the signed record to --out. label draws the label of an
// authorization this CONTROL has recorded, as a PNG file, and may be repeated.
// It prints nothing on paper. The label subcommand, its checks and its codes
// are provisional (docs/requests/T-060.md).
//
// NOT YET USABLE: this build has no source of randomness for a new transfer id,
// so every issue that passes its checks ends in a fault and makes nothing
// (docs/requests/T-060.md).
//
// sync and status (receipts and reconciliation) are not here.
//
// Exit status 0 is done and 3 is refused, each with one JSON line on standard
// output. 1 is a fault and 2 a usage error, with nothing there. No provenance
// and no private key is written to standard output or standard error.
//
// All data is synthetic: contract version 1 shows the five Ws in clear to
// anyone who scans a label (D-13, open).
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/bearyjd/secure-transfer-platform/internal/authorization/wire"
)

const (
	exitDone    = 0
	exitFault   = 1
	exitUsage   = 2
	exitRefused = 3

	usage = `usage:
  control issue --appliance <file> --signing-key <file> --state <dir> --route <route>
                --valid-for <seconds> --provenance <file> --out <file>
                [--operator <id>] [--now <seconds>]
  control label --appliance <file> --state <dir> --transfer-id <id> --out <file>
                [--now <seconds>]`
)

// environment is what a run takes from its surroundings.
type environment struct {
	stdout, stderr io.Writer
	// now is the system clock, used without --now.
	now func() time.Time
	// random is the system's cryptographic random source, which new transfer
	// ids are read from. Where it is nil, nothing is issued.
	random io.Reader
}

func main() {
	os.Exit(run(os.Args[1:], environment{
		stdout: os.Stdout,
		stderr: os.Stderr,
		now:    time.Now,
		random: systemRandom(),
	}))
}

// systemRandom returns the random source of the shipped program. There is none:
// only internal/crypto may reach cryptography (AGENTS.md rule 7), it offers no
// reader, and adding one is outside this task's paths. Nothing else is used in
// its place, so issue fails closed until a person settles
// docs/requests/T-060.md.
func systemRandom() io.Reader { return nil }

// refusal is an answer of exit status 3: a check of this program said no.
type refusal struct {
	code   wire.Code
	reason string
}

func (r *refusal) Error() string { return string(r.code) + ": " + r.reason }

// refuse makes a refusal. The text says what was wrong and holds no content of
// a record, a provenance file or a key.
func refuse(code wire.Code, format string, args ...any) error {
	return &refusal{code: code, reason: fmt.Sprintf(format, args...)}
}

// usageError is a command line the program does not read.
type usageError struct{ reason string }

func (u *usageError) Error() string { return u.reason }

func badUsage(reason string) error { return &usageError{reason: reason} }

// refused is the line of a refusal.
type refused struct {
	Code wire.Code `json:"code"`
}

// run runs the program once.
func run(args []string, env environment) int {
	line, err := command(args, env)
	if err == nil {
		return answer(env.stdout, exitDone, line)
	}
	status := exitFault
	message := "control: " + err.Error()
	var no *refusal
	var misused *usageError
	switch {
	case errors.As(err, &no):
		status = exitRefused
	case errors.As(err, &misused):
		status = exitUsage
		message += "\n" + usage
	}
	if _, writeErr := fmt.Fprintln(env.stderr, message); writeErr != nil {
		// There is nowhere left to report this; the status says it is a fault.
		return exitFault
	}
	if no != nil {
		return answer(env.stdout, exitRefused, refused{Code: no.code})
	}
	return status
}

// command runs the subcommand and returns the line of a run that is done. Only
// a refusal and a usage error are anything but a fault: an error of another
// package is a fault even where it carries a code, until a check here refuses
// with it.
func command(args []string, env environment) (any, error) {
	if len(args) == 0 {
		return nil, badUsage("no subcommand")
	}
	switch args[0] {
	case "issue":
		a, err := parseIssue(args[1:])
		if err != nil {
			return nil, err
		}
		return issue(a, env)
	case "label":
		a, err := parseLabel(args[1:])
		if err != nil {
			return nil, err
		}
		return label(a, env)
	}
	return nil, badUsage("an unknown subcommand")
}

// answer writes the one line of an answer. An answer that cannot be written is
// a fault.
func answer(stdout io.Writer, status int, line any) int {
	data, err := json.Marshal(line)
	if err != nil {
		return exitFault
	}
	if _, err := stdout.Write(append(data, '\n')); err != nil {
		return exitFault
	}
	return status
}
