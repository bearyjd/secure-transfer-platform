// Command source is SOURCE, as docs/ACCEPTANCE.md section 10 fixes it:
//
//	source send   --appliance <file> --signing-key <file> --policy <file> --authorization <file>
//	              --ingest <dir> --item <name> --state <dir> --spool <dir>
//	              [--now <seconds>] [--crash-at <point>]
//	source retry  --appliance <file> --policy <file> --authorization <file> --state <dir>
//	              --spool <dir> [--now <seconds>] [--crash-at <point>]
//	source status --appliance <file> --state <dir> --spool <dir>
//
// It takes one authorization and one file, checks them against its appliance
// file, its release policy and what it remembers, encrypts the file, signs a
// manifest and writes one package into one flow of the CDS ingress spool.
//
// That section is provisional. The owner has answered, for this work, what
// separates a replay from an authorized retry, the test policy's form, which
// recipient keys a package needs and what a retry sends; what those answers leave
// open is still a proposal, and no decision's status changes by them (D-11, D-13,
// D-14; docs/requests/T-006.md and T-050.md). Which keys a package is encrypted
// to, what a retry sends and which signing key is taken are cryptographic choices
// whose code a person still has to review.
//
// A package goes into the flow of the authorization's signed route and no other,
// only through the CDS adapter. The adapter is asked whether that flow can take
// it before anything is recorded. There is no queue: a run that cannot write
// fails, and nothing is sent later unless a person asks for it by name.
//
// The state directory is SOURCE's whole memory of the transfer ids it has used.
// It must survive reimaging of the appliance, and nothing here can tell a lost
// one, or an older copy put back, from the right one.
//
// SOURCE knows nothing of a package beyond the spool. Nothing it prints or
// records says that a transfer was delivered: only a signed collection receipt
// shows that, and SOURCE never sees one.
//
// Exit status 0 is accepted and 3 is refused, each with one JSON line on
// standard output. 1 is a fault and 2 a usage error, with nothing there. After a
// fault the transfer may be recorded, and may be in the spool: run status.
// Standard error is for people and holds no content, provenance or private key.
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"syscall"
	"time"

	"github.com/bearyjd/secure-transfer-platform/integration/cds"
	"github.com/bearyjd/secure-transfer-platform/internal/authorization/wire"
)

const (
	exitAccepted = 0
	exitFault    = 1
	exitUsage    = 2
	exitRefused  = 3
)

// system is what a run takes from the machine it is on. Tests replace parts of
// it to inject faults.
type system struct {
	// now is the system clock.
	now func() time.Time
	// checkFlow asks the CDS adapter whether a route's flow can take a package,
	// before anything is recorded: the adapter's CheckSubmissionFlow.
	checkFlow func(spool string, route cds.Route) error
	// submit puts a package into a flow of the ingress spool: the CDS adapter's
	// Submit.
	submit func(cds.Submission) (cds.Submitted, error)
	// die ends the process at a crash point and does not return unless it
	// fails.
	die func() error
}

func theSystem() system {
	return system{now: time.Now, checkFlow: cds.CheckSubmissionFlow, submit: cds.Submit, die: killSelf}
}

// killSelf sends SIGKILL to this process, which then does nothing more: no
// output, no deferred function and no further write.
func killSelf() error {
	if err := syscall.Kill(syscall.Getpid(), syscall.SIGKILL); err != nil {
		return fmt.Errorf("kill this process: %w", err)
	}
	// The signal ends every thread; nothing here is to run meanwhile.
	select {}
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr, theSystem()))
}

// refused is the line of a refusal.
type refused struct {
	Code string `json:"code"`
}

// code returns the reason code of a refusal, and false if err is a fault.
func code(err error) (string, bool) {
	var adapter *cds.Refusal
	if errors.As(err, &adapter) {
		return string(adapter.Code), true
	}
	c, ok := wire.CodeOf(err)
	return string(c), ok
}

// run runs the program once.
func run(args []string, stdout, stderr io.Writer, sys system) int {
	// The text of an error may hold a name from the ingest directory or the
	// spool, which others choose, so it is escaped as CONTROL's messages are.
	say := func(status int, err error, more string) int {
		// There is nowhere left to report a standard error that cannot be
		// written; the status still says what happened.
		if _, err := fmt.Fprintln(stderr, "source: "+wire.Printable(err.Error())+more); err != nil {
			return exitFault
		}
		return status
	}
	a, err := parseArguments(args)
	if err != nil {
		return say(exitUsage, err, "\n"+usage)
	}
	line, err := execute(a, sys)
	if c, ok := code(err); ok {
		if status := say(exitRefused, err, ""); status != exitRefused {
			return status
		}
		return answer(stdout, exitRefused, refused{Code: c})
	}
	if err != nil {
		return say(exitFault, err, "")
	}
	return answer(stdout, exitAccepted, line)
}

// execute checks the whole run and does what the command says. It returns the
// line of an accepted run; an error with a code is a refusal and one without is
// a fault.
func execute(a arguments, sys system) (line any, err error) {
	s, err := prepare(a, sys)
	if err != nil {
		return nil, err
	}
	// Opening the state waits for any other run on it, so that what follows
	// judges what that one left.
	state, err := openState(a.state)
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := state.Close(); closeErr != nil && err == nil {
			line, err = nil, closeErr
		}
	}()
	switch a.command {
	case commandSend:
		return send(a, s, sys, state)
	case commandRetry:
		return retry(a, s, sys, state)
	case commandStatus:
		return status(a, state)
	default:
		return nil, errors.New("no such command")
	}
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
