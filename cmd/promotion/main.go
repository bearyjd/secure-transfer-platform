// Command promotion runs beside LOW-DROP and sends each eligible collected
// package to HIGH-DROP over the upload-only promotion path
// (docs/ACCEPTANCE.md section 8):
//
//	promotion run-once --appliance <file> --signing-key <file> --outbox <dir>
//	                   --state <dir> --destination <appliance id> --mode <mode>
//	                   --high-drop <url> --server-ca <file> --server-cert <file>
//	                   --client-cert <file> --client-key <file> [--now <seconds>]
//
// It reads the receiver's promotion outbox and never changes it. What it sends
// is the collected package and LOW-DROP's signed collection receipt, byte for
// byte, with a signed promotion record that names their digests and that of
// the authorization. The record is stored before the first attempt, and every
// later attempt sends those same bytes.
//
// Everything fails closed. A transfer is sent only if its outbox entry passes
// every check in the same run, only for a LOW package that names HIGH among its
// recipients, and only to a server that is the configured one and names
// HIGH-DROP.
//
// Exit status 0 is done and 3 is refused, each with one JSON line on standard
// output. 1 is a fault and 2 a usage error, with nothing there. An
// acknowledgement is HIGH-DROP's word over mutual TLS that it took a bundle: it
// is not a receipt, and nothing printed here says that anything was collected
// or delivered.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/bearyjd/secure-transfer-platform/internal/authorization/wire"
	"github.com/bearyjd/secure-transfer-platform/internal/crypto/mtls"
)

const (
	exitDone    = 0
	exitFault   = 1
	exitUsage   = 2
	exitRefused = 3

	usage = "usage: promotion run-once --appliance <file> --signing-key <file> --outbox <dir>\n" +
		"           --state <dir> --destination <appliance id> --mode AUTOMATIC --high-drop <url>\n" +
		"           --server-ca <file> --server-cert <file> --client-cert <file> --client-key <file>\n" +
		"           [--now <seconds>]"
)

// The codes of the checks on a whole run (docs/ACCEPTANCE.md section 8.2).
const (
	codeConfigInvalid     = "CONFIG_INVALID"
	codeTestClockRefused  = "TEST_CLOCK_REFUSED"
	codeOutboxUnavailable = "OUTBOX_UNAVAILABLE"
	codeStateUnavailable  = "STATE_UNAVAILABLE"
)

func main() {
	os.Exit(run(context.Background(), os.Args[1:], system()))
}

// environment is what a run takes from its surroundings.
type environment struct {
	stdout, stderr io.Writer
	clock          func() time.Time
	// connect makes the client of the one HIGH-DROP. It opens no connection.
	connect func(url string, drop mtls.DropName, files mtls.ClientFiles) (sender, error)
}

func system() environment {
	return environment{
		stdout: os.Stdout, stderr: os.Stderr, clock: time.Now,
		connect: func(url string, drop mtls.DropName, files mtls.ClientFiles) (sender, error) {
			client, err := mtls.NewClient(url, drop, files)
			if err != nil {
				return nil, err
			}
			return client, nil
		},
	}
}

// options are the flags of run-once. An absent flag is not in the map.
type options struct {
	flags map[string]string
	// now is the --now, nil when absent.
	now *uint64
}

// parseArguments reads "run-once" and its flags, each --name value, none twice.
// Anything else is a usage error. A flag that is absent or empty is not one:
// the checks of the run refuse it.
func parseArguments(args []string) (options, error) {
	if len(args) == 0 || args[0] != "run-once" {
		return options{}, errors.New("the one subcommand is run-once")
	}
	known := map[string]bool{
		"--appliance": true, "--signing-key": true, "--outbox": true, "--state": true, "--destination": true,
		"--mode": true, "--high-drop": true, "--server-ca": true, "--server-cert": true, "--client-cert": true,
		"--client-key": true, "--now": true,
	}
	o := options{flags: map[string]string{}}
	for rest := args[1:]; len(rest) > 0; rest = rest[2:] {
		name := rest[0]
		if !known[name] {
			return options{}, errors.New("an argument that is no flag of run-once")
		}
		if len(rest) < 2 {
			return options{}, fmt.Errorf("%s has no value", name)
		}
		if _, twice := o.flags[name]; twice {
			return options{}, fmt.Errorf("%s is given twice", name)
		}
		o.flags[name] = rest[1]
	}
	if text, given := o.flags["--now"]; given {
		n, err := strconv.ParseUint(text, 10, 64)
		// Formatting the number again leaves no sign, space or leading zero.
		if err != nil || n > wire.MaxTime || strconv.FormatUint(n, 10) != text {
			return options{}, errors.New("--now is not seconds since 1970 in plain decimal")
		}
		o.now = &n
	}
	return o, nil
}

func (o options) require(names ...string) error {
	var missing []string
	for _, name := range names {
		if o.flags[name] == "" {
			missing = append(missing, name)
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("missing %s", strings.Join(missing, ", "))
	}
	return nil
}

// refusal is a whole run that a check on it refuses.
type refusal struct {
	code  string
	cause error
}

func (r *refusal) Error() string { return r.code + ": " + r.cause.Error() }

func (r *refusal) Unwrap() error { return r.cause }

func refuse(code string, cause error) error { return &refusal{code: code, cause: cause} }

// run runs the program once and returns its exit status.
func run(ctx context.Context, args []string, env environment) int {
	say := func(status int, message string) int {
		// There is nowhere left to report a standard error that cannot be
		// written; the status still says what happened.
		if _, err := fmt.Fprintln(env.stderr, "promotion: "+message); err != nil {
			return exitFault
		}
		return status
	}
	o, err := parseArguments(args)
	if err != nil {
		return say(exitUsage, err.Error()+"\n"+usage)
	}
	done, err := promote(ctx, o, env)
	var refused *refusal
	switch {
	case errors.As(err, &refused):
		if status := say(exitRefused, err.Error()); status != exitRefused {
			return status
		}
		return answer(env.stdout, exitRefused, map[string]string{"code": refused.code})
	case err != nil:
		return say(exitFault, err.Error())
	case len(done.Refused) > 0:
		return answer(env.stdout, exitRefused, done)
	}
	return answer(env.stdout, exitDone, done)
}

// answer writes the one line of an answer. An answer that cannot be written is
// a fault.
func answer(stdout io.Writer, status int, line any) int {
	if err := json.NewEncoder(stdout).Encode(line); err != nil {
		return exitFault
	}
	return status
}
