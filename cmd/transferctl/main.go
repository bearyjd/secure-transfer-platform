// Command transferctl is the platform's command line tool for development and
// administration (docs/HANDOFF.md section 20). It makes a synthetic
// development configuration and synthetic authorizations, and it checks signed
// records and configuration files.
//
//	transferctl dev init --out <new dir> --max-package-size <bytes> [--now <seconds>]
//	transferctl authorization create --appliance <file> --signing-key <file> --route <route>
//	                                 --valid-for <seconds> --out <file> [--now <seconds>]
//	transferctl authorization verify --appliance <file> --authorization <file> [--now <seconds>]
//	transferctl package inspect --appliance <file> --package <file>
//	transferctl receipt verify --appliance <file> --receipt <file>
//	transferctl config check --appliance <file> [--signing-key <file>] [--policy <file>]
//
// No contract fixes this interface; it is provisional (docs/requests/T-110.md).
// It follows the common form of docs/ACCEPTANCE.md section 2: an accepted run
// prints one JSON object, of strings, integers, arrays and objects, and exits 0, a refused one prints {"code":"<CODE>"}
// and exits 3, 1 is a fault and 2 a usage error, with nothing on standard
// output. Standard error is for people.
//
// The program opens no connection, sends no package and decrypts nothing. A
// receipt that verifies here is not recorded anywhere: only CONTROL reconciles
// a transfer.
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/bearyjd/secure-transfer-platform/internal/authorization/wire"
	"github.com/bearyjd/secure-transfer-platform/internal/crypto"
)

const (
	exitAccepted = 0
	exitFault    = 1
	exitUsage    = 2
	exitRefused  = 3

	usage = `usage:
  transferctl dev init --out <new dir> --max-package-size <bytes> [--now <seconds>]
  transferctl authorization create --appliance <file> --signing-key <file> --route <route>
                                   --valid-for <seconds> --out <file> [--now <seconds>]
  transferctl authorization verify --appliance <file> --authorization <file> [--now <seconds>]
  transferctl package inspect --appliance <file> --package <file>
  transferctl receipt verify --appliance <file> --receipt <file>
  transferctl config check --appliance <file> [--signing-key <file>] [--policy <file>]`
)

// The refusals of this program that no record's verification gives.
const (
	configInvalid     wire.Code = "CONFIG_INVALID"
	testClockRefused  wire.Code = "TEST_CLOCK_REFUSED"
	productionRefused wire.Code = "PRODUCTION_REFUSED"
	outputExists      wire.Code = "OUTPUT_EXISTS"
	badRoute          wire.Code = "BAD_ROUTE"
	badValidity       wire.Code = "BAD_VALIDITY"
	testPolicyRefused wire.Code = "TEST_POLICY_REFUSED"
	packageOverLimit  wire.Code = "PACKAGE_OVER_LIMIT"
)

// environment is what a run takes from its surroundings.
type environment struct {
	stdout, stderr io.Writer
	// now is the system clock, used without --now.
	now func() time.Time
	// random is where new transfer ids and signing keys are read from. Where it
	// is nil, neither is made.
	random io.Reader
}

func main() {
	os.Exit(run(os.Args[1:], system()))
}

// system is what a run of the shipped program takes from its surroundings.
func system() environment {
	return environment{stdout: os.Stdout, stderr: os.Stderr, now: time.Now, random: crypto.Random()}
}

// command is one of the program's commands: its flags and what it does.
type command struct {
	required, optional []string
	do                 func(values map[string]string, env environment) (any, error)
}

func commands() map[string]command {
	return map[string]command{
		"dev init": {
			required: []string{"--out", "--max-package-size"},
			optional: []string{flagNow},
			do:       devInit,
		},
		"authorization create": {
			required: []string{flagAppliance, "--signing-key", "--route", "--valid-for", "--out"},
			optional: []string{flagNow},
			do:       authorizationCreate,
		},
		"authorization verify": {
			required: []string{flagAppliance, "--authorization"},
			optional: []string{flagNow},
			do:       authorizationVerify,
		},
		"package inspect": {
			required: []string{flagAppliance, "--package"},
			do:       packageInspect,
		},
		"receipt verify": {
			required: []string{flagAppliance, "--receipt"},
			do:       receiptVerify,
		},
		"config check": {
			required: []string{flagAppliance},
			optional: []string{"--signing-key", "--policy"},
			do:       configCheck,
		},
	}
}

const (
	flagAppliance = "--appliance"
	flagNow       = "--now"
)

// usageError is a command line the program does not read.
type usageError struct{ reason string }

func (u *usageError) Error() string { return u.reason }

func badUsage(format string, args ...any) error {
	return &usageError{reason: fmt.Sprintf(format, args...)}
}

// refuse makes an answer of exit status 3. The text says what was wrong and
// holds no content of a record or a key.
func refuse(code wire.Code, format string, args ...any) error {
	return wire.Refusef(code, format, args...)
}

// run is one invocation. Exactly one line goes to standard output, and only for
// an answer.
func run(args []string, env environment) int {
	answer, err := dispatch(args, env)
	status := exitAccepted
	if err != nil {
		var misused *usageError
		code, refused := wire.CodeOf(err)
		switch {
		case errors.As(err, &misused):
			return say(env.stderr, exitUsage, misused.reason+"\n"+usage)
		case !refused:
			return say(env.stderr, exitFault, err.Error())
		}
		// The answer is the refusal; the reason is for a person.
		status = say(env.stderr, exitRefused, err.Error())
		answer = struct {
			Code wire.Code `json:"code"`
		}{code}
	}
	line, err := json.Marshal(answer)
	if err != nil {
		return say(env.stderr, exitFault, "write the answer: "+err.Error())
	}
	if _, err := env.stdout.Write(append(line, '\n')); err != nil {
		return say(env.stderr, exitFault, "write the answer: "+err.Error())
	}
	return status
}

// say writes a message for a person and returns the status. A message that
// cannot be written changes nothing about the answer.
func say(stderr io.Writer, status int, message string) int {
	_, _ = fmt.Fprintln(stderr, "transferctl: "+message)
	return status
}

func dispatch(args []string, env environment) (any, error) {
	if len(args) < 2 {
		return nil, badUsage("a command is two words")
	}
	c, ok := commands()[args[0]+" "+args[1]]
	if !ok {
		return nil, badUsage("there is no such command")
	}
	values, err := parseFlags(args[2:], c.required, c.optional)
	if err != nil {
		return nil, err
	}
	return c.do(values, env)
}

// parseFlags reads "--name value" pairs: each flag of the command at most once,
// every required one there, no other and no empty value.
func parseFlags(args, required, optional []string) (map[string]string, error) {
	values := map[string]string{}
	for len(args) > 0 {
		name := args[0]
		if !slices.Contains(required, name) && !slices.Contains(optional, name) {
			return nil, badUsage("an argument is not a flag of this command")
		}
		if _, repeated := values[name]; repeated {
			return nil, badUsage("%s is given twice", name)
		}
		if len(args) < 2 || args[1] == "" || strings.HasPrefix(args[1], "--") {
			return nil, badUsage("%s needs a value", name)
		}
		values[name], args = args[1], args[2:]
	}
	for _, name := range required {
		if _, given := values[name]; !given {
			return nil, badUsage("%s is required", name)
		}
	}
	return values, nil
}

// decimal reads a number in plain decimal: digits only, with no sign and no
// leading zero, from low to high.
func decimal(text string, low, high uint64) (uint64, bool) {
	n, err := strconv.ParseUint(text, 10, 64)
	if err != nil || strconv.FormatUint(n, 10) != text || n < low || n > high {
		return 0, false
	}
	return n, true
}

// clockOf returns the time of the run, from --now or the system clock, and
// whether a person chose it.
func clockOf(values map[string]string, env environment) (now func() time.Time, chosen bool, err error) {
	text, given := values[flagNow]
	if !given {
		return env.now, false, nil
	}
	seconds, ok := decimal(text, 0, wire.MaxTime)
	if !ok {
		return nil, false, badUsage("--now is a time in seconds, in plain decimal")
	}
	at := time.Unix(int64(seconds), 0).UTC() //nolint:gosec // At most wire.MaxTime.
	return func() time.Time { return at }, true, nil
}
