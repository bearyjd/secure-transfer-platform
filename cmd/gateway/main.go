// Command gateway is the gateway program of docs/ACCEPTANCE.md section 6:
//
//	gateway run-once --appliance <file> --spool <dir> --state <dir> --receiver <url>
//	                 --server-ca <file> --server-cert <file> --client-cert <file>
//	                 --client-key <file> [--now <seconds>] [--crash-at <point>]
//	gateway status   --appliance <file> --state <dir>
//
// It takes packages from its CDS egress spool, verifies them, queues them and
// gives each one upload attempt over mutual TLS to its one receiver. The role
// in its appliance record is its route, and the drop whose name the receiver's
// certificate must carry. No flag and no answer changes either.
//
// It holds argument handling, configuration and output only: intake, the queue
// and the upload are those of internal/queue.
//
// Exit status 0 is done and 3 is refused, each with one JSON line on standard
// output. 1 is a fault and 2 a usage error, with nothing there. An
// acknowledgement is the receiver's word over mutual TLS: it is not a receipt,
// and nothing printed here says that anything was delivered.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"syscall"

	"github.com/bearyjd/secure-transfer-platform/internal/authorization/wire"
	"github.com/bearyjd/secure-transfer-platform/internal/crypto/mtls"
	"github.com/bearyjd/secure-transfer-platform/internal/queue"
)

const (
	exitDone    = 0
	exitFault   = 1
	exitUsage   = 2
	exitRefused = 3

	usage = "usage: gateway run-once --appliance <file> --spool <dir> --state <dir> --receiver <url>\n" +
		"           --server-ca <file> --server-cert <file> --client-cert <file> --client-key <file>\n" +
		"           [--now <seconds>] [--crash-at <point>]\n" +
		"       gateway status --appliance <file> --state <dir>"
)

// The codes of the checks on a whole run that are this program's own
// (docs/ACCEPTANCE.md section 6.1).
const (
	codeConfigInvalid    = "CONFIG_INVALID"
	codeTestClockRefused = "TEST_CLOCK_REFUSED"
	codeTestHookRefused  = "TEST_HOOK_REFUSED"
)

const (
	runOnce = "run-once"
	status  = "status"
)

func main() {
	os.Exit(run(context.Background(), os.Args[1:], os.Stdout, os.Stderr, system()))
}

// surroundings are what a run reaches outside its arguments.
type surroundings struct {
	// connect makes the client of the one receiver. It opens no connection.
	connect func(url string, drop mtls.DropName, files mtls.ClientFiles) (queue.Sender, error)
	// kill ends the process at once and does not return.
	kill func()
}

func system() surroundings {
	return surroundings{
		connect: func(url string, drop mtls.DropName, files mtls.ClientFiles) (queue.Sender, error) {
			client, err := mtls.NewClient(url, drop, files)
			if err != nil {
				return nil, err
			}
			return client, nil
		},
		kill: func() {
			if err := syscall.Kill(os.Getpid(), syscall.SIGKILL); err != nil {
				panic("gateway: cannot end the process: " + err.Error())
			}
			select {} // nothing more is done while the signal arrives
		},
	}
}

// arguments are a subcommand and the flags given to it.
type arguments struct {
	command string
	flags   map[string]string
}

// flagNames gives, for each subcommand, its flags and whether each is
// required.
func flagNames(command string) map[string]bool {
	switch command {
	case runOnce:
		return map[string]bool{
			"--appliance": true, "--spool": true, "--state": true, "--receiver": true,
			"--server-ca": true, "--server-cert": true, "--client-cert": true, "--client-key": true,
			"--now": false, "--crash-at": false,
		}
	case status:
		return map[string]bool{"--appliance": true, "--state": true}
	}
	return nil
}

// parseArguments accepts a subcommand and flags as two arguments each, in any
// order, none twice, none empty and every required one there.
func parseArguments(args []string) (arguments, error) {
	if len(args) == 0 || flagNames(args[0]) == nil || len(args)%2 != 1 {
		return arguments{}, errors.New("want run-once or status, followed by flags with their values")
	}
	a := arguments{command: args[0], flags: map[string]string{}}
	known := flagNames(a.command)
	// The length is odd, so what follows the subcommand comes in pairs.
	for rest := args[1:]; len(rest) >= 2; rest = rest[2:] {
		name, value := rest[0], rest[1]
		if _, ok := known[name]; !ok {
			return arguments{}, errors.New("an unknown flag")
		}
		if _, twice := a.flags[name]; twice {
			return arguments{}, errors.New("a flag is given twice")
		}
		if value == "" {
			return arguments{}, fmt.Errorf("%s has an empty value", name)
		}
		a.flags[name] = value
	}
	for name, required := range known {
		if _, given := a.flags[name]; required && !given {
			return arguments{}, fmt.Errorf("%s is required", name)
		}
	}
	if now, given := a.flags["--now"]; given && !plainDecimal(now) {
		return arguments{}, errors.New("--now is not seconds since 1970 in plain decimal")
	}
	if point, given := a.flags["--crash-at"]; given && !queue.Point(point).Known() {
		return arguments{}, errors.New("--crash-at names no crash point")
	}
	return a, nil
}

// plainDecimal reports whether value is seconds from 0 to the contract's
// largest time, written with digits only and no leading zero.
func plainDecimal(value string) bool {
	n, err := strconv.ParseUint(value, 10, 64)
	// Formatting the number again leaves no sign, space or leading zero.
	return err == nil && n <= wire.MaxTime && strconv.FormatUint(n, 10) == value
}

// refusal is the line of a refused run.
type refusal struct {
	Code string `json:"code"`
}

// refused is a whole run that a check on it refuses.
type refused struct {
	code  string
	cause error
}

func (r *refused) Error() string { return r.code + ": " + r.cause.Error() }

func (r *refused) Unwrap() error { return r.cause }

// run runs the program once.
func run(ctx context.Context, args []string, stdout, stderr io.Writer, env surroundings) int {
	say := func(exit int, message string) int {
		// There is nowhere left to report a standard error that cannot be
		// written; the status still says what happened.
		if _, err := fmt.Fprintln(stderr, "gateway: "+message); err != nil {
			return exitFault
		}
		return exit
	}
	a, err := parseArguments(args)
	if err != nil {
		return say(exitUsage, err.Error()+"\n"+usage)
	}
	var (
		line any
		exit = exitDone
	)
	if a.command == status {
		line, err = list(a)
	} else {
		var report queue.Report
		report, err = process(ctx, a, env)
		if len(report.Quarantined)+len(report.Held) != 0 {
			exit = exitRefused
		}
		line = report
	}
	if err != nil {
		var (
			here  *refused
			there *queue.Refusal
			code  string
		)
		switch {
		case errors.As(err, &here):
			code = here.code
		case errors.As(err, &there):
			code = there.Code
		default:
			return say(exitFault, err.Error())
		}
		if got := say(exitRefused, err.Error()); got != exitRefused {
			return got
		}
		return answer(stdout, exitRefused, refusal{Code: code})
	}
	return answer(stdout, exit, line)
}

// list is the status subcommand.
func list(a arguments) (queue.Listing, error) {
	if _, err := loadAppliance(a.flags["--appliance"]); err != nil {
		return queue.Listing{}, &refused{codeConfigInvalid, err}
	}
	return queue.Status(a.flags["--state"])
}

// process is the run-once subcommand. The checks on the whole run come in the
// order of docs/ACCEPTANCE.md section 6.1; no connection is opened and nothing
// is changed until all have passed.
func process(ctx context.Context, a arguments, env surroundings) (queue.Report, error) {
	none := queue.Report{}
	if err := mtls.CheckProcess(); err != nil {
		return none, &refused{codeConfigInvalid, err}
	}
	gateway, err := loadAppliance(a.flags["--appliance"])
	if err != nil {
		return none, &refused{codeConfigInvalid, err}
	}
	files, err := loadClientFiles(a.flags)
	if err != nil {
		return none, &refused{codeConfigInvalid, err}
	}
	sender, err := env.connect(a.flags["--receiver"], gateway.drop, files)
	if err != nil {
		return none, &refused{codeConfigInvalid, err}
	}
	// --now is the only clock of a program's checks (section 2.5). No check of a
	// gateway reads one, and TLS judges certificates by the system clock, so
	// the value goes no further.
	if _, given := a.flags["--now"]; given && gateway.production {
		return none, &refused{codeTestClockRefused, errors.New("--now on a production appliance")}
	}
	config := queue.Config{
		Spool:          a.flags["--spool"],
		State:          a.flags["--state"],
		Route:          gateway.route,
		Signers:        gateway.signers,
		MaxPackageSize: gateway.maxPackageSize,
		Sender:         sender,
	}
	if point, given := a.flags["--crash-at"]; given {
		if gateway.production {
			return none, &refused{codeTestHookRefused, errors.New("--crash-at on a production appliance")}
		}
		config.Reach = func(reached queue.Point) {
			if reached == queue.Point(point) {
				env.kill()
			}
		}
	}
	return queue.Run(ctx, config)
}

// answer writes the one line of an answer. An answer that cannot be written is
// a fault.
func answer(stdout io.Writer, exit int, line any) int {
	if err := json.NewEncoder(stdout).Encode(line); err != nil {
		return exitFault
	}
	return exit
}
