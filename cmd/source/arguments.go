package main

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"time"

	"github.com/bearyjd/secure-transfer-platform/internal/authorization/wire"
)

// The commands.
const (
	commandSend   = "send"
	commandRetry  = "retry"
	commandStatus = "status"
)

// The flags.
const (
	flagAppliance     = "--appliance"
	flagSigningKey    = "--signing-key"
	flagPolicy        = "--policy"
	flagAuthorization = "--authorization"
	flagIngest        = "--ingest"
	flagItem          = "--item"
	flagState         = "--state"
	flagSpool         = "--spool"
	flagNow           = "--now"
	flagCrashAt       = "--crash-at"
)

// The crash points (docs/ACCEPTANCE.md section 10.9).
const (
	crashRecorded = "recorded"
	crashWritten  = "written"
)

const usage = `usage:
  source send   --appliance <file> --signing-key <file> --policy <file> --authorization <file>
                --ingest <dir> --item <name> --state <dir> --spool <dir>
                [--now <seconds>] [--crash-at recorded|written]
  source retry  --appliance <file> --policy <file> --authorization <file> --state <dir>
                --spool <dir> [--now <seconds>] [--crash-at recorded|written]
  source status --appliance <file> --state <dir> --spool <dir>`

// arguments are a command and its flags. No flag names a route, a destination
// or a recipient.
type arguments struct {
	command                       string
	appliance, signingKey, policy string
	authorization, ingest, item   string
	state, spool                  string
	// now is the value of --now, nil where it is not given.
	now *time.Time
	// crashAt is the value of --crash-at, empty where it is not given.
	crashAt string
}

// flagsOf returns the flags a command requires and those it may be given.
func flagsOf(command string) (required, optional []string, err error) {
	switch command {
	case commandSend:
		return []string{flagAppliance, flagSigningKey, flagPolicy, flagAuthorization, flagIngest, flagItem,
			flagState, flagSpool}, []string{flagNow, flagCrashAt}, nil
	case commandRetry:
		return []string{flagAppliance, flagPolicy, flagAuthorization, flagState, flagSpool},
			[]string{flagNow, flagCrashAt}, nil
	case commandStatus:
		return []string{flagAppliance, flagState, flagSpool}, nil, nil
	default:
		return nil, nil, errors.New("want send, retry or status")
	}
}

// parseArguments accepts exactly a command followed by its flags as two
// arguments each, in any order, none twice and no other. A value may be empty:
// what it names is judged by the checks.
func parseArguments(args []string) (arguments, error) {
	if len(args) == 0 {
		return arguments{}, errors.New("no command")
	}
	a := arguments{command: args[0]}
	required, optional, err := flagsOf(a.command)
	if err != nil {
		return arguments{}, err
	}
	if len(args)%2 != 1 {
		return arguments{}, errors.New("a flag without a value")
	}
	into := map[string]*string{
		flagAppliance: &a.appliance, flagSigningKey: &a.signingKey, flagPolicy: &a.policy,
		flagAuthorization: &a.authorization, flagIngest: &a.ingest, flagItem: &a.item,
		flagState: &a.state, flagSpool: &a.spool,
	}
	given := map[string]bool{}
	// The length is odd, so what follows the command comes in pairs.
	for rest := args[1:]; len(rest) >= 2; rest = rest[2:] {
		name, value := rest[0], rest[1]
		if !slices.Contains(required, name) && !slices.Contains(optional, name) {
			return arguments{}, errors.New("a flag the command does not have")
		}
		if given[name] {
			return arguments{}, fmt.Errorf("%s is given twice", name)
		}
		given[name] = true
		switch name {
		case flagNow:
			now, err := plainDecimal(value)
			if err != nil {
				return arguments{}, fmt.Errorf("%s: %w", name, err)
			}
			a.now = &now
		case flagCrashAt:
			if value != crashRecorded && value != crashWritten {
				return arguments{}, fmt.Errorf("%s: not a crash point", name)
			}
			a.crashAt = value
		default:
			*into[name] = value
		}
	}
	for _, name := range required {
		if !given[name] {
			return arguments{}, fmt.Errorf("%s is required", name)
		}
	}
	return a, nil
}

// plainDecimal reads seconds from 0 to the contract's largest time written with
// digits only and no leading zero.
func plainDecimal(value string) (time.Time, error) {
	n, err := strconv.ParseInt(value, 10, 64)
	// Formatting the number again leaves no sign, space or leading zero.
	if err != nil || n < 0 || n > wire.MaxTime || strconv.FormatInt(n, 10) != value {
		return time.Time{}, errors.New("not seconds since 1970 in plain decimal")
	}
	return time.Unix(n, 0), nil
}
