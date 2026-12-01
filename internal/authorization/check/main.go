// Command check is the authorization check program of docs/ACCEPTANCE.md
// section 3:
//
//	check verify --appliance <file> --authorization <file> [--now <seconds>]
//
// It answers whether the appliance with that record 10 accepts that signed
// authorization at that time, and holds argument handling, file reading and
// output only: the checks are those of internal/authorization, which SOURCE
// calls too.
//
// Exit status 0 is accepted and 3 is refused, each with one JSON line on
// standard output. 1 is a fault and 2 a usage error, with nothing there.
package main

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"syscall"
	"time"

	"github.com/bearyjd/secure-transfer-platform/internal/authorization"
	"github.com/bearyjd/secure-transfer-platform/internal/authorization/appliance"
	"github.com/bearyjd/secure-transfer-platform/internal/authorization/wire"
)

const (
	exitAccepted = 0
	exitFault    = 1
	exitUsage    = 2
	exitRefused  = 3

	usage = "usage: check verify --appliance <file> --authorization <file> [--now <seconds>]"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr, time.Now))
}

// arguments are the flags of verify. now is nil where --now is not given.
type arguments struct {
	appliance, authorization string
	now                      *time.Time
}

// parseArguments accepts exactly the subcommand verify and flags as two
// arguments each, in any order, none twice.
func parseArguments(args []string) (arguments, error) {
	var a arguments
	if len(args) == 0 || args[0] != "verify" || len(args)%2 != 1 {
		return a, errors.New("want verify followed by flags with their values")
	}
	seen := map[string]bool{}
	// The length is odd, so what follows the subcommand comes in pairs.
	for rest := args[1:]; len(rest) >= 2; rest = rest[2:] {
		name, value := rest[0], rest[1]
		if seen[name] {
			return a, errors.New("a flag is given twice")
		}
		seen[name] = true
		switch name {
		case "--appliance":
			a.appliance = value
		case "--authorization":
			a.authorization = value
		case "--now":
			seconds, err := plainDecimal(value)
			if err != nil {
				return a, fmt.Errorf("--now: %w", err)
			}
			now := time.Unix(seconds, 0)
			a.now = &now
		default:
			return a, errors.New("an unknown flag")
		}
	}
	if a.appliance == "" || a.authorization == "" {
		return a, errors.New("--appliance and --authorization are required")
	}
	return a, nil
}

// plainDecimal reads seconds from 0 to the contract's largest time written with
// digits only and no leading zero.
func plainDecimal(value string) (int64, error) {
	n, err := strconv.ParseInt(value, 10, 64)
	// Formatting the number again leaves no sign, space or leading zero.
	if err != nil || n < 0 || n > wire.MaxTime || strconv.FormatInt(n, 10) != value {
		return 0, errors.New("not seconds since 1970 in plain decimal")
	}
	return n, nil
}

// readFile returns the content of a regular file, or of the file a link leads
// to, up to one byte more than limit.
func readFile(path string, limit int) (data []byte, err error) {
	// Without O_NONBLOCK, opening a pipe nobody writes to would not return.
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0) //nolint:gosec // Reading the files named is the purpose.
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := f.Close(); closeErr != nil && err == nil {
			data, err = nil, closeErr
		}
	}()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	return io.ReadAll(io.LimitReader(f, int64(limit)+1))
}

// accepted is the line of an accepted authorization. It carries no provenance.
type accepted struct {
	Result              string `json:"result"`
	TransferID          string `json:"transfer_id"`
	Issuer              string `json:"issuer"`
	Route               string `json:"route"`
	IssuedAt            uint64 `json:"issued_at"`
	ExpiresAt           uint64 `json:"expires_at"`
	AuthorizationDigest string `json:"authorization_digest"`
}

// refused is the line of a refusal.
type refused struct {
	Code wire.Code `json:"code"`
}

// run runs the program once. system is the clock used without --now.
func run(args []string, stdout, stderr io.Writer, system func() time.Time) int {
	say := func(status int, message string) int {
		// There is nowhere left to report a standard error that cannot be
		// written; the status still says what happened.
		if _, err := fmt.Fprintln(stderr, "check: "+message); err != nil {
			return exitFault
		}
		return status
	}
	a, err := parseArguments(args)
	if err != nil {
		return say(exitUsage, err.Error()+"\n"+usage)
	}
	record, err := verify(a, system)
	if code, ok := wire.CodeOf(err); ok {
		if status := say(exitRefused, err.Error()); status != exitRefused {
			return status
		}
		return answer(stdout, exitRefused, refused{Code: code})
	}
	if err != nil {
		return say(exitFault, err.Error())
	}
	return answer(stdout, exitAccepted, accepted{
		Result:              "accepted",
		TransferID:          record.TransferID.String(),
		Issuer:              record.Issuer,
		Route:               string(record.Route),
		IssuedAt:            record.IssuedAt,
		ExpiresAt:           record.ExpiresAt,
		AuthorizationDigest: hex.EncodeToString(record.Digest[:]),
	})
}

// verify reads the files and asks internal/authorization. An error with a code
// is a refusal; one without is a fault.
func verify(a arguments, system func() time.Time) (authorization.Record, error) {
	var none authorization.Record
	config, err := readFile(a.appliance, appliance.Limit)
	if err != nil {
		return none, wire.Refusef(authorization.ConfigInvalid, "the appliance file cannot be read: %w", err)
	}
	clock := authorization.Clock{Now: system}
	if a.now != nil {
		now := *a.now
		clock = authorization.Clock{Now: func() time.Time { return now }, Test: true}
	}
	verifier, err := authorization.NewVerifier(config, clock)
	if err != nil {
		return none, err
	}
	// Read only now: what the configuration and the clock refuse does not
	// depend on the authorization.
	envelope, err := readFile(a.authorization, authorization.Limit)
	if err != nil {
		return none, fmt.Errorf("the authorization file cannot be read: %w", err)
	}
	return verifier.Verify(envelope)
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
