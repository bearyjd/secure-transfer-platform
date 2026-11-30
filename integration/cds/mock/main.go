//go:build cdsmock

// Command mock stands in for the cross-domain device in unit tests of other
// packages. It copies the packages of one directory, a flow directory, to
// another, an egress spool, once, and exits:
//
//	mock --config <record 10 file> --from <flow directory> --to <egress spool>
//
// It is not the device. It paces nothing, checks no policy and moves nothing to
// sent/ or rejected/, and nothing tested only against it counts as tested
// against the device (docs/CDS-INTEGRATION.md). It copies to wherever it is
// pointed, so it enforces no boundary of any kind.
//
// It is built only with the cdsmock tag. At start-up, before it looks at either
// directory, it reads the appliance's configuration, record 10 of
// docs/PROTOCOL.md, and goes on only if that names the environment
// "development" or "test". A production configuration is refused, and so is any
// file it cannot read as a configuration.
//
// Exit status 0 is done, 3 refused, each with one line holding one JSON object
// on standard output; 2 is a usage error and 1 a fault.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"

	"github.com/bearyjd/secure-transfer-platform/integration/cds"
	"github.com/bearyjd/secure-transfer-platform/integration/cds/internal/appliance"
)

const (
	exitDone    = 0
	exitFault   = 1
	exitUsage   = 2
	exitRefused = 3
)

// The codes of a refusal to start.
const (
	codeConfigInvalid     = "CONFIG_INVALID"
	codeProductionRefused = "PRODUCTION_REFUSED"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	say := func(status int, message string) int {
		if _, err := fmt.Fprintln(stderr, "mock: "+message); err != nil {
			return exitFault
		}
		return status
	}
	answer := func(status int, line any) int {
		if err := json.NewEncoder(stdout).Encode(line); err != nil {
			return say(exitFault, "write the answer: "+err.Error())
		}
		return status
	}
	flags := flag.NewFlagSet("mock", flag.ContinueOnError)
	flags.SetOutput(stderr)
	config := flags.String("config", "", "the appliance's configuration, one record 10")
	from := flags.String("from", "", "the flow directory to copy from")
	to := flags.String("to", "", "the egress spool to copy to")
	if err := flags.Parse(args); err != nil {
		return exitUsage
	}
	if flags.NArg() != 0 || *config == "" || *from == "" || *to == "" {
		return say(exitUsage, "--config, --from and --to are needed, and nothing else")
	}

	// Start-up: nothing else happens before the configuration allows it.
	if code, err := mayStart(*config); err != nil {
		say(exitRefused, err.Error())
		return answer(exitRefused, map[string]string{"code": code})
	}

	copied, err := copyPackages(*from, *to)
	if err != nil {
		return say(exitFault, err.Error())
	}
	return answer(exitDone, map[string][]string{"copied": copied})
}

// mayStart returns nil only if the configuration names a development or a test
// environment.
func mayStart(path string) (code string, err error) {
	record, err := readAtMost(path, appliance.MaxRecordSize)
	if err != nil {
		return codeConfigInvalid, fmt.Errorf("read the configuration: %w", err)
	}
	environment, err := appliance.Environment(record)
	if err != nil {
		return codeConfigInvalid, err
	}
	switch environment {
	case appliance.Development, appliance.Test:
		return "", nil
	case appliance.Production:
		return codeProductionRefused, errors.New("the mock does not run under a production configuration")
	default:
		return codeConfigInvalid, errors.New("an environment the mock does not know")
	}
}

// readAtMost reads a regular file, and no more of it than one byte beyond the
// limit.
func readAtMost(path string, limit int) (_ []byte, err error) {
	// A named pipe is not waited for.
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0) //nolint:gosec // The file the caller names.
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	data, err := io.ReadAll(io.LimitReader(f, int64(limit)+1))
	if err != nil {
		return nil, err
	}
	if len(data) > limit {
		return nil, fmt.Errorf("over %d bytes", limit)
	}
	return data, nil
}

// copyPackages copies every package of from that to does not hold yet, and
// returns their names in order. A name appears in to complete, and what is there
// is never replaced.
func copyPackages(from, to string) ([]string, error) {
	entries, err := os.ReadDir(from) // in order of name
	if err != nil {
		return nil, fmt.Errorf("read %q: %w", from, err)
	}
	copied := []string{}
	for _, entry := range entries {
		if _, err := cds.ParsePackageName(entry.Name()); err != nil || !entry.Type().IsRegular() {
			continue
		}
		done, err := copyPackage(filepath.Join(from, entry.Name()), to, entry.Name())
		if err != nil {
			return nil, fmt.Errorf("copy %s: %w", entry.Name(), err)
		}
		if done {
			copied = append(copied, entry.Name())
		}
	}
	return copied, nil
}

func copyPackage(source, to, name string) (_ bool, err error) {
	target := filepath.Join(to, name)
	if _, err := os.Lstat(target); !errors.Is(err, fs.ErrNotExist) {
		return false, err // it is there, or cannot be looked at
	}
	data, err := readAtMost(source, int(cds.MaxPackageSizeCeiling))
	if err != nil {
		return false, err
	}
	temporary, err := os.CreateTemp(to, "."+name+".*.tmp")
	if err != nil {
		return false, err
	}
	defer func() { err = errors.Join(err, os.Remove(temporary.Name())) }()
	_, err = temporary.Write(data)
	if err := errors.Join(err, temporary.Close()); err != nil {
		return false, err
	}
	// A link never replaces what has the name.
	if err := os.Link(temporary.Name(), target); err != nil {
		return false, err
	}
	return true, nil
}
