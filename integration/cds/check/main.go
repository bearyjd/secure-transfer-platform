// Command check drives the spool client of integration/cds from the command
// line, as docs/ACCEPTANCE.md section 4 says, so that tests can judge it from
// outside:
//
//	check submit  --spool <dir> --route <route> --transfer-id <id> --package <file>
//	              --size <bytes> --max-package-size <bytes>
//	check status  --spool <dir> --route <route> --transfer-id <id>
//	check receive --spool <dir> --dest <dir> --quarantine <dir> --max-package-size <bytes>
//
// It holds argument handling and output only. Exit status 0 is done and 3 is
// refused, each with one line holding one JSON object on standard output; 2 is
// a usage error and 1 a fault, with nothing promised about the output.
//
// A file in sent/, a package received and every answer here say only how far a
// package got through the device. Nothing here is delivered.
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

	"github.com/bearyjd/secure-transfer-platform/integration/cds"
)

// The exit statuses.
const (
	exitDone    = 0
	exitFault   = 1
	exitUsage   = 2
	exitRefused = 3
)

const usage = `usage:
  check submit  --spool <dir> --route <route> --transfer-id <id> --package <file> --size <bytes> --max-package-size <bytes>
  check status  --spool <dir> --route <route> --transfer-id <id>
  check receive --spool <dir> --dest <dir> --quarantine <dir> --max-package-size <bytes>`

// limitFlag is the one flag that may be left out of a command that has it: a
// missing limit is refused with a code, as an invalid one is.
const limitFlag = "--max-package-size"

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// answer is what one command has to say: the line, and whether it reports a
// refusal.
type answer struct {
	line    any
	refused bool
}

// run runs one command and returns the exit status.
func run(args []string, stdout, stderr io.Writer) int {
	say := func(status int, message string) int {
		if _, err := fmt.Fprintln(stderr, "check: "+message); err != nil {
			return exitFault
		}
		return status
	}
	command, err := parse(args)
	if err != nil {
		return say(exitUsage, err.Error()+"\n"+usage)
	}
	result, err := command()
	var refusal *cds.Refusal
	switch {
	case errors.As(err, &refusal):
		say(exitRefused, refusal.Error())
		result = answer{line: refusedLine{Code: refusal.Code}, refused: true}
	case err != nil:
		return say(exitFault, err.Error())
	}
	// Encode writes the object and one newline, in one write.
	if err := json.NewEncoder(stdout).Encode(result.line); err != nil {
		return say(exitFault, "write the answer: "+err.Error())
	}
	if result.refused {
		return exitRefused
	}
	return exitDone
}

// parse reads the command and its flags. An error is a usage error.
func parse(args []string) (func() (answer, error), error) {
	if len(args) == 0 {
		return nil, errors.New("no command")
	}
	name, rest := args[0], args[1:]
	switch name {
	case "submit":
		f, err := flags(rest, "--spool", "--route", "--transfer-id", "--package", "--size", limitFlag)
		if err != nil {
			return nil, err
		}
		size, err := plainDecimal(f["--size"])
		if err != nil {
			return nil, fmt.Errorf("--size: %w", err)
		}
		return func() (answer, error) { return submit(f, size) }, nil
	case "status":
		f, err := flags(rest, "--spool", "--route", "--transfer-id")
		if err != nil {
			return nil, err
		}
		return func() (answer, error) { return status(f) }, nil
	case "receive":
		f, err := flags(rest, "--spool", "--dest", "--quarantine", limitFlag)
		if err != nil {
			return nil, err
		}
		return func() (answer, error) { return receive(f) }, nil
	}
	return nil, fmt.Errorf("unknown command %q", name)
}

// flags reads "--name value" pairs: each of the names once, and nothing else.
// Only the size limit may be left out.
func flags(args []string, names ...string) (map[string]string, error) {
	values := map[string]string{}
	for i := 0; i < len(args); i += 2 {
		name := args[i]
		if !slices.Contains(names, name) {
			return nil, fmt.Errorf("unknown argument %q", name)
		}
		if _, twice := values[name]; twice {
			return nil, fmt.Errorf("%s is given twice", name)
		}
		if i+1 == len(args) {
			return nil, fmt.Errorf("%s has no value", name)
		}
		values[name] = args[i+1]
	}
	for _, name := range names {
		if _, given := values[name]; !given && name != limitFlag {
			return nil, fmt.Errorf("%s is missing", name)
		}
	}
	return values, nil
}

// plainDecimal reads a number written with ASCII digits only: no sign, space,
// prefix, separator or leading zero (zero itself is "0").
func plainDecimal(text string) (uint64, error) {
	if len(text) > 1 && strings.HasPrefix(text, "0") {
		return 0, fmt.Errorf("%q has a leading zero", text)
	}
	// ParseUint takes no sign, space, prefix or separator in base 10.
	n, err := strconv.ParseUint(text, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("%q is not a number in plain decimal", text)
	}
	return n, nil
}

// limit reads the size limit. One that is missing or invalid is none, which the
// library refuses with CONFIG_INVALID before anything else.
func limit(f map[string]string) uint64 {
	n, err := cds.ParseMaxPackageSize(f[limitFlag])
	if err != nil {
		return 0
	}
	return n
}

type refusedLine struct {
	Code cds.Code `json:"code"`
}

type submittedLine struct {
	Status     cds.Status `json:"status"`
	TransferID string     `json:"transfer_id"`
	Flow       string     `json:"flow"`
	Size       uint64     `json:"size"`
}

// submit allows a transfer that sent/ or rejected/ already holds: such an entry
// neither refuses a submit nor is changed by it (docs/ACCEPTANCE.md section
// 4.2). This program keeps no memory of transfers and judges no retry.
func submit(f map[string]string, size uint64) (answer, error) {
	done, err := cds.Submit(cds.Submission{
		Spool:          f["--spool"],
		Route:          cds.Route(f["--route"]),
		TransferID:     f["--transfer-id"],
		Package:        f["--package"],
		Size:           size,
		MaxPackageSize: limit(f),
		AllowSent:      true,
		AllowRejected:  true,
	})
	if err != nil {
		return answer{}, err
	}
	return answer{line: submittedLine{
		Status: cds.StatusPending, TransferID: done.TransferID, Flow: done.Flow, Size: done.Size,
	}}, nil
}

type statusLine struct {
	Status     cds.Status `json:"status"`
	TransferID string     `json:"transfer_id"`
}

func status(f map[string]string) (answer, error) {
	got, err := cds.TransferStatus(f["--spool"], cds.Route(f["--route"]), f["--transfer-id"])
	if err != nil {
		return answer{}, err
	}
	return answer{line: statusLine{Status: got, TransferID: f["--transfer-id"]}}, nil
}

// receiveLine has every member, as an array, also when it is empty.
type receiveLine struct {
	Received   []receivedEntry  `json:"received"`
	Duplicates []duplicateEntry `json:"duplicates"`
	Refused    []refusedEntry   `json:"refused"`
}

type receivedEntry struct {
	Name string `json:"name"`
	Size uint64 `json:"size"`
}

type duplicateEntry struct {
	Name string `json:"name"`
}

type refusedEntry struct {
	Name string   `json:"name"`
	Code cds.Code `json:"code"`
}

func receive(f map[string]string) (answer, error) {
	report, err := cds.Receive(cds.Reception{
		Spool:          f["--spool"],
		Dest:           f["--dest"],
		Quarantine:     f["--quarantine"],
		MaxPackageSize: limit(f),
	})
	if err != nil {
		// What was done before a fault is said where it may be read.
		return answer{}, fmt.Errorf("%w (received %d, duplicates %d, refused %d)",
			err, len(report.Received), len(report.Duplicates), len(report.Refused))
	}
	line := receiveLine{Received: []receivedEntry{}, Duplicates: []duplicateEntry{}, Refused: []refusedEntry{}}
	for _, p := range report.Received {
		line.Received = append(line.Received, receivedEntry{Name: p.Name, Size: p.Size})
	}
	for _, name := range report.Duplicates {
		line.Duplicates = append(line.Duplicates, duplicateEntry{Name: name})
	}
	for _, e := range report.Refused {
		line.Refused = append(line.Refused, refusedEntry{Name: e.Name, Code: e.Code})
	}
	return answer{line: line, refused: len(report.Refused) > 0}, nil
}
