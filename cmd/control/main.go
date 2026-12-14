// Command control is the program of the CONTROL appliance. It issues transfer
// authorizations (docs/ACCEPTANCE.md section 9.1), draws their labels, collects
// receipts from HIGH-DROP and reconciles them (sections 9.2 and 9.3):
//
//	control issue --appliance <file> --signing-key <file> --state <dir> --route <route>
//	              --valid-for <seconds> --provenance <file> --out <file>
//	              [--operator <id>] [--now <seconds>]
//	control label --appliance <file> --state <dir> --transfer-id <id> --out <file>
//	              [--now <seconds>]
//	control sync  --appliance <file> --state <dir> --high-drop <url> --server-ca <file>
//	              --server-cert <file> --client-cert <file> --client-key <file>
//	control status --appliance <file> --state <dir>
//	control import --appliance <file> --state <dir> --inbox <dir>
//	control retire --appliance <file> --state <dir> --inbox <dir> --archive <dir>
//
// issue makes a new authorization, signs it, records it under the state
// directory and writes the signed record to --out. label draws the label of an
// authorization this CONTROL has recorded, as a PNG file, and may be repeated.
// It prints nothing on paper. The label subcommand, its checks and its codes
// are provisional (docs/requests/T-060.md).
//
// A new transfer id is read from the system's cryptographic random source,
// which internal/crypto hands out (crypto.Random).
//
// sync asks HIGH-DROP once for every receipt it signed, over mutual TLS that
// accepts only the configured certificate naming HIGH-DROP, and records those
// that verify against an authorization this CONTROL issued. status says of each
// issued transfer what the recorded receipts show. A transfer is RECONCILED
// only after a valid signed HIGH collection receipt for it; no state says
// delivered.
//
// import is the offline command that takes receipts from an inbox, which is a
// directory a networked sync wrote and CONTROL does not trust, into the state
// that status and issue use, after checking each as sync does (section 9.4). It
// reads no key that signs, opens no connection, and writes nothing to the
// inbox. It is provisional (docs/requests/F1.md).
//
// retire is the offline command a person runs to move the batches that import
// has taken out of an inbox into an archive directory, and to print how many
// (section 9.6). It records nothing and judges no receipt: a batch goes only
// where the state holds every receipt of it already. No other command runs it,
// and sync removes nothing. It is provisional (docs/requests/T-005.md, item
// 24).
//
// Exit status 0 is done and 3 is refused, each with one JSON line on standard
// output; a sync that refused some receipts has recorded the others and exits
// 3. 1 is a fault and 2 a usage error, with nothing there. An answer over 1 MiB
// is a fault, also when its run changed the state. No provenance and no private
// key is written to standard output or standard error.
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
	"strings"
	"time"

	"github.com/bearyjd/secure-transfer-platform/internal/authorization/wire"
	"github.com/bearyjd/secure-transfer-platform/internal/crypto"
)

const (
	exitDone    = 0
	exitFault   = 1
	exitUsage   = 2
	exitRefused = 3

	// maxLine is the longest line of an answer (docs/ACCEPTANCE.md section
	// 2.3).
	maxLine = 1 << 20

	usage = `usage:
  control issue --appliance <file> --signing-key <file> --state <dir> --route <route>
                --valid-for <seconds> --provenance <file> --out <file>
                [--operator <id>] [--now <seconds>]
  control label --appliance <file> --state <dir> --transfer-id <id> --out <file>
                [--now <seconds>]
  control sync  --appliance <file> --state <dir> --high-drop <url> --server-ca <file>
                --server-cert <file> --client-cert <file> --client-key <file>
  control status --appliance <file> --state <dir>
  control import --appliance <file> --state <dir> --inbox <dir>
  control retire --appliance <file> --state <dir> --inbox <dir> --archive <dir>`
)

// environment is what a run takes from its surroundings.
type environment struct {
	stdout, stderr io.Writer
	// now is the system clock, used without --now.
	now func() time.Time
	// random is the system's cryptographic random source, which new transfer
	// ids are read from. Where it is nil, nothing is issued.
	random io.Reader
	// connect makes what sync asks for receipts. Where it is nil, nothing is
	// asked.
	connect func(syncArgs) (drop, error)
	// lineLimit is the longest line of an answer. Where it is zero, it is
	// maxLine: only a test sets it, to try the cases that need an answer of
	// that size without making one.
	lineLimit int
}

// limit is the longest line that this run may write.
func (e environment) limit() int {
	if e.lineLimit == 0 {
		return maxLine
	}
	return e.lineLimit
}

func main() {
	os.Exit(run(os.Args[1:], system()))
}

// system is what a run of the shipped program takes from its surroundings.
func system() environment {
	return environment{
		stdout: os.Stdout,
		stderr: os.Stderr,
		now:    time.Now,
		random: crypto.Random(),
		// The mutual TLS client of internal/crypto/mtls.
		connect: highDrop,
	}
}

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
		done := exitDone
		if judged, ok := line.(interface{ exitStatus() int }); ok {
			done = judged.exitStatus()
		}
		return answer(env, done, line)
	}
	status := exitFault
	message := "control: " + printable(err.Error())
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
		return answer(env, exitRefused, refused{Code: no.code})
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
	case "sync":
		a, err := parseSync(args[1:])
		if err != nil {
			return nil, err
		}
		return syncReceipts(a, env)
	case "status":
		a, err := parseStatus(args[1:])
		if err != nil {
			return nil, err
		}
		return status(a)
	case "import":
		a, err := parseImport(args[1:])
		if err != nil {
			return nil, err
		}
		return importReceipts(a, env)
	case "retire":
		a, err := parseRetire(args[1:])
		if err != nil {
			return nil, err
		}
		return retire(a)
	}
	return nil, badUsage("an unknown subcommand")
}

// answer writes the one line of an answer. An answer that is too long or cannot
// be written is a fault.
func answer(env environment, status int, line any) int {
	data, err := json.Marshal(line)
	if err == nil && len(data) >= env.limit() {
		err = errors.New("the answer is over 1 MiB; what the run recorded stays recorded")
	}
	if err == nil {
		_, err = env.stdout.Write(append(data, '\n'))
	}
	if err != nil {
		// The status says it is a fault, whether or not this can be written.
		_, _ = fmt.Fprintln(env.stderr, "control: answer:", printable(err.Error()))
		return exitFault
	}
	return status
}

// printable is text with every byte that is not printable ASCII written as
// \xNN, so that a name from a file system, which anyone who can write there
// chooses, cannot move a terminal's cursor, clear a line or begin a line of
// its own (docs/ACCEPTANCE.md section 9, names in messages). It is applied to
// every message, wherever the name came from.
func printable(text string) string {
	var out strings.Builder
	for i := range len(text) {
		if c := text[i]; c >= 0x20 && c < 0x7f {
			out.WriteByte(c)
		} else {
			fmt.Fprintf(&out, "\\x%02x", c)
		}
	}
	return out.String()
}
