// Command opener takes one export of a drop, verifies who made everything in it,
// decrypts it with a recipient key and writes the content and the sealed
// authorization (docs/ACCEPTANCE.md section 13, provisional,
// docs/requests/T-150.md):
//
//	opener run-once --drop-appliance <file> --control-appliance <file> --identity <file>
//	                --export <dir> --out <new dir>
//
// It is offline: it opens no connection and listens nowhere. It runs on a
// machine that holds the recipient key, which no other program is given.
//
// Everything fails closed: no plaintext reaches a file before every check has
// passed. Exit status 0 is done and 3 is refused, each with one JSON line on
// standard output. 1 is a fault and 2 a usage error, with nothing there.
// Nothing here says that a transfer was delivered.
package main

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/bearyjd/secure-transfer-platform/internal/authorization/appliance"
	"github.com/bearyjd/secure-transfer-platform/internal/authorization/wire"
	"github.com/bearyjd/secure-transfer-platform/internal/retrieval"
)

const (
	exitDone    = 0
	exitFault   = 1
	exitUsage   = 2
	exitRefused = 3

	// maxIdentity is more than an identity file holds, 74 bytes.
	maxIdentity = 256

	usage = "usage: opener run-once --drop-appliance <file> --control-appliance <file>\n" +
		"           --identity <file> --export <dir> --out <new dir>"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// options are the flags of run-once.
type options struct{ drop, control, identity, export, out string }

// parseArguments reads "run-once" and its five flags, each --name value, all of
// them once. Anything else is a usage error.
func parseArguments(args []string) (options, error) {
	var o options
	flags := map[string]*string{
		"--drop-appliance": &o.drop, "--control-appliance": &o.control, "--identity": &o.identity,
		"--export": &o.export, "--out": &o.out,
	}
	if len(args) != 1+2*len(flags) || args[0] != "run-once" {
		return options{}, errors.New(usage)
	}
	for rest := args[1:]; len(rest) > 0; rest = rest[2:] {
		value, known := flags[rest[0]]
		// A flag given twice has a value already, and none may be empty.
		if !known || *value != "" || rest[1] == "" {
			return options{}, errors.New(usage)
		}
		*value = rest[1]
	}
	return o, nil
}

// run does one run and returns the exit status.
func run(args []string, stdout, stderr io.Writer) int {
	report := func(err error) { _, _ = fmt.Fprintf(stderr, "opener: %v\n", err) }
	o, err := parseArguments(args)
	if err != nil {
		report(err)
		return exitUsage
	}
	line, status := any(nil), exitDone
	opened, err := openExport(o, retrieval.DirReader{})
	if err == nil {
		line = opened
	} else {
		report(err)
		code, refused := wire.CodeOf(err)
		if !refused {
			return exitFault
		}
		line, status = map[string]any{"code": code}, exitRefused
	}
	if err := json.NewEncoder(stdout).Encode(line); err != nil {
		report(fmt.Errorf("output: %w", err))
		return exitFault
	}
	return status
}

// result is the line of an accepted run. It holds no content, provenance or key.
type result struct {
	TransferID    string `json:"transfer_id"`
	Route         string `json:"route"`
	Collection    string `json:"collection"`
	Ingest        string `json:"ingest"`
	ContentDigest string `json:"content_digest"`
	ContentSize   int    `json:"content_size"`
}

// openExport runs the checks of section 13.1 in their order and only then
// writes what the package held.
func openExport(o options, reader retrieval.ExportReader) (result, error) {
	trust, err := configure(o) // steps 1 and 2
	if err != nil {
		return result{}, err
	}
	export, err := reader.Read(o.export) // step 3
	if err != nil {
		return result{}, err
	}
	out, err := checkOutput(o.out, o.export) // steps 4 and 5
	if err != nil {
		return result{}, err
	}
	receipt, err := trust.Receipts.VerifyReceipt(export.Receipt) // steps 6 and 7
	if err != nil {
		return result{}, err
	}
	opened, err := trust.Packages.OpenPackage(export.Package, receipt) // steps 8 to 13
	if err != nil {
		return result{}, err
	}
	if err := out.write(opened); err != nil {
		// Not %w: a fault while writing is not a refusal.
		return result{}, fmt.Errorf("write --out: %v", err) //nolint:errorlint // See above.
	}
	return result{
		TransferID: opened.TransferID.String(), Route: string(opened.Route),
		Collection: receipt.Collection, Ingest: receipt.Ingest,
		ContentDigest: hex.EncodeToString(opened.ContentDigest[:]), ContentSize: len(opened.Content),
	}, nil
}

// configure reads the three files of the configuration.
func configure(o options) (retrieval.Trust, error) {
	var data [3][]byte
	for i, f := range []struct {
		flag, path string
		limit      int64
	}{
		{"--drop-appliance", o.drop, appliance.Limit},
		{"--control-appliance", o.control, appliance.Limit},
		{"--identity", o.identity, maxIdentity},
	} {
		var err error
		if data[i], err = readFile(f.path, f.limit); err != nil {
			return retrieval.Trust{}, wire.Refusef(retrieval.ConfigInvalid, "%s: %v", f.flag, err)
		}
	}
	return retrieval.Configure(data[0], data[1], data[2])
}

// readFile reads a file of at most limit bytes.
func readFile(path string, limit int64) (data []byte, err error) {
	f, err := os.Open(path) //nolint:gosec // A file the operator names.
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	data, err = io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("longer than %d bytes", limit)
	}
	return data, nil
}
