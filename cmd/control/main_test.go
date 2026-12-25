package main

import (
	"bytes"
	"context"
	"errors"
	"image/png"
	"os"
	"os/exec"
	"slices"
	"testing"
	"time"

	"github.com/bearyjd/secure-transfer-platform/internal/authorization"
	"github.com/bearyjd/secure-transfer-platform/internal/crypto"
	"github.com/bearyjd/secure-transfer-platform/internal/printer"
)

// helperVariable, set to 1 in the environment, makes this test binary run main
// with its arguments, so that a test can run the program as it is shipped.
const helperVariable = "STP_CONTROL_HELPER_PROGRAM"

func TestMain(m *testing.M) {
	if os.Getenv("STP_CONTROL_HELPER_PROGRAM") == "1" {
		main() // Ends the process.
	}
	os.Exit(m.Run())
}

// shipped runs main in a process of its own.
func shipped(t *testing.T, args []string) result {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	command := exec.CommandContext(ctx, self, args...) //nolint:gosec // This test binary, with the test's own arguments.
	// A race ends the program with status 66, which no test expects. The race
	// detector does not wait its usual second at the exit.
	command.Env = append(os.Environ(), helperVariable+"=1", "GORACE=halt_on_error=1 exitcode=66 atexit_sleep_ms=0")
	var stdout, stderr bytes.Buffer
	command.Stdout, command.Stderr = &stdout, &stderr
	err = command.Run()
	var exited *exec.ExitError
	if err != nil && !errors.As(err, &exited) {
		t.Fatal(err)
	}
	return result{command.ProcessState.ExitCode(), stdout.String(), stderr.String()}
}

// The shipped program takes the random source of internal/crypto and the system
// clock, and nothing else in their place.
func TestSystemEnvironment(t *testing.T) {
	t.Parallel()
	env := system()
	if env.random != crypto.Random() {
		t.Errorf("random source %T, want the one of internal/crypto", env.random)
	}
	if env.stdout != os.Stdout || env.stderr != os.Stderr {
		t.Error("the answer does not go to the process's own streams")
	}
	before := time.Now()
	if got := env.now(); got.Before(before) || got.After(time.Now()) {
		t.Errorf("the clock says %v", got)
	}
}

// The done line, with the program as shipped, its own random source and the
// system clock: two issues make two transfers, and the label of each, 62 mm
// wide, carries the bytes that were signed.
func TestShippedProgramIssuesAndLabels(t *testing.T) {
	t.Parallel()
	b := newBench(t)
	seen := map[string]bool{}
	for range 2 {
		args := b.issueArguments(nil)
		start := time.Now().Unix()
		r := shipped(t, args)
		end := time.Now().Unix()
		got := line(t, r, exitDone,
			"transfer_id", "route", "issued_at", "expires_at", "authorization_digest")
		id, ok := got["transfer_id"].(string)
		if !ok || seen[id] {
			t.Fatalf("transfer id %v", got["transfer_id"])
		}
		seen[id] = true
		if _, ok := parseTransferID(id); !ok {
			t.Errorf("%q is not a transfer id", id)
		}
		envelope, err := os.ReadFile(args[slices.Index(args, "--out")+1])
		if err != nil {
			t.Fatal(err)
		}
		issuedAt := number(t, got, "issued_at")
		if issuedAt < uint64(start) || issuedAt > uint64(end) { //nolint:gosec // The clock is after 1970.
			t.Errorf("issued at %d, not between %d and %d", issuedAt, start, end)
		}
		record, err := b.source(int64(issuedAt)).Verify(envelope) //nolint:gosec // Bounded by the check above.
		if err != nil || record.TransferID.String() != id || record.Route != authorization.High {
			t.Fatalf("SOURCE: %v", err)
		}

		labelArgs := b.labelArguments(id, nil)
		line(t, shipped(t, labelArgs), exitDone,
			"transfer_id", "route", "expires_at", "width_dots", "height_dots", "dots_per_inch")
		file, err := os.ReadFile(labelArgs[slices.Index(labelArgs, "--out")+1])
		if err != nil {
			t.Fatal(err)
		}
		config, err := loadConfig(b.appliance)
		if err != nil {
			t.Fatal(err)
		}
		want, err := printer.Render(envelope, config.issuers)
		if err != nil {
			t.Fatal(err)
		}
		size, err := png.DecodeConfig(bytes.NewReader(file))
		if err != nil || size.Width != 732 {
			t.Errorf("width %d, %v", size.Width, err)
		}
		if !bytes.Equal(scan(t, file, want.SymbolArea()), envelope) {
			t.Error("the symbol does not carry the signed authorization")
		}
	}
	// A refusal and a usage error leave the process with their own statuses.
	if r := shipped(t, b.issueArguments(flags{"--route": value("NONE")})); r.status != exitRefused ||
		r.stdout != `{"code":"BAD_ROUTE"}`+"\n" {
		t.Errorf("%+v", r)
	}
	if r := shipped(t, nil); r.status != exitUsage || r.stdout != "" {
		t.Errorf("%+v", r)
	}
}
