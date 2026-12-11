package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/bearyjd/secure-transfer-platform/internal/authorization/appliance"
)

// The checks of an export that need no collected package. AT-31 judges the
// rest with real packages.
func TestExportIsRefused(t *testing.T) {
	f := lowFiles(t)
	root := t.TempDir()
	state := makeDir(t, root, "state")
	production := f.write(t, "production", record(t, appliance.LowDrop, appliance.Production,
		appliance.ReceiptSigningLow, f.key.VerifyKey().Bytes()))
	const id = "0190b5a0-1111-7000-8000-000000000001"
	for name, c := range map[string]struct {
		flag, value, code string
	}{
		"nothing collected":    {"", "", notCollected},
		"no appliance":         {"--appliance", "", configInvalid},
		"production":           {"--appliance", production, productionRefused},
		"no transfer id":       {"--transfer", "x", badTransferID},
		"no state":             {"--state", filepath.Join(root, "none"), stateUnavailable},
		"out is there":         {"--out", state, outputExists},
		"out is /":             {"--out", "/", outputExists},
		"out has no parent":    {"--out", filepath.Join(root, "none", "out"), outputUnavailable},
		"out ends in a dot":    {"--out", filepath.Join(root, "none") + "/.", outputUnavailable},
		"out has a slash":      {"--out", filepath.Join(root, "new") + "/", notCollected},
		"out is a file with /": {"--out", production + "/", outputExists},
		"out is in the state":  {"--out", filepath.Join(state, "out"), outputUnavailable},
		"a state that is a ..": {"--state", state + "/missing/..", notCollected},
	} {
		flags := map[string]string{
			"--appliance": f.flags["--appliance"], "--state": state, "--transfer": id,
			"--out": filepath.Join(root, "out"),
		}
		if c.flag != "" {
			flags[c.flag] = c.value
		}
		args := []string{"export"}
		for flag, value := range flags {
			args = append(args, flag, value)
		}
		var stdout, stderr bytes.Buffer
		status := run(context.Background(), args, testEnvironment(t, &stdout, &stderr))
		if status != exitRefused || stdout.String() != `{"code":"`+c.code+`"}`+"\n" {
			t.Errorf("%s: status %d, output %q, error %q; want %s", name, status, &stdout, &stderr, c.code)
		}
	}
	for _, dir := range []string{root, state} {
		entries, err := os.ReadDir(dir)
		if err != nil || len(entries) > 1 {
			t.Errorf("a refused export made something in %s: %v, %v", filepath.Base(dir), entries, err)
		}
	}
}

func TestExportUsage(t *testing.T) {
	for _, args := range [][]string{
		{"export", "--now", "0"}, {"export", "--signing-key", "x"}, {"export", "--out"},
		{"export", "--out", "a", "--out", "b"},
	} {
		var stdout, stderr bytes.Buffer
		env := testEnvironment(t, &stdout, &stderr)
		if status := run(context.Background(), args, env); status != exitUsage || stdout.Len() != 0 {
			t.Errorf("%q: status %d, output %q", args, status, &stdout)
		}
	}
}
