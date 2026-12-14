package main

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/bearyjd/secure-transfer-platform/internal/authorization/appliance"
)

// answered requires an answer, never a fault or a usage error: exit status 0 or
// 3 and one line.
func answered(t *testing.T, r result) bool {
	t.Helper()
	if (r.status != exitAccepted && r.status != exitRefused) ||
		!strings.HasPrefix(r.stdout, "{") || strings.Count(r.stdout, "\n") != 1 {
		t.Fatalf("exit status %d, standard output %q, standard error %q", r.status, r.stdout, r.stderr)
	}
	return r.status == exitAccepted
}

// FuzzSignedInput gives one input to every command that checks a signed record.
// Only the very bytes that were signed may be accepted.
func FuzzSignedInput(f *testing.F) {
	d := newDeployment(f)
	made := filepath.Join(f.TempDir(), "a")
	accepted(f, invoke(createArgs(d, made, "--route", "LOW", "--valid-for", "60")...))
	authorizationBytes := read(f, made)
	packageBytes := d.aPackage(f, "LOW", []byte("opaque synthetic ciphertext"))
	receiptBytes := d.aReceipt(f, "HIGH", "PROMOTED")
	// HIGH-DROP trusts LOW-DROP's receipt key and keys of other purposes: the
	// receipt of LOW-DROP is the one it takes, and the same receipt signed with
	// each of those other keys is not.
	lowReceiptBytes := d.aReceipt(f, "LOW", "DIRECT")
	seeds := [][]byte{authorizationBytes, packageBytes, receiptBytes, lowReceiptBytes, nil, []byte("text")}
	for _, wrong := range []struct{ id, purpose string }{
		{devLowDrop, appliance.PromotionSigning}, {devSource, appliance.ManifestSigning},
		{devControl, appliance.AuthorizationSigning},
	} {
		seeds = append(seeds, d.aReceiptSignedBy(f, "LOW", "DIRECT", d.key(f, wrong.id, wrong.purpose)))
	}
	for _, seed := range seeds {
		f.Add(seed)
		if len(seed) > 0 {
			f.Add(flipped(seed, len(seed)/2))
			f.Add(seed[:len(seed)-1])
		}
	}
	input := filepath.Join(f.TempDir(), "input")
	f.Fuzz(func(t *testing.T, data []byte) {
		if err := os.WriteFile(input, data, 0o600); err != nil {
			t.Fatal(err)
		}
		for _, c := range []struct {
			signed [][]byte
			args   []string
		}{
			{[][]byte{authorizationBytes}, []string{"authorization", "verify", "--appliance", d.record(devSource),
				"--authorization", input}},
			{[][]byte{packageBytes}, []string{"package", "inspect", "--appliance", d.record(devLowGateway),
				"--package", input}},
			// CONTROL trusts the receipt keys of both drops, HIGH-DROP the one of LOW-DROP.
			{[][]byte{receiptBytes, lowReceiptBytes}, []string{"receipt", "verify", "--appliance",
				d.record(devControl), "--receipt", input}},
			{[][]byte{lowReceiptBytes}, []string{"receipt", "verify", "--appliance", d.record(devHighDrop),
				"--receipt", input}},
		} {
			if answered(t, invoke(c.args...)) && !slices.ContainsFunc(c.signed, func(b []byte) bool {
				return bytes.Equal(data, b)
			}) {
				t.Fatalf("%s %s accepted bytes that were not signed: %x", c.args[0], c.args[1], data)
			}
		}
	})
}

// FuzzApplianceAndKeyFiles gives one input as each of the configuration files.
func FuzzApplianceAndKeyFiles(f *testing.F) {
	d := newDeployment(f)
	for _, name := range []string{
		devSource + ".appliance", devHighDrop + ".appliance", policyFile,
		devSource + "." + appliance.ManifestSigning + ".seed",
	} {
		f.Add(read(f, d.path(name)))
	}
	f.Add([]byte{})
	input := filepath.Join(f.TempDir(), "input")
	source := d.record(devSource)
	f.Fuzz(func(t *testing.T, data []byte) {
		if err := os.WriteFile(input, data, 0o600); err != nil {
			t.Fatal(err)
		}
		answered(t, invoke("config", "check", "--appliance", input))
		answered(t, invoke("config", "check", "--appliance", source, "--signing-key", input))
		answered(t, invoke("config", "check", "--appliance", source, "--policy", input))
	})
}
