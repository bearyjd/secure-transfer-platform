package main

import (
	"path/filepath"
	"testing"
)

// A create that is given no appliance file is refused as a bad configuration,
// and writes nothing.
func TestCreateWithoutAnApplianceFile(t *testing.T) {
	t.Parallel()
	d := newDeployment(t)
	dir := t.TempDir()
	out := filepath.Join(dir, "a")
	refused(t, invoke("authorization", "create", "--appliance", filepath.Join(dir, "absent"),
		"--signing-key", d.controlSeed(), "--route", "HIGH", "--valid-for", "60", "--out", out), "CONFIG_INVALID")
	if got := names(t, dir); len(got) != 0 {
		t.Errorf("a refused run wrote %q", got)
	}
}
