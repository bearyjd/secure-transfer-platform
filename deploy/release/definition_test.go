// Package release_test runs the tests of the release build, which are in Python, so
// that `make verify` runs them. They start no container: both engines are
// stand-ins.
package release_test

import (
	"os/exec"
	"strings"
	"testing"
)

func TestReleaseBuild(t *testing.T) {
	command := exec.CommandContext(t.Context(),
		"python3", "-I", "-B", "-m", "unittest", "discover", "-v", "-s", "tests", "-t", "tests")
	output, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, output)
	}
	// Some Python releases report a run that found no test as a success.
	if text := string(output); !strings.Contains(text, "\nOK\n") || strings.Contains(text, "\nRan 0 tests") {
		t.Fatalf("the tests did not run and pass:\n%s", text)
	}
}
