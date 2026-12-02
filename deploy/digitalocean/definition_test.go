// Package digitalocean_test runs the tests of the L4 run, which are in Python,
// so that `make verify` runs them. They contact no cloud provider and start no
// container; the probe tests start the receiver on the loopback interface. The
// other tests under tests/ are run by hand, as README.md says.
package digitalocean_test

import (
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// testPatterns are the file patterns of the Python tests this test runs.
// TestEveryPythonTestFileIsRun fails if a tests/test_*.py file matches none.
var testPatterns = []string{"test_l4_*.py"}

func TestEveryPythonTestFileIsRun(t *testing.T) {
	files, err := filepath.Glob("tests/test_*.py")
	if err != nil || len(files) == 0 {
		t.Fatalf("no Python test file found (%v)", err)
	}
	for _, file := range files {
		name := filepath.Base(file)
		run := false
		for _, pattern := range testPatterns {
			if ok, _ := filepath.Match(pattern, name); ok {
				run = true
			}
		}
		if !run {
			t.Errorf("%s is matched by none of the patterns %v, so no gate runs it", name, testPatterns)
		}
	}
}

func TestL4Definition(t *testing.T) {
	command := exec.CommandContext(t.Context(),
		"python3", "-I", "-B", "-m", "unittest", "discover", "-v", "-s", "tests", "-t", "tests",
		"-p", "test_l4_*.py")
	output, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, output)
	}
	// Some Python releases report a run that found no test as a success.
	if text := string(output); !strings.Contains(text, "\nOK\n") || strings.Contains(text, "\nRan 0 tests") {
		t.Fatalf("the tests did not run and pass:\n%s", text)
	}
}
