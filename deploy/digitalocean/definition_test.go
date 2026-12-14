// Package digitalocean_test runs the Python tests under tests/, so that `make
// verify` runs them: the L4 run's, and those of the scripts, the reaper, the
// account check and the relay. They contact no cloud provider and start no
// container; the probe tests start the receiver on the loopback interface.
package digitalocean_test

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// testPatterns are the file patterns of the Python tests this test runs.
// TestEveryPythonTestFileIsRun fails if a tests/test_*.py file matches none.
var testPatterns = []string{"test_*.py"}

// The scripts' tests take longer than all the others together, and `make
// verify-repeat` runs this package many times within one time limit. They are
// run in several processes at once, each taking some of the test classes of
// the file, so that one run takes about as long as the slowest file. A class
// is in exactly one process: they are dealt out in turn.
const (
	splitFile   = "test_scripts.py"
	splitInto   = 3
	classIsHere = `(?m)^class (\w+)\(`
)

func matchesPattern(name string) bool {
	for _, pattern := range testPatterns {
		if ok, _ := filepath.Match(pattern, name); ok {
			return true
		}
	}
	return false
}

func TestEveryPythonTestFileIsRun(t *testing.T) {
	files, err := filepath.Glob("tests/test_*.py")
	if err != nil || len(files) == 0 {
		t.Fatalf("no Python test file found (%v)", err)
	}
	for _, file := range files {
		if name := filepath.Base(file); !matchesPattern(name) {
			t.Errorf("%s is matched by none of the patterns %v, so no gate runs it", name, testPatterns)
		}
	}
}

// classesOf lists the classes of a test file, in a fixed order.
func classesOf(t *testing.T, file string) []string {
	t.Helper()
	text, err := os.ReadFile(file) //nolint:gosec // A test file of this directory, found by Glob.
	if err != nil {
		t.Fatal(err)
	}
	var classes []string
	for _, match := range regexp.MustCompile(classIsHere).FindAllStringSubmatch(string(text), -1) {
		classes = append(classes, match[1])
	}
	slices.Sort(classes)
	return slices.Compact(classes)
}

// runUnittest runs the tests that discover finds with these arguments, and
// fails unless some ran and all passed.
func runUnittest(t *testing.T, args ...string) {
	t.Helper()
	t.Parallel()
	command := exec.CommandContext(t.Context(), "python3", //nolint:gosec // Arguments built by this file from its own test files.
		append([]string{"-I", "-B", "-m", "unittest", "discover", "-v", "-s", "tests", "-t", "tests"}, args...)...)
	output, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, output)
	}
	// Some Python releases report a run that found no test as a success.
	if text := string(output); !strings.Contains(text, "\nOK\n") || strings.Contains(text, "\nRan 0 tests") {
		t.Fatalf("the tests did not run and pass:\n%s", text)
	}
}

func TestPythonTests(t *testing.T) {
	files, err := filepath.Glob("tests/test_*.py")
	if err != nil || len(files) == 0 {
		t.Fatalf("no Python test file found (%v)", err)
	}
	for _, file := range files {
		name := filepath.Base(file)
		if !matchesPattern(name) {
			continue
		}
		if name != splitFile {
			t.Run(name, func(t *testing.T) { runUnittest(t, "-p", name) })
			continue
		}
		classes := classesOf(t, file)
		if len(classes) < splitInto {
			t.Fatalf("%s: found classes %v, expected at least %d", name, classes, splitInto)
		}
		for part := range splitInto {
			args := []string{"-p", name}
			for i, class := range classes {
				if i%splitInto == part {
					// -k matches a piece of the test's id, module.Class.test.
					args = append(args, "-k", strings.TrimSuffix(name, ".py")+"."+class+".")
				}
			}
			t.Run(fmt.Sprintf("%s-part-%d", name, part), func(t *testing.T) { runUnittest(t, args...) })
		}
	}
}
