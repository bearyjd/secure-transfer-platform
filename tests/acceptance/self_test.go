package acceptance

// The self-tests: each acceptance test's body is run against fake programs, to
// show that it passes a correct one and fails wrong ones, and why it fails
// them. They need no implementation (docs/ACCEPTANCE.md section 2.7).

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/judge"
)

const (
	authorizationFake = "./tests/acceptance/fake/authz"
	adapterFake       = "./tests/acceptance/fake/cds"
)

// wrong is a fake that breaks the contract in one way, and what the test's
// failure must say: the case that found it, and what was wrong with it where
// that shows more.
type wrong struct {
	fault   string
	because []string
}

// fails is a wrong fake.
func fails(fault string, because ...string) wrong { return wrong{fault, because} }

// places bounds how many programs the self-tests judge at the same time. A
// test body spends much of its time waiting for the program and the simulator, so
// more than one a processor is quicker. Each body holds a few inotify instances
// at once, of which a system allows a user only so many (often 128, shared with
// everything else the user runs), so there is also a most.
var places = make(chan struct{}, min(2*runtime.GOMAXPROCS(0), 12))

// selfTest runs an acceptance test's body against the correct fake, which it
// must pass, and against each wrong one, which it must fail for the reason
// given.
func selfTest(t *testing.T, body func(testing.TB, judge.Program), fakePackage string, wrongs ...wrong) {
	t.Helper()
	if len(wrongs) == 0 {
		t.Fatal("a self-test needs wrong programs")
	}
	var cases sync.WaitGroup
	// run starts a case when one of the places is free.
	run := func(name string, f func(t *testing.T)) {
		cases.Go(func() {
			places <- struct{}{}
			defer func() { <-places }()
			t.Run(name, f)
		})
	}
	defer cases.Wait()
	run("correct", func(t *testing.T) {
		program := fake(t, fakePackage, "")
		if verdict := judge.Record(t, func(r testing.TB) { body(r, program) }); verdict.Failed {
			t.Fatalf("the test fails a correct program:\n%s", verdict.Text())
		}
	})
	for _, w := range wrongs {
		run(w.fault, func(t *testing.T) {
			if w.fault == "" || len(w.because) == 0 {
				t.Fatal("a wrong program needs a fault and a reason")
			}
			program := fake(t, fakePackage, w.fault)
			verdict := judge.Record(t, func(r testing.TB) { body(r, program) })
			if !verdict.Failed {
				t.Fatalf("the test passes a wrong program (%s)", w.fault)
			}
			for _, reason := range w.because {
				if !strings.Contains(verdict.Text(), reason) {
					t.Fatalf("the test fails the wrong program (%s), but not saying %q:\n%s",
						w.fault, reason, verdict.Text())
				}
			}
		})
	}
}

// fake builds a fake program and returns it behaving with the fault, which it
// reads from the name it is started under. A fake is built without the race
// detector, whose start-up would spend most of the self-tests' time budget; the
// fault "racy", which is a data race, is built with it.
func fake(t testing.TB, fakePackage, fault string) judge.Program {
	t.Helper()
	build := judge.BuildFake
	if fault == "racy" {
		build = judge.Build
	}
	program := build(t, fakePackage)
	if fault == "" {
		return program
	}
	link := filepath.Join(t.TempDir(), filepath.Base(program.Path)+"+"+fault)
	if err := os.Symlink(program.Path, link); err != nil {
		t.Fatalf("name the fake: %v", err)
	}
	program.Path = link
	return program
}
