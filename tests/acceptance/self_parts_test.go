package acceptance

// A network test's body is long: it starts receivers and a simulator and makes
// hundreds of connections. To keep the self-tests inside their time budget
// (docs/ACCEPTANCE.md section 2.8), the correct fake runs the whole body, and
// each wrong fake the part of it that has to find the fault. A part is a function
// the whole body calls, so what a part fails the whole body fails.

import (
	"strings"
	"sync"
	"testing"

	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/judge"
)

// part is a part of a body and the wrong programs it must fail.
type part struct {
	name   string
	body   func(testing.TB, judge.Program)
	wrongs []wrong
}

func partOf(name string, body func(testing.TB, judge.Program), wrongs ...wrong) part {
	return part{name, body, wrongs}
}

// selfTestParts runs the whole body against the correct fake, which it must
// pass, and each part against its wrong ones, which it must fail for the reason
// given.
func selfTestParts(t *testing.T, whole func(testing.TB, judge.Program), fakePackage string, parts ...part) {
	t.Helper()
	if len(parts) == 0 {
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
		if verdict := judge.Record(t, func(r testing.TB) { whole(r, program) }); verdict.Failed {
			t.Fatalf("the test fails a correct program:\n%s", verdict.Text())
		}
	})
	for _, p := range parts {
		if len(p.wrongs) == 0 {
			t.Fatalf("the part %s has no wrong program", p.name)
		}
		for _, w := range p.wrongs {
			run(p.name+"/"+w.fault, func(t *testing.T) {
				if w.fault == "" || len(w.because) == 0 {
					t.Fatal("a wrong program needs a fault and a reason")
				}
				program := fake(t, fakePackage, w.fault)
				verdict := judge.Record(t, func(r testing.TB) { p.body(r, program) })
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
}
