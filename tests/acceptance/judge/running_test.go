package judge_test

import (
	"strings"
	"testing"
	"time"

	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/judge"
)

// short is a deadline for a case that waits for it to pass: nothing that has to
// happen is given only this long.
const short = time.Second

// quick is the probe with that deadline.
func quick(t testing.TB) judge.Program {
	p := probe(t)
	p.Deadline = short
	return p
}

func TestAServiceIsReadyAndEnds(t *testing.T) {
	t.Parallel()
	p := probe(t)
	for _, how := range []string{"ok", "extra-member"} {
		r := p.Start(t, "serve", how)
		line := r.Ready(t, how)
		if line["ready"] != true || line["address"] != "x" {
			t.Fatalf("%s: the readiness line is %v", how, line)
		}
		r.Terminate(t, how)
	}
	// A service the judge kills.
	r := p.Start(t, "serve", "ok")
	r.Ready(t, "killed")
	r.Kill(t, "killed")
}

// failure runs the body, which must fail saying why.
func failure(t *testing.T, name, because string, body func(testing.TB)) {
	t.Helper()
	t.Run(name, func(t *testing.T) {
		t.Parallel()
		verdict := judge.Record(t, body)
		if !verdict.Failed {
			t.Fatal("it passes")
		}
		if !strings.Contains(verdict.Text(), because) {
			t.Fatalf("it fails, but not saying %q:\n%s", because, verdict.Text())
		}
	})
}

func TestAServiceFails(t *testing.T) {
	t.Parallel()
	p, hasty := probe(t), quick(t)
	ready := func(prog judge.Program, how string) func(testing.TB) {
		return func(t testing.TB) { prog.Start(t, "serve", how).Ready(t, how) }
	}
	failure(t, "ends before it is ready", "before it said it was ready", ready(p, "nothing"))
	failure(t, "refuses to start", "not a readiness line", ready(p, "exit"))
	failure(t, "never ready", "no readiness line", ready(hasty, "silent"))
	failure(t, "ready false", `"ready" is not true`, ready(p, "false"))
	failure(t, "ready a string", `"ready" is not true`, ready(p, "string"))
	failure(t, "ready nested", "not a member", ready(p, "nested"))
	end := func(prog judge.Program, how string) func(testing.TB) {
		return func(t testing.TB) {
			r := prog.Start(t, "serve", how)
			r.Ready(t, how)
			r.Terminate(t, how)
		}
	}
	failure(t, "more than the readiness line", "follows the readiness line", end(p, "more"))
	failure(t, "two lines at once", "follows the readiness line", end(p, "two-lines"))
	failure(t, "another status", "want exit status 0", end(p, "status"))
	failure(t, "does not end", "had not exited", func(t testing.TB) {
		r := p.Start(t, "serve", "deaf")
		r.Ready(t, "deaf")
		// Only the wait for its end is short.
		r.SetDeadline(short)
		r.Terminate(t, "deaf")
	})
	failure(t, "writes in its directory", "left-behind", end(p, "writes"))
	failure(t, "a data race", "data race", end(p, "racy"))
	failure(t, "leaves a child", "left a process running", end(p, "child"))
	failure(t, "judged twice", "ended on its own", func(t testing.TB) {
		r := p.Start(t, "serve", "ok")
		r.Ready(t, "once")
		r.Terminate(t, "once")
		r.Terminate(t, "twice")
	})
}

func TestACrashPoint(t *testing.T) {
	t.Parallel()
	p, hasty := probe(t), quick(t)
	p.Crashed(t, "kills itself", "crash", "kills")
	crashed := func(prog judge.Program, how string) func(testing.TB) {
		return func(t testing.TB) { prog.Crashed(t, how, "crash", how) }
	}
	failure(t, "answers", "kills itself with SIGKILL", crashed(p, "answers"))
	failure(t, "exits with 137", "kills itself with SIGKILL", crashed(p, "exits"))
	failure(t, "ends by another signal", "kills itself with SIGKILL", crashed(p, "terminates"))
	failure(t, "writes output first", "wrote output", crashed(p, "speaks"))
	failure(t, "writes a file first", "left-behind", crashed(p, "writes"))
	failure(t, "a data race", "data race", crashed(p, "racy"))
	failure(t, "hangs", "had not exited", crashed(hasty, "hangs"))
	failure(t, "ended before the judge killed it", "on its own", func(t testing.TB) {
		r := p.Start(t, "crash", "answers")
		<-r.Done()
		r.Kill(t, "answers")
	})
}

func TestStartRefusesARelativePath(t *testing.T) {
	t.Parallel()
	failure(t, "relative", "not absolute", func(t testing.TB) { judge.Program{Path: "probe"}.Start(t) })
}
