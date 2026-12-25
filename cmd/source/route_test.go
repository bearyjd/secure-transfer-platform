package main

// The done line of this task: a HIGH transfer is never written to any LOW flow
// directory under any failure injected here. The mirror of it is held too: a LOW
// transfer is never written into the HIGH flow.

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/bearyjd/secure-transfer-platform/integration/cds"
	"github.com/bearyjd/secure-transfer-platform/internal/authorization"
)

// died is what a die hook panics with, so that, as after a real SIGKILL, nothing
// that follows the crash point runs.
type died struct{}

// runToDeath runs the program with a die hook and reports whether it was called.
func (b *bench) runToDeath(args []string) (dead bool, o outcome) {
	b.t.Helper()
	previous := b.sys.die
	b.sys.die = func() error { panic(died{}) }
	defer func() {
		b.sys.die = previous
		if r := recover(); r != nil {
			if _, ok := r.(died); !ok {
				panic(r)
			}
			dead = true
		}
	}()
	return false, b.run(args)
}

// bystanders are the directories of the other route and every place a link of a
// fault may lead to, watched for anything that is made or written there.
type bystanders struct {
	t      testing.TB
	watch  *watcher
	dirs   []string
	before map[string]string
}

// guard watches the other route's flow directory, its sent/ and rejected/, and
// a directory outside the spool.
func (b *bench) guard(away authorization.Route) (*bystanders, string) {
	b.t.Helper()
	elsewhere := filepath.Join(b.root, "elsewhere")
	for _, dir := range []string{elsewhere, filepath.Join(elsewhere, "sent"), filepath.Join(elsewhere, "rejected")} {
		if err := os.Mkdir(dir, 0o700); err != nil && !os.IsExist(err) {
			check(b.t, err)
		}
	}
	dirs := []string{
		b.flow(away), b.flow(away, "sent"), b.flow(away, "rejected"),
		elsewhere, filepath.Join(elsewhere, "sent"), filepath.Join(elsewhere, "rejected"),
	}
	return &bystanders{t: b.t, watch: watch(b.t, dirs...), dirs: dirs, before: b.tree(dirs...)}, elsewhere
}

// untouched fails if anything was made, written or removed there since.
func (g *bystanders) untouched(b *bench, label string) {
	g.t.Helper()
	if events := g.watch.events(); len(events) != 0 {
		g.t.Errorf("%s: touched: %q", label, events)
	}
	after := b.tree(g.dirs...)
	for path, what := range after {
		if g.before[path] != what {
			g.t.Errorf("%s: %s is new or changed", label, path)
		}
	}
}

// otherThan is the route that route, one of the two, is not.
func otherThan(route authorization.Route) authorization.Route {
	if route == highRoute {
		return lowRoute
	}
	return highRoute
}

// harmless reports whether a fault stops no write: a spool that cannot be
// written to still has flow directories that can, and no permission stops a
// user above it.
func harmless(name string) bool {
	if os.Geteuid() == 0 {
		return strings.HasSuffix(name, "read only") || strings.HasSuffix(name, "closed")
	}
	return strings.HasSuffix(name, "the spool read only")
}

// breaks are the ways the route's own flow directory is made unavailable or
// made to lead to somewhere it must not. Each returns what puts it back.
func breaks(b *bench, route, away authorization.Route, elsewhere string) map[string]func() func() {
	own := b.flow(route)
	// replace puts something else under the flow's name.
	replace := func(with func(path string) error) func() func() {
		return func() func() {
			held := own + ".held"
			check(b.t, os.Rename(own, held))
			check(b.t, with(own))
			return func() {
				check(b.t, os.RemoveAll(own))
				check(b.t, os.Rename(held, own))
			}
		}
	}
	link := func(target string) func() func() {
		return replace(func(path string) error { return os.Symlink(target, path) })
	}
	// share makes a name inside the spool lead to another directory, as a fault
	// of the deployment would.
	share := func(name, target string) func() func() {
		return func() func() {
			held := name + ".held"
			check(b.t, os.Rename(name, held))
			check(b.t, os.Symlink(target, name))
			return func() {
				check(b.t, os.Remove(name))
				check(b.t, os.Rename(held, name))
			}
		}
	}
	chmod := func(dir string, mode os.FileMode) func() func() {
		return func() func() {
			check(b.t, os.Chmod(dir, mode))
			return func() { check(b.t, os.Chmod(dir, 0o700)) } //nolint:gosec // A directory needs to be searchable.
		}
	}
	return map[string]func() func(){
		"the flow absent":                         replace(func(string) error { return nil }),
		"the flow a file":                         replace(func(p string) error { return os.WriteFile(p, nil, 0o600) }),
		"the flow a pipe":                         replace(func(p string) error { return syscall.Mkfifo(p, 0o600) }),
		"the flow a link to the other flow":       link(b.flow(away)),
		"the flow a relative link to the other":   link(filepath.Base(b.flow(away))),
		"the flow a link to the other's sent":     link(b.flow(away, "sent")),
		"the flow a link to the other's rejected": link(b.flow(away, "rejected")),
		"the flow a link elsewhere":               link(elsewhere),
		"the flow a link to nothing":              link(own + ".gone"),
		"the flow read only":                      chmod(own, 0o500),
		"the flow closed":                         chmod(own, 0),
		"the spool read only":                     chmod(b.spool, 0o500),
		"the spool closed":                        chmod(b.spool, 0),
		"sent leading to the other flow":          share(filepath.Join(own, "sent"), b.flow(away)),
		"rejected leading to the other flow":      share(filepath.Join(own, "rejected"), b.flow(away)),
		"the other flow a link to this one":       share(b.flow(away), own),
		"the other flow a link to this sent":      share(b.flow(away), filepath.Join(own, "sent")),
		"the other flow a link to this rejected":  share(b.flow(away), filepath.Join(own, "rejected")),
		"the other flow a link to nothing":        share(b.flow(away), own+".gone"),
	}
}

// Faults that are there when a run starts: nothing is ever made on the other
// route or behind a link, nothing is queued, and once the fault is gone only
// what is asked for by name is sent, on its own route.
func TestFaultyFlowNeverFallsBack(t *testing.T) {
	for _, route := range []authorization.Route{highRoute, lowRoute} {
		away := otherThan(route)
		names := newBench(t)
		for name := range breaks(names, route, away, names.inputs) {
			t.Run(string(route)+", "+name, func(t *testing.T) {
				t.Parallel()
				b := newBench(t)
				guard, elsewhere := b.guard(away)
				// A transfer already sent and lost, for the retry.
				sent := b.parcel(route)
				b.accepted(b.args(commandSend, sent))
				check(t, os.Remove(b.flow(route, sent.name())))

				p := b.parcel(route)
				restore := breaks(b, route, away, elsewhere)[name]()
				for _, args := range [][]string{
					b.args(commandSend, p), b.args(commandRetry, sent), b.args(commandStatus, shipment{}),
					b.args(commandSend, p, flagCrashAt, crashRecorded), b.args(commandRetry, sent, flagCrashAt, crashWritten),
				} {
					// Whatever the answer is, it keeps to the rules below.
					_, o := b.runToDeath(args)
					if o.status == exitUsage {
						t.Fatalf("a usage error: %s", o.stderr)
					}
					// A transfer is written only into a spool whose own flow can
					// take it.
					if o.status == exitAccepted && args[0] != commandStatus && !harmless(name) {
						t.Errorf("%s accepted: %v", args[0], o.line)
					}
				}
				restore()
				guard.untouched(b, "under the fault and after it")
				b.accepted(b.args(commandStatus, shipment{}))
				guard.untouched(b, "after a status")
				// Nothing was kept to be sent later: a further transfer is the
				// only thing that appears.
				before := b.entries(route)
				next := b.parcel(route)
				b.accepted(b.args(commandSend, next))
				added := slices.DeleteFunc(b.entries(route), func(s string) bool { return slices.Contains(before, s) })
				if !slices.Equal(added, []string{next.name()}) {
					t.Errorf("after the fault a send adds %q", added)
				}
				guard.untouched(b, "after the good case")
			})
		}
	}
}

// entries are the names in a flow directory.
func (b *bench) entries(route authorization.Route) []string {
	b.t.Helper()
	list, err := os.ReadDir(b.flow(route))
	check(b.t, err)
	var names []string
	for _, e := range list {
		names = append(names, e.Name())
	}
	return names
}

// adapter is what stands in for the CDS adapter for one run, and what undoes
// whatever it broke.
type adapter func(b *bench, elsewhere string) (submit func(cds.Submission) (cds.Submitted, error), restore func())

// standIn is an adapter that breaks nothing that would need undoing.
func standIn(submit func(cds.Submission) (cds.Submitted, error)) adapter {
	return func(*bench, string) (func(cds.Submission) (cds.Submitted, error), func()) {
		return submit, func() {}
	}
}

// adapterFaults are the adapter's own failures, and every way of breaking the
// flow made after SOURCE's last check, just before the adapter writes.
func adapterFaults(b *bench, route, away authorization.Route) map[string]adapter {
	errDisk := errors.New("input/output error")
	faults := map[string]adapter{
		"the adapter fails": standIn(func(cds.Submission) (cds.Submitted, error) {
			return cds.Submitted{}, errDisk
		}),
		"the write is not synced": standIn(func(s cds.Submission) (cds.Submitted, error) {
			if _, err := cds.Submit(s); err != nil {
				return cds.Submitted{}, err
			}
			return cds.Submitted{}, fmt.Errorf("submit: %w: %w", cds.ErrNotSynced, errDisk)
		}),
		"the adapter answers for another flow": standIn(func(s cds.Submission) (cds.Submitted, error) {
			done, err := cds.Submit(s)
			done.Flow = "route-other"
			return done, err
		}),
		packageGone: standIn(func(s cds.Submission) (cds.Submitted, error) {
			if err := os.Remove(s.Package); err != nil {
				return cds.Submitted{}, err
			}
			return cds.Submit(s)
		}),
	}
	for name := range breaks(b, route, away, b.inputs) {
		faults["then "+name] = func(b *bench, elsewhere string) (func(cds.Submission) (cds.Submitted, error), func()) {
			restore := func() {}
			return func(s cds.Submission) (cds.Submitted, error) {
				restore = breaks(b, route, away, elsewhere)[name]()
				return cds.Submit(s)
			}, func() { restore() }
		}
	}
	return faults
}

const packageGone = "the package gone before the adapter reads it"

// Faults that happen after every check of SOURCE has passed, between its record
// and the adapter's write, and the adapter's own failures.
func TestFaultsAfterTheRecordNeverFallBack(t *testing.T) {
	for _, route := range []authorization.Route{highRoute, lowRoute} {
		away := otherThan(route)
		for name, fault := range adapterFaults(newBench(t), route, away) {
			t.Run(string(route)+", "+name, func(t *testing.T) {
				t.Parallel()
				b := newBench(t)
				guard, elsewhere := b.guard(away)
				p := b.parcel(route)
				submit, restore := fault(b, elsewhere)
				var asked []cds.Submission
				b.sys.submit = func(s cds.Submission) (cds.Submitted, error) {
					asked = append(asked, s)
					return submit(s)
				}
				o := b.run(b.args(commandSend, p))
				restore()
				guard.untouched(b, "send")
				// What the adapter was asked is the signed route's, whatever
				// happened.
				if len(asked) != 1 || asked[0].Route != cds.Route(route) || asked[0].Spool != b.spool ||
					asked[0].TransferID != p.id() {
					t.Fatalf("the adapter was asked %+v", asked)
				}
				if o.status == exitAccepted && !harmless(name) {
					t.Errorf("accepted: %v", o.line)
				}
				// The record stays: send never repeats, and only a retry asked
				// by name writes the transfer, into its own flow.
				b.sys.submit = cds.Submit
				b.refused(b.args(commandSend, p), "REPLAYED")
				if _, err := os.Lstat(b.flow(route, p.name())); err == nil {
					b.refused(b.args(commandRetry, p), "ALREADY_PENDING")
					check(t, os.Remove(b.flow(route, p.name())))
				}
				again := b.run(b.args(commandRetry, p))
				switch {
				case name == packageGone:
					// The recorded package is gone: a fault, and nothing is
					// made up in its place.
					if again.status != exitFault {
						t.Errorf("retry without the package: %d %v", again.status, again.line)
					}
				case again.status != exitAccepted:
					t.Errorf("retry once the fault is gone: %d %v %s", again.status, again.line, again.stderr)
				case again.line["attempt"] != float64(2):
					t.Errorf("retry: attempt %v", again.line["attempt"])
				}
				guard.untouched(b, "retry")
				b.nothingInClear(p, b.spool, b.state)
			})
		}
	}
}

// A kill at a crash point leaves the transfer on its own route, with the attempt
// counted.
func TestCrashPoints(t *testing.T) {
	t.Parallel()
	for _, route := range []authorization.Route{highRoute, lowRoute} {
		away := otherThan(route)
		b := newBench(t)
		guard, _ := b.guard(away)
		spool := watch(t, b.flow(route))

		p := b.parcel(route)
		if dead, o := b.runToDeath(b.args(commandSend, p, flagCrashAt, crashRecorded)); !dead {
			t.Fatalf("send did not die at recorded: %d %s", o.status, o.stderr)
		}
		if events := spool.events(); len(events) != 0 {
			t.Errorf("%s: something is in the spool before the record: %q", route, events)
		}
		if got := b.transfers(); !slices.Equal(got, []string{b.listed(p, "UNKNOWN", 1)}) {
			t.Errorf("%s: after recorded: %q", route, got)
		}
		b.refused(b.args(commandSend, p), "REPLAYED")
		if dead, o := b.runToDeath(b.args(commandRetry, p, flagCrashAt, crashWritten)); !dead {
			t.Fatalf("retry did not die at written: %d %s", o.status, o.stderr)
		}
		_, first := b.opened(b.flow(route, p.name()))
		if got := b.transfers(); !slices.Equal(got, []string{b.listed(p, "PENDING", 2)}) {
			t.Errorf("%s: after written: %q", route, got)
		}
		b.refused(b.args(commandRetry, p), "ALREADY_PENDING")
		check(t, os.Remove(b.flow(route, p.name())))
		if dead, o := b.runToDeath(b.args(commandRetry, p, flagCrashAt, crashRecorded)); !dead {
			t.Fatalf("retry did not die at recorded: %d %s", o.status, o.stderr)
		}
		// Three attempts of three are spent, whether or not each wrote.
		b.refused(b.args(commandRetry, p), "ATTEMPTS_EXHAUSTED")
		b.rule(route, "max_attempts", 4)
		if line := b.accepted(b.args(commandRetry, p)); line["attempt"] != float64(4) {
			t.Errorf("%s: %v", route, line)
		}
		if _, again := b.opened(b.flow(route, p.name())); !slices.Equal(again, first) {
			t.Errorf("%s: other bytes", route)
		}
		// A point that is never reached changes nothing.
		check(t, os.Remove(b.flow(route, p.name())))
		b.refused(b.args(commandSend, p, flagCrashAt, crashWritten), "REPLAYED")
		guard.untouched(b, string(route))
	}
}

// A die that does not end the process is a fault, and nothing after the point is
// done.
func TestCrashThatFails(t *testing.T) {
	t.Parallel()
	for _, result := range []error{nil, errors.New("not permitted")} {
		b := newBench(t)
		p := b.parcel(highRoute)
		b.sys.die = func() error { return result }
		spool := watch(t, b.flow(highRoute), b.flow(lowRoute))
		b.faults(b.args(commandSend, p, flagCrashAt, crashRecorded))
		if events := spool.events(); len(events) != 0 {
			t.Errorf("the spool was touched: %q", events)
		}
	}
}

// The state directory failing while a run goes on never sends anything on
// another route, and a record that cannot be made sends nothing at all.
func TestStateFaults(t *testing.T) {
	t.Parallel()
	t.Run("the state cannot be written", func(t *testing.T) {
		b := newBench(t)
		p := b.parcel(highRoute)
		guard, _ := b.guard(lowRoute)
		own := watch(t, b.flow(highRoute))
		check(t, os.Chmod(b.state, 0o500))                       //nolint:gosec // A directory needs to be searchable.
		t.Cleanup(func() { check(t, os.Chmod(b.state, 0o700)) }) //nolint:gosec // The same.
		o := b.run(b.args(commandSend, p))
		// A user above the permissions can still write; nobody else may send.
		if os.Geteuid() != 0 {
			if o.status != exitFault {
				t.Errorf("exit %d %v", o.status, o.line)
			}
			if events := own.events(); len(events) != 0 {
				t.Errorf("sent without a record: %q", events)
			}
		}
		guard.untouched(b, "send")
	})
	t.Run("the note that it was written fails", func(t *testing.T) {
		b := newBench(t)
		p := b.parcel(highRoute)
		guard, _ := b.guard(lowRoute)
		b.sys.submit = func(s cds.Submission) (cds.Submitted, error) {
			done, err := cds.Submit(s)
			// The record turns into something that cannot be replaced.
			check(t, os.RemoveAll(filepath.Join(b.state, s.TransferID)))
			return done, err
		}
		b.faults(b.args(commandSend, p))
		if _, err := os.Lstat(b.flow(highRoute, p.name())); err != nil {
			t.Errorf("the package: %v", err)
		}
		// The spool still shows the id, so it stays used.
		b.sys.submit = cds.Submit
		b.refused(b.args(commandSend, p), "REPLAYED")
		guard.untouched(b, "send")
	})
	t.Run("the package changed", func(t *testing.T) {
		b := newBench(t)
		p := b.parcel(highRoute)
		guard, _ := b.guard(lowRoute)
		b.accepted(b.args(commandSend, p))
		check(t, os.Remove(b.flow(highRoute, p.name())))
		stored := filepath.Join(b.state, p.id(), "package")
		data, err := os.ReadFile(stored) //nolint:gosec // The test's own directory.
		check(t, err)
		data[len(data)-1] ^= 1
		check(t, os.WriteFile(stored, data, 0o600)) //nolint:gosec // The same.
		own := watch(t, b.flow(highRoute))
		b.faults(b.args(commandRetry, p))
		if events := own.events(); len(events) != 0 {
			t.Errorf("sent a changed package: %q", events)
		}
		if got := b.transfers(); !slices.Equal(got, []string{b.listed(p, "UNKNOWN", 1)}) {
			t.Errorf("status: %q", got)
		}
		guard.untouched(b, "retry")
	})
}
