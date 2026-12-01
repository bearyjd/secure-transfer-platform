// The soak and fault-injection suite (docs/PROCESS.md section 10, level L5):
// the real programs and clapet-sim on loopback, with processes killed, disks
// kept from taking writes, clocks skewed and destinations gone, and a report of
// every transfer lost or duplicated. README.md says how to run it and what it
// does not show.
//
// Everything is synthetic, every key and certificate is made by the run, and no
// finding and no lack of one says that anything was delivered.
package soak

import (
	"flag"
	"fmt"
	"math/rand/v2"
	"os"
	"slices"
	"testing"

	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/cdssim"
	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/judge"
	"github.com/bearyjd/secure-transfer-platform/tests/soak/fullfs"
	"github.com/bearyjd/secure-transfer-platform/tests/soak/ledger"
)

// Without flags the test is the short run of the gate: every fault once, on one
// route, every canary, and a few rounds of faults on one world. The scheduled
// run asks for more (run.sh). No flag leaves out anything the short run has.
var (
	soakRounds = flag.Int("soak.rounds", 6,
		"rounds of faults, chosen by the seed, on long-lived worlds")
	soakWorldRounds = flag.Int("soak.world-rounds", 50,
		"rounds after which a long-lived world is replaced by a new one")
	soakSeed   = flag.Uint64("soak.seed", 1, "the seed that chooses faults, routes and synthetic data")
	soakReport = flag.String("soak.report", "", "write the report, one JSON object a line, to this new file")
	soakDisk   = flag.String("soak.disk", "",
		"a directory on a small tmpfs of its own, which the full disk faults fill")
	soakScheduled = flag.Bool("soak.scheduled", false,
		"this is the scheduled run: it requires -soak.disk and -soak.report")
)

func TestMain(m *testing.M) {
	code := m.Run()
	for _, cleanup := range []func() error{judge.Cleanup, cdssim.Cleanup} {
		if err := cleanup(); err != nil {
			fmt.Fprintln(os.Stderr, "soak:", err)
			os.Exit(1)
		}
	}
	os.Exit(code)
}

// suite is one run of the soak.
type suite struct {
	report *report
	seed   uint64
	// everyRoute tries each fault on each of its routes.
	everyRoute bool
}

// standard are the faults of every run: those that need no special file system.
func standard() []fault {
	return slices.Concat(killFaults(), cdsFaults(), partitionFaults(),
		diskFaults(disk{room: 0}), packageWriters(disk{room: partRoom}), recordWriters(disk{room: partRecord}),
		clockFaults())
}

// onFullDisk are the faults that need a file system that can be filled.
func onFullDisk() []fault {
	return slices.Concat(diskFaults(disk{full: true}), packageWriters(disk{full: true, room: headroom}))
}

const (
	// partRoom lets a program write its small records and not a package, and
	// partRecord not even a whole record.
	partRoom   = 4 << 10
	partRecord = 64
	// headroom leaves a full file system a few blocks, so that a run that writes
	// a package fails part way and not at its first write.
	headroom = 16 << 10
)

// round injects one fault into a world, mends and drains it, audits every
// transfer the world has, reports what is new, and returns the findings no
// fault was meant to cause.
func (s *suite) round(w *world, number int, f fault, route string, bystanders int, shows []ledger.Kind,
	reported map[ledger.Finding]bool) []ledger.Finding {
	w.findings, w.introduced, w.struck = nil, nil, nil
	f.inject(w, route)
	w.requireStruck(f, route)
	var faulted []string
	for _, x := range w.introduced {
		faulted = append(faulted, x.ID)
	}
	for range bystanders {
		w.sent(routes()[w.rng.IntN(len(routes()))])
	}
	w.drain()
	var audit []ledger.Finding
	if o, ok := w.observe(); ok {
		audit = w.book.Audit(o)
	}
	// After the audit: a drop that signed something it cannot read back when it
	// starts is judged by what it served first.
	for _, drop := range w.skewed {
		w.restartDrop(drop, dropOptions{})
	}
	w.skewed = nil
	line := roundReport{Kind: "round", World: w.name, Round: number, Fault: f.name, Route: route, Induced: shows}
	for _, x := range w.introduced {
		line.Transfers = append(line.Transfers, reportTransfer{ID: x.ID, Route: x.Route, Expected: x.Fate})
	}
	line.Findings, line.Shown = classify(audit, w.findings, faulted, shows, reported)
	s.report.round(line)
	return line.Findings
}

// classify splits what a round found. Shown are the audit's findings about a
// transfer the fault itself introduced, in a round that shows kinds on purpose.
// Every other finding of the audit is unmeant, once for as long as reported is
// kept, and so is everything the harness saw go wrong, and every kind the round
// was to show and did not.
func classify(audit, harness []ledger.Finding, faulted []string, shows []ledger.Kind,
	reported map[ledger.Finding]bool) (unmeant, shown []ledger.Finding) {
	unmeant = []ledger.Finding{}
	seen := map[ledger.Kind]bool{}
	for _, finding := range audit {
		switch {
		case len(shows) > 0 && slices.Contains(faulted, finding.Transfer):
			shown = append(shown, finding)
			seen[finding.Kind] = true
		case !reported[finding]:
			reported[finding] = true
			unmeant = append(unmeant, finding)
		}
	}
	// What the harness itself saw go wrong is never induced.
	for _, finding := range harness {
		if !slices.Contains(unmeant, finding) {
			unmeant = append(unmeant, finding)
		}
	}
	for _, kind := range shows {
		if !seen[kind] {
			unmeant = append(unmeant, ledger.Finding{
				Kind: unexplained, Detail: fmt.Sprintf("the report did not show the %s the round caused", kind),
			})
		}
	}
	return unmeant, shown
}

// failOn fails a test on each of a round's findings.
func failOn(t *testing.T, world string, number int, f fault, route string, findings []ledger.Finding) {
	t.Helper()
	for _, finding := range findings {
		t.Errorf("%s, round %d, %s %s: %s", world, number, f.name, route, finding)
	}
}

// routesOf are the routes a run tries a fault on: in the scheduled run each of
// the fault's, and in a short run one, so that the run stays short and both
// routes are still taken by turns.
func (s *suite) routesOf(i int, f fault) []string {
	if s.everyRoute {
		return f.routes
	}
	return f.routes[i%len(f.routes) : i%len(f.routes)+1]
}

// roundsAlone is the number of rounds alone runs for the faults.
func (s *suite) roundsAlone(faults []fault) int {
	n := 0
	for i, f := range faults {
		n += len(s.routesOf(i, f))
	}
	return n
}

// alone runs each fault in a world of its own for each route, under base.
func (s *suite) alone(t *testing.T, base string, parallel bool, faults []fault, shows func(i int) []ledger.Kind) {
	t.Run("each", func(t *testing.T) {
		for i, f := range faults {
			for _, route := range s.routesOf(i, f) {
				name := f.name + "-" + route
				t.Run(name, func(t *testing.T) {
					if parallel {
						t.Parallel()
					}
					w := newWorld(t, s, name, base, s.seed)
					defer w.close()
					failOn(t, name, 1, f, route, s.round(w, 1, f, route, 0, shows(i), map[ledger.Finding]bool{}))
				})
			}
		}
	})
}

// mixed runs rounds of faults chosen by the seed on worlds that live through
// many of them, with other transfers going through while a fault is mended.
func (s *suite) mixed(t *testing.T, rounds, perWorld int) {
	faults := standard()
	chooser := rand.New(rand.NewPCG(s.seed, 0x6d69786564)) //nolint:gosec // A fixed seed chooses what a test does (docs/PROCESS.md section 7).
	for first := 0; first < rounds; first += perWorld {
		name := fmt.Sprintf("mixed-%d", first/perWorld)
		t.Run(name, func(t *testing.T) {
			w := newWorld(t, s, name, "", s.seed+uint64(first)) //nolint:gosec // A round number is not negative.
			defer w.close()
			reported := map[ledger.Finding]bool{}
			for number := first; number < min(first+perWorld, rounds); number++ {
				f := faults[chooser.IntN(len(faults))]
				route := f.routes[chooser.IntN(len(f.routes))]
				t.Logf("round %d: %s %s", number+1, f.name, route)
				failOn(t, name, number+1, f, route, s.round(w, number+1, f, route, chooser.IntN(3), nil, reported))
			}
		})
	}
}

// TestSoak runs the suite and fails unless no transfer was lost or duplicated
// that no round meant to lose or duplicate, and every one a round meant to was
// seen.
func TestSoak(t *testing.T) {
	if *soakRounds < 1 || *soakWorldRounds < 1 {
		t.Fatal("-soak.rounds and -soak.world-rounds must be at least 1")
	}
	if *soakScheduled && (*soakDisk == "" || *soakReport == "") {
		t.Fatal("the scheduled run requires -soak.disk and -soak.report")
	}
	if *soakDisk != "" {
		// Before anything is written there.
		volume, err := fullfs.Stat(*soakDisk)
		if err == nil {
			err = volume.Fillable()
		}
		if err != nil {
			t.Fatalf("-soak.disk: %v", err)
		}
	}
	r, err := newReport(*soakReport)
	if err != nil {
		t.Fatal(err)
	}
	s := &suite{report: r, seed: *soakSeed, everyRoute: *soakScheduled}
	t.Logf("soak: seed %d, %d mixed rounds", s.seed, *soakRounds)

	// Every round is planned before the first runs, so that a run of a part of
	// the suite, or one cut short, cannot end with PASS.
	var induced []fault
	all := canaries()
	for _, c := range all {
		induced = append(induced, c.fault)
	}
	var full []fault
	if *soakDisk != "" {
		full = onFullDisk()
	}
	s.report.plan(s.roundsAlone(standard()) + s.roundsAlone(induced) + *soakRounds + s.roundsAlone(full))
	nothing := func(int) []ledger.Kind { return nil }

	t.Run("faults", func(t *testing.T) { s.alone(t, "", true, standard(), nothing) })
	t.Run("canaries", func(t *testing.T) {
		s.alone(t, "", true, induced, func(i int) []ledger.Kind { return all[i].shows })
	})
	t.Run("mixed", func(t *testing.T) { s.mixed(t, *soakRounds, *soakWorldRounds) })
	if full == nil {
		s.report.notRun("faults on a full file system: no -soak.disk was given")
	} else {
		// One file system holds one world at a time, so these run in turn.
		t.Run("full-disk", func(t *testing.T) { s.alone(t, *soakDisk, false, full, nothing) })
	}
	if !*soakScheduled {
		s.report.notRun("each fault on its other route: only the scheduled run tries both")
		s.report.notRun("the scheduled soak: this was a short run")
	}

	total, err := s.report.end(t.Failed())
	if err != nil {
		t.Errorf("write the report: %v", err)
	}
	t.Logf("soak: %s: %d of %d rounds, %d transfers; lost %d, duplicated %d, findings %d; "+
		"induced and seen: lost %d, duplicated %d; not run: %q",
		total.Verdict, total.Done, total.Planned, total.Transfers, total.Lost, total.Duplicated, total.Findings,
		total.InducedLost, total.InducedDuplicated, total.NotRun)
	if total.Verdict != pass {
		t.Errorf("the soak's verdict is %s", total.Verdict)
	}
}
