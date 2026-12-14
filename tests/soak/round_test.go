package soak

import (
	"slices"
	"strings"
	"testing"

	"github.com/bearyjd/secure-transfer-platform/tests/soak/ledger"
)

// What a round finds reaches the report as a finding unless the round is a
// canary's, the transfer one its fault introduced, and the audit the one that
// saw it. A kind a canary was to show and did not is a finding too.
func TestFindingsOfARoundReachTheVerdict(t *testing.T) {
	lost := ledger.Finding{Kind: ledger.Lost, Transfer: "faulted", Detail: "a"}
	other := ledger.Finding{Kind: ledger.Duplicated, Transfer: "bystander", Detail: "b"}
	harness := ledger.Finding{Kind: unexplained, Transfer: "faulted", Detail: "c"}
	for name, c := range map[string]struct {
		audit, harness []ledger.Finding
		shows          []ledger.Kind
		reported       []ledger.Finding
		unmeant, shown []ledger.Finding
		// missing are kinds that are to be reported as not shown.
		missing []ledger.Kind
		verdict string
	}{
		"a clean round": {verdict: pass},
		"an ordinary round's loss": {
			audit: []ledger.Finding{lost}, unmeant: []ledger.Finding{lost}, verdict: fail,
		},
		"an empty list of kinds induces nothing": {
			audit: []ledger.Finding{lost}, shows: []ledger.Kind{}, unmeant: []ledger.Finding{lost}, verdict: fail,
		},
		"a finding reported before": {
			audit: []ledger.Finding{lost}, reported: []ledger.Finding{lost}, verdict: pass,
		},
		"a canary's own": {
			audit: []ledger.Finding{lost}, shows: []ledger.Kind{ledger.Lost}, shown: []ledger.Finding{lost},
			verdict: pass,
		},
		"a bystander of a canary": {
			audit: []ledger.Finding{lost, other}, shows: []ledger.Kind{ledger.Lost},
			shown: []ledger.Finding{lost}, unmeant: []ledger.Finding{other}, verdict: fail,
		},
		"what the harness saw": {
			harness: []ledger.Finding{harness, harness}, audit: []ledger.Finding{lost},
			shows: []ledger.Kind{ledger.Lost}, shown: []ledger.Finding{lost},
			unmeant: []ledger.Finding{harness}, verdict: fail,
		},
		"a canary not shown": {
			shows: []ledger.Kind{ledger.Lost}, missing: []ledger.Kind{ledger.Lost}, verdict: fail,
		},
		"one kind of two shown": {
			audit: []ledger.Finding{lost}, shows: []ledger.Kind{ledger.Lost, ledger.WrongRoute},
			shown: []ledger.Finding{lost}, missing: []ledger.Kind{ledger.WrongRoute}, verdict: fail,
		},
		"a bystander shows nothing for a canary": {
			audit: []ledger.Finding{other}, shows: []ledger.Kind{ledger.Duplicated},
			unmeant: []ledger.Finding{other}, missing: []ledger.Kind{ledger.Duplicated}, verdict: fail,
		},
	} {
		t.Run(name, func(t *testing.T) {
			reported := map[ledger.Finding]bool{}
			for _, f := range c.reported {
				reported[f] = true
			}
			unmeant, shown := classify(c.audit, c.harness, []string{"faulted"}, c.shows, reported)
			if !slices.Equal(shown, c.shown) {
				t.Errorf("shown %v, want %v", shown, c.shown)
			}
			if len(unmeant) != len(c.unmeant)+len(c.missing) || !slices.Equal(unmeant[:len(c.unmeant)], c.unmeant) {
				t.Fatalf("findings %v, want %v and %d not shown", unmeant, c.unmeant, len(c.missing))
			}
			for i, kind := range c.missing {
				f := unmeant[len(c.unmeant)+i]
				if f.Kind != unexplained || !strings.Contains(f.Detail, "did not show the "+string(kind)) {
					t.Errorf("finding %v, want %s not shown", f, kind)
				}
			}
			r, err := newReport("")
			if err != nil {
				t.Fatal(err)
			}
			r.plan(1)
			r.round(roundReport{Kind: "round", Findings: unmeant, Shown: shown})
			if total, err := r.end(false); err != nil || total.Verdict != c.verdict {
				t.Errorf("summary %+v, %v, want %s", total, err, c.verdict)
			}
		})
	}
}

// A real loss in a round that is no canary's, run as every round is, ends in the
// verdict FAIL and is counted as lost. The canaries do not take this path.
func TestARoundReportsALoss(t *testing.T) {
	r, err := newReport("")
	if err != nil {
		t.Fatal(err)
	}
	s := &suite{report: r, seed: 1}
	w := newWorld(t, s, "planted-loss", "", s.seed)
	defer w.close()
	var lost string
	planted := fault{name: "planted-loss", routes: routes(), inject: func(w *world, route string) {
		// The CDS takes the file and loses it, and nobody retries.
		if x := w.issue(route); x != nil && w.swallow(x) {
			lost = x.ID
		}
	}}
	r.plan(1)
	findings := s.round(w, 1, planted, high, 0, nil, map[ledger.Finding]bool{})
	if lost == "" || !slices.ContainsFunc(findings, func(f ledger.Finding) bool {
		return f.Kind == ledger.Lost && f.Transfer == lost
	}) {
		t.Errorf("the round does not return the loss of %q: %v", lost, findings)
	}
	total, err := r.end(false)
	if err != nil {
		t.Fatal(err)
	}
	if total.Verdict != fail || total.Lost != 1 || total.InducedLost != 0 {
		t.Errorf("summary %+v, want FAIL with one transfer lost", total)
	}
}

// A round whose fault does not kill what it says it kills is a failure, and
// every fault named for a kill says what it kills.
func TestAKillThatDoesNotHappenIsAFinding(t *testing.T) {
	n := 0
	for _, f := range slices.Concat(killFaults(), cdsFaults()) {
		if !strings.HasPrefix(f.name, "kill-") && f.name != "cds-killed-midway" {
			continue
		}
		n++
		for _, route := range f.routes {
			if f.kills == nil || len(f.kills(route)) == 0 {
				t.Errorf("%s does not say what it kills on %s", f.name, route)
				continue
			}
			want := f.kills(route)
			for _, c := range []struct {
				struck []string
				bit    bool
			}{
				{struck: want, bit: true},
				{struck: nil},
				{struck: want[:len(want)-1]},
				{struck: append(slices.Clone(want), "gateway")},
			} {
				w := &world{struck: c.struck}
				w.requireStruck(f, route)
				if (len(w.findings) == 0) != c.bit {
					t.Errorf("%s %s, killed %q: findings %v", f.name, route, c.struck, w.findings)
				}
			}
		}
	}
	if n == 0 {
		t.Fatal("no fault was looked at")
	}
}
