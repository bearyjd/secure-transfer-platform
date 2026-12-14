package soak

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bearyjd/secure-transfer-platform/tests/soak/ledger"
)

// A report says PASS only for a run in which every planned round ended and no
// round found what it did not induce.
func TestTheReportFailsClosed(t *testing.T) {
	lost := ledger.Finding{Kind: ledger.Lost, Transfer: "x", Detail: "a"}
	twice := ledger.Finding{Kind: ledger.Duplicated, Transfer: "y", Detail: "b"}
	clean := roundReport{Kind: "round"}
	for name, c := range map[string]struct {
		planned          int
		rounds           []roundReport
		failed           bool
		verdict          string
		lost, duplicated int
		induced          int
	}{
		"nothing planned":   {verdict: incomplete},
		"a round missing":   {planned: 2, rounds: []roundReport{clean}, verdict: incomplete},
		"a round unplanned": {planned: 1, rounds: []roundReport{clean, clean}, verdict: incomplete},
		"a failed test":     {planned: 1, rounds: []roundReport{clean}, failed: true, verdict: incomplete},
		"all done":          {planned: 1, rounds: []roundReport{clean}, verdict: pass},
		"findings": {
			planned: 2, failed: true, verdict: fail, lost: 1, duplicated: 1,
			rounds: []roundReport{
				{Findings: []ledger.Finding{lost, lost}}, {Findings: []ledger.Finding{lost, twice}},
			},
		},
		"induced": {
			planned: 1, verdict: pass, induced: 1,
			rounds: []roundReport{{Shown: []ledger.Finding{lost, lost}}},
		},
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "report.jsonl")
			r, err := newReport(path)
			if err != nil {
				t.Fatal(err)
			}
			r.plan(c.planned)
			for _, line := range c.rounds {
				r.round(line)
			}
			total, err := r.end(c.failed)
			if err != nil {
				t.Fatal(err)
			}
			if total.Verdict != c.verdict || total.Lost != c.lost || total.Duplicated != c.duplicated ||
				total.InducedLost != c.induced {
				t.Fatalf("summary %+v", total)
			}
			data, err := os.ReadFile(path) //nolint:gosec // The report just written.
			if err != nil {
				t.Fatal(err)
			}
			lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
			// run.sh reads the verdict at the start of the last line.
			want := `{"kind":"summary","verdict":"` + c.verdict + `",`
			if len(lines) != len(c.rounds)+1 || !strings.HasPrefix(lines[len(lines)-1], want) {
				t.Fatalf("report:\n%s", data)
			}
			if _, err := newReport(path); err == nil {
				t.Fatal("an existing report was opened again")
			}
		})
	}
}
