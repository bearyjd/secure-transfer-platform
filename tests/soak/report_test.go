package soak

import (
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"sync"

	"github.com/bearyjd/secure-transfer-platform/tests/soak/ledger"
)

// The verdicts of a run.
const (
	pass = "PASS"
	fail = "FAIL"
	// incomplete is a run in which a round that was planned did not end: its
	// findings are not all there are.
	incomplete = "INCOMPLETE"
)

// roundReport is the line of one round.
type roundReport struct {
	Kind  string `json:"kind"`
	World string `json:"world"`
	Round int    `json:"round"`
	Fault string `json:"fault"`
	Route string `json:"route"`
	// Induced are the kinds of finding the round causes on purpose, to show
	// that the report sees them.
	Induced   []ledger.Kind    `json:"induced,omitempty"`
	Transfers []reportTransfer `json:"transfers"`
	// Findings are those no fault was meant to cause, and Shown those the round
	// induced.
	Findings []ledger.Finding `json:"findings"`
	Shown    []ledger.Finding `json:"shown,omitempty"`
}

type reportTransfer struct {
	ID    string `json:"transfer_id"`
	Route string `json:"route"`
	// Expected is what should have become of it.
	Expected ledger.Fate `json:"expected"`
}

// summary is the last line of a report. A report without one, or with another
// verdict than PASS, is not a passed run.
type summary struct {
	Kind      string `json:"kind"`
	Verdict   string `json:"verdict"`
	Planned   int    `json:"rounds_planned"`
	Done      int    `json:"rounds_done"`
	Transfers int    `json:"transfers"`
	// Lost and Duplicated count transfers about which a finding of the kind was
	// made that no fault was meant to cause.
	Lost       int `json:"lost"`
	Duplicated int `json:"duplicated"`
	Findings   int `json:"findings"`
	// InducedLost and InducedDuplicated count the transfers lost and duplicated
	// on purpose that the report saw.
	InducedLost       int      `json:"induced_lost_seen"`
	InducedDuplicated int      `json:"induced_duplicated_seen"`
	NotRun            []string `json:"not_run"`
}

// report writes one JSON line for each round as it ends, and the summary last.
type report struct {
	mu      sync.Mutex
	file    *os.File
	total   summary
	counted map[string]bool
	// broken is the first failure to write.
	broken error
}

func newReport(path string) (*report, error) {
	r := &report{total: summary{Kind: "summary", NotRun: []string{}}, counted: map[string]bool{}}
	if path == "" {
		return r, nil
	}
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // The report the run was asked to write.
	if err != nil {
		return nil, fmt.Errorf("the report: %w", err)
	}
	r.file = file
	return r, nil
}

func (r *report) line(v any) {
	if r.file == nil || r.broken != nil {
		return
	}
	data, err := json.Marshal(v)
	if err == nil {
		_, err = r.file.Write(append(data, '\n'))
	}
	if err == nil {
		err = r.file.Sync()
	}
	r.broken = err
}

func (r *report) plan(rounds int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.total.Planned += rounds
}

func (r *report) notRun(what string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !slices.Contains(r.total.NotRun, what) {
		r.total.NotRun = append(r.total.NotRun, what)
	}
}

// count adds a transfer to a total once.
func (r *report) count(total *int, key string) {
	if !r.counted[key] {
		r.counted[key] = true
		*total++
	}
}

func (r *report) round(line roundReport) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.total.Done++
	r.total.Transfers += len(line.Transfers)
	r.total.Findings += len(line.Findings)
	for _, f := range line.Findings {
		switch f.Kind {
		case ledger.Lost:
			r.count(&r.total.Lost, "lost "+f.Transfer)
		case ledger.Duplicated:
			r.count(&r.total.Duplicated, "duplicated "+f.Transfer)
		}
	}
	for _, f := range line.Shown {
		switch f.Kind {
		case ledger.Lost:
			r.count(&r.total.InducedLost, "induced lost "+f.Transfer)
		case ledger.Duplicated:
			r.count(&r.total.InducedDuplicated, "induced duplicated "+f.Transfer)
		}
	}
	r.line(line)
}

// end writes the summary. A run is PASS only if every planned round ended and
// none made a finding it was not meant to make.
func (r *report) end(failed bool) (summary, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	switch {
	case r.total.Findings != 0:
		r.total.Verdict = fail
	case failed:
		r.total.Verdict = incomplete
	case r.total.Done != r.total.Planned || r.total.Planned == 0:
		r.total.Verdict = incomplete
	default:
		r.total.Verdict = pass
	}
	r.line(r.total)
	if r.file != nil {
		if err := r.file.Close(); err != nil && r.broken == nil {
			r.broken = err
		}
		r.file = nil
	}
	return r.total, r.broken
}
