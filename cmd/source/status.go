package main

import (
	"fmt"

	"github.com/bearyjd/secure-transfer-platform/cmd/source/internal/journal"
	"github.com/bearyjd/secure-transfer-platform/internal/routing"
)

// The states of a transfer, as far as SOURCE can know them (docs/ACCEPTANCE.md
// section 10.8, provisional). No state says delivered.
const (
	statusFailed  = "TRANSFER_FAILED"
	statusPending = "PENDING"
	// statusSubmitted means that the file reached the flow's sent/ directory:
	// submitted to the device, and nothing more.
	statusSubmitted = "CDS_SUBMITTED"
	statusUnknown   = "UNKNOWN"
)

// statusLine is the line of an accepted status.
type statusLine struct {
	Transfers []transfer `json:"transfers"`
}

type transfer struct {
	TransferID string `json:"transfer_id"`
	Route      string `json:"route"`
	State      string `json:"state"`
	Attempts   uint64 `json:"attempts"`
}

// status lists every transfer the state records, sorted by id. It records
// durably a rejection and a file in sent/ that it sees, so that they are known
// after the entry is gone, and changes nothing else and nothing in the spool.
func status(a arguments, state *journal.Journal) (any, error) {
	records, err := state.List()
	if err != nil {
		return nil, err
	}
	line := statusLine{Transfers: []transfer{}}
	for _, entry := range records {
		// A flow directory that is not one shows nothing.
		sight, _, err := routing.Look(a.spool, entry.Route, entry.TransferID)
		if err != nil {
			return nil, err
		}
		failed := entry.Failed || sight.Rejected
		submitted := entry.Submitted || sight.SentFile
		if failed != entry.Failed || submitted != entry.Submitted {
			entry.Failed, entry.Submitted = failed, submitted
			if err := state.Save(entry); err != nil {
				return nil, fmt.Errorf("record what the spool shows: %w", err)
			}
		}
		line.Transfers = append(line.Transfers, transfer{
			TransferID: entry.TransferID.String(),
			Route:      string(entry.Route),
			State:      stateOf(entry, sight),
			Attempts:   entry.Attempts,
		})
	}
	return line, nil
}

// stateOf is the first of the states that holds.
func stateOf(entry journal.Record, sight routing.Sight) string {
	switch {
	case entry.Failed:
		return statusFailed
	case sight.Pending:
		return statusPending
	case entry.Submitted:
		return statusSubmitted
	default:
		return statusUnknown
	}
}
