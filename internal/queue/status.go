package queue

import (
	"errors"
	"fmt"
	"maps"
	"os"
	"slices"
)

// Listing is everything a state directory records. A transfer id is in at most
// one of Queued, Acknowledged and Held.
type Listing struct {
	Queued       []Package     `json:"queued"`
	Acknowledged []Package     `json:"acknowledged"`
	Held         []Coded       `json:"held"`
	Quarantined  []Quarantined `json:"quarantined"`
}

// Status reads what the state directory records. It changes nothing and takes no
// lock: beside a run at work it shows what was recorded as it read. An entry
// that was taken in and is not recorded is in no list.
//
// A directory that is not there is a *Refusal, STATE_UNAVAILABLE.
func Status(state string) (listing Listing, err error) {
	listing = Listing{Queued: []Package{}, Acknowledged: []Package{}, Held: []Coded{}, Quarantined: []Quarantined{}}
	if _, err := directory(state); err != nil {
		return listing, refuse(CodeStateUnavailable, "%w", err)
	}
	root, err := os.OpenRoot(state + "/.")
	if err != nil {
		return listing, refuse(CodeStateUnavailable, "%w", err)
	}
	defer func() { err = errors.Join(err, root.Close()) }()
	records, err := readRecords(root)
	if err != nil {
		return listing, fmt.Errorf("queue: status: %w", err)
	}
	verdicts, err := readVerdicts(root)
	if err != nil {
		return listing, fmt.Errorf("queue: status: %w", err)
	}
	for _, id := range slices.Sorted(maps.Keys(records)) {
		rec := records[id]
		p := Package{TransferID: id, Digest: rec.Digest}
		switch rec.State {
		case stateQueued:
			listing.Queued = append(listing.Queued, p)
		case stateAcknowledged:
			listing.Acknowledged = append(listing.Acknowledged, p)
		case stateHeld:
			listing.Held = append(listing.Held, Coded{Package: p, Code: rec.Code})
		}
	}
	for _, v := range verdicts {
		listing.Quarantined = append(listing.Quarantined, Quarantined{Name: string(v.Name), Code: v.Code})
	}
	slices.SortFunc(listing.Quarantined, byName)
	return listing, nil
}

// sortedNames lists an open directory and closes it.
func sortedNames(f *os.File) (names []string, err error) {
	defer func() { err = errors.Join(err, f.Close()) }()
	if names, err = f.Readdirnames(-1); err != nil {
		return nil, fmt.Errorf("list a directory: %w", err)
	}
	slices.Sort(names)
	return names, nil
}
