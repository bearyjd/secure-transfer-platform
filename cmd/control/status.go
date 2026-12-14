package main

import (
	"errors"
	"slices"
	"strings"
)

// accountability is the line of status: every authorization this CONTROL
// issued, sorted by id, with what the recorded receipts show of it.
type accountability struct {
	Transfers []transfer `json:"transfers"`
}

type transfer struct {
	TransferID string `json:"transfer_id"`
	Route      string `json:"route"`
	State      string `json:"state"`
}

// status reads the state directory, verifying every record and receipt in it
// again, and changes nothing. It uses no clock: time changes no state. Its
// checks, in order: CONFIG_INVALID, STATE_UNAVAILABLE and STATE_INVALID
// (the last provisional, docs/requests/T-100.md).
func status(a statusArgs) (any, error) {
	config, err := loadConfig(a.appliance)
	if err != nil {
		return nil, err
	}
	state, err := openStore(a.state)
	if err != nil {
		return nil, err
	}
	issued, ledger, err := state.accounts(config)
	if err != nil {
		return nil, err
	}
	line := accountability{Transfers: make([]transfer, 0, len(issued))}
	for id, authorization := range issued {
		shown, ok := ledger.State(id)
		if !ok {
			return nil, errors.New("status: an issued transfer has no state")
		}
		line.Transfers = append(line.Transfers, transfer{
			TransferID: id.String(),
			Route:      authorization.Route,
			State:      string(shown),
		})
	}
	// The ids are of one length and form, so their texts sort as their bytes.
	slices.SortFunc(line.Transfers, func(a, b transfer) int {
		return strings.Compare(a.TransferID, b.TransferID)
	})
	return line, nil
}
