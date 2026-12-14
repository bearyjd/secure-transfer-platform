package cds

import (
	"fmt"
	"path/filepath"
)

// The directories of a flow the device moves a package to.
const (
	sentDir     = "sent"
	rejectedDir = "rejected"
)

// Status is how far a transfer got on the ingress side of the device.
type Status string

// The answers of TransferStatus. None says more than that: in particular
// StatusSubmitted never means delivered.
const (
	// StatusFailed: the device would not send the package.
	StatusFailed Status = "TRANSFER_FAILED"
	// StatusPending: the package waits in the flow directory.
	StatusPending Status = "PENDING"
	// StatusSubmitted: the package reached the flow's sent/ directory. It was
	// submitted to the device, and nothing more is known.
	StatusSubmitted Status = "CDS_SUBMITTED"
	// StatusUnknown: the flow holds nothing under the transfer's name.
	StatusUnknown Status = "UNKNOWN"
)

// TransferStatus reads the status of a transfer from the route's flow directory
// in the ingress spool, and from nowhere else. It changes nothing.
//
// A route that is none, a transfer id that is none and a flow directory that is
// unavailable are refused (*Refusal), with the codes and in the order of
// Submit. A flow directory that cannot be read through is a fault, never an
// answer.
func TransferStatus(spool string, route Route, transferID string) (Status, error) {
	if _, err := ParseRoute(string(route)); err != nil {
		return "", err
	}
	id, err := ParseTransferID(transferID)
	if err != nil {
		return "", err
	}
	flow, _, err := openFlow(spool, route)
	if err != nil {
		return "", err
	}
	defer func() { _ = flow.close() }() // read only
	name := id + packageSuffix

	// The flow directory is looked at first: the device moves a package from
	// there to rejected/ or sent/, so one that moves meanwhile is still seen.
	waiting, err := flow.lookup(name)
	if err != nil {
		return "", fmt.Errorf("status of %s: %w", id, err)
	}
	failed, err := flow.lookup(filepath.Join(rejectedDir, name))
	if err != nil {
		return "", fmt.Errorf("status of %s: %w", id, err)
	}
	sent, err := flow.lookup(filepath.Join(sentDir, name))
	if err != nil {
		return "", fmt.Errorf("status of %s: %w", id, err)
	}
	switch {
	case failed != nil:
		return StatusFailed, nil
	case waiting != nil:
		return StatusPending, nil
	case sent != nil && sent.Mode().IsRegular():
		return StatusSubmitted, nil
	default:
		return StatusUnknown, nil
	}
}
