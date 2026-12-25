package main

import (
	"testing"

	"github.com/bearyjd/secure-transfer-platform/internal/authorization"
)

// A retry names a transfer that was never sent: nothing was recorded, so
// there is nothing to write again.
func TestRetryOfATransferNeverSent(t *testing.T) {
	t.Parallel()
	for _, route := range []authorization.Route{highRoute, lowRoute} {
		b := newBench(t)
		p := b.parcel(route)
		b.refused(b.args(commandRetry, p), "NOT_SENT")
		if got := b.transfers(); len(got) != 0 {
			t.Errorf("%s: a retry of nothing recorded %q", route, got)
		}
	}
}

// A retry with another authorization of the same transfer id is refused, and
// the attempts are not spent.
func TestRetryWithAnotherAuthorizationOfTheSameTransfer(t *testing.T) {
	t.Parallel()
	for _, route := range []authorization.Route{highRoute, lowRoute} {
		b := newBench(t)
		p, _ := b.lost(route)
		other := p
		other.a.Operator = "op-2"
		envelope, err := authorization.Sign(other.a, b.control)
		check(t, err)
		other.envelope = envelope
		b.refused(b.args(commandRetry, other), "AUTHORIZATION_MISMATCH")
		if got := b.transfers(); len(got) != 1 || got[0] != b.listed(p, "UNKNOWN", 1) {
			t.Errorf("%s: status %q", route, got)
		}
	}
}
