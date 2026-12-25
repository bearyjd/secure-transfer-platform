package main

import (
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/bearyjd/secure-transfer-platform/integration/cds"
	"github.com/bearyjd/secure-transfer-platform/internal/authorization"
)

// lost sends a parcel and takes the package away, as a CDS that lost it would,
// so that a retry is next.
func (b *bench) lost(route authorization.Route) (shipment, []byte) {
	b.t.Helper()
	p := b.parcel(route)
	b.accepted(b.args(commandSend, p))
	_, data := b.opened(b.flow(route, p.name()))
	check(b.t, os.Remove(b.flow(route, p.name())))
	return p, data
}

// A retry writes the first package again, byte for byte. It reads neither the
// file nor a signing key.
func TestRetryWritesTheSameBytes(t *testing.T) {
	t.Parallel()
	for _, route := range []authorization.Route{highRoute, lowRoute} {
		b := newBench(t)
		p, first := b.lost(route)
		check(t, os.RemoveAll(b.ingest))
		args := with(t, b.args(commandRetry, p), flagNow, "1000000100")
		for attempt := 2; attempt <= 3; attempt++ {
			line := b.accepted(args)
			if line["attempt"] != float64(attempt) || line["route"] != string(route) {
				t.Errorf("%s: %v", route, line)
			}
			if _, again := b.opened(b.flow(route, p.name())); !slices.Equal(again, first) {
				t.Errorf("%s: attempt %d wrote other bytes", route, attempt)
			}
			// The attempts are judged before the pending package is.
			pending := "ALREADY_PENDING"
			if attempt == 3 {
				pending = "ATTEMPTS_EXHAUSTED"
			}
			b.refused(args, pending)
			check(t, os.Remove(b.flow(route, p.name())))
		}
		b.refused(args, "ATTEMPTS_EXHAUSTED")
		if got := b.transfers(); !slices.Equal(got, []string{b.listed(p, "UNKNOWN", 3)}) {
			t.Errorf("%s: status %q", route, got)
		}
		b.nothingInClear(p, b.spool, b.state)
	}
}

// Keys of the same number but other holders make a recorded package stale: it is
// never written to a key that was withdrawn.
func TestRetryRefusesAStalePackage(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		label  string
		route  authorization.Route
		change func(b *bench) (restore func())
	}{
		{"a HIGH key replaced", highRoute, func(b *bench) func() {
			old := b.high[0]
			b.high[0] = b.identity()
			return func() { b.high[0] = old }
		}},
		{"a HIGH key replaced under a LOW transfer", lowRoute, func(b *bench) func() {
			old := b.high[0]
			b.high[0] = b.identity()
			return func() { b.high[0] = old }
		}},
		{"the LOW keys swapped for the same number of others", lowRoute, func(b *bench) func() {
			old := b.low
			b.low = nil
			b.low = append(b.low, b.identity(), b.identity())
			return func() { b.low = old }
		}},
		{"no HIGH key left", highRoute, func(b *bench) func() {
			old := b.high
			b.high = nil
			return func() { b.high = old }
		}},
		{"a LOW key moved to HIGH under a HIGH transfer", highRoute, func(b *bench) func() {
			high, low := b.high, b.low
			b.high, b.low = append(slices.Clone(high), low[1]), low[:1]
			return func() { b.high, b.low = high, low }
		}},
		{"another signing key", highRoute, func(b *bench) func() {
			old := b.signer
			b.signer = b.signingKey()
			return func() { b.signer = old }
		}},
		{"a smaller limit", highRoute, func(b *bench) func() {
			old := b.limit
			b.limit = 100
			return func() { b.limit = old }
		}},
		{"promotable switched off", lowRoute, func(b *bench) func() {
			b.rule(lowRoute, "promotable", false)
			return func() { b.rule(lowRoute, "promotable", true) }
		}},
		// The same keys would be used, so only the recipient sets differ: the
		// recorded manifest names HIGH, which this run would not.
		{"the HIGH keys moved to LOW and promotable switched off", lowRoute, func(b *bench) func() {
			high, low := b.high, b.low
			b.high, b.low = nil, append(slices.Clone(low), high...)
			b.rule(lowRoute, "promotable", false)
			return func() {
				b.high, b.low = high, low
				b.rule(lowRoute, "promotable", true)
			}
		}},
	} {
		t.Run(c.label, func(t *testing.T) {
			b := newBench(t)
			p, first := b.lost(c.route)
			restore := c.change(b)
			spool := watch(t, b.flow(highRoute), b.flow(lowRoute))
			b.refused(b.args(commandRetry, p), "PACKAGE_STALE")
			if events := spool.events(); len(events) != 0 {
				t.Errorf("the spool was touched: %q", events)
			}
			restore()
			if line := b.accepted(b.args(commandRetry, p)); line["attempt"] != float64(2) {
				t.Errorf("the refused retry spent an attempt: %v", line)
			}
			if _, again := b.opened(b.flow(c.route, p.name())); !slices.Equal(again, first) {
				t.Error("other bytes")
			}
		})
	}
}

// The window is looked at again before an attempt is recorded.
func TestRetryRechecksTheWindow(t *testing.T) {
	t.Parallel()
	b := newBench(t)
	p, _ := b.lost(highRoute)
	reads := 0
	b.sys.now = func() time.Time {
		reads++
		if reads > 1 {
			return time.Unix(int64(p.a.ExpiresAt), 0) //nolint:gosec // A time of the test.
		}
		return time.Unix(testNow, 0)
	}
	spool := watch(t, b.flow(highRoute))
	b.refused(with(t, b.args(commandRetry, p), flagNow, "-"), "EXPIRED")
	if events := spool.events(); len(events) != 0 {
		t.Errorf("the spool was touched: %q", events)
	}
	if got := b.transfers(); !slices.Equal(got, []string{b.listed(p, "UNKNOWN", 1)}) {
		t.Errorf("status: %q", got)
	}
}

// A rejection that a retry or a status has seen is never forgotten.
func TestRejectionIsRemembered(t *testing.T) {
	t.Parallel()
	for _, seenBy := range []string{commandRetry, commandStatus} {
		b := newBench(t)
		p := b.parcel(highRoute)
		b.accepted(b.args(commandSend, p))
		rejected := b.flow(highRoute, "rejected", p.name())
		check(t, os.Rename(b.flow(highRoute, p.name()), rejected))
		if seenBy == commandRetry {
			b.refused(b.args(commandRetry, p), "TRANSFER_FAILED")
		} else if got := b.transfers(); !slices.Equal(got, []string{b.listed(p, "TRANSFER_FAILED", 1)}) {
			t.Errorf("status: %q", got)
		}
		check(t, os.Remove(rejected))
		spool := watch(t, b.flow(highRoute))
		b.refused(b.args(commandRetry, p), "TRANSFER_FAILED")
		if got := b.transfers(); !slices.Equal(got, []string{b.listed(p, "TRANSFER_FAILED", 1)}) {
			t.Errorf("%s: status: %q", seenBy, got)
		}
		if events := spool.events(); len(events) != 0 {
			t.Errorf("written after a rejection: %q", events)
		}
	}
}

// The device may reject a package between a retry's first look and its look for
// a pending one: the second look finds it, records it and writes nothing.
func TestFreeFindsALateRejection(t *testing.T) {
	t.Parallel()
	b := newBench(t)
	p, _ := b.lost(highRoute)
	state, err := openState(b.state)
	check(t, err)
	defer func() { check(t, state.Close()) }()
	entry, ok, err := state.Load(p.a.TransferID)
	if err != nil || !ok {
		t.Fatalf("the record: %v %v", ok, err)
	}
	if err := free(b.spool, state, entry); err != nil {
		t.Fatalf("with nothing there: %v", err)
	}
	check(t, os.WriteFile(b.flow(highRoute, "rejected", p.name()), nil, 0o600))
	err = free(b.spool, state, entry)
	if c, _ := code(err); c != "TRANSFER_FAILED" {
		t.Fatalf("a rejection: %v", err)
	}
	after, _, err := state.Load(p.a.TransferID)
	check(t, err)
	if !after.Failed || after.Attempts != 1 {
		t.Errorf("recorded: %+v", after)
	}
}

// A look at rejected/ that fails is a fault, and nothing is written.
func TestRetryWithALookThatFails(t *testing.T) {
	t.Parallel()
	b := newBench(t)
	p, _ := b.lost(highRoute)
	dir := b.flow(highRoute, "rejected")
	check(t, os.Remove(dir))
	check(t, os.Symlink(b.inputs, dir))
	spool := watch(t, b.flow(highRoute))
	b.faults(b.args(commandRetry, p))
	b.faults(b.args(commandStatus, shipment{}))
	if events := spool.events(); len(events) != 0 {
		t.Errorf("the spool was touched: %q", events)
	}
}

// The adapter's refusal after the record is the run's answer; the attempt stays
// counted.
func TestAdapterRefusalKeepsItsCodeAndTheAttempt(t *testing.T) {
	t.Parallel()
	b := newBench(t)
	p, _ := b.lost(highRoute)
	b.sys.submit = func(cds.Submission) (cds.Submitted, error) {
		return cds.Submitted{}, &cds.Refusal{Code: cds.CodeFlowUnavailable}
	}
	b.refused(b.args(commandRetry, p), "FLOW_UNAVAILABLE")
	if got := b.transfers(); !slices.Equal(got, []string{b.listed(p, "UNKNOWN", 2)}) {
		t.Errorf("status: %q", got)
	}
	b.sys.submit = func(cds.Submission) (cds.Submitted, error) {
		return cds.Submitted{}, errors.New("input/output error")
	}
	b.faults(b.args(commandRetry, p))
	b.sys.submit = cds.Submit
	b.refused(b.args(commandRetry, p), "ATTEMPTS_EXHAUSTED")
}

// What status records of sent/ stays after the entry is gone, and no state says
// delivered.
func TestStatusRecordsWhatItSees(t *testing.T) {
	t.Parallel()
	b := newBench(t)
	p, q := b.parcel(highRoute), b.parcel(lowRoute)
	b.accepted(b.args(commandSend, p))
	b.accepted(b.args(commandSend, q))
	want := func(states ...string) {
		t.Helper()
		all := []string{b.listed(p, states[0], 1), b.listed(q, states[1], 1)}
		slices.Sort(all)
		if got := b.transfers(); !slices.Equal(got, all) {
			t.Errorf("status %q, want %q", got, all)
		}
	}
	want("PENDING", "PENDING")
	sent := b.flow(highRoute, "sent", p.name())
	check(t, os.Rename(b.flow(highRoute, p.name()), sent))
	// The same name in the other flow says nothing about the transfer.
	check(t, os.WriteFile(b.flow(lowRoute, "rejected", p.name()), nil, 0o600))
	want("CDS_SUBMITTED", "PENDING")
	check(t, os.Remove(sent))
	want("CDS_SUBMITTED", "PENDING")
	check(t, os.Remove(b.flow(lowRoute, q.name())))
	check(t, os.Mkdir(b.flow(lowRoute, "sent", q.name()), 0o700))
	want("CDS_SUBMITTED", "UNKNOWN")
	spool := b.tree(b.spool)
	b.transfers()
	if !maps.Equal(spool, b.tree(b.spool)) {
		t.Error("status changed the spool")
	}
}

func TestStatusOfNothingIsAnEmptyList(t *testing.T) {
	t.Parallel()
	b := newBench(t)
	check(t, os.Mkdir(filepath.Join(b.state, "lost+found"), 0o700))
	o := b.run(b.args(commandStatus, shipment{}))
	if list, ok := o.line["transfers"].([]any); o.status != exitAccepted || !ok || len(list) != 0 {
		t.Errorf("%d %v", o.status, o.line)
	}
}
