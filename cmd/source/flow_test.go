package main

// The flow check that comes before every record, and what a send and a retry ask
// of the CDS adapter (docs/ACCEPTANCE.md sections 10.5 and 10.6, provisional).

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/bearyjd/secure-transfer-platform/integration/cds"
	"github.com/bearyjd/secure-transfer-platform/internal/authorization"
)

// asked notes every submission the adapter is asked for, and passes it on.
func (b *bench) asked() *[]cds.Submission {
	var all []cds.Submission
	b.sys.submit = func(s cds.Submission) (cds.Submitted, error) {
		all = append(all, s)
		return cds.Submit(s)
	}
	return &all
}

// A send that the flow check refuses, or that it cannot answer, records nothing
// and asks the adapter for nothing: the transfer id stays unused.
func TestFlowCheckComesBeforeTheRecordOfASend(t *testing.T) {
	t.Parallel()
	for _, route := range []authorization.Route{highRoute, lowRoute} {
		for name, c := range map[string]struct {
			answer error
			status int
		}{
			"a refusal": {&cds.Refusal{Code: cds.CodeFlowUnavailable}, exitRefused},
			"a fault":   {errors.New("input/output error"), exitFault},
		} {
			t.Run(string(route)+", "+name, func(t *testing.T) {
				b := newBench(t)
				asked := b.asked()
				p := b.parcel(route)
				calls := 0
				b.sys.checkFlow = func(spool string, got cds.Route) error {
					calls++
					if spool != b.spool || got != cds.Route(route) {
						t.Errorf("asked about %q, %q", spool, got)
					}
					if _, err := os.Lstat(filepath.Join(b.state, p.id())); !errors.Is(err, os.ErrNotExist) {
						t.Errorf("recorded before the flow check: %v", err)
					}
					return c.answer
				}
				spool := watch(t, b.flow(highRoute), b.flow(lowRoute))
				o := b.run(b.args(commandSend, p))
				if o.status != c.status || (c.status == exitRefused && o.code() != "FLOW_UNAVAILABLE") {
					t.Errorf("exit %d %v: %s", o.status, o.line, o.stderr)
				}
				if calls != 1 || len(*asked) != 0 {
					t.Errorf("%d flow check(s), the adapter asked %+v", calls, *asked)
				}
				if events := spool.events(); len(events) != 0 {
					t.Errorf("the spool was touched: %q", events)
				}
				if got := b.transfers(); len(got) != 0 {
					t.Errorf("recorded: %q", got)
				}
				b.sys.checkFlow = cds.CheckSubmissionFlow
				if line := b.accepted(b.args(commandSend, p)); line["attempt"] != float64(1) {
					t.Errorf("the send once the check passes: %v", line)
				}
			})
		}
	}
}

// The same for a retry: no attempt is counted, and the check is about the
// recorded route.
func TestFlowCheckComesBeforeTheRecordOfARetry(t *testing.T) {
	t.Parallel()
	for _, route := range []authorization.Route{highRoute, lowRoute} {
		for name, c := range map[string]struct {
			answer error
			status int
		}{
			"a refusal": {&cds.Refusal{Code: cds.CodeFlowUnavailable}, exitRefused},
			"a fault":   {errors.New("input/output error"), exitFault},
		} {
			t.Run(string(route)+", "+name, func(t *testing.T) {
				b := newBench(t)
				p, first := b.lost(route)
				asked := b.asked()
				calls := 0
				b.sys.checkFlow = func(spool string, got cds.Route) error {
					calls++
					if spool != b.spool || got != cds.Route(route) {
						t.Errorf("asked about %q, %q", spool, got)
					}
					return c.answer
				}
				spool := watch(t, b.flow(highRoute), b.flow(lowRoute))
				o := b.run(b.args(commandRetry, p))
				if o.status != c.status || (c.status == exitRefused && o.code() != "FLOW_UNAVAILABLE") {
					t.Errorf("exit %d %v: %s", o.status, o.line, o.stderr)
				}
				if calls != 1 || len(*asked) != 0 {
					t.Errorf("%d flow check(s), the adapter asked %+v", calls, *asked)
				}
				if events := spool.events(); len(events) != 0 {
					t.Errorf("the spool was touched: %q", events)
				}
				if got := b.transfers(); !slices.Equal(got, []string{b.listed(p, "UNKNOWN", 1)}) {
					t.Errorf("status: %q", got)
				}
				b.sys.checkFlow = cds.CheckSubmissionFlow
				if line := b.accepted(b.args(commandRetry, p)); line["attempt"] != float64(2) {
					t.Errorf("the retry once the check passes: %v", line)
				}
				if _, again := b.opened(b.flow(route, p.name())); !slices.Equal(again, first) {
					t.Error("other bytes")
				}
			})
		}
	}
}

// With the real adapter: while the other route's name leads to a route's flow
// directory, nothing of that route is recorded, spent or written.
func TestLinkedRoutesSpendNothing(t *testing.T) {
	t.Parallel()
	for _, route := range []authorization.Route{highRoute, lowRoute} {
		t.Run(string(route), func(t *testing.T) {
			b := newBench(t)
			away := otherThan(route)
			sent, _ := b.lost(route)
			p := b.parcel(route)
			held := b.flow(away) + ".held"
			check(t, os.Rename(b.flow(away), held))
			check(t, os.Symlink(b.flow(route), b.flow(away)))
			spool := watch(t, b.flow(route))
			b.refused(b.args(commandSend, p), "FLOW_UNAVAILABLE")
			b.refused(b.args(commandRetry, sent), "FLOW_UNAVAILABLE")
			if events := spool.events(); len(events) != 0 {
				t.Errorf("the spool was touched: %q", events)
			}
			if got := b.transfers(); !slices.Equal(got, []string{b.listed(sent, "UNKNOWN", 1)}) {
				t.Errorf("status: %q", got)
			}
			check(t, os.Remove(b.flow(away)))
			check(t, os.Rename(held, b.flow(away)))
			if line := b.accepted(b.args(commandSend, p)); line["attempt"] != float64(1) {
				t.Errorf("send: %v", line)
			}
			if line := b.accepted(b.args(commandRetry, sent)); line["attempt"] != float64(2) {
				t.Errorf("retry: %v", line)
			}
		})
	}
}

// A retry is made when the device has taken the package: what lies in sent/ does
// not stop it and is left as it is. Only a retry asks the adapter for that, and
// nothing asks it to write a rejected transfer.
func TestRetryAfterTheDeviceTookThePackage(t *testing.T) {
	t.Parallel()
	for _, route := range []authorization.Route{highRoute, lowRoute} {
		t.Run(string(route), func(t *testing.T) {
			b := newBench(t)
			asked := b.asked()
			p := b.parcel(route)
			b.accepted(b.args(commandSend, p))
			_, first := b.opened(b.flow(route, p.name()))
			sent := b.flow(route, "sent", p.name())
			check(t, os.Rename(b.flow(route, p.name()), sent))
			b.refused(b.args(commandSend, p), "REPLAYED")
			for attempt := 2; attempt <= 3; attempt++ {
				taken := b.tree(b.flow(route, "sent"))
				if line := b.accepted(b.args(commandRetry, p)); line["attempt"] != float64(attempt) {
					t.Errorf("retry: %v", line)
				}
				if got := b.tree(b.flow(route, "sent")); got[sent] != taken[sent] || len(got) != len(taken) {
					t.Errorf("attempt %d changed sent/", attempt)
				}
				if _, again := b.opened(b.flow(route, p.name())); !slices.Equal(again, first) {
					t.Errorf("attempt %d wrote other bytes", attempt)
				}
				if got := b.transfers(); !slices.Equal(got, []string{b.listed(p, "PENDING", attempt)}) {
					t.Errorf("status: %q", got)
				}
				check(t, os.Rename(b.flow(route, p.name()), sent))
			}
			b.refused(b.args(commandRetry, p), "ATTEMPTS_EXHAUSTED")
			if len(*asked) != 3 {
				t.Fatalf("the adapter was asked %d times", len(*asked))
			}
			for i, s := range *asked {
				if s.AllowSent != (i > 0) || s.AllowRejected {
					t.Errorf("submission %d: AllowSent %v, AllowRejected %v", i+1, s.AllowSent, s.AllowRejected)
				}
			}
		})
	}
}

// appears is an adapter that finds the transfer's name in one of the flow's
// directories, put there after SOURCE's last look.
func (b *bench) appears(route authorization.Route, directory string, p shipment) {
	b.sys.submit = func(s cds.Submission) (cds.Submitted, error) {
		check(b.t, os.WriteFile(b.flow(route, directory, p.name()), nil, 0o600))
		return cds.Submit(s)
	}
}

// A send never writes a transfer the flow already knows, however late the entry
// appears. The record stays, and a send records no rejection.
func TestSendAndALateEntry(t *testing.T) {
	t.Parallel()
	for directory, want := range map[string]string{"sent": "ALREADY_SUBMITTED", "rejected": "ALREADY_REJECTED"} {
		for _, route := range []authorization.Route{highRoute, lowRoute} {
			t.Run(string(route)+", "+directory, func(t *testing.T) {
				b := newBench(t)
				p := b.parcel(route)
				b.appears(route, directory, p)
				b.refused(b.args(commandSend, p), want)
				if _, err := os.Lstat(b.flow(route, p.name())); !errors.Is(err, os.ErrNotExist) {
					t.Errorf("written: %v", err)
				}
				check(t, os.Remove(b.flow(route, directory, p.name())))
				if got := b.transfers(); !slices.Equal(got, []string{b.listed(p, "UNKNOWN", 1)}) {
					t.Errorf("status: %q", got)
				}
			})
		}
	}
}

// A rejection that only the adapter sees, after SOURCE's last look, is the end
// of the transfer too: the retry records it, also if the entry is gone later.
func TestRetryRecordsARejectionTheAdapterSees(t *testing.T) {
	t.Parallel()
	for _, route := range []authorization.Route{highRoute, lowRoute} {
		t.Run(string(route), func(t *testing.T) {
			b := newBench(t)
			p, _ := b.lost(route)
			b.appears(route, "rejected", p)
			b.refused(b.args(commandRetry, p), "ALREADY_REJECTED")
			if _, err := os.Lstat(b.flow(route, p.name())); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("written: %v", err)
			}
			check(t, os.Remove(b.flow(route, "rejected", p.name())))
			b.sys.submit = cds.Submit
			spool := watch(t, b.flow(route))
			b.refused(b.args(commandRetry, p), "TRANSFER_FAILED")
			if got := b.transfers(); !slices.Equal(got, []string{b.listed(p, "TRANSFER_FAILED", 2)}) {
				t.Errorf("status: %q", got)
			}
			if events := spool.events(); len(events) != 0 {
				t.Errorf("written after a rejection: %q", events)
			}
		})
	}
}

// A rejection that cannot be recorded is a fault, not a refusal.
func TestRetryCannotRecordARejection(t *testing.T) {
	t.Parallel()
	b := newBench(t)
	p, _ := b.lost(highRoute)
	b.sys.submit = func(s cds.Submission) (cds.Submitted, error) {
		// The record turns into something that cannot be replaced.
		check(t, os.RemoveAll(filepath.Join(b.state, s.TransferID)))
		return cds.Submitted{}, &cds.Refusal{Code: cds.CodeAlreadyRejected}
	}
	b.faults(b.args(commandRetry, p))
}
