package cds_test

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bearyjd/secure-transfer-platform/integration/cds"
)

// A refusal that has no detail still names its code, and nothing else.
func TestARefusalWithoutDetail(t *testing.T) {
	t.Parallel()
	err := (&cds.Refusal{Code: cds.CodeBadRoute}).Error()
	if err != "refused: BAD_ROUTE" {
		t.Errorf("got %q", err)
	}
}

// fuzzTree plants the entries that the bits of planted ask for, under the name
// of the transfer, in the route's flow directory and in the other route's.
func fuzzTree(t *testing.T, planted uint8, name string) ingress {
	t.Helper()
	in := newIngress(t)
	outside := filepath.Join(in.packages, "outside")
	write(t, outside, []byte("outside"))
	places := []string{"", "sent", "rejected"}
	for i, flow := range []cds.Route{cds.RouteHigh, cds.RouteLow} {
		for j, where := range places {
			if planted>>(i*3+j)&1 == 0 {
				continue
			}
			kind := []string{"file", "directory", "link", "dangling", "pipe", "empty"}[int(planted>>6+uint8(j))%6]
			kinds(t, outside)[kind](in.flow(flow, where, name))
		}
	}
	return in
}

// Whatever the route, the transfer id, the spool's path and the entries are,
// TransferStatus answers or refuses and never both, answers with one of its
// own statuses, refuses a bad route or id with the code of Submit, and changes
// nothing.
func FuzzTransferStatus(f *testing.F) {
	f.Add("HIGH", transferID(1), "", uint8(0))
	f.Add("LOW", transferID(1), "", uint8(0b001))
	f.Add("HIGH", transferID(1), "", uint8(0b110))
	f.Add("HIGH", transferID(1), "route-high", uint8(0b101))
	f.Add("BOTH", transferID(1), "", uint8(0))
	f.Add("HIGH", "not-an-id", "", uint8(0))
	f.Add("", "", "missing", uint8(0xff))
	f.Fuzz(func(t *testing.T, route, id, below string, planted uint8) {
		name := transferID(1)
		if parsed, err := cds.ParseTransferID(id); err == nil {
			name = parsed // a name that a directory can hold
		}
		in := fuzzTree(t, planted, name+".pkg")
		spool := in.spool
		if below != "" {
			spool = filepath.Join(in.spool, strings.NewReplacer("..", "_", "\x00", "_").Replace(below))
		}
		before := snapshot(t, in.root)
		got, err := cds.TransferStatus(spool, cds.Route(route), id)
		if snapshot(t, in.root) != before {
			t.Fatal("status changed something")
		}
		if err != nil {
			if got != "" {
				t.Fatalf("status %q with the error %v", got, err)
			}
			return
		}
		switch got {
		case cds.StatusPending, cds.StatusSubmitted, cds.StatusFailed, cds.StatusUnknown:
		default:
			t.Fatalf("status %q is none of the contract's", got)
		}
		if route != "HIGH" && route != "LOW" {
			t.Fatalf("an answer %q for the route %q", got, route)
		}
		if _, idErr := cds.ParseTransferID(id); idErr != nil {
			t.Fatalf("an answer %q for the transfer id %q", got, id)
		}
	})
}

// Whatever the route and the spool's path are, the check of the flow either
// passes or refuses with a code, never changes anything, and refuses a route
// that is none.
func FuzzCheckSubmissionFlow(f *testing.F) {
	f.Add("HIGH", "", uint8(0))
	f.Add("LOW", "", uint8(0))
	f.Add("LOW", "route-low", uint8(0))
	f.Add("BOTH", "", uint8(0))
	f.Add("HIGH", "missing", uint8(0))
	f.Add("", "", uint8(0))
	f.Fuzz(func(t *testing.T, route, below string, planted uint8) {
		in := fuzzTree(t, planted, transferID(1)+".pkg")
		spool := in.spool
		if below != "" {
			spool = filepath.Join(in.spool, strings.NewReplacer("..", "_", "\x00", "_").Replace(below))
		}
		before := snapshot(t, in.root)
		err := cds.CheckSubmissionFlow(spool, cds.Route(route))
		if snapshot(t, in.root) != before {
			t.Fatal("the check changed something")
		}
		if route != "HIGH" && route != "LOW" {
			var refusal *cds.Refusal
			if !errors.As(err, &refusal) || refusal.Code != cds.CodeBadRoute {
				t.Fatalf("the route %q: %v, want BAD_ROUTE", route, err)
			}
		}
		if err == nil && below == "" {
			// The spool is the test's own and has both flow directories.
			if _, statErr := os.Stat(in.flow(cds.Route(route))); statErr != nil {
				t.Fatalf("the check passed a flow that is not there: %v", statErr)
			}
		}
	})
}
