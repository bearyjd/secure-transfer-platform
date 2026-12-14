package routing_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bearyjd/secure-transfer-platform/internal/authorization"
	"github.com/bearyjd/secure-transfer-platform/internal/authorization/wire"
	"github.com/bearyjd/secure-transfer-platform/internal/routing"
)

// plant puts an entry of the transfer in each place the bits of where name:
// the flow directory, rejected/ and sent/. A bit of kind chooses a directory
// instead of a file.
func plant(t testing.TB, flow string, id authorization.TransferID, where, kind uint8) {
	t.Helper()
	for i, sub := range []string{"", "rejected", "sent"} {
		if where>>i&1 == 0 {
			continue
		}
		path := filepath.Join(flow, sub, id.String()+".pkg")
		if kind>>i&1 == 1 {
			check(t, os.Mkdir(path, 0o700))
		} else {
			check(t, os.WriteFile(path, nil, 0o600))
		}
	}
}

// Flow names the flow directory of exactly two values, and no other.
func FuzzFlow(f *testing.F) {
	for _, route := range []string{"HIGH", "LOW", "high", "", "HIGH ", "BOTH", "HIGH\x00"} {
		f.Add(route)
	}
	f.Fuzz(func(t *testing.T, route string) {
		name, err := routing.Flow(authorization.Route(route))
		if (route == "HIGH" || route == "LOW") != (err == nil) {
			t.Fatalf("Flow(%q) = %q, %v", route, name, err)
		}
		if err != nil && name != "" {
			t.Fatalf("a name %q with the error %v", name, err)
		}
		if err == nil && name != map[string]string{"HIGH": "route-high", "LOW": "route-low"}[route] {
			t.Fatalf("Flow(%q) = %q", route, name)
		}
	})
}

// For any route, spool and entries, OpenFlow gives a directory or an error,
// never both. A look through it shows what was planted and nothing else, in
// the flow directory that the route names and not in the other one.
func FuzzFlowDir(f *testing.F) {
	f.Add("HIGH", "", uint8(0), uint8(0), uint8(0))
	f.Add("LOW", "", uint8(7), uint8(0), uint8(1))
	f.Add("HIGH", "", uint8(5), uint8(3), uint8(0))
	f.Add("BOTH", "", uint8(0), uint8(0), uint8(0))
	f.Add("HIGH", "missing", uint8(0), uint8(0), uint8(0))
	f.Add("LOW", "route-low", uint8(7), uint8(0), uint8(0))
	f.Fuzz(func(t *testing.T, route, below string, where, kind, other uint8) {
		dir := spool(t)
		plant(t, filepath.Join(dir, "route-high"), someID, where, kind)
		plant(t, filepath.Join(dir, "route-low"), someID, other, kind)
		path := dir
		if below != "" {
			path = filepath.Join(dir, strings.NewReplacer("..", "_", "\x00", "_").Replace(below))
		}
		flow, err := routing.OpenFlow(path, authorization.Route(route))
		if err != nil {
			if flow != nil {
				t.Fatalf("a flow directory with the error %v", err)
			}
			if route != "HIGH" && route != "LOW" {
				return
			}
			if code, ok := wire.CodeOf(err); !ok && below == "" {
				t.Fatalf("the spool's own flow %q is a fault, %v (%q)", route, err, code)
			}
			if sight, ok, lookErr := routing.Look(path, authorization.Route(route), someID); sight.Shows() || ok && lookErr == nil {
				t.Fatalf("Look shows %+v, %t, %v for a flow that does not open", sight, ok, lookErr)
			}
			return
		}
		defer func() { check(t, flow.Close()) }()
		planted, rejected := where, kind
		if route == "LOW" {
			planted = other
		}
		sight, err := flow.Look(someID)
		if err != nil {
			t.Fatalf("Look: %v", err)
		}
		want := routing.Sight{Pending: planted&1 == 1, Rejected: planted>>1&1 == 1, Sent: planted>>2&1 == 1}
		want.SentFile = want.Sent && rejected>>2&1 == 0
		if sight != want {
			t.Fatalf("route %s: Look = %+v, want %+v", route, sight, want)
		}
		if sight.Shows() != (planted&7 != 0) {
			t.Fatalf("Shows = %t for %+v", sight.Shows(), sight)
		}
		isRejected, err := flow.IsRejected(someID)
		if err != nil || isRejected != want.Rejected {
			t.Fatalf("IsRejected = %t, %v; want %t", isRejected, err, want.Rejected)
		}
		again, ok, err := routing.Look(path, authorization.Route(route), someID)
		if err != nil || !ok || again != sight {
			t.Fatalf("Look = %+v, %t, %v; want %+v", again, ok, err, sight)
		}
	})
}
