package cds_test

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/bearyjd/secure-transfer-platform/integration/cds"
)

// entry kinds that may stand under a transfer's name.
func kinds(t *testing.T, outside string) map[string]func(path string) {
	t.Helper()
	return map[string]func(path string){
		"file":      func(path string) { write(t, path, []byte("package")) },
		"empty":     func(path string) { write(t, path, nil) },
		"directory": func(path string) { mkdir(t, path) },
		"link":      func(path string) { must(t, os.Symlink(outside, path)) },
		"dangling":  func(path string) { must(t, os.Symlink(outside+".gone", path)) },
		"pipe":      func(path string) { must(t, syscall.Mkfifo(path, 0o600)) },
	}
}

func TestTransferStatus(t *testing.T) {
	type planted struct{ where, kind string }
	for _, c := range []struct {
		name    string
		entries []planted
		want    cds.Status
	}{
		{"nothing", nil, cds.StatusUnknown},
		{"a file waiting", []planted{{"", "file"}}, cds.StatusPending},
		{"an empty file waiting", []planted{{"", "empty"}}, cds.StatusPending},
		{"a directory waiting", []planted{{"", "directory"}}, cds.StatusPending},
		{"a link waiting", []planted{{"", "link"}}, cds.StatusPending},
		{"a dangling link waiting", []planted{{"", "dangling"}}, cds.StatusPending},
		{"a pipe waiting", []planted{{"", "pipe"}}, cds.StatusPending},
		{"a file in sent", []planted{{"sent", "file"}}, cds.StatusSubmitted},
		{"an empty file in sent", []planted{{"sent", "empty"}}, cds.StatusSubmitted},
		{"a directory in sent", []planted{{"sent", "directory"}}, cds.StatusUnknown},
		{"a link in sent", []planted{{"sent", "link"}}, cds.StatusUnknown},
		{"a dangling link in sent", []planted{{"sent", "dangling"}}, cds.StatusUnknown},
		{"a pipe in sent", []planted{{"sent", "pipe"}}, cds.StatusUnknown},
		{"a file in rejected", []planted{{"rejected", "file"}}, cds.StatusFailed},
		{"a directory in rejected", []planted{{"rejected", "directory"}}, cds.StatusFailed},
		{"a link in rejected", []planted{{"rejected", "link"}}, cds.StatusFailed},
		{"a dangling link in rejected", []planted{{"rejected", "dangling"}}, cds.StatusFailed},
		{"a pipe in rejected", []planted{{"rejected", "pipe"}}, cds.StatusFailed},
		{"waiting and sent", []planted{{"", "file"}, {"sent", "file"}}, cds.StatusPending},
		{"waiting and rejected", []planted{{"", "file"}, {"rejected", "file"}}, cds.StatusFailed},
		{"sent and rejected", []planted{{"sent", "file"}, {"rejected", "file"}}, cds.StatusFailed},
		{"all three", []planted{{"", "file"}, {"sent", "file"}, {"rejected", "file"}}, cds.StatusFailed},
	} {
		for _, route := range []cds.Route{cds.RouteHigh, cds.RouteLow} {
			t.Run(string(route)+" "+c.name, func(t *testing.T) {
				in := newIngress(t)
				outside := filepath.Join(in.packages, "outside")
				write(t, outside, []byte("outside"))
				for _, e := range c.entries {
					kinds(t, outside)[e.kind](in.flow(route, e.where, transferID(1)+".pkg"))
				}
				before := snapshot(t, in.root)
				got, err := cds.TransferStatus(in.spool, route, transferID(1))
				if err != nil || got != c.want {
					t.Errorf("got %q, %v; want %q", got, err, c.want)
				}
				got, err = cds.TransferStatus(in.spool, otherRoute(route), transferID(1))
				if err != nil || got != cds.StatusUnknown {
					t.Errorf("the other route: %q, %v", got, err)
				}
				if snapshot(t, in.root) != before {
					t.Error("status changed something")
				}
			})
		}
	}
}

// Only the exact name in the flow's three directories counts.
func TestTransferStatusExactName(t *testing.T) {
	in := newIngress(t)
	id := transferID(1)
	for _, where := range []string{"", "sent", "rejected"} {
		for _, name := range []string{
			"." + id + ".pkg", id + ".pkg.tmp", "." + id + ".pkg.stp.tmp", id + ".tmp", id, id + ".pkg.part",
			strings.ToUpper(id) + ".pkg", transferID(2) + ".pkg", id + ".PKG",
		} {
			write(t, in.flow(cds.RouteHigh, where, name), []byte("unfinished"))
		}
	}
	write(t, filepath.Join(in.spool, id+".pkg"), []byte("beside the flows"))
	got, err := cds.TransferStatus(in.spool, cds.RouteHigh, id)
	if err != nil || got != cds.StatusUnknown {
		t.Errorf("got %q, %v; want %q", got, err, cds.StatusUnknown)
	}
}

// A flow without sent/ and rejected/, or with files in their place, answers from
// what it has.
func TestTransferStatusBareFlow(t *testing.T) {
	spool := t.TempDir()
	flow := filepath.Join(spool, "route-low")
	mkdir(t, flow)
	id := transferID(1)
	ask := func(want cds.Status) {
		t.Helper()
		got, err := cds.TransferStatus(spool, cds.RouteLow, id)
		if err != nil || got != want {
			t.Errorf("got %q, %v; want %q", got, err, want)
		}
	}
	ask(cds.StatusUnknown)
	write(t, filepath.Join(flow, id+".pkg"), []byte("package"))
	ask(cds.StatusPending)
	write(t, filepath.Join(flow, "sent"), nil)
	write(t, filepath.Join(flow, "rejected"), nil)
	ask(cds.StatusPending)
}

func TestTransferStatusRefuses(t *testing.T) {
	in := newIngress(t)
	file := filepath.Join(in.packages, "file")
	write(t, file, nil)
	linked := newIngress(t)
	must(t, os.Remove(linked.flow(cds.RouteLow, "sent")), os.Remove(linked.flow(cds.RouteLow, "rejected")),
		os.Remove(linked.flow(cds.RouteLow)), os.Symlink("route-high", linked.flow(cds.RouteLow)))
	write(t, linked.flow(cds.RouteHigh, transferID(1)+".pkg"), []byte("the HIGH answer"))
	for _, c := range []struct {
		name, spool string
		route       cds.Route
		id          string
		code        cds.Code
	}{
		{"no route", in.spool, "", transferID(1), cds.CodeBadRoute},
		{"a bad route and a bad id", in.spool, "high", "x", cds.CodeBadRoute},
		{"a bad id", in.spool, cds.RouteHigh, "x", cds.CodeBadTransferID},
		{"a bad id and no spool", in.spool + "-gone", cds.RouteHigh, "x", cds.CodeBadTransferID},
		{"no spool path", "", cds.RouteHigh, transferID(1), cds.CodeFlowUnavailable},
		{"no spool", in.spool + "-gone", cds.RouteHigh, transferID(1), cds.CodeFlowUnavailable},
		{"a spool that is a file", file, cds.RouteHigh, transferID(1), cds.CodeFlowUnavailable},
		{"a flow that links to the other", linked.spool, cds.RouteLow, transferID(1), cds.CodeFlowUnavailable},
	} {
		got, err := cds.TransferStatus(c.spool, c.route, c.id)
		if got != "" {
			t.Errorf("%s: answered %q", c.name, got)
		}
		wantRefusal(t, err, c.code)
	}
}

// status reads the route's own flow directory, also when the other route's name
// leads there: AT-12 asks for that answer. Submit refuses such a spool.
func TestTransferStatusWhenTheOtherNameLeadsToTheFlow(t *testing.T) {
	in := newIngress(t)
	must(t, os.Rename(in.flow(cds.RouteLow), filepath.Join(in.root, "aside")),
		os.Symlink("route-high", in.flow(cds.RouteLow)))
	write(t, in.flow(cds.RouteHigh, transferID(1)+".pkg"), []byte("waiting"))
	got, err := cds.TransferStatus(in.spool, cds.RouteHigh, transferID(1))
	if err != nil || got != cds.StatusPending {
		t.Errorf("got %q, %v; want %q", got, err, cds.StatusPending)
	}
	_, err = cds.Submit(in.submission(t, cds.RouteHigh, 2, content(2, 10)))
	wantRefusal(t, err, cds.CodeFlowUnavailable)
}

// A directory of the flow that cannot be read through is a fault, never an
// answer taken from somewhere else.
func TestTransferStatusFaults(t *testing.T) {
	for _, where := range []string{"sent", "rejected"} {
		in := newIngress(t)
		write(t, in.flow(cds.RouteLow, where, transferID(1)+".pkg"), []byte("the LOW answer"))
		path := in.flow(cds.RouteHigh, where)
		must(t, os.Remove(path), os.Symlink(in.flow(cds.RouteLow, where), path))
		got, err := cds.TransferStatus(in.spool, cds.RouteHigh, transferID(1))
		if got != "" {
			t.Errorf("%s: answered %q", where, got)
		}
		wantFault(t, err)
	}
}
