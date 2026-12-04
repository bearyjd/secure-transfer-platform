package routing_test

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"testing"

	"github.com/bearyjd/secure-transfer-platform/internal/authorization"
	"github.com/bearyjd/secure-transfer-platform/internal/authorization/wire"
	"github.com/bearyjd/secure-transfer-platform/internal/routing"
)

const (
	high = authorization.High
	low  = authorization.Low
)

// someID is a transfer id.
var someID = authorization.TransferID{0x01, 0x9f, 0, 0, 0, 0, 0x70, 0, 0x80, 0, 0, 0, 0, 0, 0, 1}

func check(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("preparing the test: %v", err)
	}
}

// spool makes an ingress spool with both flows and their directories.
func spool(t testing.TB) string {
	t.Helper()
	dir := t.TempDir()
	for _, flow := range []string{"route-high", "route-low"} {
		for _, sub := range []string{"sent", "rejected"} {
			check(t, os.MkdirAll(filepath.Join(dir, flow, sub), 0o700))
		}
	}
	return dir
}

func TestFlowNamesEachRouteAndNothingElse(t *testing.T) {
	for route, want := range map[authorization.Route]string{high: "route-high", low: "route-low"} {
		got, err := routing.Flow(route)
		if err != nil || got != want {
			t.Errorf("%s: %q, %v; want %q", route, got, err, want)
		}
	}
	for _, route := range []authorization.Route{"", "high", "low", "High", "HIGH ", " LOW", "MEDIUM", "route-high"} {
		if got, err := routing.Flow(route); err == nil || got != "" {
			t.Errorf("route %q has the flow %q", route, got)
		}
		if _, err := routing.OpenFlow(spool(t), route); err == nil {
			t.Errorf("route %q: a flow was opened", route)
		}
		if _, _, err := routing.Look(spool(t), route, someID); err == nil {
			t.Errorf("route %q: a flow was looked at", route)
		}
	}
	if got := routing.Routes(); len(got) != 2 || got[0] != high || got[1] != low {
		t.Errorf("the routes are %q", got)
	}
}

// breakFlow makes the route's flow directory unavailable in one way.
func breakFlow(t testing.TB, dir, flow, how string) {
	t.Helper()
	path := filepath.Join(dir, flow)
	check(t, os.Rename(path, path+".held"))
	other := "route-low"
	if flow == other {
		other = "route-high"
	}
	switch how {
	case "absent":
	case "a file":
		check(t, os.WriteFile(path, []byte("x"), 0o600))
	case "a link to the other flow":
		check(t, os.Symlink(filepath.Join(dir, other), path))
	case "a relative link to the other flow":
		check(t, os.Symlink(other, path))
	case "a link to itself held aside":
		check(t, os.Symlink(path+".held", path))
	case "a link to nothing":
		check(t, os.Symlink(path+".gone", path))
	case "a link to itself":
		check(t, os.Symlink(path, path))
	case "a named pipe":
		check(t, syscall.Mkfifo(path, 0o600))
	default:
		t.Fatalf("preparing the test: %s", how)
	}
}

func unavailable() []string {
	return []string{"absent", "a file", "a link to the other flow", "a relative link to the other flow",
		"a link to itself held aside", "a link to nothing", "a link to itself", "a named pipe"}
}

// The names are those of the spool and of every place in it a package of a flow
// is put or moved to. The spool's own text is kept as it is.
func TestDirectoriesNamesTheSpoolAndEveryPlaceOfEachFlow(t *testing.T) {
	got := routing.Directories("a/link/../s")
	want := []string{
		"a/link/../s",
		"a/link/../s/route-high", "a/link/../s/route-high/sent", "a/link/../s/route-high/rejected",
		"a/link/../s/route-low", "a/link/../s/route-low/sent", "a/link/../s/route-low/rejected",
	}
	if !slices.Equal(got, want) {
		t.Errorf("%q, want %q", got, want)
	}
}

func TestOpenFlowTakesOnlyADirectoryItself(t *testing.T) {
	for _, route := range []authorization.Route{high, low} {
		name, err := routing.Flow(route)
		check(t, err)
		for _, how := range unavailable() {
			label := name + " " + how
			dir := spool(t)
			// The other flow shows the transfer: nothing of it may be seen
			// through the route's name.
			for _, other := range []string{"route-high", "route-low"} {
				if other != name {
					check(t, os.WriteFile(filepath.Join(dir, other, someID.String()+".pkg"), nil, 0o600))
				}
			}
			breakFlow(t, dir, name, how)
			flow, err := routing.OpenFlow(dir, route)
			if code, _ := wire.CodeOf(err); code != routing.FlowUnavailable || flow != nil {
				t.Errorf("%s: %v, %v; want %s", label, flow, err, routing.FlowUnavailable)
			}
			sight, ok, err := routing.Look(dir, route, someID)
			if err != nil || ok || sight != (routing.Sight{}) {
				t.Errorf("%s: looked and saw %+v, %v, %v", label, sight, ok, err)
			}
		}
	}
}

func TestOpenFlowReachesTheSpoolThroughALink(t *testing.T) {
	dir := spool(t)
	link := filepath.Join(t.TempDir(), "spool")
	check(t, os.Symlink(dir, link))
	flow, err := routing.OpenFlow(link, high)
	if err != nil {
		t.Fatalf("through a link: %v", err)
	}
	check(t, flow.Close())
}

func TestOpenFlowWithoutASpool(t *testing.T) {
	file := filepath.Join(t.TempDir(), "file")
	check(t, os.WriteFile(file, nil, 0o600))
	for _, dir := range []string{filepath.Join(t.TempDir(), "none"), file} {
		_, err := routing.OpenFlow(dir, high)
		if code, _ := wire.CodeOf(err); code != routing.FlowUnavailable {
			t.Errorf("%s: %v", dir, err)
		}
	}
	// No spool at all is not the root directory.
	if flow, err := routing.OpenFlow("", high); err == nil || flow != nil {
		t.Error("an empty spool was opened")
	}
}

func TestLookSeesEachPlace(t *testing.T) {
	name := someID.String() + ".pkg"
	for _, route := range []authorization.Route{high, low} {
		flow, err := routing.Flow(route)
		check(t, err)
		for _, c := range []struct {
			label string
			make  func(path string) error
			at    []string
			want  routing.Sight
		}{
			{"nothing", nil, nil, routing.Sight{}},
			{"a pending file", writeEmpty, []string{""}, routing.Sight{Pending: true}},
			{"a pending directory", mkdir, []string{""}, routing.Sight{Pending: true}},
			{"a pending link to nothing", dangling, []string{""}, routing.Sight{Pending: true}},
			{"rejected", writeEmpty, []string{"rejected"}, routing.Sight{Rejected: true}},
			{"a rejected directory", mkdir, []string{"rejected"}, routing.Sight{Rejected: true}},
			{"a rejected link", dangling, []string{"rejected"}, routing.Sight{Rejected: true}},
			{"sent", writeEmpty, []string{"sent"}, routing.Sight{Sent: true, SentFile: true}},
			{"a sent directory", mkdir, []string{"sent"}, routing.Sight{Sent: true}},
			{"a sent link to a file", linkToFile, []string{"sent"}, routing.Sight{Sent: true}},
			{"everywhere", writeEmpty, []string{"", "sent", "rejected"},
				routing.Sight{Pending: true, Rejected: true, Sent: true, SentFile: true}},
		} {
			label := flow + ": " + c.label
			dir := spool(t)
			for _, at := range c.at {
				check(t, c.make(filepath.Join(dir, flow, at, name)))
			}
			sight, ok, err := routing.Look(dir, route, someID)
			if err != nil || !ok || sight != c.want {
				t.Errorf("%s: %+v, %v, %v; want %+v", label, sight, ok, err, c.want)
			}
			if sight.Shows() != (len(c.at) > 0) {
				t.Errorf("%s: shows %v", label, sight.Shows())
			}
			opened, err := routing.OpenFlow(dir, route)
			check(t, err)
			rejected, err := opened.IsRejected(someID)
			if err != nil || rejected != c.want.Rejected {
				t.Errorf("%s: rejected %v, %v", label, rejected, err)
			}
			check(t, opened.Close())
			// The other route shows nothing of it.
			other := high
			if route == high {
				other = low
			}
			if sight, _, err := routing.Look(dir, other, someID); err != nil || sight.Shows() {
				t.Errorf("%s: the other route shows %+v, %v", label, sight, err)
			}
		}
	}
}

func writeEmpty(path string) error { return os.WriteFile(path, nil, 0o600) }

func mkdir(path string) error { return os.Mkdir(path, 0o700) }

func dangling(path string) error { return os.Symlink(path+".gone", path) }

func linkToFile(path string) error {
	if err := os.WriteFile(path+".target", nil, 0o600); err != nil {
		return err
	}
	return os.Symlink(filepath.Base(path)+".target", path)
}

// A sent/ or rejected/ that is no directory holds nothing.
func TestLookWithoutSubdirectories(t *testing.T) {
	dir := spool(t)
	for _, sub := range []string{"sent", "rejected"} {
		check(t, os.Remove(filepath.Join(dir, "route-high", sub)))
	}
	if sight, ok, err := routing.Look(dir, high, someID); err != nil || !ok || sight.Shows() {
		t.Errorf("absent: %+v, %v, %v", sight, ok, err)
	}
	check(t, os.WriteFile(filepath.Join(dir, "route-high", "sent"), nil, 0o600))
	if sight, ok, err := routing.Look(dir, high, someID); err != nil || !ok || sight.Shows() {
		t.Errorf("a file: %+v, %v, %v", sight, ok, err)
	}
}

// A look that cannot be made is an error and never "nothing there".
func TestLookThatCannotBeMadeIsAFault(t *testing.T) {
	for _, sub := range []string{"sent", "rejected"} {
		dir := spool(t)
		// A link out of the flow directory is not followed, so what it holds
		// cannot be told.
		path := filepath.Join(dir, "route-high", sub)
		check(t, os.Remove(path))
		check(t, os.Symlink(t.TempDir(), path))
		sight, _, err := routing.Look(dir, high, someID)
		if err == nil {
			t.Errorf("%s leading out of the flow: %+v and no error", sub, sight)
		}
		if _, coded := wire.CodeOf(err); coded {
			t.Errorf("%s leading out of the flow: a fault reads as a refusal: %v", sub, err)
		}
		if errors.Is(err, fs.ErrNotExist) {
			t.Errorf("%s leading out of the flow: read as absent", sub)
		}
	}
}

// The flow that was opened is the one looked at, whatever its name leads to
// afterwards.
func TestFlowDirStaysTheDirectoryOpened(t *testing.T) {
	dir := spool(t)
	flow, err := routing.OpenFlow(dir, high)
	check(t, err)
	defer func() { check(t, flow.Close()) }()
	path := filepath.Join(dir, "route-high")
	check(t, os.Rename(path, path+".held"))
	check(t, os.Symlink(filepath.Join(dir, "route-low"), path))
	check(t, os.WriteFile(filepath.Join(dir, "route-low", someID.String()+".pkg"), nil, 0o600))
	sight, err := flow.Look(someID)
	if err != nil || sight.Shows() {
		t.Errorf("the other flow is seen: %+v, %v", sight, err)
	}
}
