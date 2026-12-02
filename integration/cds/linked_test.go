package cds_test

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/bearyjd/secure-transfer-platform/integration/cds"
)

// relink puts a link at a name of the spool, in place of what is there, that
// leads to another name of the spool. Both are given from the spool.
func (in ingress) relink(t testing.TB, name, to string, absolute bool) {
	t.Helper()
	path := filepath.Join(in.spool, name)
	target := filepath.Join(in.spool, to)
	if !absolute {
		relative, err := filepath.Rel(filepath.Dir(path), target)
		must(t, err)
		target = relative
	}
	must(t, os.RemoveAll(path))
	must(t, os.Symlink(target, path))
}

// links are the ways to link one route's names to the other's, given as the name
// that is a link and where it leads. "HIGH" and "LOW" stand for the two flow
// directories.
func links() [][2]string {
	var all [][2]string
	for _, from := range []string{"HIGH", "LOW"} {
		to := map[string]string{"HIGH": "LOW", "LOW": "HIGH"}[from]
		for _, sub := range []string{"/sent", "/rejected"} {
			for _, end := range []string{"", "/sent", "/rejected"} {
				all = append(all, [2]string{from + sub, to + end})
			}
		}
	}
	return all
}

func spoolName(name string) string {
	return strings.NewReplacer("HIGH", "route-high", "LOW", "route-low").Replace(name)
}

// refusedBeforeAndAt fails the test unless both the look a caller makes before
// it records anything and the submission refuse the route, changing nothing.
func refusedBeforeAndAt(t *testing.T, in ingress, route cds.Route) {
	t.Helper()
	s := in.submission(t, route, 1, content(1, 60))
	s.AllowSent, s.AllowRejected = true, true
	before := snapshot(t, in.root)
	wantRefusal(t, cds.CheckSubmissionFlow(in.spool, route), cds.CodeFlowUnavailable)
	got, err := cds.Submit(s)
	wantRefusal(t, err, cds.CodeFlowUnavailable)
	if got != (cds.Submitted{}) {
		t.Errorf("a refusal says %+v", got)
	}
	if snapshot(t, in.root) != before {
		t.Error("a refusal changed the bench")
	}
}

// A LOW package is refused while the routes are linked, in either direction: a
// name of one route leads to a directory of the other (the owner's answer 7).
func TestLowIsRefusedWhileTheRoutesAreLinked(t *testing.T) {
	for _, link := range links() {
		for _, absolute := range []bool{false, true} {
			t.Run(link[0]+" to "+link[1]+map[bool]string{true: ", absolute"}[absolute], func(t *testing.T) {
				in := newIngress(t)
				in.relink(t, spoolName(link[0]), spoolName(link[1]), absolute)
				refusedBeforeAndAt(t, in, cds.RouteLow)
			})
		}
	}
	t.Run("both to a third directory", func(t *testing.T) {
		in := newIngress(t)
		mkdir(t, filepath.Join(in.spool, "third"))
		in.relink(t, "route-high/sent", "third", false)
		in.relink(t, "route-low/rejected", "third", false)
		refusedBeforeAndAt(t, in, cds.RouteLow)
	})
}

// A HIGH package is refused where a name of the LOW route leads into the HIGH
// flow. Where the link is the HIGH flow's own sent/ or rejected/ and leads to
// one of LOW's, nothing is submitted either, as a fault.
func TestHighIsNotSubmittedWhileTheRoutesAreLinked(t *testing.T) {
	for _, link := range links() {
		t.Run(link[0]+" to "+link[1], func(t *testing.T) {
			in := newIngress(t)
			in.relink(t, spoolName(link[0]), spoolName(link[1]), false)
			if strings.HasPrefix(link[0], "LOW/") || link[1] == "LOW" {
				refusedBeforeAndAt(t, in, cds.RouteHigh)
				return
			}
			s := in.submission(t, cds.RouteHigh, 1, content(1, 60))
			s.AllowSent, s.AllowRejected = true, true
			before := snapshot(t, in.root)
			_, err := cds.Submit(s)
			wantFault(t, err)
			if snapshot(t, in.root) != before {
				t.Error("a fault changed the bench")
			}
		})
	}
}

// A sent/ or rejected/ of the other route that is a link that cannot be followed
// refuses the route: the device makes directories when it starts, which can give
// the link one to lead to.
func TestSubmitBesideALinkUnderTheOtherFlow(t *testing.T) {
	for _, route := range []cds.Route{cds.RouteHigh, cds.RouteLow} {
		for _, sub := range []string{"sent", "rejected"} {
			in := newIngress(t)
			own, other := spoolName(string(route)), spoolName(string(otherRoute(route)))
			must(t, os.Remove(filepath.Join(in.spool, own, sub)))
			in.relink(t, other+"/"+sub, own+"/"+sub, false)
			refusedBeforeAndAt(t, in, route)
		}
	}
}

// A link under the other flow that leads to neither route's directories stops
// nothing.
func TestSubmitBesideAnUnrelatedLinkUnderTheOtherFlow(t *testing.T) {
	for _, route := range []cds.Route{cds.RouteHigh, cds.RouteLow} {
		in := newIngress(t)
		mkdir(t, filepath.Join(in.spool, "third"))
		in.relink(t, spoolName(string(otherRoute(route)))+"/sent", "third", false)
		if err := cds.CheckSubmissionFlow(in.spool, route); err != nil {
			t.Fatal(err)
		}
		if _, err := cds.Submit(in.submission(t, route, 1, content(1, 60))); err != nil {
			t.Fatal(err)
		}
		if names := entries(t, filepath.Join(in.spool, "third")); !slices.Equal(names, []string{}) {
			t.Errorf("the linked directory holds %q", names)
		}
	}
}

// A HIGH package is refused where the LOW flow lies inside the HIGH flow, which
// is where the HIGH flow's own sent/ or rejected/ can lead without leaving it. A
// link that leaves the flow is a fault, as above; one that stays inside is not
// one the adapter may submit beside: the HIGH names and the LOW names are then
// the same directories.
func TestHighIsRefusedWhereTheRoutesMeetInsideTheHighFlow(t *testing.T) {
	for _, c := range []struct {
		name  string
		links []string
	}{
		{"sent/ and rejected/", []string{"sent", "rejected"}},
		{"sent/ only", []string{"sent"}},
		{"rejected/ only", []string{"rejected"}},
	} {
		for _, absolute := range []bool{false, true} {
			t.Run(c.name+map[bool]string{true: ", absolute"}[absolute], func(t *testing.T) {
				in := newIngress(t)
				mkdir(t, filepath.Join(in.spool, "route-high", "inner", "sent"), filepath.Join(in.spool, "route-high", "inner", "rejected"))
				in.relink(t, "route-low", "route-high/inner", absolute)
				for _, sub := range c.links {
					in.relink(t, "route-high/"+sub, "route-high/inner/"+sub, absolute)
				}
				refusedBeforeAndAt(t, in, cds.RouteHigh)
			})
		}
	}
}
