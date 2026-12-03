package cds_test

import (
	"os"
	"slices"
	"testing"

	"github.com/bearyjd/secure-transfer-platform/integration/cds"
)

// A trace in sent/ or rejected/ stops a submission unless the caller names that
// directory, and each name covers its own directory only. The trace stays as it
// is.
func TestSubmitAgain(t *testing.T) {
	traces := []struct {
		name   string
		places []string
	}{
		{"sent", []string{"sent"}},
		{"rejected", []string{"rejected"}},
		{"both", []string{"rejected", "sent"}},
	}
	kinds := map[string]func(t *testing.T, path string){
		"a file":      func(t *testing.T, path string) { write(t, path, []byte("before")) },
		"a directory": func(t *testing.T, path string) { mkdir(t, path) },
		"a dangling link": func(t *testing.T, path string) {
			must(t, os.Symlink(path+".gone", path))
		},
	}
	for _, route := range []cds.Route{cds.RouteHigh, cds.RouteLow} {
		for _, trace := range traces {
			for kind, plant := range kinds {
				for _, allow := range []struct{ sent, rejected bool }{
					{false, false}, {true, false}, {false, true}, {true, true},
				} {
					var want cds.Code
					switch {
					case slices.Contains(trace.places, "rejected") && !allow.rejected:
						want = cds.CodeAlreadyRejected
					case slices.Contains(trace.places, "sent") && !allow.sent:
						want = cds.CodeAlreadySubmitted
					}
					in := newIngress(t)
					data := content(1, 200)
					s := in.submission(t, route, 1, data)
					s.AllowSent, s.AllowRejected = allow.sent, allow.rejected
					name := transferID(1) + ".pkg"
					for _, place := range trace.places {
						plant(t, in.flow(route, place, name))
					}
					traced := func() string {
						return snapshot(t, in.flow(route, "sent")) + snapshot(t, in.flow(route, "rejected"))
					}
					before, whole := traced(), snapshot(t, in.root)

					got, err := cds.Submit(s)
					label := string(route) + ", " + kind + " in " + trace.name
					if want != "" {
						wantRefusal(t, err, want)
						if snapshot(t, in.root) != whole {
							t.Errorf("%s, allowing %+v: a refusal changed the bench", label, allow)
						}
						continue
					}
					if err != nil || got.Size != 200 {
						t.Fatalf("%s, allowing %+v: %+v, %v", label, allow, got, err)
					}
					holds(t, in.flow(route, name), data)
					if traced() != before {
						t.Errorf("%s, allowing %+v: sent/ or rejected/ changed", label, allow)
					}
				}
			}
		}
	}
}

// Allowing both traces allows nothing else.
func TestSubmitAgainKeepsEveryOtherCheck(t *testing.T) {
	for _, route := range []cds.Route{cds.RouteHigh, cds.RouteLow} {
		for _, c := range refusedSubmissions() {
			if c.code == cds.CodeAlreadyRejected || c.code == cds.CodeAlreadySubmitted {
				continue
			}
			t.Run(string(route)+" "+c.name, func(t *testing.T) {
				in := newIngress(t)
				s := in.submission(t, route, 1, content(1, 400))
				s.AllowSent, s.AllowRejected = true, true
				c.spoil(t, in, &s)
				_, err := cds.Submit(s)
				wantRefusal(t, err, c.code)
			})
		}
	}
}

// A look into sent/ or rejected/ that fails stays a fault when that directory is
// allowed.
func TestSubmitAgainStillFaults(t *testing.T) {
	for _, place := range []string{"sent", "rejected"} {
		in := newIngress(t)
		s := in.submission(t, cds.RouteHigh, 1, content(1, 40))
		s.AllowSent, s.AllowRejected = true, true
		path := in.flow(s.Route, place)
		must(t, os.Remove(path))
		must(t, os.Symlink(in.flow(cds.RouteLow, place), path))
		before := snapshot(t, in.root)
		_, err := cds.Submit(s)
		wantFault(t, err)
		if snapshot(t, in.root) != before {
			t.Errorf("%s/ leading out of the flow: a fault changed the bench", place)
		}
	}
}

// CheckSubmissionFlow refuses every flow that Submit refuses, so that a caller
// can look before it records anything, and changes nothing.
func TestCheckSubmissionFlow(t *testing.T) {
	for _, route := range []cds.Route{cds.RouteHigh, cds.RouteLow} {
		t.Run(string(route)+" usable", func(t *testing.T) {
			in := newIngress(t)
			before := snapshot(t, in.root)
			if err := cds.CheckSubmissionFlow(in.spool, route); err != nil {
				t.Fatal(err)
			}
			if snapshot(t, in.root) != before {
				t.Error("a look changed the bench")
			}
		})
		for _, c := range refusedSubmissions() {
			if c.code != cds.CodeFlowUnavailable && c.code != cds.CodeBadRoute {
				continue
			}
			t.Run(string(route)+" "+c.name, func(t *testing.T) {
				in := newIngress(t)
				s := in.submission(t, route, 1, content(1, 400))
				c.spoil(t, in, &s)
				before := snapshot(t, in.root)
				wantRefusal(t, cds.CheckSubmissionFlow(s.Spool, s.Route), c.code)
				if snapshot(t, in.root) != before {
					t.Error("a refused look changed the bench")
				}
			})
		}
	}
}

// With one route's name a link to the other flow, neither route is usable.
func TestCheckSubmissionFlowWithOneFlowUnderBothNames(t *testing.T) {
	for _, linked := range []cds.Route{cds.RouteHigh, cds.RouteLow} {
		in := newIngress(t)
		target := in.flow(otherRoute(linked))
		if err := os.RemoveAll(in.flow(linked)); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, in.flow(linked)); err != nil {
			t.Fatal(err)
		}
		for _, route := range []cds.Route{cds.RouteHigh, cds.RouteLow} {
			wantRefusal(t, cds.CheckSubmissionFlow(in.spool, route), cds.CodeFlowUnavailable)
		}
	}
}
