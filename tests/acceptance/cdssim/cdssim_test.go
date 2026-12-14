package cdssim_test

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/cdssim"
	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/judge"
	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/records"
)

func TestMain(m *testing.M) {
	code := m.Run()
	if err := cdssim.Cleanup(); err != nil {
		os.Exit(1)
	}
	os.Exit(code)
}

func example(t testing.TB) []byte {
	t.Helper()
	root, err := judge.ModuleRoot()
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(root, "clapet", "policy", "example.toml")) //nolint:gosec // The repository's own policy.
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestRewrite(t *testing.T) {
	t.Parallel()
	original := example(t)
	same, err := cdssim.Rewrite(original, nil)
	if err != nil || !bytes.Equal(same, original) {
		t.Fatalf("no change asked: %v\n%s", err, same)
	}
	changed, err := cdssim.Rewrite(original, cdssim.Policy{
		cdssim.RouteHigh: {MaxSize: 2048}, cdssim.RouteLow: {Rate: 1},
	})
	if err != nil {
		t.Fatal(err)
	}
	before, after := strings.Split(string(original), "\n"), strings.Split(string(changed), "\n")
	if len(before) != len(after) {
		t.Fatalf("%d lines became %d", len(before), len(after))
	}
	var differ []string
	for i := range before {
		if before[i] != after[i] {
			differ = append(differ, after[i])
		}
	}
	if len(differ) != 2 || differ[0] != "max_size = 2048" || differ[1] != "rate = 1" {
		t.Fatalf("changed lines %q", differ)
	}
	// The change is in the flow it names.
	high, low, found := strings.Cut(string(changed), `name = "route-low"`)
	if !found || !strings.Contains(high, "max_size = 2048") || strings.Contains(high, "rate = 1\n") ||
		!strings.Contains(low, "rate = 1\n") || strings.Contains(low, "max_size = 2048") {
		t.Fatalf("limits in the wrong flow:\n%s", changed)
	}
	for name, policy := range map[string]cdssim.Policy{
		"a flow there is not": {"route-other": {Rate: 1}},
		"one of two flows":    {cdssim.RouteHigh: {Rate: 1}, "route-other": {MaxSize: 1}},
	} {
		if out, err := cdssim.Rewrite(original, policy); err == nil {
			t.Errorf("%s was rewritten:\n%s", name, out)
		}
	}
	if _, err := cdssim.Rewrite([]byte("[[flow]]\nname = \"route-high\"\n"),
		cdssim.Policy{cdssim.RouteHigh: {Rate: 1}}); err == nil {
		t.Error("a limit that is not there was changed")
	}
	if got := (cdssim.Policy{cdssim.RouteLow: {Rate: 2}}).String(); got != "route-low max_size=0 rate=2" {
		t.Errorf("String: %q", got)
	}
}

func TestParseRecord(t *testing.T) {
	t.Parallel()
	for line, want := range map[string]cdssim.Record{
		"1764480000.123 ingress:source ready":      {Component: "ingress:source", Message: "ready"},
		"1.000 guard ready policy_version=1":       {Component: "guard", Message: "ready policy_version=1"},
		"2.001 egress:high delivered id=a bytes=3": {Component: "egress:high", Message: "delivered id=a bytes=3"},
	} {
		got, err := cdssim.ParseRecord(line)
		if err != nil || got != want {
			t.Errorf("%q: %+v, %v", line, got, err)
		}
	}
	record, err := cdssim.ParseRecord("2.001 egress:low delivered id=a bytes=3 name= x")
	if err != nil {
		t.Fatal(err)
	}
	if record.Word() != "delivered" || record.Field("id") != "a" || record.Field("bytes") != "3" ||
		record.Field("name") != "" || record.Field("absent") != "" || record.Field("delivered") != "" {
		t.Errorf("fields of %+v", record)
	}
	for _, line := range []string{
		"", "ready", "1 guard ready", "1.00 guard ready", "1.000 other ready", "1.000 guard", "1.000 guard ",
		"1.000  guard ready", " 1.000 guard ready", "1.000 ingress: ready", "x1.000 guard ready",
		"1.000 guard ready\n", "1.000 guard a\r", "clapet-sim: a component exited; stopping all",
	} {
		if r, err := cdssim.ParseRecord(line); err == nil {
			t.Errorf("%q was read as %+v", line, r)
		}
	}
}

func FuzzParseRecord(f *testing.F) {
	f.Add("1764480000.123 ingress:source ready")
	f.Add("2.001 egress:high delivered id=a bytes=3 sha256=00")
	f.Add("1.000 guard \x00")
	f.Fuzz(func(t *testing.T, line string) {
		r, err := cdssim.ParseRecord(line)
		if err != nil {
			return
		}
		if r.Component == "" || r.Message == "" || !strings.HasSuffix(line, " "+r.Component+" "+r.Message) {
			t.Fatalf("%q read as %+v", line, r)
		}
		_ = r.Word() + r.Field("id")
	})
}

func FuzzRewrite(f *testing.F) {
	f.Add([]byte("[[flow]]\nname = \"route-high\"\nmax_size = 1\nrate = 2\n"), uint64(5))
	f.Add([]byte("rate = 2\n[x]\nname=\"route-high\""), uint64(0))
	f.Fuzz(func(t *testing.T, text []byte, rate uint64) {
		out, err := cdssim.Rewrite(text, cdssim.Policy{cdssim.RouteHigh: {Rate: rate}})
		if err == nil && rate == 0 && !bytes.Equal(out, text) {
			t.Fatalf("%q changed to %q with nothing to change", text, out)
		}
	})
}

// TestTransfer runs the real simulator: ready, a file released on each route,
// a file over a flow's limit rejected, and nothing after it is stopped.
func TestTransfer(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name   string
		policy cdssim.Policy
		max    int
	}{
		{"the example policy", nil, 0},
		{"a small high flow", cdssim.Policy{cdssim.RouteHigh: {MaxSize: 100}}, 100},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			root := t.TempDir()
			source, high, low := filepath.Join(root, "source"), filepath.Join(root, "high"), filepath.Join(root, "low")
			sim := cdssim.Start(t, cdssim.Build(t, c.policy), source, high, low)
			for _, flow := range []string{cdssim.RouteHigh, cdssim.RouteLow} {
				for _, sub := range []string{"sent", "rejected"} {
					if info, err := os.Stat(filepath.Join(source, flow, sub)); err != nil || !info.IsDir() {
						t.Fatalf("%s/%s when ready: %v", flow, sub, err)
					}
				}
			}
			submit := func(flow string, size int) string {
				t.Helper()
				id := records.NewTransferID(fmt.Sprint(c.name, flow, size)).String()
				content := records.Content(id, size)
				temp := filepath.Join(source, flow, "."+id)
				if err := os.WriteFile(temp, content, 0o600); err != nil {
					t.Fatal(err)
				}
				if err := os.Rename(temp, filepath.Join(source, flow, id+".pkg")); err != nil {
					t.Fatal(err)
				}
				return id
			}
			released := func(egress, flow, id string, size int) {
				t.Helper()
				path := filepath.Join(egress, id+".pkg")
				judge.WaitFor(t, path, "the released file")
				judge.WaitFor(t, filepath.Join(source, flow, "sent", id+".pkg"), "the file in sent/")
				got, err := os.ReadFile(path) //nolint:gosec // A file in the test's own directory.
				if err != nil || !bytes.Equal(got, records.Content(id, size)) {
					t.Fatalf("released file: %v", err)
				}
				sim.WaitRecord(t, "the record of the release", func(r cdssim.Record) bool {
					return r.Word() == "delivered" && r.Field("id") == id
				})
			}
			if c.max != 0 {
				id := submit(cdssim.RouteHigh, c.max+1)
				judge.WaitFor(t, filepath.Join(source, cdssim.RouteHigh, "rejected", id+".pkg"), "the rejected file")
				if _, err := os.Stat(filepath.Join(high, id+".pkg")); !os.IsNotExist(err) {
					t.Fatalf("a rejected file at the egress side: %v", err)
				}
				released(low, cdssim.RouteLow, submit(cdssim.RouteLow, c.max+1), c.max+1)
				released(high, cdssim.RouteHigh, submit(cdssim.RouteHigh, c.max), c.max)
			} else {
				released(high, cdssim.RouteHigh, submit(cdssim.RouteHigh, 5000), 5000)
				released(low, cdssim.RouteLow, submit(cdssim.RouteLow, 1), 1)
			}
			if len(sim.Records()) < 6 {
				t.Fatalf("records %+v", sim.Records())
			}
			sim.Stop(t)
			sim.Stop(t) // stopping twice does nothing
		})
	}
}

func TestFailuresAreReported(t *testing.T) {
	t.Parallel()
	binary := cdssim.Build(t, nil)
	for name, body := range map[string]func(testing.TB){
		"a policy that does not compile": func(r testing.TB) {
			cdssim.Build(r, cdssim.Policy{cdssim.RouteHigh: {Rate: 60_000}})
		},
		"a policy of no flow": func(r testing.TB) { cdssim.Build(r, cdssim.Policy{"no-such": {Rate: 1}}) },
		"a program that ends at once": func(r testing.TB) {
			cdssim.Start(r, "/bin/true", r.TempDir(), r.TempDir(), r.TempDir())
		},
		"arguments it refuses": func(r testing.TB) {
			cdssim.Start(r, binary, r.TempDir(), r.TempDir(), r.TempDir(), "--no-such-flag")
		},
	} {
		verdict := judge.Record(t, body)
		if !verdict.Failed {
			t.Errorf("%s passed", name)
		}
	}
}
