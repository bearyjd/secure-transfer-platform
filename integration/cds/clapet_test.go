package cds_test

// Submit, TransferStatus and Receive against the real clapet-sim, built from
// clapet/ (docs/CDS-INTEGRATION.md: an adapter test that does not run against
// it does not count).
//
// The audit record clapet calls "delivered" says that it released a file into an
// egress spool. It is not delivery in this platform's sense.

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/bearyjd/secure-transfer-platform/integration/cds"
)

// deviceDeadline bounds every wait for the device.
const deviceDeadline = 60 * time.Second

// lowLimit is the flow limit the test's policy gives route-low, below the
// adapter's, so that the device rejects what the adapter takes.
const lowLimit = 2048

// buildDevice builds clapet-sim with the example policy but for route-low's
// size limit.
func buildDevice(t *testing.T) string {
	t.Helper()
	clapet, err := filepath.Abs("../../clapet")
	must(t, err)
	example := string(read(t, filepath.Join(clapet, "policy", "example.toml")))
	before, low, found := strings.Cut(example, `name = "route-low"`)
	if !found || !strings.Contains(low, "max_size = 67108864") {
		t.Fatal("the example policy has no route-low limit to change")
	}
	low = strings.Replace(low, "max_size = 67108864", "max_size = 2048", 1)
	dir := t.TempDir()
	policy := filepath.Join(dir, "policy.toml")
	write(t, policy, []byte(before+`name = "route-low"`+low))

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "make", "-C", clapet, "BUILD="+filepath.Join(dir, "build"), "POLICY="+policy) //nolint:gosec // The repository's own build.
	// The make that runs the tests must not pass its settings on to this one.
	cmd.Env = slices.DeleteFunc(os.Environ(), func(v string) bool {
		name, _, _ := strings.Cut(v, "=")
		return slices.Contains([]string{"MAKEFLAGS", "MFLAGS", "MAKELEVEL", "MAKEOVERRIDES", "GNUMAKEFLAGS"}, name)
	})
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build clapet-sim: %v\n%s", err, out)
	}
	return filepath.Join(dir, "build", "clapet-sim")
}

// startDevice starts the device and returns when every part of it is ready. The
// test's end kills it.
func startDevice(t *testing.T, binary, source, high, low string) {
	t.Helper()
	cmd := exec.CommandContext(context.WithoutCancel(t.Context()), binary, //nolint:gosec // The device just built.
		"--in", "source="+source, "--out", "high="+high, "--out", "low="+low)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	stdout, err := cmd.StdoutPipe()
	must(t, err)
	must(t, cmd.Start())
	ready, ended := make(chan struct{}), make(chan []string)
	go func() {
		waiting := map[string]bool{"ingress:source": true, "guard": true, "egress:high": true, "egress:low": true}
		var log []string
		for lines := bufio.NewScanner(stdout); lines.Scan(); {
			log = append(log, lines.Text())
			// "<seconds> <component> <text>"
			if f := strings.Fields(lines.Text()); len(f) >= 3 && f[2] == "ready" && waiting[f[1]] {
				delete(waiting, f[1])
				if len(waiting) == 0 {
					close(ready)
				}
			}
		}
		ended <- log
	}()
	t.Cleanup(func() {
		if err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL); err != nil {
			t.Errorf("stop clapet-sim: %v", err)
		}
		log := <-ended // every process of it has closed its output
		_ = cmd.Wait() // it was killed
		if t.Failed() {
			t.Logf("clapet-sim:\n%s\n%s", strings.Join(log, "\n"), stderr.String())
		}
	})
	select {
	case <-ready:
	case <-time.After(deviceDeadline):
		t.Fatal("clapet-sim was not ready in time")
	}
}

// arrivals reports the files renamed into the watched directories.
type arrivals struct {
	file *os.File
	dirs map[int32]string
	seen map[string]bool
}

// watch starts watching the directories. It has to be there before what it is to
// see can happen.
func watch(t *testing.T, dirs ...string) *arrivals {
	t.Helper()
	fd, err := syscall.InotifyInit1(syscall.IN_CLOEXEC | syscall.IN_NONBLOCK)
	must(t, err)
	// A descriptor that does not block gives a file that has read deadlines.
	a := &arrivals{file: os.NewFile(uintptr(fd), "inotify"), dirs: map[int32]string{}, seen: map[string]bool{}}
	t.Cleanup(func() { must(t, a.file.Close()) })
	for _, dir := range dirs {
		wd, err := syscall.InotifyAddWatch(fd, dir, syscall.IN_MOVED_TO)
		must(t, err)
		a.dirs[int32(wd)] = dir //nolint:gosec // Watch descriptors are small positive numbers.
	}
	return a
}

// await returns when every path has been renamed into place.
func (a *arrivals) await(t *testing.T, paths ...string) {
	t.Helper()
	must(t, a.file.SetReadDeadline(time.Now().Add(deviceDeadline)))
	buffer := make([]byte, 64<<10)
	missing := func() []string {
		return slices.DeleteFunc(slices.Clone(paths), func(path string) bool { return a.seen[path] })
	}
	for len(missing()) > 0 {
		n, err := a.file.Read(buffer)
		if err != nil {
			t.Fatalf("waiting for %q: %v", missing(), err)
		}
		// struct inotify_event: wd, mask, cookie, len, then the name, padded
		// with zero bytes.
		for events := buffer[:n]; len(events) >= syscall.SizeofInotifyEvent; {
			wd := int32(binary.NativeEndian.Uint32(events)) //nolint:gosec // A watch descriptor.
			length := binary.NativeEndian.Uint32(events[12:])
			name := events[syscall.SizeofInotifyEvent : syscall.SizeofInotifyEvent+int(length)]
			a.seen[filepath.Join(a.dirs[wd], string(bytes.TrimRight(name, "\x00")))] = true
			events = events[syscall.SizeofInotifyEvent+int(length):]
		}
	}
}

func TestAgainstClapet(t *testing.T) {
	device := buildDevice(t)
	in := newIngress(t)
	out := map[cds.Route]egress{cds.RouteHigh: newEgress(t), cds.RouteLow: newEgress(t)}
	startDevice(t, device, in.spool, out[cds.RouteHigh].spool, out[cds.RouteLow].spool)
	seen := watch(t, in.flow(cds.RouteHigh, "sent"), in.flow(cds.RouteLow, "sent"),
		in.flow(cds.RouteLow, "rejected"), out[cds.RouteHigh].spool, out[cds.RouteLow].spool)

	status := func(route cds.Route, n int, want cds.Status) {
		t.Helper()
		got, err := cds.TransferStatus(in.spool, route, transferID(n))
		if err != nil || got != want {
			t.Errorf("status of %d on %s: %q, %v; want %q", n, route, got, err, want)
		}
	}
	// Each flow's packages together, each sent twice, are fewer cells than
	// the burst the device lets through above its rate, so that none can be
	// lost however busy the host is.
	packages := []struct {
		route cds.Route
		n     int
		data  []byte
	}{
		{cds.RouteHigh, 1, content(1, 1)},
		{cds.RouteHigh, 2, content(2, 300_000)},
		{cds.RouteLow, 3, content(3, lowLimit)},
		{cds.RouteLow, 4, content(4, 100)},
	}
	var arriving []string
	for _, p := range packages {
		s := in.submission(t, p.route, p.n, p.data)
		s.MaxPackageSize = cds.MaxPackageSizeCeiling
		if _, err := cds.Submit(s); err != nil {
			t.Fatal(err)
		}
		name := transferID(p.n) + ".pkg"
		arriving = append(arriving, in.flow(p.route, "sent", name), filepath.Join(out[p.route].spool, name))
	}
	// One byte over what the device takes on route-low.
	over := in.submission(t, cds.RouteLow, 5, content(5, lowLimit+1))
	if _, err := cds.Submit(over); err != nil {
		t.Fatal(err)
	}
	arriving = append(arriving, in.flow(cds.RouteLow, "rejected", transferID(5)+".pkg"))
	seen.await(t, arriving...)

	for _, p := range packages {
		status(p.route, p.n, cds.StatusSubmitted)
		holds(t, filepath.Join(out[p.route].spool, transferID(p.n)+".pkg"), p.data)
	}
	status(cds.RouteLow, 1, cds.StatusUnknown)
	status(cds.RouteHigh, 3, cds.StatusUnknown)
	status(cds.RouteLow, 5, cds.StatusFailed)
	status(cds.RouteHigh, 5, cds.StatusUnknown)

	// What the device knows is not submitted again.
	_, err := cds.Submit(in.submission(t, cds.RouteHigh, 1, packages[0].data))
	wantRefusal(t, err, cds.CodeAlreadySubmitted)
	_, err = cds.Submit(over)
	wantRefusal(t, err, cds.CodeAlreadyRejected)

	for route, want := range map[cds.Route][]cds.ReceivedPackage{
		cds.RouteHigh: {{Name: transferID(1) + ".pkg", Size: 1}, {Name: transferID(2) + ".pkg", Size: 300_000}},
		cds.RouteLow:  {{Name: transferID(3) + ".pkg", Size: lowLimit}, {Name: transferID(4) + ".pkg", Size: 100}},
	} {
		e := out[route]
		r := e.reception()
		r.MaxPackageSize = cds.MaxPackageSizeCeiling
		if got := receive(t, r); !reflect.DeepEqual(got, cds.Report{Received: want}) {
			t.Errorf("%s: received %+v, want %+v", route, got, want)
		}
		for _, p := range packages {
			if p.route == route {
				holds(t, filepath.Join(e.dest, transferID(p.n)+".pkg"), p.data)
			}
		}
		// The device's working directory stays, and nothing else.
		if left := entries(t, e.spool); !slices.Equal(left, []string{".partial"}) {
			t.Errorf("%s: the egress spool holds %q", route, left)
		}
		if got := receive(t, r); !reflect.DeepEqual(got, cds.Report{}) {
			t.Errorf("%s: received again %+v", route, got)
		}
	}
	// The device still takes packages after all of that.
	last := in.submission(t, cds.RouteLow, 6, content(6, 64))
	if _, err := cds.Submit(last); err != nil {
		t.Fatal(err)
	}
	seen.await(t, filepath.Join(out[cds.RouteLow].spool, transferID(6)+".pkg"))
	r := out[cds.RouteLow].reception()
	if got := receive(t, r); len(got.Received) != 1 || got.Received[0].Size != 64 {
		t.Errorf("the last package: %+v", got)
	}
}
