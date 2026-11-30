package cds_test

// The directories the tests of Submit, TransferStatus and Receive work in.

import (
	"bytes"
	"fmt"
	"hash/crc32"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"github.com/bearyjd/secure-transfer-platform/integration/cds"
)

// transferID returns the n-th transfer id of a test.
func transferID(n int) string { return fmt.Sprintf("01927f3a-8c11-7abc-9def-%012x", n) }

// content returns size bytes that differ with the seed.
func content(seed, size int) []byte {
	data := make([]byte, size)
	for i := range data {
		data[i] = byte((i*7 + i>>8 + seed*31) & 0xff)
	}
	return data
}

func must(t testing.TB, errs ...error) {
	t.Helper()
	for _, err := range errs {
		if err != nil {
			t.Fatalf("preparing the test: %v", err)
		}
	}
}

func mkdir(t testing.TB, dirs ...string) {
	t.Helper()
	for _, dir := range dirs {
		must(t, os.MkdirAll(dir, 0o700))
	}
}

func write(t testing.TB, path string, data []byte) {
	t.Helper()
	must(t, os.WriteFile(path, data, 0o600))
}

func read(t testing.TB, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path) //nolint:gosec // A file the test made.
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func entries(t testing.TB, dir string) []string {
	t.Helper()
	list, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	names := []string{}
	for _, entry := range list {
		names = append(names, entry.Name())
	}
	return names
}

// snapshot describes everything under root, links not followed: each entry's
// kind, permissions, inode, modification time and content, the content by its
// length and a checksum.
func snapshot(t testing.TB, root string) string {
	t.Helper()
	var all strings.Builder
	must(t, filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			return fmt.Errorf("no inode for %s", path)
		}
		what := ""
		switch {
		case info.Mode().IsRegular():
			data, err := os.ReadFile(path) //nolint:gosec // A file the test made.
			if err != nil {
				return err
			}
			what = fmt.Sprintf("%d bytes, crc %08x", len(data), crc32.ChecksumIEEE(data))
		case info.Mode()&fs.ModeSymlink != 0:
			if what, err = os.Readlink(path); err != nil {
				return err
			}
		}
		fmt.Fprintf(&all, "%q %s %d %d %s\n", path, info.Mode(), stat.Ino, info.ModTime().UnixNano(), what)
		return nil
	}))
	return all.String()
}

// withoutDirectoryTimes drops the modification times of directories from a
// snapshot. They show an entry that came and went.
func withoutDirectoryTimes(snapshot string) string {
	var kept strings.Builder
	for line := range strings.Lines(snapshot) {
		// "path" mode inode time content
		if fields := strings.SplitN(line, " ", 5); len(fields) == 5 && strings.HasPrefix(fields[1], "d") {
			fields[3] = "-"
			line = strings.Join(fields, " ")
		}
		kept.WriteString(line)
	}
	return kept.String()
}

// ingress is an ingress spool with both flows, and a directory for packages.
type ingress struct{ root, spool, packages string }

func newIngress(t testing.TB) ingress {
	t.Helper()
	root := t.TempDir()
	in := ingress{root: root, spool: filepath.Join(root, "spool"), packages: filepath.Join(root, "packages")}
	for _, flow := range []string{"route-high", "route-low"} {
		mkdir(t, filepath.Join(in.spool, flow, "sent"), filepath.Join(in.spool, flow, "rejected"))
	}
	mkdir(t, in.packages)
	return in
}

// flow is the path of a name in a route's flow directory.
func (in ingress) flow(route cds.Route, names ...string) string {
	flows := map[cds.Route]string{cds.RouteHigh: "route-high", cds.RouteLow: "route-low"}
	return filepath.Join(append([]string{in.spool, flows[route]}, names...)...)
}

// otherRoute is the route that was not asked for.
func otherRoute(route cds.Route) cds.Route {
	if route == cds.RouteHigh {
		return cds.RouteLow
	}
	return cds.RouteHigh
}

// submission writes a package file and returns the submission that is right for
// it.
func (in ingress) submission(t testing.TB, route cds.Route, n int, data []byte) cds.Submission {
	t.Helper()
	path := filepath.Join(in.packages, "package-"+strconv.Itoa(n))
	write(t, path, data)
	return cds.Submission{
		Spool: in.spool, Route: route, TransferID: transferID(n), Package: path,
		Size: uint64(len(data)), MaxPackageSize: 4096,
	}
}

// egress is an egress spool, a destination and a quarantine directory.
type egress struct{ root, spool, dest, quarantine string }

func newEgress(t testing.TB) egress {
	t.Helper()
	root := t.TempDir()
	e := egress{
		root: root, spool: filepath.Join(root, "spool"), dest: filepath.Join(root, "dest"),
		quarantine: filepath.Join(root, "quarantine"),
	}
	mkdir(t, e.spool, e.dest, e.quarantine)
	return e
}

func (e egress) reception() cds.Reception {
	return cds.Reception{Spool: e.spool, Dest: e.dest, Quarantine: e.quarantine, MaxPackageSize: 4096}
}

// plant puts a file in the spool and returns its name.
func (e egress) plant(t testing.TB, n int, data []byte) string {
	t.Helper()
	name := transferID(n) + ".pkg"
	write(t, filepath.Join(e.spool, name), data)
	return name
}

// holds fails the test unless the file is a regular one with the content.
func holds(t testing.TB, path string, want []byte) {
	t.Helper()
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := read(t, path); !info.Mode().IsRegular() || !bytes.Equal(got, want) {
		t.Fatalf("%s is %s with %d bytes, want a regular file with %d given bytes", path, info.Mode(), len(got), len(want))
	}
}
