package cds_test

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"syscall"
	"testing"

	"github.com/bearyjd/secure-transfer-platform/integration/cds"
)

// A file under /sys that reports 4096 bytes and gives a few, as a file that
// shrinks while it is copied does.
const shortFile = "/sys/devices/system/cpu/online"

func TestSubmit(t *testing.T) {
	for _, route := range []cds.Route{cds.RouteHigh, cds.RouteLow} {
		t.Run(string(route), func(t *testing.T) {
			in := newIngress(t)
			other := otherRoute(route)
			data := content(1, 3000)
			s := in.submission(t, route, 1, data)
			untouched := snapshot(t, in.flow(other))
			source := snapshot(t, in.packages)

			got, err := cds.Submit(s)
			if err != nil {
				t.Fatal(err)
			}
			flows := map[cds.Route]string{cds.RouteHigh: "route-high", cds.RouteLow: "route-low"}
			want := cds.Submitted{TransferID: transferID(1), Flow: flows[route], Size: 3000}
			if got != want {
				t.Errorf("got %+v, want %+v", got, want)
			}
			holds(t, in.flow(route, transferID(1)+".pkg"), data)
			info, err := os.Lstat(in.flow(route, transferID(1)+".pkg"))
			if err != nil {
				t.Fatal(err)
			}
			// The owner reads and writes it, the group at most reads it and
			// nobody else has anything.
			if perm := info.Mode().Perm(); perm&0o600 != 0o600 || perm&^0o640 != 0 {
				t.Errorf("the package has mode %o, want 0640 less the umask", perm)
			}
			if names := entries(t, in.flow(route)); !slices.Equal(names, []string{transferID(1) + ".pkg", "rejected", "sent"}) {
				t.Errorf("the flow holds %q", names)
			}
			if snapshot(t, in.flow(other)) != untouched {
				t.Error("the other flow changed")
			}
			if snapshot(t, in.packages) != source {
				t.Error("the package file changed")
			}
		})
	}
}

// What the other route's name holds does not stop a submission, as long as it
// holds nothing, or is followed to something that is neither this flow's
// directory nor its sent/ or rejected/. It is left as it is.
func TestSubmitBesideAnyOtherFlow(t *testing.T) {
	for name, plant := range map[string]func(t *testing.T, in ingress, other string){
		"nothing":      func(*testing.T, ingress, string) {},
		"a file":       func(t *testing.T, _ ingress, other string) { write(t, other, []byte("file")) },
		"a named pipe": func(t *testing.T, _ ingress, other string) { must(t, syscall.Mkfifo(other, 0o600)) },
		"a link to a file": func(t *testing.T, in ingress, other string) {
			write(t, filepath.Join(in.root, "file"), nil)
			must(t, os.Symlink("../file", other))
		},
		"a link to a directory elsewhere": func(t *testing.T, in ingress, other string) {
			must(t, os.Symlink(in.packages, other))
		},
		"a link to its own directory moved aside": func(t *testing.T, in ingress, other string) {
			must(t, os.Symlink(filepath.Join(in.root, "aside"), other))
		},
	} {
		for _, route := range []cds.Route{cds.RouteHigh, cds.RouteLow} {
			t.Run(string(route)+" "+name, func(t *testing.T) {
				in := newIngress(t)
				other := in.flow(otherRoute(route))
				must(t, os.Rename(other, filepath.Join(in.root, "aside")))
				plant(t, in, other)
				data := content(1, 50)
				s := in.submission(t, route, 1, data)
				beside := snapshot(t, filepath.Join(in.root, "aside"))
				before, lookErr := os.Lstat(other)

				if _, err := cds.Submit(s); err != nil {
					t.Fatal(err)
				}
				holds(t, in.flow(route, transferID(1)+".pkg"), data)
				got, err := cds.TransferStatus(in.spool, route, transferID(1))
				if err != nil || got != cds.StatusPending {
					t.Errorf("status: %q, %v", got, err)
				}
				after, err := os.Lstat(other)
				switch {
				case lookErr != nil:
					if err == nil {
						t.Error("the other flow's name was made")
					}
				case err != nil || !os.SameFile(before, after) || !before.ModTime().Equal(after.ModTime()):
					t.Errorf("the other flow's name changed: %v", err)
				}
				if snapshot(t, filepath.Join(in.root, "aside")) != beside {
					t.Error("the other flow's directory changed")
				}
			})
		}
	}
}

// The package that is submitted is a copy: what happens to the caller's file
// afterwards does not reach the flow.
func TestSubmitCopies(t *testing.T) {
	in := newIngress(t)
	data := content(1, 100)
	s := in.submission(t, cds.RouteHigh, 1, data)
	if _, err := cds.Submit(s); err != nil {
		t.Fatal(err)
	}
	write(t, s.Package, content(2, 100))
	holds(t, in.flow(cds.RouteHigh, transferID(1)+".pkg"), data)
}

func TestSubmitSizes(t *testing.T) {
	in := newIngress(t)
	for n, c := range []struct {
		size  int
		limit uint64
	}{{1, 1}, {4095, 4096}, {4096, 4096}, {4097, 4097}, {70_000, cds.MaxPackageSizeCeiling}} {
		data := content(n, c.size)
		s := in.submission(t, cds.RouteLow, n, data)
		s.MaxPackageSize = c.limit
		got, err := cds.Submit(s)
		if err != nil || got.Size != s.Size {
			t.Fatalf("%d bytes under %d: %+v, %v", c.size, c.limit, got, err)
		}
		holds(t, in.flow(cds.RouteLow, transferID(n)+".pkg"), data)
	}
}

// refusedSubmission is one way a submission is refused. spoil changes a good
// submission, or the bench, so that it is.
type refusedSubmission struct {
	name  string
	code  cds.Code
	spoil func(t *testing.T, in ingress, s *cds.Submission)
}

func refusedSubmissions() []refusedSubmission {
	field := func(change func(s *cds.Submission)) func(*testing.T, ingress, *cds.Submission) {
		return func(_ *testing.T, _ ingress, s *cds.Submission) { change(s) }
	}
	rewrite := func(data []byte, declared uint64) func(*testing.T, ingress, *cds.Submission) {
		return func(t *testing.T, _ ingress, s *cds.Submission) {
			write(t, s.Package, data)
			s.Size = declared
		}
	}
	instead := func(plant func(t *testing.T, in ingress, path string)) func(*testing.T, ingress, *cds.Submission) {
		return func(t *testing.T, in ingress, s *cds.Submission) {
			path := s.Package + ".instead"
			plant(t, in, path)
			s.Package = path
		}
	}
	taken := func(where string, plant func(t *testing.T, path string)) func(*testing.T, ingress, *cds.Submission) {
		return func(t *testing.T, in ingress, s *cds.Submission) {
			plant(t, in.flow(s.Route, where, s.TransferID+".pkg"))
		}
	}
	file := func(t *testing.T, path string) { write(t, path, []byte("there")) }
	directory := func(t *testing.T, path string) { mkdir(t, path) }
	dangling := func(t *testing.T, path string) { must(t, os.Symlink(path+".gone", path)) }
	pipe := func(t *testing.T, path string) { must(t, syscall.Mkfifo(path, 0o600)) }
	// replace puts something else where the flow directory is.
	replace := func(plant func(t *testing.T, in ingress, flow string)) func(*testing.T, ingress, *cds.Submission) {
		return func(t *testing.T, in ingress, s *cds.Submission) {
			flow := in.flow(s.Route)
			must(t, os.Rename(flow, filepath.Join(in.root, "aside")))
			plant(t, in, flow)
		}
	}
	// shared puts a link where the other route's flow directory is. target says
	// where it leads, given this route's flow directory.
	shared := func(target func(flow string) string) func(*testing.T, ingress, *cds.Submission) {
		return func(t *testing.T, in ingress, s *cds.Submission) {
			other := in.flow(otherRoute(s.Route))
			must(t, os.Rename(other, filepath.Join(in.root, "aside")))
			must(t, os.Symlink(target(in.flow(s.Route)), other))
		}
	}
	// early puts a link where the other route's flow directory is, to this
	// flow's sent/ or rejected/ before the device has made it.
	early := func(where string) func(*testing.T, ingress, *cds.Submission) {
		return func(t *testing.T, in ingress, s *cds.Submission) {
			must(t, os.Remove(in.flow(s.Route, where)))
			shared(func(flow string) string { return filepath.Join(filepath.Base(flow), where) })(t, in, s)
		}
	}
	// late makes this flow's sent/ or rejected/ a link that leads to the other
	// route's name only once the device has made the second of the two, with
	// nothing under that name yet.
	late := func(where, second string) func(*testing.T, ingress, *cds.Submission) {
		return func(t *testing.T, in ingress, s *cds.Submission) {
			other := in.flow(otherRoute(s.Route))
			must(t, os.Rename(other, filepath.Join(in.root, "aside")))
			must(t, os.Remove(in.flow(s.Route, where)))
			must(t, os.Remove(in.flow(s.Route, second)))
			must(t, os.Symlink(second+"/../../"+filepath.Base(other), in.flow(s.Route, where)))
		}
	}
	// into makes this flow's sent/ or rejected/ a link to the other flow.
	into := func(where string) func(*testing.T, ingress, *cds.Submission) {
		return func(t *testing.T, in ingress, s *cds.Submission) {
			path := in.flow(s.Route, where)
			must(t, os.Remove(path))
			must(t, os.Symlink("../"+filepath.Base(in.flow(otherRoute(s.Route))), path))
		}
	}
	all := []refusedSubmission{
		{"no limit", cds.CodeConfigInvalid, field(func(s *cds.Submission) { s.MaxPackageSize = 0 })},
		{"a limit over the ceiling", cds.CodeConfigInvalid, field(func(s *cds.Submission) { s.MaxPackageSize = cds.MaxPackageSizeCeiling + 1 })},
		{"no limit and nothing else right", cds.CodeConfigInvalid, field(func(s *cds.Submission) { *s = cds.Submission{} })},
		{"no route", cds.CodeBadRoute, field(func(s *cds.Submission) { s.Route = "" })},
		{"a route in lower case", cds.CodeBadRoute, field(func(s *cds.Submission) { s.Route = "high" })},
		{"a bad route and a bad id", cds.CodeBadRoute, field(func(s *cds.Submission) { s.Route, s.TransferID = "MID", "x" })},
		{"a bad id", cds.CodeBadTransferID, field(func(s *cds.Submission) { s.TransferID = "x" })},
		{"an id that climbs out", cds.CodeBadTransferID, field(func(s *cds.Submission) { s.TransferID = "../" + s.TransferID[3:] })},
		{"a bad id and no spool", cds.CodeBadTransferID, field(func(s *cds.Submission) { s.TransferID, s.Spool = "x", "/nowhere" })},
		{"no spool path", cds.CodeFlowUnavailable, field(func(s *cds.Submission) { s.Spool = "" })},
		{"a spool that is not there", cds.CodeFlowUnavailable, field(func(s *cds.Submission) { s.Spool += "-gone" })},
		{"a spool that is a file", cds.CodeFlowUnavailable, field(func(s *cds.Submission) { s.Spool = s.Package })},
		{"a spool that is a pipe", cds.CodeFlowUnavailable, func(t *testing.T, in ingress, s *cds.Submission) {
			s.Spool = filepath.Join(in.root, "pipe")
			pipe(t, s.Spool)
		}},
		{"no flow and a directory for a package", cds.CodeFlowUnavailable, field(func(s *cds.Submission) {
			s.Spool, s.Package = s.Spool+"-gone", filepath.Dir(s.Package)
		})},
		{"no flow directory", cds.CodeFlowUnavailable, replace(func(*testing.T, ingress, string) {})},
		{"a file for the flow", cds.CodeFlowUnavailable, replace(func(t *testing.T, _ ingress, flow string) { file(t, flow) })},
		{"a pipe for the flow", cds.CodeFlowUnavailable, replace(func(t *testing.T, _ ingress, flow string) { pipe(t, flow) })},
		{"a dangling link for the flow", cds.CodeFlowUnavailable, replace(func(t *testing.T, _ ingress, flow string) { dangling(t, flow) })},
		{"a link to the flow moved aside", cds.CodeFlowUnavailable, replace(func(t *testing.T, in ingress, flow string) {
			must(t, os.Symlink(filepath.Join(in.root, "aside"), flow))
		})},
		{"a relative link to the flow moved aside", cds.CodeFlowUnavailable, replace(func(t *testing.T, _ ingress, flow string) {
			must(t, os.Symlink("../../aside", flow))
		})},
		{"a link to the other flow", cds.CodeFlowUnavailable, replace(func(t *testing.T, in ingress, flow string) {
			other := in.flow(cds.RouteLow)
			if flow == other {
				other = in.flow(cds.RouteHigh)
			}
			must(t, os.Symlink(filepath.Base(other), flow))
		})},

		{"the other flow a link to this one", cds.CodeFlowUnavailable, shared(filepath.Base)},
		{"the other flow an absolute link to this one", cds.CodeFlowUnavailable, shared(func(flow string) string { return flow })},
		{"the other flow a link to this one's sent/", cds.CodeFlowUnavailable, shared(func(flow string) string {
			return filepath.Join(filepath.Base(flow), "sent")
		})},
		{"the other flow a link to this one's rejected/", cds.CodeFlowUnavailable, shared(func(flow string) string {
			return filepath.Join(filepath.Base(flow), "rejected")
		})},
		{"the other flow a link in a circle", cds.CodeFlowUnavailable, func(t *testing.T, in ingress, s *cds.Submission) {
			shared(func(string) string { return filepath.Base(in.flow(otherRoute(s.Route))) })(t, in, s)
		}},
		{"the other flow a link to this one's sent/, not made yet", cds.CodeFlowUnavailable, early("sent")},
		{"the other flow a link to this one's rejected/, not made yet", cds.CodeFlowUnavailable, early("rejected")},
		{"the other flow a link that leads nowhere", cds.CodeFlowUnavailable, shared(func(flow string) string {
			return flow + ".gone"
		})},
		{"the other flow a link through a file", cds.CodeFlowUnavailable, func(t *testing.T, in ingress, s *cds.Submission) {
			write(t, filepath.Join(in.root, "file"), nil)
			shared(func(string) string { return "../file/below" })(t, in, s)
		}},
		{"sent/ a link that leads nowhere", cds.CodeFlowUnavailable, func(t *testing.T, in ingress, s *cds.Submission) {
			path := in.flow(s.Route, "sent")
			must(t, os.Remove(path))
			must(t, os.Symlink("gone", path))
		}},
		{"rejected/ a link that leads nowhere", cds.CodeFlowUnavailable, func(t *testing.T, in ingress, s *cds.Submission) {
			path := in.flow(s.Route, "rejected")
			must(t, os.Remove(path))
			must(t, os.Symlink("gone", path))
		}},
		{"sent/ a link to the other flow once rejected/ is made", cds.CodeFlowUnavailable, late("sent", "rejected")},
		{"rejected/ a link to the other flow once sent/ is made", cds.CodeFlowUnavailable, late("rejected", "sent")},
		{"sent/ a link to the other flow", cds.CodeFlowUnavailable, into("sent")},
		{"rejected/ a link to the other flow", cds.CodeFlowUnavailable, into("rejected")},
		{"one directory for both flows and a pending id", cds.CodeFlowUnavailable, func(t *testing.T, in ingress, s *cds.Submission) {
			shared(filepath.Base)(t, in, s)
			taken("", file)(t, in, s)
		}},

		{"pending", cds.CodeAlreadyPending, taken("", file)},
		{"pending as a directory", cds.CodeAlreadyPending, taken("", directory)},
		{"pending as a dangling link", cds.CodeAlreadyPending, taken("", dangling)},
		{"pending as a pipe", cds.CodeAlreadyPending, taken("", pipe)},
		{"rejected before", cds.CodeAlreadyRejected, taken("rejected", file)},
		{"rejected before, as a dangling link", cds.CodeAlreadyRejected, taken("rejected", dangling)},
		{"submitted before", cds.CodeAlreadySubmitted, taken("sent", file)},
		{"submitted before, as a directory", cds.CodeAlreadySubmitted, taken("sent", directory)},
		{"pending, rejected and submitted", cds.CodeAlreadyPending, func(t *testing.T, in ingress, s *cds.Submission) {
			for _, where := range []string{"", "rejected", "sent"} {
				taken(where, file)(t, in, s)
			}
		}},
		{"rejected and submitted", cds.CodeAlreadyRejected, func(t *testing.T, in ingress, s *cds.Submission) {
			taken("rejected", file)(t, in, s)
			taken("sent", file)(t, in, s)
		}},
		{"pending and a directory for a package", cds.CodeAlreadyPending, func(t *testing.T, in ingress, s *cds.Submission) {
			taken("", file)(t, in, s)
			s.Package = in.packages
		}},
		{"submitted before and a missing package", cds.CodeAlreadySubmitted, func(t *testing.T, in ingress, s *cds.Submission) {
			taken("sent", file)(t, in, s)
			s.Package += "-gone"
		}},

		{"a link to the package", cds.CodeNotRegular, instead(func(t *testing.T, in ingress, path string) {
			must(t, os.Symlink(filepath.Join(in.packages, "package-1"), path))
		})},
		{"a dangling link for a package", cds.CodeNotRegular, instead(func(t *testing.T, _ ingress, path string) { dangling(t, path) })},
		{"a directory for a package", cds.CodeNotRegular, instead(func(t *testing.T, _ ingress, path string) { directory(t, path) })},
		{"a pipe for a package", cds.CodeNotRegular, instead(func(t *testing.T, _ ingress, path string) { pipe(t, path) })},
		{"a device for a package", cds.CodeNotRegular, field(func(s *cds.Submission) { s.Package = "/dev/null" })},

		{"an empty package", cds.CodePackageEmpty, rewrite(nil, 0)},
		{"an empty package declared full", cds.CodePackageEmpty, rewrite(nil, 10)},
		{"a file that says nothing of its length", cds.CodePackageEmpty, field(func(s *cds.Submission) { s.Package = "/proc/version" })},
		{"one byte over the limit", cds.CodePackageOverLimit, rewrite(content(1, 4097), 4097)},
		{"over the limit, declared within it", cds.CodePackageOverLimit, rewrite(content(1, 4097), 4096)},
		{"one byte over the ceiling", cds.CodePackageOverLimit, func(t *testing.T, _ ingress, s *cds.Submission) {
			s.Size, s.MaxPackageSize = cds.MaxPackageSizeCeiling+1, cds.MaxPackageSizeCeiling
			write(t, s.Package, nil)
			must(t, os.Truncate(s.Package, int64(cds.MaxPackageSizeCeiling)+1))
		}},
		{"shorter than declared", cds.CodeSizeMismatch, field(func(s *cds.Submission) { s.Size++ })},
		{"longer than declared", cds.CodeSizeMismatch, field(func(s *cds.Submission) { s.Size-- })},
		{"declared empty", cds.CodeSizeMismatch, field(func(s *cds.Submission) { s.Size = 0 })},
		{"declared enormous", cds.CodeSizeMismatch, field(func(s *cds.Submission) { s.Size = 1 << 63 })},
		{"gives fewer bytes than it reports", cds.CodeSizeMismatch, field(func(s *cds.Submission) {
			s.Package, s.Size = shortFile, 4096
		})},
	}
	return all
}

func TestSubmitRefuses(t *testing.T) {
	info, err := os.Lstat(shortFile)
	if err != nil || info.Size() != 4096 || len(read(t, shortFile)) >= 4096 {
		t.Fatalf("%s is not a file that reports 4096 bytes and gives fewer: %v", shortFile, err)
	}
	for _, route := range []cds.Route{cds.RouteHigh, cds.RouteLow} {
		for _, c := range refusedSubmissions() {
			t.Run(string(route)+" "+c.name, func(t *testing.T) {
				in := newIngress(t)
				s := in.submission(t, route, 1, content(1, 400))
				c.spoil(t, in, &s)
				before := snapshot(t, in.root)

				got, err := cds.Submit(s)
				wantRefusal(t, err, c.code)
				if got != (cds.Submitted{}) {
					t.Errorf("a refused submission says %+v", got)
				}
				after := snapshot(t, in.root)
				if s.Package == shortFile {
					// A file that changes while it is read may cause a
					// temporary file that comes and goes.
					after, before = withoutDirectoryTimes(after), withoutDirectoryTimes(before)
				}
				if after != before {
					t.Errorf("a refused submission changed the bench:\n%s\nbefore:\n%s", after, before)
				}
			})
		}
	}
}

// An empty spool path names no directory, also when the working directory holds
// flow directories.
func TestSubmitWithoutSpoolPathUsesNoDirectory(t *testing.T) {
	in := newIngress(t)
	s := in.submission(t, cds.RouteHigh, 1, content(1, 10))
	t.Chdir(in.spool)
	s.Spool = ""
	before := snapshot(t, in.root)
	_, err := cds.Submit(s)
	wantRefusal(t, err, cds.CodeFlowUnavailable)
	if snapshot(t, in.root) != before {
		t.Error("something changed")
	}
}

// The spool may be reached through links, and ".." in its path means what the
// system takes it to mean: the directory above where the link leads.
func TestSubmitThroughLinks(t *testing.T) {
	in := newIngress(t)
	link := filepath.Join(in.root, "link")
	must(t, os.Symlink(in.spool, link))
	below := filepath.Join(in.root, "elsewhere-link")
	mkdir(t, filepath.Join(in.spool, "below"))
	must(t, os.Symlink(filepath.Join(in.spool, "below"), below))
	for n, spool := range []string{link, below + "/..", in.spool + "/"} {
		s := in.submission(t, cds.RouteHigh, n, content(n, 20))
		s.Spool = spool
		if _, err := cds.Submit(s); err != nil {
			t.Fatalf("through %s: %v", spool, err)
		}
		holds(t, in.flow(cds.RouteHigh, transferID(n)+".pkg"), content(n, 20))
		got, err := cds.TransferStatus(spool, cds.RouteHigh, transferID(n))
		if err != nil || got != cds.StatusPending {
			t.Fatalf("status through %s: %q, %v", spool, got, err)
		}
	}
}

func TestSubmitFaults(t *testing.T) {
	for _, c := range []struct {
		name  string
		spoil func(t *testing.T, in ingress, s *cds.Submission)
	}{
		{"a package that is not there", func(_ *testing.T, _ ingress, s *cds.Submission) { s.Package += "-gone" }},
		{"no package path", func(_ *testing.T, _ ingress, s *cds.Submission) { s.Package = "" }},
		{"a package below a file", func(_ *testing.T, _ ingress, s *cds.Submission) { s.Package += "/file" }},
		{"sent/ leading out of the flow", func(t *testing.T, in ingress, s *cds.Submission) {
			sent := in.flow(s.Route, "sent")
			must(t, os.Remove(sent), os.Symlink(in.flow(cds.RouteLow, "sent"), sent))
		}},
		{"rejected/ leading out of the flow", func(t *testing.T, in ingress, s *cds.Submission) {
			rejected := in.flow(s.Route, "rejected")
			must(t, os.Remove(rejected), os.Symlink("../route-low/rejected", rejected))
		}},
		{"a temporary name that cannot be freed", func(t *testing.T, in ingress, s *cds.Submission) {
			mkdir(t, in.flow(s.Route, "."+s.TransferID+".pkg.stp.tmp", "kept"))
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			in := newIngress(t)
			s := in.submission(t, cds.RouteHigh, 1, content(1, 40))
			c.spoil(t, in, &s)
			before := snapshot(t, in.root)
			got, err := cds.Submit(s)
			wantFault(t, err)
			if got != (cds.Submitted{}) {
				t.Errorf("a fault says %+v", got)
			}
			if snapshot(t, in.root) != before {
				t.Error("a fault changed the bench")
			}
		})
	}
}

// What an earlier run left under the temporary name is replaced, never followed,
// and a sent/ that is no directory holds nothing.
func TestSubmitOverLeftovers(t *testing.T) {
	in := newIngress(t)
	outside := filepath.Join(in.root, "outside")
	write(t, outside, []byte("outside"))
	for n, plant := range []func(path string){
		func(path string) { write(t, path, content(9, 9000)) },
		func(path string) { must(t, os.Symlink(outside, path)) },
		func(path string) { must(t, os.Link(outside, path)) },
		func(path string) { must(t, syscall.Mkfifo(path, 0o600)) },
		func(path string) { mkdir(t, path) },
	} {
		data := content(n, 50)
		s := in.submission(t, cds.RouteHigh, n, data)
		plant(in.flow(cds.RouteHigh, "."+transferID(n)+".pkg.stp.tmp"))
		if _, err := cds.Submit(s); err != nil {
			t.Fatalf("leftover %d: %v", n, err)
		}
		holds(t, in.flow(cds.RouteHigh, transferID(n)+".pkg"), data)
		holds(t, outside, []byte("outside"))
	}
	if names := entries(t, in.flow(cds.RouteHigh)); len(names) != 5+2 {
		t.Errorf("the flow holds %q", names)
	}

	must(t, os.Remove(in.flow(cds.RouteLow, "sent")))
	write(t, in.flow(cds.RouteLow, "sent"), nil)
	must(t, os.Remove(in.flow(cds.RouteLow, "rejected")))
	if _, err := cds.Submit(in.submission(t, cds.RouteLow, 20, content(1, 5))); err != nil {
		t.Fatalf("a flow without sent/ and rejected/: %v", err)
	}
}

// Of many submissions of one transfer at once, exactly one is made, and the
// flow holds that one.
func TestSubmitOnce(t *testing.T) {
	in := newIngress(t)
	for round := range 20 {
		const submitters = 8
		var (
			wait    sync.WaitGroup
			results [submitters]error
			wanted  [submitters][]byte
		)
		for i := range submitters {
			wanted[i] = content(i, 2000+i)
			path := filepath.Join(in.packages, "once-"+transferID(round*100+i))
			write(t, path, wanted[i])
			s := cds.Submission{
				Spool: in.spool, Route: cds.RouteHigh, TransferID: transferID(round), Package: path,
				Size: uint64(len(wanted[i])), MaxPackageSize: 4096,
			}
			wait.Go(func() { _, results[i] = cds.Submit(s) })
		}
		wait.Wait()
		winner := -1
		for i, err := range results {
			if err == nil {
				if winner >= 0 {
					t.Fatalf("round %d: two submissions were made", round)
				}
				winner = i
				continue
			}
			wantRefusal(t, err, cds.CodeAlreadyPending)
		}
		if winner < 0 {
			t.Fatalf("round %d: no submission was made", round)
		}
		holds(t, in.flow(cds.RouteHigh, transferID(round)+".pkg"), wanted[winner]) //nolint:gosec // winner was checked above.
	}
	for _, name := range entries(t, in.flow(cds.RouteHigh)) {
		if bytes.HasSuffix([]byte(name), []byte(".tmp")) {
			t.Errorf("a temporary file is left: %s", name)
		}
	}
}
