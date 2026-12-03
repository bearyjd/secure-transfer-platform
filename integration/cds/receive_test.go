package cds_test

import (
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"

	"github.com/bearyjd/secure-transfer-platform/integration/cds"
)

func receive(t testing.TB, r cds.Reception) cds.Report {
	t.Helper()
	report, err := cds.Receive(r)
	if err != nil {
		t.Fatal(err)
	}
	return report
}

func TestReceive(t *testing.T) {
	e := newEgress(t)
	first, second := content(1, 3000), content(2, 1)
	// Planted out of order; reported in order.
	nameB := e.plant(t, 2, second)
	nameA := e.plant(t, 1, first)

	got := receive(t, e.reception())
	want := cds.Report{Received: []cds.ReceivedPackage{{Name: nameA, Size: 3000}, {Name: nameB, Size: 1}}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v, want %+v", got, want)
	}
	holds(t, filepath.Join(e.dest, nameA), first)
	holds(t, filepath.Join(e.dest, nameB), second)
	for dir, names := range map[string][]string{e.spool: {}, e.dest: {nameA, nameB}, e.quarantine: {}} {
		if got := entries(t, dir); !slices.Equal(got, names) {
			t.Errorf("%s holds %q, want %q", filepath.Base(dir), got, names)
		}
	}
	info, err := os.Lstat(filepath.Join(e.dest, nameA))
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm&^0o600 != 0 {
		t.Errorf("a received package has mode %o, want 0600 less the umask", perm)
	}
	if again := receive(t, e.reception()); !reflect.DeepEqual(again, cds.Report{}) {
		t.Errorf("a second run reports %+v", again)
	}
}

// What is received is the receiver's own copy: whoever still has the spool's
// file open changes nothing in the destination.
func TestReceiveMakesItsOwnFile(t *testing.T) {
	e := newEgress(t)
	data := content(1, 100)
	name := e.plant(t, 1, data)
	held, err := os.OpenFile(filepath.Join(e.spool, name), os.O_WRONLY, 0) //nolint:gosec // A file the test made.
	if err != nil {
		t.Fatal(err)
	}
	receive(t, e.reception())
	_, err = held.Write(content(2, 200))
	must(t, err, held.Close())
	holds(t, filepath.Join(e.dest, name), data)
}

func TestReceiveOutcomes(t *testing.T) {
	e := newEgress(t)
	outside := filepath.Join(e.root, "outside")
	write(t, outside, content(7, 600))
	at := func(dir, name string) string { return filepath.Join(dir, name) }

	received := e.plant(t, 1, content(1, 4096))
	duplicate := e.plant(t, 2, content(2, 500))
	write(t, at(e.dest, duplicate), content(2, 500))
	empty := e.plant(t, 3, nil)
	over := e.plant(t, 4, content(4, 4097))
	write(t, at(e.dest, over), content(4, 4097))
	shorter := e.plant(t, 5, content(5, 300))
	write(t, at(e.dest, shorter), content(5, 299))
	lastByte := e.plant(t, 6, content(6, 4000))
	changed := content(6, 4000)
	changed[3999]++
	write(t, at(e.dest, lastByte), changed)
	linked := transferID(7) + ".pkg"
	must(t, os.Symlink(outside, at(e.spool, linked)))
	directory := transferID(8) + ".pkg"
	mkdir(t, at(e.spool, directory+"/inner"))
	write(t, at(e.spool, directory+"/inner/file"), []byte("inside"))
	pipe := transferID(9) + ".pkg"
	must(t, syscall.Mkfifo(at(e.spool, pipe), 0o600))
	throughLink := e.plant(t, 10, content(10, 40))
	write(t, at(e.root, "identical"), content(10, 40))
	must(t, os.Symlink(at(e.root, "identical"), at(e.dest, throughLink)))
	onDirectory := e.plant(t, 11, content(11, 40))
	mkdir(t, at(e.dest, onDirectory))
	emptyThere := e.plant(t, 12, content(12, 40))
	write(t, at(e.dest, emptyThere), nil)
	dangling := transferID(13) + ".pkg"
	must(t, os.Symlink(outside+".gone", at(e.spool, dangling)))
	long := strings.Repeat("n", 251) + ".pkg"
	hostile := "a \"quoted\"\nname <&>.pkg"
	badNames := []string{"Zeta.pkg", long, hostile, "report.pkg", strings.ToUpper(transferID(14)) + ".pkg"}
	for _, name := range badNames {
		write(t, at(e.spool, name), []byte(name))
	}
	ignoredNames := []string{".hidden", ".tmp", "report.tmp", "." + transferID(15) + ".pkg", transferID(15) + ".pkg.tmp"}
	for _, name := range ignoredNames {
		write(t, at(e.spool, name), []byte("unfinished"))
	}
	mkdir(t, at(e.spool, ".partial"))
	write(t, at(e.spool, ".partial/"+transferID(16)+".pkg"), []byte("part"))
	destBefore := snapshot(t, e.dest)

	got := receive(t, e.reception())

	refused := map[string]cds.Code{
		empty: cds.CodePackageEmpty, over: cds.CodePackageOverLimit, shorter: cds.CodeConflict,
		lastByte: cds.CodeConflict, linked: cds.CodeNotRegular, directory: cds.CodeNotRegular, pipe: cds.CodeNotRegular,
		throughLink: cds.CodeConflict, onDirectory: cds.CodeConflict, emptyThere: cds.CodeConflict,
		dangling: cds.CodeNotRegular,
	}
	for _, name := range badNames {
		refused[name] = cds.CodeBadName
	}
	if want := []cds.ReceivedPackage{{Name: received, Size: 4096}}; !slices.Equal(got.Received, want) {
		t.Errorf("received %+v, want %+v", got.Received, want)
	}
	if want := []string{duplicate}; !slices.Equal(got.Duplicates, want) {
		t.Errorf("duplicates %q, want %q", got.Duplicates, want)
	}
	var names []string
	stored := map[string]bool{}
	for _, r := range got.Refused {
		names = append(names, r.Name)
		if r.Code != refused[r.Name] {
			t.Errorf("%q refused with %s, want %s", r.Name, r.Code, refused[r.Name])
		}
		if stored[r.StoredAs] || strings.HasSuffix(r.StoredAs, ".pkg") || strings.HasPrefix(r.StoredAs, ".") {
			t.Errorf("%q is stored as %q", r.Name, r.StoredAs)
		}
		stored[r.StoredAs] = true
		if _, err := os.Lstat(at(e.quarantine, r.StoredAs)); err != nil {
			t.Errorf("%q: %v", r.Name, err)
		}
		switch r.Name {
		case linked:
			if target, err := os.Readlink(at(e.quarantine, r.StoredAs)); err != nil || target != outside {
				t.Errorf("the link is stored as a link to %q, %v", target, err)
			}
		case directory:
			holds(t, at(e.quarantine, r.StoredAs+"/inner/file"), []byte("inside"))
		case over:
			holds(t, at(e.quarantine, r.StoredAs), content(4, 4097))
		case long, hostile:
			holds(t, at(e.quarantine, r.StoredAs), []byte(r.Name))
		}
	}
	if want := slices.Sorted(func(yield func(string) bool) {
		for name := range refused {
			if !yield(name) {
				return
			}
		}
	}); !slices.Equal(names, want) {
		t.Errorf("refused %q, want %q", names, want)
	}
	if got := entries(t, e.quarantine); len(got) != len(refused) {
		t.Errorf("the quarantine holds %q", got)
	}
	want := append(slices.Clone(ignoredNames), ".partial")
	slices.Sort(want)
	if got := entries(t, e.spool); !slices.Equal(got, want) {
		t.Errorf("the spool holds %q, want %q", got, want)
	}
	// The destination gains the received package and changes in nothing else.
	must(t, os.Remove(at(e.dest, received)))
	if after := snapshot(t, e.dest); withoutDirectoryTimes(after) != withoutDirectoryTimes(destBefore) {
		t.Errorf("the destination changed:\n%s\nbefore:\n%s", after, destBefore)
	}
	holds(t, outside, content(7, 600))
}

func TestReceiveReplacesNothingInQuarantine(t *testing.T) {
	e := newEgress(t)
	packageName := transferID(1) + ".pkg"
	kept := []string{"report.pkg", "entry.1.quarantined", "entry.3.quarantined", packageName + ".1.quarantined"}
	for _, name := range kept {
		write(t, filepath.Join(e.quarantine, name), []byte("kept "+name))
	}
	mkdir(t, filepath.Join(e.quarantine, "entry.2.quarantined"))
	stored := map[string]string{}
	for round := range 3 {
		data := []byte("refused " + strconv.Itoa(round))
		for _, name := range []string{"report.pkg", "other.pkg"} {
			write(t, filepath.Join(e.spool, name), data)
		}
		write(t, filepath.Join(e.spool, packageName), data)
		write(t, filepath.Join(e.dest, packageName), []byte("different"))
		got := receive(t, e.reception())
		if len(got.Refused) != 3 {
			t.Fatalf("round %d: %+v", round, got)
		}
		for _, r := range got.Refused {
			if _, twice := stored[r.StoredAs]; twice || slices.Contains(kept, r.StoredAs) {
				t.Fatalf("round %d: %q is stored as %q, which was taken", round, r.Name, r.StoredAs)
			}
			stored[r.StoredAs] = string(data)
			if r.Name == packageName && !strings.HasPrefix(r.StoredAs, packageName+".") {
				t.Errorf("a package is stored as %q, which does not say which it was", r.StoredAs)
			}
		}
	}
	for name, data := range stored {
		holds(t, filepath.Join(e.quarantine, name), []byte(data))
	}
	for _, name := range kept {
		holds(t, filepath.Join(e.quarantine, name), []byte("kept "+name))
	}
}

func TestReceiveLimit(t *testing.T) {
	for _, limit := range []uint64{0, cds.MaxPackageSizeCeiling + 1} {
		e := newEgress(t)
		e.plant(t, 1, content(1, 1))
		r := e.reception()
		r.MaxPackageSize = limit
		// The limit is checked before the directories.
		for _, spool := range []string{e.spool, e.spool + "-gone"} {
			r.Spool = spool
			before := snapshot(t, e.root)
			_, err := cds.Receive(r)
			wantRefusal(t, err, cds.CodeConfigInvalid)
			if snapshot(t, e.root) != before {
				t.Error("something changed")
			}
		}
	}
	e := newEgress(t)
	name := transferID(1) + ".pkg"
	write(t, filepath.Join(e.spool, name), nil)
	must(t, os.Truncate(filepath.Join(e.spool, name), int64(cds.MaxPackageSizeCeiling)))
	over := transferID(2) + ".pkg"
	write(t, filepath.Join(e.spool, over), nil)
	must(t, os.Truncate(filepath.Join(e.spool, over), int64(cds.MaxPackageSizeCeiling)+1))
	r := e.reception()
	r.MaxPackageSize = cds.MaxPackageSizeCeiling
	got := receive(t, r)
	if len(got.Received) != 1 || got.Received[0].Size != cds.MaxPackageSizeCeiling || len(got.Refused) != 1 ||
		got.Refused[0].Code != cds.CodePackageOverLimit {
		t.Errorf("at and over the ceiling: %+v", got)
	}
}

func TestReceiveUnavailable(t *testing.T) {
	type change func(e egress, r *cds.Reception)
	set := map[cds.Code]func(r *cds.Reception, path string){
		cds.CodeSpoolUnavailable:      func(r *cds.Reception, path string) { r.Spool = path },
		cds.CodeDestUnavailable:       func(r *cds.Reception, path string) { r.Dest = path },
		cds.CodeQuarantineUnavailable: func(r *cds.Reception, path string) { r.Quarantine = path },
	}
	type refusal struct {
		name   string
		code   cds.Code
		change change
	}
	var cases []refusal
	for code, to := range set {
		for what, path := range map[string]string{
			"no path": "", "missing": "missing", "below nothing": "missing/deeper", "a file": "file",
			"a link to a file": "to-file", "a dangling link": "dangling", "a pipe": "pipe",
		} {
			cases = append(cases, refusal{string(code) + " " + what, code, func(e egress, r *cds.Reception) {
				if path != "" {
					path = filepath.Join(e.root, path)
				}
				to(r, path)
			}})
		}
	}
	missing := func(e egress) string { return filepath.Join(e.root, "missing") }
	cases = append(cases,
		refusal{"all missing", cds.CodeSpoolUnavailable, func(e egress, r *cds.Reception) {
			r.Spool, r.Dest, r.Quarantine = missing(e), missing(e), missing(e)
		}},
		refusal{"destination and quarantine missing", cds.CodeDestUnavailable, func(e egress, r *cds.Reception) {
			r.Dest, r.Quarantine = missing(e), missing(e)
		}},
		// A directory missing is said before two that are one.
		refusal{"one directory for two, and no quarantine", cds.CodeQuarantineUnavailable, func(e egress, r *cds.Reception) {
			r.Dest, r.Quarantine = r.Spool, missing(e)
		}},
	)
	// Directories that are, hold or lie in one another.
	inside := func(dir string, names ...string) string {
		return filepath.Join(append([]string{dir}, names...)...)
	}
	sub := func(t *testing.T, path string) string { mkdir(t, path); return path }
	overlaps := map[string]struct {
		code   cds.Code
		change func(t *testing.T, e egress, r *cds.Reception)
	}{
		"the spool as destination": {cds.CodeDestUnavailable, func(_ *testing.T, e egress, r *cds.Reception) { r.Dest = e.spool }},
		"the spool by a link": {cds.CodeDestUnavailable, func(t *testing.T, e egress, r *cds.Reception) {
			r.Dest = inside(e.root, "alias")
			must(t, os.Symlink(e.spool, r.Dest))
		}},
		"the spool by dots": {cds.CodeDestUnavailable, func(_ *testing.T, e egress, r *cds.Reception) { r.Dest = e.dest + "/../spool" }},
		"a destination in the spool": {cds.CodeDestUnavailable, func(t *testing.T, e egress, r *cds.Reception) {
			r.Dest = sub(t, inside(e.spool, "dest"))
		}},
		"an ignored destination in the spool": {cds.CodeDestUnavailable, func(t *testing.T, e egress, r *cds.Reception) {
			r.Dest = sub(t, inside(e.spool, ".partial", "dest"))
		}},
		"a destination in the spool behind a link": {cds.CodeDestUnavailable, func(t *testing.T, e egress, r *cds.Reception) {
			sub(t, inside(e.spool, "dest"))
			r.Dest = inside(e.root, "alias")
			must(t, os.Symlink(inside(e.spool, "dest"), r.Dest))
		}},
		"a destination reached by dots after a link": {cds.CodeDestUnavailable, func(t *testing.T, e egress, r *cds.Reception) {
			// alias/.. is the spool, whatever the words say.
			sub(t, inside(e.spool, "below"))
			must(t, os.Symlink(inside(e.spool, "below"), inside(e.root, "alias")))
			r.Dest = inside(e.root, "alias") + "/.."
		}},
		"a spool in the destination": {cds.CodeDestUnavailable, func(_ *testing.T, e egress, r *cds.Reception) { r.Dest = e.root }},
		"the spool as quarantine":    {cds.CodeQuarantineUnavailable, func(_ *testing.T, e egress, r *cds.Reception) { r.Quarantine = e.spool }},
		"the destination as quarantine": {cds.CodeQuarantineUnavailable, func(_ *testing.T, e egress, r *cds.Reception) {
			r.Quarantine = e.dest
		}},
		"a quarantine in the spool": {cds.CodeQuarantineUnavailable, func(t *testing.T, e egress, r *cds.Reception) {
			r.Quarantine = sub(t, inside(e.spool, "quarantine"))
		}},
		"a quarantine in the destination": {cds.CodeQuarantineUnavailable, func(t *testing.T, e egress, r *cds.Reception) {
			r.Quarantine = sub(t, inside(e.dest, "quarantine"))
		}},
		"a destination in the quarantine": {cds.CodeQuarantineUnavailable, func(t *testing.T, e egress, r *cds.Reception) {
			r.Dest = sub(t, inside(e.quarantine, "dest"))
		}},
		"a spool in the quarantine": {cds.CodeQuarantineUnavailable, func(_ *testing.T, e egress, r *cds.Reception) { r.Quarantine = e.root }},
	}
	run := func(t *testing.T, code cds.Code, prepare func(t *testing.T, e egress, r *cds.Reception)) {
		e := newEgress(t)
		write(t, filepath.Join(e.root, "file"), nil)
		must(t, os.Symlink("file", filepath.Join(e.root, "to-file")),
			os.Symlink("gone", filepath.Join(e.root, "dangling")),
			syscall.Mkfifo(filepath.Join(e.root, "pipe"), 0o600))
		e.plant(t, 1, content(1, 10))
		write(t, filepath.Join(e.spool, "bad.pkg"), []byte("bad"))
		write(t, filepath.Join(e.dest, transferID(1)+".pkg"), content(1, 10))
		r := e.reception()
		prepare(t, e, &r)
		before := snapshot(t, e.root)
		got, err := cds.Receive(r)
		wantRefusal(t, err, code)
		if !reflect.DeepEqual(got, cds.Report{}) {
			t.Errorf("a refused run reports %+v", got)
		}
		if snapshot(t, e.root) != before {
			t.Error("a refused run changed something")
		}
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			run(t, c.code, func(_ *testing.T, e egress, r *cds.Reception) { c.change(e, r) })
		})
	}
	for name, c := range overlaps {
		t.Run(name, func(t *testing.T) { run(t, c.code, c.change) })
	}
}

// An empty path names no directory, also when the working directory is one that
// would do.
func TestReceiveWithoutPathUsesNoDirectory(t *testing.T) {
	e := newEgress(t)
	e.plant(t, 1, content(1, 10))
	t.Chdir(e.spool)
	r := e.reception()
	r.Spool = ""
	_, err := cds.Receive(r)
	wantRefusal(t, err, cds.CodeSpoolUnavailable)
}

// A directory beside another whose name starts with the other's is separate.
func TestReceiveNamesThatStartAlike(t *testing.T) {
	e := newEgress(t)
	r := e.reception()
	r.Dest, r.Quarantine = e.spool+"-dest", e.spool+"-quarantine"
	mkdir(t, r.Dest, r.Quarantine)
	name := e.plant(t, 1, content(1, 10))
	receive(t, r)
	holds(t, filepath.Join(r.Dest, name), content(1, 10))
}

// What a run that was stopped left behind does not stop the next one.
func TestReceiveAfterAStoppedRun(t *testing.T) {
	e := newEgress(t)
	temporary := func(name string) string { return filepath.Join(e.dest, "."+name+".stp.tmp") }
	// Stopped while copying: part of a copy is there.
	copying := e.plant(t, 1, content(1, 900))
	write(t, temporary(copying), content(1, 100))
	// Stopped after the link: the copy has both names.
	linked := e.plant(t, 2, content(2, 900))
	write(t, temporary(linked), content(2, 900))
	must(t, os.Link(temporary(linked), filepath.Join(e.dest, linked)))
	// A temporary file that is not the destination's file is not this
	// duplicate's to remove.
	other := e.plant(t, 3, content(3, 900))
	write(t, filepath.Join(e.dest, other), content(3, 900))
	write(t, temporary(other), content(3, 100))
	// A link under the temporary name is replaced, never followed.
	outside := filepath.Join(e.root, "outside")
	write(t, outside, []byte("outside"))
	throughLink := e.plant(t, 4, content(4, 900))
	must(t, os.Symlink(outside, temporary(throughLink)))

	got := receive(t, e.reception())
	want := cds.Report{
		Received:   []cds.ReceivedPackage{{Name: copying, Size: 900}, {Name: throughLink, Size: 900}},
		Duplicates: []string{linked, other},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v, want %+v", got, want)
	}
	wantNames := []string{"." + other + ".stp.tmp", copying, linked, other, throughLink}
	if got := entries(t, e.dest); !slices.Equal(got, wantNames) {
		t.Errorf("the destination holds %q, want %q", got, wantNames)
	}
	holds(t, filepath.Join(e.dest, copying), content(1, 900))
	holds(t, filepath.Join(e.dest, linked), content(2, 900))
	holds(t, filepath.Join(e.dest, throughLink), content(4, 900))
	holds(t, outside, []byte("outside"))
}

// An entry that cannot be handled is a fault. It stays, the others are handled,
// and the report says what was done.
func TestReceiveFaultKeepsTheEntry(t *testing.T) {
	e := newEgress(t)
	first := e.plant(t, 1, content(1, 10))
	stuck := e.plant(t, 2, content(2, 10))
	last := e.plant(t, 3, content(3, 10))
	mkdir(t, filepath.Join(e.dest, "."+stuck+".stp.tmp", "kept"))
	write(t, filepath.Join(e.spool, "bad.pkg"), []byte("bad"))

	got, err := cds.Receive(e.reception())
	wantFault(t, err)
	if !strings.Contains(err.Error(), stuck) {
		t.Errorf("the fault %q does not name the entry", err)
	}
	if want := []cds.ReceivedPackage{{Name: first, Size: 10}, {Name: last, Size: 10}}; !slices.Equal(got.Received, want) {
		t.Errorf("received %+v, want %+v", got.Received, want)
	}
	if len(got.Refused) != 1 || got.Refused[0].Name != "bad.pkg" {
		t.Errorf("refused %+v", got.Refused)
	}
	holds(t, filepath.Join(e.spool, stuck), content(2, 10))
	if got := entries(t, e.spool); !slices.Equal(got, []string{stuck}) {
		t.Errorf("the spool holds %q", got)
	}
	// Put right, it is received, once.
	must(t, os.RemoveAll(filepath.Join(e.dest, "."+stuck+".stp.tmp")))
	again := receive(t, e.reception())
	if want := []cds.ReceivedPackage{{Name: stuck, Size: 10}}; !slices.Equal(again.Received, want) {
		t.Errorf("put right: %+v", again)
	}
}

// otherFileSystem returns a new directory on a file system that is not the one
// of near.
func otherFileSystem(t *testing.T, near string) string {
	t.Helper()
	dir, err := os.MkdirTemp("/dev/shm", "stp-cds-test-")
	if err != nil {
		t.Fatalf("this test needs /dev/shm: %v", err)
	}
	t.Cleanup(func() { must(t, os.RemoveAll(dir)) })
	device := func(path string) uint64 {
		var s syscall.Stat_t
		must(t, syscall.Stat(path, &s))
		return uint64(s.Dev) //nolint:unconvert // Dev is narrower on some systems.
	}
	if device(dir) == device(near) {
		t.Fatalf("this test needs %s and /dev/shm on different file systems", near)
	}
	return dir
}

func TestReceiveToAnotherFileSystem(t *testing.T) {
	e := newEgress(t)
	r := e.reception()
	r.Dest = otherFileSystem(t, e.spool)
	name := e.plant(t, 1, content(1, 2000))
	got := receive(t, r)
	if len(got.Received) != 1 {
		t.Fatalf("got %+v", got)
	}
	holds(t, filepath.Join(r.Dest, name), content(1, 2000))
}

// A quarantine on another file system cannot take the entry itself: it stays in
// the spool and nothing is lost or accepted.
func TestReceiveQuarantineOnAnotherFileSystem(t *testing.T) {
	e := newEgress(t)
	r := e.reception()
	r.Quarantine = otherFileSystem(t, e.spool)
	write(t, filepath.Join(e.spool, "bad.pkg"), []byte("bad"))
	empty := e.plant(t, 1, nil)
	good := e.plant(t, 2, content(2, 10))
	got, err := cds.Receive(r)
	wantFault(t, err)
	if len(got.Refused) != 0 || len(got.Received) != 1 || got.Received[0].Name != good {
		t.Errorf("got %+v", got)
	}
	if names := entries(t, e.spool); !slices.Equal(names, []string{empty, "bad.pkg"}) {
		t.Errorf("the spool holds %q", names)
	}
	if names := entries(t, r.Quarantine); len(names) != 0 {
		t.Errorf("the quarantine holds %q", names)
	}
	if names := entries(t, e.dest); !slices.Equal(names, []string{good}) {
		t.Errorf("the destination holds %q", names)
	}
}

// Receivers of one spool at once take each entry exactly once.
func TestReceiveAtOnce(t *testing.T) {
	e := newEgress(t)
	for round := range 5 {
		const packages, receivers = 20, 6
		var want []string
		for i := range packages {
			want = append(want, e.plant(t, round*100+i, content(i, 3000)))
		}
		var (
			wait    sync.WaitGroup
			reports [receivers]cds.Report
			errs    [receivers]error
		)
		for i := range receivers {
			r := e.reception()
			if i%2 == 1 {
				// The same directories by other names lock the same.
				r.Spool += "/."
				r.Dest += "/."
			}
			wait.Go(func() { reports[i], errs[i] = cds.Receive(r) })
		}
		wait.Wait()
		var taken []string
		for i, report := range reports {
			if errs[i] != nil {
				t.Fatalf("round %d: %v", round, errs[i])
			}
			if len(report.Duplicates)+len(report.Refused) != 0 {
				t.Fatalf("round %d: %+v", round, report)
			}
			for _, p := range report.Received {
				taken = append(taken, p.Name)
			}
		}
		slices.Sort(taken)
		if !slices.Equal(taken, want) {
			t.Fatalf("round %d: received %q, want %q", round, taken, want)
		}
	}
}

// Two receivers whose directories cross do not wait for each other for ever.
func TestReceiveCrosswise(t *testing.T) {
	root := t.TempDir()
	a, b := filepath.Join(root, "a"), filepath.Join(root, "b")
	qa, qb := filepath.Join(root, "qa"), filepath.Join(root, "qb")
	mkdir(t, a, b, qa, qb)
	var wait sync.WaitGroup
	errs := make(chan error, 200)
	for _, r := range []cds.Reception{
		{Spool: a, Dest: b, Quarantine: qa, MaxPackageSize: 10},
		{Spool: b, Dest: a, Quarantine: qb, MaxPackageSize: 10},
	} {
		wait.Go(func() {
			for range 100 {
				_, err := cds.Receive(r)
				errs <- err
			}
		})
	}
	wait.Wait()
	close(errs)
	for err := range errs {
		must(t, err)
	}
}

// Whatever one entry is called and holds, receive puts it in exactly one place,
// unchanged, and only a package within the limit reaches the destination.
func FuzzReceive(f *testing.F) {
	f.Add(transferID(1)+".pkg", []byte("package"), false, []byte(nil))
	f.Add(transferID(1)+".pkg", []byte("package"), true, []byte("package"))
	f.Add(transferID(1)+".pkg", []byte("package"), true, []byte("other"))
	f.Add(transferID(1)+".pkg", []byte(nil), false, []byte(nil))
	f.Add(transferID(1)+".pkg", content(1, 65), false, []byte(nil))
	f.Add("report.pkg", []byte("x"), false, []byte(nil))
	f.Add(".partial", []byte("x"), false, []byte(nil))
	f.Add("x.tmp", []byte("x"), true, []byte("x"))
	f.Fuzz(func(t *testing.T, name string, data []byte, taken bool, there []byte) {
		const limit = 64
		// Make the name one that a directory can hold.
		name = strings.NewReplacer("/", "_", "\x00", "_").Replace(name)
		if len(name) > 200 {
			name = name[:200]
		}
		if name == "" || name == "." || name == ".." {
			name = "dots" + name
		}
		e := newEgress(t)
		write(t, filepath.Join(e.spool, name), data)
		if taken {
			write(t, filepath.Join(e.dest, name), there)
		}
		r := e.reception()
		r.MaxPackageSize = limit
		got := receive(t, r)

		_, nameErr := cds.ParsePackageName(name)
		ignore := strings.HasPrefix(name, ".") || strings.HasSuffix(name, ".tmp")
		var code cds.Code
		duplicate := false
		switch {
		case ignore:
		case nameErr != nil:
			code = cds.CodeBadName
		case len(data) == 0:
			code = cds.CodePackageEmpty
		case len(data) > limit:
			code = cds.CodePackageOverLimit
		case taken && string(there) == string(data):
			duplicate = true
		case taken:
			code = cds.CodeConflict
		}
		destination := func() {
			if taken {
				holds(t, filepath.Join(e.dest, name), there)
			} else if names := entries(t, e.dest); len(names) != 0 {
				t.Fatalf("the destination holds %q", names)
			}
		}
		switch {
		case ignore:
			if !reflect.DeepEqual(got, cds.Report{}) {
				t.Fatalf("an ignored name: %+v", got)
			}
			holds(t, filepath.Join(e.spool, name), data)
			destination()
			return
		case code != "":
			if len(got.Refused) != 1 || got.Refused[0].Code != code || got.Refused[0].Name != name ||
				len(got.Received)+len(got.Duplicates) != 0 {
				t.Fatalf("got %+v, want %s", got, code)
			}
			holds(t, filepath.Join(e.quarantine, got.Refused[0].StoredAs), data)
			destination()
		case duplicate:
			if !slices.Equal(got.Duplicates, []string{name}) || len(got.Received)+len(got.Refused) != 0 {
				t.Fatalf("got %+v, want a duplicate", got)
			}
			destination()
		default:
			want := []cds.ReceivedPackage{{Name: name, Size: uint64(len(data))}}
			if !slices.Equal(got.Received, want) || len(got.Duplicates)+len(got.Refused) != 0 {
				t.Fatalf("got %+v, want it received", got)
			}
			holds(t, filepath.Join(e.dest, name), data)
		}
		if names := entries(t, e.spool); len(names) != 0 {
			t.Fatalf("the spool holds %q", names)
		}
	})
}
