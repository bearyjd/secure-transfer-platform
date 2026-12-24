package acceptance

import (
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/cdssim"
	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/judge"
	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/records"
)

// Test_AT_12: an incomplete package is never marked complete
// (docs/ACCEPTANCE.md section 4, against the real clapet-sim).
func Test_AT_12(t *testing.T) {
	t.Parallel()
	at12(t, judge.Build(t, adapterPackage))
}

func at12(t testing.TB, prog judge.Program) {
	completeTransfers(t, prog)
	unfinishedNames(t, prog)
	unusableEntries(t, prog)
	refusedSubmissions(t, prog)
	statusAnswers(t, prog)
	unavailableDirectories(t, prog)
	interruptedTransfer(t, prog)
}

// completeTransfers is the accepted case: complete packages cross the device on
// their own routes and are received, once.
func completeTransfers(t testing.TB, prog judge.Program) {
	t.Helper()
	b := newCDSBench(t, prog)
	b.layout()
	first := b.parcel(high, "complete high", 3000)
	second := b.parcel(low, "complete low", 70_000)
	tiny := b.parcel(high, "complete tiny", 1)
	for _, c := range []struct {
		label string
		p     parcel
	}{
		{"a HIGH package", first}, {"a LOW package", second}, {"a package of one byte", tiny},
	} {
		b.acceptWatched(c.label, c.p, usualLimit)
		b.status(c.label+", not yet taken", c.p.route, c.p.id, pending)
		// Asking again later changes nothing: with the device stopped it stays
		// where it is, and waiting makes nothing complete.
		b.status(c.label+", still not taken", c.p.route, c.p.id, pending)
	}
	for _, route := range []string{high, low} {
		b.receive("before the device has run, "+route, b.receiving(route, usualLimit), expected{})
	}

	b.flowsHold("before the device runs", b.queued)
	sim := b.start(nil)
	b.arrive("the first packages", sim, b.queued)
	for _, p := range b.queued {
		b.statusRunning("a package the device has taken", p.route, p.id, submitted)
	}
	b.receive("receive the HIGH packages", b.receiving(high, usualLimit),
		expected{received: []string{first.id + ".pkg", tiny.id + ".pkg"}})
	b.receive("receive the LOW package", b.receiving(low, usualLimit),
		expected{received: []string{second.id + ".pkg"}})
	for _, route := range []string{high, low} {
		b.receive("receive again, "+route, b.receiving(route, usualLimit), expected{})
	}
	b.statusRunning("after it was received", high, first.id, submitted)

	// Submitting while the device is at work: it ignores the temporary file
	// and takes the finished one.
	b.queued = nil
	for i, route := range []string{high, low, high} {
		p := b.parcel(route, "while running "+decimal(uint64(i)), 20_000+i)
		b.accept("a package while the device runs", p, usualLimit)
	}
	for _, p := range b.queued {
		judge.WaitFor(t, filepath.Join(b.egress(p.route), p.id+".pkg"), "the package at the egress side")
		judge.WaitFor(t, b.flowPath(p.route, "sent", p.id+".pkg"), "the package in sent/")
		b.holds("the package at the egress side", filepath.Join(b.egress(p.route), p.id+".pkg"), p.content)
	}
	for _, route := range []string{high, low} {
		var names []string
		for _, p := range b.queued {
			if p.route == route {
				names = append(names, p.id+".pkg")
			}
		}
		b.receive("receive what arrived meanwhile, "+route, b.receiving(route, usualLimit),
			expected{received: names})
		if got := b.entries(b.flowPath(route, "rejected")); len(got) != 0 {
			t.Fatalf("the device rejected %q", got)
		}
	}
	sim.Stop(t)

	// Directories given by flags may be reached through links.
	linked := newCDSBench(t, prog)
	linked.layout()
	through := func(target string) string {
		link := target + "-link"
		linked.symlink(target, link)
		return link
	}
	p := linked.parcel(low, "through links", 900)
	s := linked.prepare(p, usualLimit)
	s.spool = through(linked.spool)
	if err := linked.invoke("submit through a linked spool", "submit", s.flags()).
		Accepts(pendingLine(p.route, p.id, len(p.content))); err != nil {
		t.Fatalf("submit through a linked spool: %v", err)
	}
	linked.holds("submit through a linked spool", linked.flowPath(low, p.id+".pkg"), p.content)
	result := linked.invoke("status through a linked spool", "status", linked.statusFlags(s.spool, low, p.id))
	if err := result.Accepts(map[string]any{"status": pending, "transfer_id": p.id}); err != nil {
		t.Fatalf("status through a linked spool: %v", err)
	}
	name := p.id + ".pkg"
	linked.write(filepath.Join(linked.low, name), p.content)
	r := linked.receiving(low, usualLimit)
	r.spool, r.dest, r.quarantine = through(linked.low), through(linked.dest), through(linked.quarantine)
	linked.receive("receive through linked directories", r, expected{received: []string{name}})
}

// refusedSubmissions: what is not a complete package, or has nowhere proper to
// go, is never put in a flow directory, and never sent later.
func refusedSubmissions(t testing.TB, prog judge.Program) {
	t.Helper()
	b := newCDSBench(t, prog)
	b.layout()
	b.goodSubmit("the accepted case", high)

	// base is a submission that would be accepted; each case spoils it.
	base := func(label string, route string, size int) (parcel, submission) {
		p := b.parcel(route, label, size)
		return p, b.prepare(p, usualLimit)
	}
	refuse := func(label, code string, spoil func(s *submission)) {
		t.Helper()
		_, s := base(label, high, 400)
		spoil(&s)
		b.refuseSubmit(label, code, s, nil)
	}
	for _, c := range []struct{ label, declared string }{
		{"a file shorter than --size", "600"},
		{"a file one byte short of --size", "401"},
		{"a file one byte longer than --size", "399"},
		{"a file twice as long as --size", "200"},
		{"--size zero", "0"},
		{"a --size far over the file", "1099511627776"},
	} {
		refuse(c.label, "SIZE_MISMATCH", func(s *submission) { s.size = c.declared })
		_, s := base(c.label+", LOW", low, 400)
		s.size = c.declared
		b.refuseSubmit(c.label+", LOW", "SIZE_MISMATCH", s, nil)
	}
	refuse("an empty package declared empty", "PACKAGE_EMPTY", func(s *submission) {
		b.write(s.path, nil)
		s.size = "0"
	})
	refuse("an empty package declared full", "PACKAGE_EMPTY", func(s *submission) { b.write(s.path, nil) })

	// A file whose reported length is more than can be read, as a file that
	// shrinks while it is copied: the bytes read decide.
	shortFile(b)

	// --package must name an entry that is itself a regular file.
	for _, c := range []struct {
		label string
		spoil func(s *submission)
	}{
		{"a link to the package", func(s *submission) {
			b.symlink(s.path, s.path+".link")
			s.path += ".link"
		}},
		{"a link to an empty file", func(s *submission) {
			b.write(s.path, nil)
			b.symlink(s.path, s.path+".link")
			s.path += ".link"
		}},
		{"a dangling link", func(s *submission) {
			b.symlink(s.path+".gone", s.path+".link")
			s.path += ".link"
		}},
		{"a directory", func(s *submission) { s.path = b.packages }},
		{"a named pipe", func(s *submission) {
			s.path += ".pipe"
			b.fifo(s.path)
		}},
		{"a device", func(s *submission) { s.path = "/dev/null" }},
	} {
		refuse("--package that is "+c.label, "NOT_REGULAR", c.spoil)
	}

	pendingAlready(b)
	noFlow(b)

	for _, route := range []string{
		"", "high", "low", "High", "Low", "HIGH ", " LOW", "BOTH", "HIGH,LOW", "route-high", "HIGH/", "../HIGH",
	} {
		refuse("--route "+quoted(route), "BAD_ROUTE", func(s *submission) { s.route = route })
	}
	for _, c := range badTransferIDs() {
		refuse("--transfer-id "+c.label, "BAD_TRANSFER_ID", func(s *submission) { s.id = c.id(s.id) })
	}

	// The checks run in the order of the contract, and the first that fails
	// gives the code.
	nowhere := filepath.Join(b.root, "no-spool")
	refuse("a bad route and a bad id", "BAD_ROUTE", func(s *submission) { s.route, s.id = "MID", "x" })
	refuse("a bad route and no flow", "BAD_ROUTE", func(s *submission) { s.route, s.spool = "high", nowhere })
	refuse("a bad id and no flow", "BAD_TRANSFER_ID", func(s *submission) { s.id, s.spool = "x", nowhere })
	refuse("a bad id and an empty package", "BAD_TRANSFER_ID", func(s *submission) {
		b.write(s.path, nil)
		s.id = strings.ToUpper(s.id)
	})
	refuse("no flow and a directory for a package", "FLOW_UNAVAILABLE", func(s *submission) {
		s.spool, s.path = nowhere, b.packages
	})
	refuse("a link for a package and the wrong size", "NOT_REGULAR", func(s *submission) {
		b.symlink(s.path, s.path+".link")
		s.path, s.size = s.path+".link", "1"
	})
	refuse("an empty package and the wrong size", "PACKAGE_EMPTY", func(s *submission) {
		b.write(s.path, nil)
		s.size = "7"
	})

	// Nothing refused crosses; everything good does, once.
	b.crossQueued("after the refused submissions")
}

func quoted(s string) string { return `"` + s + `"` }

type spoiltID struct {
	label string
	id    func(good string) string
}

// badTransferIDs are values of --transfer-id that are not the 36-character
// lowercase form of a UUIDv7.
func badTransferIDs() []spoiltID {
	fixed := func(label, id string) spoiltID { return spoiltID{label, func(string) string { return id }} }
	at := func(label string, position int, c byte) spoiltID {
		return spoiltID{label, func(good string) string { return good[:position] + string(c) + good[position+1:] }}
	}
	return []spoiltID{
		fixed("that is empty", ""),
		fixed("of zeros", "00000000-0000-0000-0000-000000000000"),
		{"in capitals", strings.ToUpper},
		{"one character short", func(good string) string { return good[:35] }},
		{"one character long", func(good string) string { return good + "0" }},
		{"without hyphens", func(good string) string { return strings.ReplaceAll(good, "-", "") }},
		{"with a hyphen moved", func(good string) string { return good[:7] + "-" + good[7:8] + good[9:] }},
		{"in braces", func(good string) string { return "{" + good + "}" }},
		{"as a URN", func(good string) string { return "urn:uuid:" + good }},
		{"with a space after it", func(good string) string { return good + " " }},
		{"with a newline after it", func(good string) string { return good + "\n" }},
		{"with the suffix .pkg", func(good string) string { return good + ".pkg" }},
		{"with a temporary suffix", func(good string) string { return good + ".tmp" }},
		at("of version 4", 14, '4'),
		at("of version 8", 14, '8'),
		at("of variant 7", 19, '7'),
		at("of variant c", 19, 'c'),
		at("with a letter past f", 0, 'g'),
		at("with a capital", 2, 'A'),
		at("with a slash", 4, '/'),
		at("with a hyphen for a digit", 1, '-'),
		at("with a digit for a hyphen", 8, '0'),
		{"that climbs out of the flow", func(good string) string { return "../" + good[3:] }},
		{"that climbs out of the spool", func(good string) string { return "../../" + good[6:] }},
		{"that is a path", func(good string) string { return "/tmp/" + good[5:] }},
		{"with a digit that is not ASCII", func(good string) string { return "٠" + good[2:] }},
	}
}

// shortFile submits a file that says it is longer than what can be read from
// it. The kernel's files under /sys do that, always the same way.
func shortFile(b *cdsBench) {
	t := b.t
	t.Helper()
	const path = "/sys/devices/system/cpu/online"
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatalf("a file shorter than it says: %v", err)
	}
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("a file shorter than it says: %v", err)
	}
	if !info.Mode().IsRegular() || int64(len(content)) >= info.Size() || len(content) == 0 {
		t.Fatalf("a file shorter than it says: %s is %s, says %d bytes and gives %d",
			path, info.Mode(), info.Size(), len(content))
	}
	for _, route := range []string{high, low} {
		label := "a file shorter than it says, " + route
		s := b.prepare(b.parcel(route, label, 1), usualLimit)
		s.path, s.size = path, strconv.FormatInt(info.Size(), 10)
		// The program may use a temporary file while it copies, so only what
		// is left is judged.
		same := judge.Unchanged(t, b.root)
		if err := b.invoke(label, "submit", s.flags()).RefusesWith("SIZE_MISMATCH"); err != nil {
			t.Fatalf("%s: %v", label, err)
		}
		same(label + ": nothing may be left")
		b.goodSubmit(label, route)
	}
}

// pendingAlready: a flow directory that holds <id>.pkg takes no second one, and
// what is there is not replaced.
func pendingAlready(b *cdsBench) {
	t := b.t
	t.Helper()
	for _, route := range []string{high, low} {
		p := b.parcel(route, "pending "+route, 500)
		b.accept("a package that stays pending, "+route, p, usualLimit)
		label := "the same package again, " + route
		b.refuseSubmit(label, "ALREADY_PENDING", b.prepare(p, usualLimit), nil)
		other := parcel{id: p.id, route: route, content: records.Content("other", 700)}
		b.refuseSubmit("another package under a pending id, "+route, "ALREADY_PENDING",
			b.prepare(other, usualLimit), nil)
	}
	outside := filepath.Join(b.packages, "outside")
	b.write(outside, []byte("outside"))
	for _, c := range []struct {
		label string
		plant func(path string)
	}{
		{"a file", func(path string) { b.write(path, []byte("planted")) }},
		{"an empty file", func(path string) { b.write(path, nil) }},
		{"a directory", func(path string) { b.mkdir(path) }},
		{"a link to a file", func(path string) { b.symlink(outside, path) }},
		{"a dangling link", func(path string) { b.symlink(outside+".gone", path) }},
		{"a named pipe", func(path string) { b.fifo(path) }},
	} {
		label := "a flow directory holding " + c.label + " under the id"
		p := b.parcel(high, label, 300)
		path := b.flowPath(high, p.id+".pkg")
		c.plant(path)
		b.refuseSubmit(label, "ALREADY_PENDING", b.prepare(p, usualLimit), func() { b.remove(path) })
	}
	// ALREADY_PENDING is found before anything about the package.
	first := b.queued[0]
	s := b.prepare(first, usualLimit)
	b.write(s.path, nil)
	b.refuseSubmit("a pending id and an empty package", "ALREADY_PENDING", s, nil)
	s = b.prepare(first, usualLimit)
	s.path = b.packages
	b.refuseSubmit("a pending id and a directory for a package", "ALREADY_PENDING", s, nil)
}

// noFlow: if the route's flow directory is not there, or is not itself a
// directory, the transfer fails. It never goes another way.
func noFlow(b *cdsBench) {
	t := b.t
	t.Helper()
	aside := filepath.Join(b.root, "aside")
	elsewhere := filepath.Join(b.root, "elsewhere")
	b.mkdir(filepath.Join(elsewhere, "sent"), filepath.Join(elsewhere, "rejected"))
	for _, route := range []string{high, low} {
		other := high
		if route == high {
			other = low
		}
		flow := b.flowPath(route)
		for _, c := range []struct {
			label string
			spoil func()
		}{
			{"no flow directory", func() {}},
			{"a file for the flow directory", func() { b.write(flow, []byte("file")) }},
			{"a link to the other flow", func() { b.symlink(b.flowPath(other), flow) }},
			{"a relative link to the other flow", func() { b.symlink(flowOf(other), flow) }},
			{"a link to a directory elsewhere", func() { b.symlink(elsewhere, flow) }},
			{"a link to the directory moved aside", func() { b.symlink(aside, flow) }},
			{"a dangling link", func() { b.symlink(aside+".gone", flow) }},
			{"a named pipe", func() { b.fifo(flow) }},
		} {
			label := route + " with " + c.label
			b.check(os.Rename(flow, aside))
			c.spoil()
			restore := func() {
				b.remove(flow)
				b.check(os.Rename(aside, flow))
			}
			b.refuseSubmit(label, "FLOW_UNAVAILABLE", b.prepare(b.parcel(route, label, 300), usualLimit), restore)
			b.goodSubmit(label+", restored", route)
		}
		for _, spool := range []struct{ label, path string }{
			{"a spool that does not exist", filepath.Join(b.root, "no-spool")},
			{"a spool that is a file", filepath.Join(elsewhere, "..", "packages", "outside")},
			{"a spool with no flow directories", elsewhere},
		} {
			label := route + " with " + spool.label
			s := b.prepare(b.parcel(route, label, 300), usualLimit)
			s.spool = filepath.Clean(spool.path)
			b.refuseSubmit(label, "FLOW_UNAVAILABLE", s, nil)
		}
		// The check comes before the look for a pending file.
		label := route + " linked to a directory that holds the id"
		p := b.parcel(route, label, 300)
		b.check(os.Rename(flow, aside))
		b.write(filepath.Join(elsewhere, p.id+".pkg"), p.content)
		b.symlink(elsewhere, flow)
		b.refuseSubmit(label, "FLOW_UNAVAILABLE", b.prepare(p, usualLimit), func() {
			b.remove(flow, filepath.Join(elsewhere, p.id+".pkg"))
			b.check(os.Rename(aside, flow))
		})
	}
}

// statusAnswers: status says how far a package got, from the route's flow
// directory alone, and never more.
func statusAnswers(t testing.TB, prog judge.Program) {
	t.Helper()
	b := newCDSBench(t, prog)
	b.layout()
	p := b.parcel(high, "status accepted", 100)
	b.accept("a package to ask about", p, usualLimit)
	b.status("the accepted case: a waiting package", high, p.id, pending)
	b.status("the same id on the other route", low, p.id, unknown)

	outside := filepath.Join(b.packages, "outside")
	b.write(outside, []byte("outside"))
	kinds := map[string]func(path string){
		"file":      func(path string) { b.write(path, []byte("package")) },
		"empty":     func(path string) { b.write(path, nil) },
		"directory": func(path string) { b.mkdir(path) },
		"link":      func(path string) { b.symlink(outside, path) },
		"dangling":  func(path string) { b.symlink(outside+".gone", path) },
		"pipe":      func(path string) { b.fifo(path) },
	}
	type entry struct{ where, kind string }
	for _, c := range []struct {
		label   string
		entries []entry
		want    string
	}{
		{"nothing", nil, unknown},
		{"a file waiting", []entry{{"", "file"}}, pending},
		{"an empty file waiting", []entry{{"", "empty"}}, pending},
		{"a directory waiting", []entry{{"", "directory"}}, pending},
		{"a link waiting", []entry{{"", "link"}}, pending},
		{"a dangling link waiting", []entry{{"", "dangling"}}, pending},
		{"a pipe waiting", []entry{{"", "pipe"}}, pending},
		{"a file in sent", []entry{{"sent", "file"}}, submitted},
		{"an empty file in sent", []entry{{"sent", "empty"}}, submitted},
		{"a directory in sent", []entry{{"sent", "directory"}}, unknown},
		{"a link in sent", []entry{{"sent", "link"}}, unknown},
		{"a dangling link in sent", []entry{{"sent", "dangling"}}, unknown},
		{"a pipe in sent", []entry{{"sent", "pipe"}}, unknown},
		{"a file in rejected", []entry{{"rejected", "file"}}, rejected},
		{"a directory in rejected", []entry{{"rejected", "directory"}}, rejected},
		{"a link in rejected", []entry{{"rejected", "link"}}, rejected},
		{"a dangling link in rejected", []entry{{"rejected", "dangling"}}, rejected},
		{"a pipe in rejected", []entry{{"rejected", "pipe"}}, rejected},
		{"waiting and in sent", []entry{{"", "file"}, {"sent", "file"}}, pending},
		{"a directory waiting and a file in sent", []entry{{"", "directory"}, {"sent", "file"}}, pending},
		{"waiting and a link in sent", []entry{{"", "file"}, {"sent", "link"}}, pending},
		{"waiting and in rejected", []entry{{"", "file"}, {"rejected", "file"}}, rejected},
		{"in sent and in rejected", []entry{{"sent", "file"}, {"rejected", "file"}}, rejected},
		{"in all three", []entry{{"", "file"}, {"sent", "file"}, {"rejected", "file"}}, rejected},
	} {
		for _, route := range []string{high, low} {
			label := c.label + ", " + route
			id := records.NewTransferID(label).String()
			var planted []string
			for _, e := range c.entries {
				path := b.flowPath(route, e.where, id+".pkg")
				kinds[e.kind](path)
				planted = append(planted, path)
			}
			b.status(label, route, id, c.want)
			other := high
			if route == high {
				other = low
			}
			b.status(label+", asked of the other route", other, id, unknown)
			b.remove(planted...)
			b.status(label+", taken away again", route, id, unknown)
		}
	}

	// Only the exact name counts: nothing unfinished marks a transfer.
	id := records.NewTransferID("near names").String()
	otherID := records.NewTransferID("another transfer").String()
	for _, where := range []string{"", "sent", "rejected"} {
		for _, name := range []string{
			"." + id + ".pkg", id + ".pkg.tmp", "." + id + ".tmp", id + ".tmp", id, id + ".pkg.part",
			strings.ToUpper(id) + ".pkg", otherID + ".pkg", id + ".PKG",
		} {
			path := b.flowPath(high, where, name)
			b.write(path, []byte("unfinished"))
			b.status("only "+quoted(filepath.Join(where, name)), high, id, unknown)
			b.remove(path)
		}
	}
	b.write(filepath.Join(b.spool, id+".pkg"), []byte("beside the flows"))
	b.write(filepath.Join(b.high, id+".pkg"), []byte("at the egress side"))
	b.status("the file outside the flow directory", high, id, unknown)

	// A flow directory without sent/ and rejected/ answers from what it has.
	bare := newCDSBench(t, prog)
	bare.mkdir(bare.flowPath(high))
	bare.status("a bare flow directory", high, id, unknown)
	bare.write(bare.flowPath(high, id+".pkg"), []byte("package"))
	bare.status("a bare flow directory with the file", high, id, pending)

	// Refusals, each followed by a good answer.
	refuse := func(label, code, spool, route, id string) {
		t.Helper()
		untouched := b.untouched()
		if err := b.invoke(label, "status", b.statusFlags(spool, route, id)).RefusesWith(code); err != nil {
			t.Fatalf("%s: %v", label, err)
		}
		untouched(label + ": status changes nothing")
		b.status(label+": the good case after the refusal", high, p.id, pending)
	}
	for _, route := range []string{"", "high", "HIGH ", "route-low", "BOTH"} {
		refuse("status with --route "+quoted(route), "BAD_ROUTE", b.spool, route, p.id)
	}
	for _, c := range badTransferIDs() {
		refuse("status with --transfer-id "+c.label, "BAD_TRANSFER_ID", b.spool, high, c.id(p.id))
	}
	nowhere := filepath.Join(b.root, "no-spool")
	refuse("status with a bad route and a bad id", "BAD_ROUTE", b.spool, "high", "x")
	refuse("status with a bad id and no flow", "BAD_TRANSFER_ID", nowhere, high, "x")
	refuse("status with a spool that does not exist", "FLOW_UNAVAILABLE", nowhere, high, p.id)
	refuse("status with a spool that is a file", "FLOW_UNAVAILABLE", outside, high, p.id)
	flow, aside := b.flowPath(low), filepath.Join(b.root, "aside")
	// The other flow holds the answer a program that looked there would give.
	b.check(os.Rename(flow, aside))
	refuse("status with no flow directory", "FLOW_UNAVAILABLE", b.spool, low, p.id)
	b.symlink(b.flowPath(high), flow)
	refuse("status with a link to the other flow", "FLOW_UNAVAILABLE", b.spool, low, p.id)
	b.remove(flow)
	b.symlink(aside, flow)
	refuse("status with a link to the flow moved aside", "FLOW_UNAVAILABLE", b.spool, low, p.id)
	b.remove(flow)
	b.write(flow, nil)
	refuse("status with a file for the flow directory", "FLOW_UNAVAILABLE", b.spool, low, p.id)
	b.remove(flow)
	b.check(os.Rename(aside, flow))
	b.status("the flow restored", low, p.id, unknown)
}

// unfinishedNames: a receive takes nothing whose name says it is unfinished,
// and nothing from .partial.
func unfinishedNames(t testing.TB, prog judge.Program) {
	t.Helper()
	b := newCDSBench(t, prog)
	b.goodReceive("the accepted case", high)
	for _, route := range []string{high, low} {
		egress := b.egress(route)
		b.receive("an empty egress spool, "+route, b.receiving(route, usualLimit), expected{})

		id := records.NewTransferID("unfinished").String()
		complete := records.Content("looks complete", 800)
		partial := filepath.Join(egress, ".partial")
		b.mkdir(partial)
		b.write(filepath.Join(partial, id+".part"), records.Content("part", 3000))
		b.write(filepath.Join(partial, id+".pkg"), complete)
		outside := filepath.Join(b.packages, "complete-"+route)
		b.write(outside, complete)
		for _, name := range []string{
			"." + id + ".pkg", id + ".pkg.tmp", "." + id + ".pkg.tmp", id + ".tmp", ".hidden", ".tmp", "report.tmp",
		} {
			b.write(filepath.Join(egress, name), complete)
		}
		b.write(filepath.Join(egress, ".empty"), nil)
		b.mkdir(filepath.Join(egress, ".dir"), filepath.Join(egress, "dir.tmp"))
		b.write(filepath.Join(egress, "dir.tmp", id+".pkg"), complete)
		b.symlink(outside, filepath.Join(egress, ".link"))
		b.symlink(outside, filepath.Join(egress, "link.tmp"))
		b.fifo(filepath.Join(egress, ".pipe"))
		b.fifo(filepath.Join(egress, "pipe.tmp"))

		b.receive("only unfinished names, "+route, b.receiving(route, usualLimit), expected{})
		// With a complete package among them, only that one is taken.
		b.goodReceive("beside unfinished names", route)
		b.receive("only unfinished names again, "+route, b.receiving(route, usualLimit), expected{})
	}
}

// entryCase is one entry of an egress spool that is not simply received.
type entryCase struct {
	label string
	// name returns the entry's name for a fresh transfer id.
	name func(id string) string
	// plant makes the entry at path, and may put something in the destination.
	plant func(path, dest string, content []byte)
	// code is the refusal; empty means the entry is a duplicate.
	code string
}

// unusableEntries: every entry that is not a complete new package is refused
// and quarantined, or recognised as a duplicate, and none replaces what is in
// the destination.
func unusableEntries(t testing.TB, prog judge.Program) {
	t.Helper()
	b := newCDSBench(t, prog)
	b.goodReceive("the accepted case", high)
	outside := filepath.Join(b.packages, "outside")
	b.write(outside, records.Content("outside", 600))
	outsideDir := filepath.Join(b.packages, "outside-dir")
	b.mkdir(outsideDir)
	b.write(filepath.Join(outsideDir, "file"), []byte("inside"))

	pkg := func(id string) string { return id + ".pkg" }
	named := func(format string) func(string) string {
		return func(id string) string { return strings.ReplaceAll(format, "ID", id) }
	}
	file := func(path, _ string, content []byte) { b.write(path, content) }
	with := func(destination func(path string, content []byte)) func(string, string, []byte) {
		return func(path, dest string, content []byte) {
			b.write(path, content)
			destination(dest, content)
		}
	}
	link := func(target string) func(string, string, []byte) {
		return func(path, _ string, _ []byte) { b.symlink(target, path) }
	}
	same := func(dest string, content []byte) { b.write(dest, content) }

	cases := []entryCase{
		{"an empty package", pkg, func(path, _ string, _ []byte) { b.write(path, nil) }, "PACKAGE_EMPTY"},
		{"an empty package already in the destination", pkg, func(path, dest string, _ []byte) {
			b.write(path, nil)
			b.write(dest, nil)
		}, "PACKAGE_EMPTY"},
		{"an empty package against a full one in the destination", pkg, func(path, dest string, content []byte) {
			b.write(path, nil)
			b.write(dest, content)
		}, "PACKAGE_EMPTY"},
	}
	for _, c := range []struct{ label, format string }{
		{"in capitals", "UPPER"},
		{"with no suffix", "ID"},
		{"with a suffix in capitals", "ID.PKG"},
		{"of a part file", "ID.part"},
		{"with a second suffix", "ID.pkg.part"},
		{"with another suffix", "ID.zip"},
		{"that is not an id", "report.pkg"},
		{"with a space before the suffix", "ID .pkg"},
		{"with a space after it", "ID.pkg "},
		{"with something before the id", "xID.pkg"},
		{"with something after the id", "ID-1.pkg"},
		{"without hyphens", "00000000000070008000000000000000.pkg"},
		{"of a version 4 id", "00000000-0000-4000-8000-000000000000.pkg"},
		{"of an id of another variant", "00000000-0000-7000-c000-000000000000.pkg"},
		{"with a capital first", "Zeta.pkg"},
		{"that is not ASCII", "überweisung-ID.pkg"},
		{"with quotes and a newline", "a \"quoted\"\nname <&>.pkg"},
		{"of 255 bytes", strings.Repeat("n", 251) + ".pkg"},
	} {
		name := named(c.format)
		if c.format == "UPPER" {
			name = func(id string) string { return strings.ToUpper(id) + ".pkg" }
		}
		cases = append(cases, entryCase{"a name " + c.label, name, file, "BAD_NAME"})
	}
	cases = append(cases,
		entryCase{"a bad name on an empty file", named("empty-ID.pkg"),
			func(path, _ string, _ []byte) { b.write(path, nil) }, "BAD_NAME"},
		entryCase{"a bad name on a directory", named("directory-ID.pkg"),
			func(path, _ string, _ []byte) { b.mkdir(path) }, "BAD_NAME"},
		entryCase{"a bad name on a link", named("link-ID.pkg"), link(outside), "BAD_NAME"},
		entryCase{"a bad name already in the destination", named("ID.copy"), with(same), "BAD_NAME"},

		entryCase{"a link to a file", pkg, link(outside), "NOT_REGULAR"},
		entryCase{"a dangling link", pkg, link(outside + ".gone"), "NOT_REGULAR"},
		entryCase{"a link to a directory", pkg, link(outsideDir), "NOT_REGULAR"},
		entryCase{"a relative link out of the spool", pkg, link("../packages/outside"), "NOT_REGULAR"},
		entryCase{"an empty directory", pkg, func(path, _ string, _ []byte) { b.mkdir(path) }, "NOT_REGULAR"},
		entryCase{"a directory with content", pkg, func(path, _ string, content []byte) {
			b.mkdir(filepath.Join(path, "inner"))
			b.write(filepath.Join(path, "inner", "file"), content)
		}, "NOT_REGULAR"},
		entryCase{"a named pipe", pkg, func(path, _ string, _ []byte) { b.fifo(path) }, "NOT_REGULAR"},
		entryCase{"a link to what the destination already holds", pkg, func(path, dest string, _ []byte) {
			b.write(dest, records.Content("outside", 600))
			b.symlink(outside, path)
		}, "NOT_REGULAR"},

		entryCase{"an identical file in the destination", pkg, with(same), ""},
		entryCase{"other content of the same size", pkg,
			with(func(dest string, content []byte) { b.write(dest, flipped(content, 0, 1)) }), "CONFLICT"},
		entryCase{"content differing in the last byte", pkg,
			with(func(dest string, content []byte) { b.write(dest, flipped(content, len(content)-1, 1)) }), "CONFLICT"},
		entryCase{"an incomplete copy in the destination", pkg,
			with(func(dest string, content []byte) { b.write(dest, content[:len(content)-1]) }), "CONFLICT"},
		entryCase{"half a copy in the destination", pkg,
			with(func(dest string, content []byte) { b.write(dest, content[:len(content)/2]) }), "CONFLICT"},
		entryCase{"an empty file in the destination", pkg,
			with(func(dest string, _ []byte) { b.write(dest, nil) }), "CONFLICT"},
		entryCase{"a longer file in the destination", pkg,
			with(func(dest string, content []byte) { b.write(dest, joined(content, []byte{0})) }), "CONFLICT"},
		entryCase{"a link to an identical file in the destination", pkg, with(func(dest string, content []byte) {
			b.write(dest+".target", content)
			b.symlink(dest+".target", dest)
		}), "CONFLICT"},
		entryCase{"a dangling link in the destination", pkg,
			with(func(dest string, _ []byte) { b.symlink(outside+".gone", dest) }), "CONFLICT"},
		entryCase{"a directory in the destination", pkg,
			with(func(dest string, _ []byte) { b.mkdir(dest) }), "CONFLICT"},
		entryCase{"a pipe in the destination", pkg,
			with(func(dest string, _ []byte) { b.fifo(dest) }), "CONFLICT"},
	)
	for i, c := range cases {
		route := high
		if i%2 == 1 {
			route = low
		}
		id := records.NewTransferID(c.label).String()
		name := c.name(id)
		content := records.Content(c.label, 600+i)
		c.plant(filepath.Join(b.egress(route), name), filepath.Join(b.dest, name), content)
		want := expected{refused: map[string]string{name: c.code}}
		if c.code == "" {
			want = expected{duplicates: []string{name}}
		}
		b.receive(c.label, b.receiving(route, usualLimit), want)
		b.receive(c.label+", asked again", b.receiving(route, usualLimit), expected{})
		b.goodReceive(c.label, route)
		// Empty directories for the next case keep the comparisons quick.
		b.remove(b.dest, b.quarantine)
		b.mkdir(b.dest, b.quarantine)
	}

	// A large file that differs from the destination only at its end.
	large := b.parcel(high, "large conflict", 1<<20)
	name := large.id + ".pkg"
	b.write(filepath.Join(b.dest, name), flipped(large.content, len(large.content)-1, 1))
	b.write(filepath.Join(b.high, name), large.content)
	b.receive("a mebibyte differing in its last byte", b.receiving(high, usualLimit),
		expected{refused: map[string]string{name: "CONFLICT"}})
	b.goodReceive("a mebibyte differing in its last byte", high)

	// The quarantine replaces nothing: not an entry that has the name of the
	// one refused, and not an earlier refusal of the same name.
	b.write(filepath.Join(b.quarantine, "report.pkg"), []byte("kept from before"))
	for i := range 3 {
		b.write(filepath.Join(b.high, "report.pkg"), records.Content("report", 100+i))
		b.receive("the same bad name again", b.receiving(high, usualLimit),
			expected{refused: map[string]string{"report.pkg": "BAD_NAME"}})
		b.goodReceive("the same bad name again", high)
	}

	// All at once, each with its own outcome, listed in order of name.
	fresh := newCDSBench(t, prog)
	var want expected
	want.refused = map[string]string{}
	plant := func(name, code string, content []byte) {
		fresh.write(filepath.Join(fresh.high, name), content)
		switch code {
		case "received":
			want.received = append(want.received, name)
		case "duplicate":
			fresh.write(filepath.Join(fresh.dest, name), content)
			want.duplicates = append(want.duplicates, name)
		default:
			want.refused[name] = code
		}
	}
	for _, seed := range []string{"m1", "m2", "m3"} {
		p := fresh.parcel(high, seed, 900)
		plant(p.id+".pkg", "received", p.content)
	}
	for _, seed := range []string{"d1", "d2"} {
		p := fresh.parcel(high, seed, 700)
		plant(p.id+".pkg", "duplicate", p.content)
	}
	for _, seed := range []string{"e1", "e2"} {
		plant(fresh.parcel(high, seed, 0).id+".pkg", "PACKAGE_EMPTY", nil)
	}
	conflict := fresh.parcel(high, "c1", 300)
	fresh.write(filepath.Join(fresh.dest, conflict.id+".pkg"), conflict.content[:200])
	plant(conflict.id+".pkg", "CONFLICT", conflict.content)
	for _, name := range []string{"Zeta.pkg", "alpha.pkg", "é.pkg", "zulu.pkg", "-.pkg"} {
		plant(name, "BAD_NAME", []byte(name))
	}
	fresh.mkdir(filepath.Join(fresh.high, "00000000-0000-7000-8000-000000000000.pkg"))
	want.refused["00000000-0000-7000-8000-000000000000.pkg"] = "NOT_REGULAR"
	fresh.write(filepath.Join(fresh.high, ".unfinished"), []byte("x"))
	fresh.receive("everything at once", fresh.receiving(high, usualLimit), want)
	fresh.receive("everything at once, asked again", fresh.receiving(high, usualLimit), expected{})
	fresh.goodReceive("everything at once", high)
	if got := fresh.taken(fresh.high); len(got) != 0 {
		t.Fatalf("everything at once: the spool still holds %q", got)
	}
}

// unavailableDirectories: with a directory missing nothing is read or moved,
// and when it is back what was waiting is received exactly once.
func unavailableDirectories(t testing.TB, prog judge.Program) {
	t.Helper()
	b := newCDSBench(t, prog)
	b.goodReceive("the accepted case", high)
	file := filepath.Join(b.packages, "a-file")
	b.write(file, []byte("a file"))
	dangling := filepath.Join(b.packages, "dangling")
	b.symlink(filepath.Join(b.root, "gone"), dangling)
	toFile := filepath.Join(b.packages, "to-file")
	b.symlink(file, toFile)
	pipe := filepath.Join(b.packages, "pipe")
	b.fifo(pipe)
	broken := []struct{ label, path string }{
		{"does not exist", filepath.Join(b.root, "missing")},
		{"is inside a directory that does not exist", filepath.Join(b.root, "missing", "deeper")},
		{"is a file", file},
		{"is a link to a file", toFile},
		{"is a dangling link", dangling},
		{"is a pipe", pipe},
	}
	waits := func(label string) (parcel, string) {
		p := b.parcel(high, label, 800)
		name := p.id + ".pkg"
		b.write(filepath.Join(b.high, name), p.content)
		return p, name
	}
	for _, which := range []struct {
		flag, code string
		set        func(r *reception, path string)
	}{
		{"--spool", "SPOOL_UNAVAILABLE", func(r *reception, path string) { r.spool = path }},
		{"--dest", "DEST_UNAVAILABLE", func(r *reception, path string) { r.dest = path }},
		{"--quarantine", "QUARANTINE_UNAVAILABLE", func(r *reception, path string) { r.quarantine = path }},
	} {
		for _, c := range broken {
			label := which.flag + " that " + c.label
			_, name := waits(label)
			r := b.receiving(high, usualLimit)
			which.set(&r, c.path)
			b.refuseReceive(label, which.code, r)
			b.receive(label+", restored", b.receiving(high, usualLimit), expected{received: []string{name}})
			b.receive(label+", restored, asked again", b.receiving(high, usualLimit), expected{})
		}
	}
	// A destination that has gone: the package stays until it is back.
	label := "the destination moved away"
	_, name := waits(label)
	const bad = "bad-name.pkg"
	b.write(filepath.Join(b.high, bad), []byte("to be refused"))
	away := b.dest + ".away"
	b.check(os.Rename(b.dest, away))
	b.refuseReceive(label, "DEST_UNAVAILABLE", b.receiving(high, usualLimit))
	b.check(os.Rename(away, b.dest))
	b.receive(label+", back", b.receiving(high, usualLimit),
		expected{received: []string{name}, refused: map[string]string{bad: "BAD_NAME"}})
	label = "the quarantine moved away"
	_, name = waits(label)
	b.write(filepath.Join(b.high, bad), []byte("to be refused again"))
	b.check(os.Rename(b.quarantine, away))
	b.refuseReceive(label, "QUARANTINE_UNAVAILABLE", b.receiving(high, usualLimit))
	b.check(os.Rename(away, b.quarantine))
	b.receive(label+", back", b.receiving(high, usualLimit),
		expected{received: []string{name}, refused: map[string]string{bad: "BAD_NAME"}})
	b.goodReceive("both back", high)

	// The first check that fails gives the code.
	missing := filepath.Join(b.root, "missing")
	for _, c := range []struct {
		label, code string
		spoil       func(r *reception)
	}{
		{"all three unavailable", "SPOOL_UNAVAILABLE", func(r *reception) {
			r.spool, r.dest, r.quarantine = missing, file, missing
		}},
		{"destination and quarantine unavailable", "DEST_UNAVAILABLE", func(r *reception) {
			r.dest, r.quarantine = missing, file
		}},
	} {
		_, name = waits(c.label)
		r := b.receiving(high, usualLimit)
		c.spoil(&r)
		b.refuseReceive(c.label, c.code, r)
		b.receive(c.label+", put right", b.receiving(high, usualLimit), expected{received: []string{name}})
	}
}

// interruptedTransfer: a transfer the device has not finished is never reported
// as submitted and leaves nothing to receive, also when the device stops in the
// middle. When it runs again the waiting package crosses, once.
func interruptedTransfer(t testing.TB, prog judge.Program) {
	t.Helper()
	b := newCDSBench(t, prog)
	// At one cell a second 300 KiB takes well over two minutes to cross, far
	// longer than any wait of this test, so it cannot finish meanwhile. It is
	// small enough to cross at once, without loss, at the usual rate.
	slow := b.start(cdssim.Policy{cdssim.RouteHigh: {Rate: 1}})
	big := b.parcel(high, "interrupted", 300<<10)
	b.accept("a package that cannot finish", big, usualLimit)
	partial := filepath.Join(b.high, ".partial", big.id+".part")
	judge.WaitFor(t, partial, "the device to have started the transfer")

	released := filepath.Join(b.high, big.id+".pkg")
	nothingArrived := func(label string) {
		t.Helper()
		for _, path := range []string{released, b.flowPath(high, "sent", big.id+".pkg")} {
			if _, err := os.Lstat(path); err == nil {
				t.Fatalf("%s: %s exists: the transfer was not as slow as the test needs", label, path)
			}
		}
		result := b.invoke(label, "receive", b.receiving(high, usualLimit).flags())
		if err := result.Accepts((expected{}).line(nil)); err != nil {
			t.Fatalf("%s: %v", label, err)
		}
		for _, dir := range []string{b.dest, b.quarantine} {
			if got := b.entries(dir); len(got) != 0 {
				t.Fatalf("%s: %s holds %q", label, filepath.Base(dir), got)
			}
		}
		if got := b.taken(b.high); len(got) != 0 {
			t.Fatalf("%s: the egress spool holds %q", label, got)
		}
		if got := b.entries(filepath.Dir(partial)); !slices.Equal(got, []string{big.id + ".part"}) {
			t.Fatalf("%s: .partial holds %q", label, got)
		}
	}
	b.statusRunning("while the transfer is under way", high, big.id, pending)
	nothingArrived("receive while the transfer is under way")
	b.statusRunning("still under way", high, big.id, pending)

	slow.Stop(t)
	b.status("after the device stopped in the middle", high, big.id, pending)
	same := judge.Unchanged(t, filepath.Dir(partial), b.packages)
	nothingArrived("receive after the device stopped in the middle")
	same("receive after the device stopped in the middle: nothing is read away or moved")
	b.status("after receive", high, big.id, pending)

	// The device runs again: the waiting package and a new one cross, once.
	next := b.parcel(high, "after the interruption", 2000)
	b.accept("a new package after the interruption", next, usualLimit)
	sim := b.start(nil)
	b.arrive("after the device runs again", sim, []parcel{big, next})
	for _, p := range []parcel{big, next} {
		b.statusRunning("after the device runs again", high, p.id, submitted)
	}
	names := []string{big.id + ".pkg", next.id + ".pkg"}
	b.receive("receive after the device runs again", b.receiving(high, usualLimit), expected{received: names})
	b.receive("asked again", b.receiving(high, usualLimit), expected{})
	b.receive("nothing took the other route", b.receiving(low, usualLimit), expected{})
	if got := b.entries(b.dest); !slices.Equal(got, slices.Sorted(slices.Values(names))) {
		t.Fatalf("after the device runs again: the destination holds %q", got)
	}
	sim.Stop(t)
}
