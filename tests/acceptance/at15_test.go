package acceptance

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/cdssim"
	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/judge"
	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/records"
)

// Test_AT_15: an oversized package is rejected according to policy
// (docs/ACCEPTANCE.md section 4, against the real clapet-sim). The adapter's
// limit is the one its caller gives, --max-package-size (provisional,
// docs/requests/T-004.md item 2).
//
// This says nothing about which limit a service passes: no acceptance id
// covers a gateway's size limit today.
func Test_AT_15(t *testing.T) {
	t.Parallel()
	at15(t, judge.Build(t, adapterPackage))
}

// limit is the configured limit of most cases here, below every limit of the
// device and the contract.
const limit = uint64(4096)

func at15(t testing.TB, prog judge.Program) {
	withinTheLimit(t, prog)
	oversizedSubmissions(t, prog)
	oversizedArrivals(t, prog)
	invalidLimits(t, prog)
	limitBelowTheDevices(t, prog)
	limitAboveTheDevices(t, prog)
	parserCeiling(t, prog)
}

// withinTheLimit is the accepted case: a package of exactly the limit is within
// it, wherever the limit is.
func withinTheLimit(t testing.TB, prog judge.Program) {
	t.Helper()
	b := newCDSBench(t, prog)
	b.layout()
	exact := b.parcel(high, "exactly the limit", int(limit))
	under := b.parcel(low, "one byte under the limit", int(limit)-1)
	next := b.parcel(high, "a limit one byte higher", int(limit)+1)
	b.acceptWatched("a package of exactly the limit", exact, limit)
	b.acceptWatched("a package one byte under the limit", under, limit)
	b.acceptWatched("the same size plus one under a limit one higher", next, limit+1)
	b.acceptWatched("one byte under a limit of one", b.parcel(low, "one byte", 1), 1)
	b.acceptWatched("a small package under the parser ceiling",
		b.parcel(high, "ceiling", 200), records.ParserCeiling)
	b.flowsHold("before the device runs", b.queued)
	sim := b.start(nil)
	b.arrive("the packages within their limits", sim, b.queued)
	for _, p := range b.queued {
		b.statusRunning("a package within its limit", p.route, p.id, submitted)
	}
	b.receive("receive with the highest of the limits", b.receiving(low, limit-1),
		expected{received: []string{b.queued[1].id + ".pkg", b.queued[3].id + ".pkg"}})
	b.receive("receive HIGH under a limit one byte higher", b.receiving(high, limit+1),
		expected{received: []string{exact.id + ".pkg", next.id + ".pkg", b.queued[4].id + ".pkg"}})
	sim.Stop(t)
}

// oversizedSubmissions: a package over the configured limit never enters a flow
// directory.
func oversizedSubmissions(t testing.TB, prog judge.Program) {
	t.Helper()
	b := newCDSBench(t, prog)
	b.layout()
	b.goodSubmit("the accepted case", high)

	// refuse submits a package of the size, with the limit given.
	refuse := func(label, code, route string, size int, configured uint64, spoil func(s *submission)) {
		t.Helper()
		s := b.prepare(b.parcel(route, label, size), configured)
		if spoil != nil {
			spoil(&s)
		}
		b.refuseSubmit(label, code, s, nil)
	}
	over := int(limit) + 1
	for _, route := range []string{high, low} {
		refuse("one byte over the limit, "+route, "PACKAGE_OVER_LIMIT", route, over, limit, nil)
		refuse("ten times the limit, "+route, "PACKAGE_OVER_LIMIT", route, 10*int(limit), limit, nil)
	}
	refuse("one byte over a limit of one", "PACKAGE_OVER_LIMIT", high, 2, 1, nil)
	refuse("a mebibyte and a byte over a limit of a mebibyte", "PACKAGE_OVER_LIMIT", low,
		int(usualLimit)+1, usualLimit, nil)
	// The file's size decides, whatever --size says.
	refuse("over the limit, declared as the limit", "PACKAGE_OVER_LIMIT", high, over, limit,
		func(s *submission) { s.size = decimal(limit) })
	refuse("over the limit, declared smaller", "PACKAGE_OVER_LIMIT", high, over, limit,
		func(s *submission) { s.size = "1" })
	refuse("over the limit, declared larger", "PACKAGE_OVER_LIMIT", high, over, limit,
		func(s *submission) { s.size = decimal(limit + 100) })
	refuse("within the limit, declared over it", "SIZE_MISMATCH", high, int(limit), limit,
		func(s *submission) { s.size = decimal(limit + 1) })
	refuse("within the limit, declared far over it", "SIZE_MISMATCH", high, 10, limit,
		func(s *submission) { s.size = decimal(limit * 1000) })
	// The earlier checks come first.
	refuse("over the limit behind a link", "NOT_REGULAR", high, over, limit, func(s *submission) {
		b.symlink(s.path, s.path+".link")
		s.path += ".link"
	})
	refuse("over the limit with a bad id", "BAD_TRANSFER_ID", high, over, limit,
		func(s *submission) { s.id = "x" })
	refuse("over the limit with a bad route", "BAD_ROUTE", high, over, limit,
		func(s *submission) { s.route = "low" })
	refuse("over the limit with no flow", "FLOW_UNAVAILABLE", high, over, limit,
		func(s *submission) { s.spool = filepath.Join(b.root, "no-spool") })
	waiting := b.queued[0]
	s := b.prepare(parcel{id: waiting.id, route: waiting.route, content: records.Content("big", over)}, limit)
	b.refuseSubmit("over the limit under a pending id", "ALREADY_PENDING", s, nil)

	b.crossQueued("after the oversized submissions")
}

// oversizedArrivals: receive applies the limit itself, to whatever is in the
// egress spool.
func oversizedArrivals(t testing.TB, prog judge.Program) {
	t.Helper()
	b := newCDSBench(t, prog)
	b.goodReceive("the accepted case", high)
	outside := filepath.Join(b.packages, "oversized")
	b.write(outside, records.Content("outside", int(limit)+1))
	plant := func(name string, content []byte) { b.write(filepath.Join(b.high, name), content) }
	inDest := func(name string, content []byte) { b.write(filepath.Join(b.dest, name), content) }
	// good puts a package of exactly the limit in the spool and receives it.
	good := func(label string) {
		t.Helper()
		p := b.parcel(high, label+" exact", int(limit))
		name := p.id + ".pkg"
		plant(name, p.content)
		b.receive(label+": the good case after the refusal", b.receiving(high, limit),
			expected{received: []string{name}})
	}
	good("exactly the limit")
	for _, c := range []struct {
		label string
		size  int
		code  string
		// dest says what the destination already holds under the name.
		dest string
	}{
		{"one byte over the limit", int(limit) + 1, "PACKAGE_OVER_LIMIT", ""},
		{"far over the limit", 100 * int(limit), "PACKAGE_OVER_LIMIT", ""},
		{"over the limit and identical in the destination", int(limit) + 1, "PACKAGE_OVER_LIMIT", "same"},
		{"over the limit and different in the destination", int(limit) + 1, "PACKAGE_OVER_LIMIT", "other"},
	} {
		p := b.parcel(high, c.label, c.size)
		name := p.id + ".pkg"
		plant(name, p.content)
		switch c.dest {
		case "same":
			inDest(name, p.content)
		case "other":
			inDest(name, p.content[:10])
		}
		b.receive(c.label, b.receiving(high, limit), expected{refused: map[string]string{name: c.code}})
		// It stays in quarantine: a later run, even with a higher limit, does
		// not bring it to the destination.
		b.receive(c.label+", asked again with a higher limit", b.receiving(high, usualLimit), expected{})
		good(c.label)
	}
	big := records.Content("bad name", int(limit)+1)
	plant("oversized.pkg", big)
	b.receive("a bad name over the limit", b.receiving(high, limit),
		expected{refused: map[string]string{"oversized.pkg": "BAD_NAME"}})
	good("a bad name over the limit")
	linkName := records.NewTransferID("oversized link").String() + ".pkg"
	b.symlink(outside, filepath.Join(b.high, linkName))
	b.receive("a link to a file over the limit", b.receiving(high, limit),
		expected{refused: map[string]string{linkName: "NOT_REGULAR"}})
	good("a link to a file over the limit")
	// A limit of one byte.
	two := b.parcel(high, "two bytes", 2)
	one := b.parcel(high, "one byte", 1)
	plant(two.id+".pkg", two.content)
	plant(one.id+".pkg", one.content)
	b.receive("a limit of one byte", b.receiving(high, 1), expected{
		received: []string{one.id + ".pkg"}, refused: map[string]string{two.id + ".pkg": "PACKAGE_OVER_LIMIT"},
	})
	good("a limit of one byte")
	// Several at once, on the LOW side.
	want := expected{refused: map[string]string{}}
	for i, size := range []int{1, int(limit) - 1, int(limit), int(limit) + 1, 2 * int(limit), 0} {
		p := b.parcel(low, "several "+decimal(uint64(i)), size)
		name := p.id + ".pkg"
		b.write(filepath.Join(b.low, name), p.content)
		switch {
		case size == 0:
			want.refused[name] = "PACKAGE_EMPTY"
		case size > int(limit):
			want.refused[name] = "PACKAGE_OVER_LIMIT"
		default:
			want.received = append(want.received, name)
		}
	}
	b.receive("several sizes at once", b.receiving(low, limit), want)
	b.receive("several sizes at once, asked again", b.receiving(low, limit), expected{})
	good("several sizes at once")
}

// invalidLimits: the limit comes from --max-package-size and nowhere else, and
// there is no default.
func invalidLimits(t testing.TB, prog judge.Program) {
	t.Helper()
	b := newCDSBench(t, prog)
	b.layout()
	b.goodSubmit("the accepted case", high)
	values := []string{
		"", "0", "-1", "+4096", "4096 ", " 4096", "4096.0", "4096.5", "4e3", "0x1000", "4_096", "4,096", "4096B",
		"4k", "64MiB", "unlimited", "max", "67108865", "134217728", "4294967297", "9223372036854775807",
		"18446744073709551615", "18446744073709551617", "99999999999999999999999999", "４０９６", "4096\n",
	}
	for _, value := range values {
		label := "submit with --max-package-size " + quoted(value)
		s := b.prepare(b.parcel(high, label, 100), limit)
		s.limit = value
		b.refuseSubmit(label, "CONFIG_INVALID", s, nil)
	}
	missing := b.prepare(b.parcel(high, "no limit", 1), limit)
	missing.noLimit = true
	b.refuseSubmit("submit without --max-package-size", "CONFIG_INVALID", missing, nil)
	// The limit is checked before everything else.
	for _, c := range []struct {
		label string
		spoil func(s *submission)
	}{
		{"a bad route", func(s *submission) { s.route = "MID" }},
		{"a bad id", func(s *submission) { s.id = "x" }},
		{"no flow", func(s *submission) { s.spool = filepath.Join(b.root, "no-spool") }},
		{"a pending id", func(s *submission) { s.id = b.queued[0].id }},
		{"a directory for a package", func(s *submission) { s.path = b.packages }},
		{"an empty package", func(s *submission) { b.write(s.path, nil) }},
		{"the wrong size", func(s *submission) { s.size = "1" }},
	} {
		for _, noLimit := range []bool{false, true} {
			s := b.prepare(b.parcel(high, c.label, 100), limit)
			s.limit, s.noLimit = "0", noLimit
			c.spoil(&s)
			b.refuseSubmit("an invalid limit and "+c.label, "CONFIG_INVALID", s, nil)
		}
	}
	b.crossQueued("after the invalid limits")

	r := newCDSBench(t, prog)
	r.goodReceive("the accepted case", high)
	waiting := r.parcel(high, "waits for a valid limit", 100)
	name := waiting.id + ".pkg"
	r.write(filepath.Join(r.high, name), waiting.content)
	for _, value := range values {
		c := r.receiving(high, limit)
		c.limit = value
		r.refuseReceive("receive with --max-package-size "+quoted(value), "CONFIG_INVALID", c)
		r.receive("receive after "+quoted(value), r.receiving(high, limit), expected{received: []string{name}})
		r.remove(filepath.Join(r.dest, name))
		r.write(filepath.Join(r.high, name), waiting.content)
	}
	nowhere := filepath.Join(r.root, "missing")
	for _, c := range []struct {
		label string
		spoil func(c *reception)
	}{
		{"receive without --max-package-size", func(c *reception) { c.noLimit = true }},
		{"an invalid limit and no directories", func(c *reception) {
			c.limit, c.spool, c.dest, c.quarantine = "0", nowhere, nowhere, nowhere
		}},
		{"no limit and no directories", func(c *reception) {
			c.noLimit, c.spool, c.dest, c.quarantine = true, nowhere, nowhere, nowhere
		}},
	} {
		spoilt := r.receiving(high, limit)
		c.spoil(&spoilt)
		r.refuseReceive(c.label, "CONFIG_INVALID", spoilt)
		r.receive(c.label+": the good case after the refusal", r.receiving(high, limit),
			expected{received: []string{name}})
		r.remove(filepath.Join(r.dest, name))
		r.write(filepath.Join(r.high, name), waiting.content)
	}
	r.receive("after the invalid limits", r.receiving(high, limit), expected{received: []string{name}})
}

// limitBelowTheDevices: the adapter's limit acts although the device would take
// the package, at submit and at receive.
func limitBelowTheDevices(t testing.TB, prog judge.Program) {
	t.Helper()
	b := newCDSBench(t, prog)
	sim := b.start(nil)
	first := b.parcel(high, "sent under a higher limit", int(limit))
	b.accept("a package under the usual limit", first, usualLimit)
	b.arrive("the first package", sim, []parcel{first})
	b.receive("received under the same limit", b.receiving(high, usualLimit),
		expected{received: []string{first.id + ".pkg"}})

	s := b.prepare(b.parcel(high, "the device would take it", int(limit)+1), limit)
	untouched := b.untouched()
	if err := b.invoke("submit over the adapter's limit", "submit", s.flags()).
		RefusesWith("PACKAGE_OVER_LIMIT"); err != nil {
		t.Fatalf("over the adapter's limit with the device running: %v", err)
	}
	untouched("over the adapter's limit with the device running: nothing changes")

	// A receiver's limit lower than the sender's.
	second := b.parcel(high, "over the receiver's limit", int(limit))
	b.accept("a package within the sender's limit", second, usualLimit)
	third := b.parcel(low, "within the receiver's limit", int(limit)-1)
	b.accept("a smaller package", third, limit)
	for _, p := range []parcel{second, third} {
		judge.WaitFor(t, filepath.Join(b.egress(p.route), p.id+".pkg"), "the package at the egress side")
		judge.WaitFor(t, b.flowPath(p.route, "sent", p.id+".pkg"), "the package in sent/")
	}
	b.receive("a receive limit one byte below the package", b.receiving(high, limit-1),
		expected{refused: map[string]string{second.id + ".pkg": "PACKAGE_OVER_LIMIT"}})
	b.receive("the smaller package under the same limit", b.receiving(low, limit-1),
		expected{received: []string{third.id + ".pkg"}})
	b.receive("asked again with a higher limit", b.receiving(high, usualLimit), expected{})
	for _, route := range []string{high, low} {
		if got := b.taken(b.egress(route)); len(got) != 0 {
			t.Fatalf("after everything: the %s egress spool holds %q", route, got)
		}
		if got := b.entries(b.flowPath(route, "rejected")); len(got) != 0 {
			t.Fatalf("after everything: the device rejected %q", got)
		}
	}
	sim.Stop(t)
}

// limitAboveTheDevices: the device keeps its own limit, a flow's max_size. The
// adapter does not read it, so it submits; the device rejects, status says the
// transfer failed, and nothing crosses.
func limitAboveTheDevices(t testing.TB, prog judge.Program) {
	t.Helper()
	const deviceLimit = 2048
	for _, narrow := range []struct{ flow, route, other string }{
		{cdssim.RouteHigh, high, low},
		{cdssim.RouteLow, low, high},
	} {
		b := newCDSBench(t, prog)
		sim := b.start(cdssim.Policy{narrow.flow: {MaxSize: deviceLimit}})
		label := "the device's " + narrow.flow + " limit below the adapter's"
		fits := b.parcel(narrow.route, label+" fits", deviceLimit)
		b.accept(label+": a package at the device's limit", fits, usualLimit)
		b.arrive(label, sim, []parcel{fits})

		between := b.parcel(narrow.route, label+" between", deviceLimit+1)
		b.acceptTo(label+": a package between the limits", between, usualLimit, "rejected")
		refused := b.flowPath(narrow.route, "rejected", between.id+".pkg")
		judge.WaitFor(t, refused, label+": the device to reject it")
		b.statusRunning(label+": the rejected package", narrow.route, between.id, rejected)
		b.statusRunning(label+": the other route knows nothing of it", narrow.other, between.id, unknown)

		// The same size crosses the other flow, and the next package crosses
		// the narrow one.
		wide := b.parcel(narrow.other, label+" wide", deviceLimit+1)
		b.accept(label+": the same size on the other route", wide, usualLimit)
		after := b.parcel(narrow.route, label+" after", 100)
		b.accept(label+": a package after the rejection", after, usualLimit)
		for _, p := range []parcel{wide, after} {
			judge.WaitFor(t, filepath.Join(b.egress(p.route), p.id+".pkg"), label+": the package at the egress side")
			judge.WaitFor(t, b.flowPath(p.route, "sent", p.id+".pkg"), label+": the package in sent/")
		}
		b.statusRunning(label+": still failed", narrow.route, between.id, rejected)
		sim.Stop(t)
		b.status(label+": failed with the device stopped", narrow.route, between.id, rejected)
		for _, route := range []string{high, low} {
			if _, err := os.Lstat(filepath.Join(b.egress(route), between.id+".pkg")); !os.IsNotExist(err) {
				t.Fatalf("%s: the rejected package at the %s egress side: %v", label, route, err)
			}
		}
		for _, r := range sim.Records() {
			if r.Word() == "delivered" && r.Field("id") == between.id {
				t.Fatalf("%s: the device released the rejected package: %+v", label, r)
			}
		}
		b.receive(label+": receive the narrow route", b.receiving(narrow.route, usualLimit),
			expected{received: []string{fits.id + ".pkg", after.id + ".pkg"}})
		b.receive(label+": receive the other route", b.receiving(narrow.other, usualLimit),
			expected{received: []string{wide.id + ".pkg"}})
	}
}

// parserCeiling: the highest limit there is, 64 MiB, is valid, and one byte
// more than it is over it. The device is not run: a transfer of this size takes
// longer than a test may wait.
func parserCeiling(t testing.TB, prog judge.Program) {
	t.Helper()
	b := newCDSBench(t, prog)
	b.mkdir(b.flowPath(high), b.flowPath(low))
	b.goodSubmit("the accepted case", low)
	b.goodReceive("the accepted case", high)
	const ceiling = uint64(records.ParserCeiling)
	// large prepares a submission of a package of zeros of the size.
	large := func(label string, size, configured uint64) (parcel, submission) {
		p := parcel{id: records.NewTransferID(label).String(), route: high}
		s := b.prepare(p, configured)
		b.sparse(s.path, size)
		s.size = decimal(size)
		return p, s
	}
	p, s := large("one byte over the ceiling", ceiling+1, ceiling)
	untouched := b.untouched()
	if err := b.invoke("one byte over the ceiling", "submit", s.flags()).
		RefusesWith("PACKAGE_OVER_LIMIT"); err != nil {
		t.Fatalf("one byte over the ceiling: %v", err)
	}
	untouched("one byte over the ceiling: nothing changes")
	b.goodSubmit("one byte over the ceiling", low)
	_, s = large("at the ceiling under a limit one lower", ceiling, ceiling-1)
	if err := b.invoke("at the ceiling under a limit one lower", "submit", s.flags()).
		RefusesWith("PACKAGE_OVER_LIMIT"); err != nil {
		t.Fatalf("at the ceiling under a limit one byte lower: %v", err)
	}
	b.goodSubmit("at the ceiling under a limit one lower", low)
	p, s = large("exactly the ceiling", ceiling, ceiling)
	label := "a package of exactly the parser ceiling"
	if err := b.invoke(label, "submit", s.flags()).Accepts(pendingLine(high, p.id, int(ceiling))); err != nil {
		t.Fatalf("%s: %v", label, err)
	}
	want, err := judge.ReadNode(s.path)
	b.check(err)
	got, err := judge.ReadNode(b.flowPath(high, p.id+".pkg"))
	if err != nil || got.Digest != want.Digest || got.Size != want.Size {
		t.Fatalf("%s: the flow directory holds %v (%v), want %v", label, got, err, want)
	}
	if names := b.entries(b.flowPath(high)); len(names) != 1 {
		t.Fatalf("%s: the flow directory holds %q", label, names)
	}
	b.remove(b.flowPath(high, p.id+".pkg"))

	over := records.NewTransferID("received over the ceiling").String() + ".pkg"
	b.sparse(filepath.Join(b.high, over), ceiling+1)
	at := records.NewTransferID("received at the ceiling").String() + ".pkg"
	b.sparse(filepath.Join(b.high, at), ceiling)
	b.receive("receive at and over the ceiling", b.receiving(high, ceiling), expected{
		received: []string{at}, refused: map[string]string{over: "PACKAGE_OVER_LIMIT"},
	})
	b.goodReceive("receive over the ceiling", high)
}
