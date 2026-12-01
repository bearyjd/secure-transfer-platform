package acceptance

import (
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"testing"

	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/judge"
)

// Test_AT_10: a HIGH interface failure never causes LOW fallback
// (docs/ACCEPTANCE.md section 10, through the real clapet-sim). A flow directory
// that is not there, is no directory or is a link fails the run: nothing is
// created in the other flow or behind a link, nothing is queued, and only a run
// that is asked sends the transfer, on its own route. Where one route's name
// leads to the other's flow directory, neither route is written.
func Test_AT_10(t *testing.T) { at10(t, judge.Build(t, sourcePackage)) }

func at10(t testing.TB, prog judge.Program) {
	unavailableHigh(t, prog)
	retriesWhileUnavailable(t, prog)
	unavailableLow(t, prog)
	oneFlowUnderBothNames(t, prog)
	linkedAfterASend(t, prog)
	unavailableSpool(t, prog)
}

// The ways a flow directory is unavailable.
const (
	flowAbsent        = "not there"
	flowFile          = "a regular file"
	flowLinkOther     = "a link to the other flow"
	flowLinkElsewhere = "a link to another directory"
)

func unavailableKinds() []string {
	return []string{flowAbsent, flowFile, flowLinkOther, flowLinkElsewhere}
}

// elsewhere is a new directory outside the spool, holding what a flow directory
// holds.
func (b *sourceBench) elsewhere() string {
	b.t.Helper()
	b.made++
	dir := filepath.Join(b.aside, "elsewhere-"+strconv.Itoa(b.made))
	b.mkdir(filepath.Join(dir, "sent"), filepath.Join(dir, "rejected"))
	return dir
}

// breakFlow makes the route's flow directory unavailable and returns what puts
// it back as it was.
func (b *sourceBench) breakFlow(route, kind string) (restore func()) {
	b.t.Helper()
	b.made++
	flow := b.flowPath(route)
	held := filepath.Join(b.aside, "held-"+strconv.Itoa(b.made))
	b.move(flow, held)
	switch kind {
	case flowFile:
		b.write(flow, []byte("not a directory"))
	case flowLinkOther:
		b.check(os.Symlink(b.flowPath(otherRoute(route)), flow))
	case flowLinkElsewhere:
		b.check(os.Symlink(b.elsewhere(), flow))
	}
	return func() {
		b.t.Helper()
		b.remove(flow)
		b.move(held, flow)
	}
}

// holds fails the test unless the route's flow directory holds sent/, rejected/
// and exactly these packages, and sent/ and rejected/ nothing.
func (b *sourceBench) holds(label, route string, packs ...parcelOut) {
	b.t.Helper()
	list := func(dir string) []string {
		entries, err := os.ReadDir(dir)
		b.check(err)
		names := []string{}
		for _, e := range entries {
			names = append(names, e.Name())
		}
		return names
	}
	want := []string{"rejected", "sent"}
	for _, p := range packs {
		want = append(want, p.name())
	}
	slices.Sort(want)
	got := slices.DeleteFunc(list(b.flowPath(route)), temporary)
	if !slices.Equal(got, want) {
		b.t.Fatalf("%s: %s holds %q, want %q", label, flowOf(route), got, want)
	}
	for _, sub := range []string{"sent", "rejected"} {
		if got := list(b.flowPath(route, sub)); len(got) != 0 {
			b.t.Fatalf("%s: %s/%s holds %q", label, flowOf(route), sub, got)
		}
	}
}

// unavailableHigh: a HIGH transfer with no HIGH flow goes nowhere, now or later.
// A LOW transfer meanwhile takes only its own, and is refused where route-high
// leads to it.
func unavailableHigh(t testing.TB, prog judge.Program) {
	t.Helper()
	for _, kind := range unavailableKinds() {
		label := "route-high " + kind
		b := newSourceBench(t, prog)
		p := b.parcel(label, high)
		restore := b.breakFlow(high, kind)
		// The judge watches the whole spool and what a link leads to: nothing is
		// created there, route-high included.
		b.refusesOnly(label+": a HIGH send", b.sending(p), "FLOW_UNAVAILABLE")
		other := b.parcel(label+": a LOW send meanwhile", low)
		// What route-low holds: the LOW transfer sent meanwhile, if one may be.
		var lows []parcelOut
		if kind == flowLinkOther {
			// What would be put in route-low would also lie under route-high.
			b.refusesOnly(label+": a LOW send meanwhile", b.sending(other), "FLOW_UNAVAILABLE")
		} else {
			b.accepts(label+": a LOW send meanwhile", b.sending(other), other)
			lows = append(lows, other)
		}
		b.holds(label+": a LOW send meanwhile", low, lows...)
		restore()
		b.holds(label+": restored", low, lows...)
		b.status(label + ": restored")
		good := b.sends(label+": a good LOW send", low)
		lows = append(lows, good)
		b.holds(label+": nothing was queued", high)
		b.holds(label+": a good LOW send", low, lows...)
		if kind == flowLinkOther {
			// The refusal used nothing: the same authorization is accepted.
			b.accepts(label+": the same LOW send", b.sending(other), other)
			lows = append(lows, other)
		}
		b.accepts(label+": the same HIGH send", b.sending(p), p)
		b.holds(label+": the same HIGH send", high, p)
		b.holds(label+": the same HIGH send", low, lows...)
		b.status(label + ": sent")
		b.crosses(label, append(lows, p)...)
	}
}

// retriesWhileUnavailable: a retry with no flow writes nothing and spends no
// attempt.
func retriesWhileUnavailable(t testing.TB, prog judge.Program) {
	t.Helper()
	b := newSourceBench(t, prog)
	for _, kind := range unavailableKinds() {
		label := "retry with route-high " + kind
		p := b.sendsTaken(label, high)
		restore := b.breakFlow(high, kind)
		b.refuses(label, b.retrying(p), "FLOW_UNAVAILABLE", restore)
		b.accepts(label+": restored", b.retrying(p), p)
		b.status(label)
	}
}

// unavailableLow: a LOW transfer that also goes to the HIGH recipients still has
// only its LOW flow.
func unavailableLow(t testing.TB, prog judge.Program) {
	t.Helper()
	b := newSourceBench(t, prog)
	b.sends("the accepted case", low)
	for _, kind := range unavailableKinds() {
		label := "route-low " + kind
		p := b.parcel(label, low)
		restore := b.breakFlow(low, kind)
		b.refuses(label+": a LOW send, promotable", b.sending(p), "FLOW_UNAVAILABLE", restore)
		b.accepts(label+": restored", b.sending(p), p)
		retried := b.sendsTaken(label+": for a retry", low)
		restore = b.breakFlow(low, kind)
		b.refuses(label+": a retry", b.retrying(retried), "FLOW_UNAVAILABLE", restore)
		b.accepts(label+": the retry restored", b.retrying(retried), retried)
	}
}

// oneFlowUnderBothNames: while one route's name is a link to the other's flow
// directory, a send and a retry of that other route write nothing and use
// nothing up, although its own flow directory is one.
func oneFlowUnderBothNames(t testing.TB, prog judge.Program) {
	t.Helper()
	for _, linked := range []string{high, low} {
		route := otherRoute(linked)
		label := flowOf(linked) + " a link to " + flowOf(route)
		b := newSourceBench(t, prog)
		taken := b.sendsTaken(label+": for a retry", route)
		p := b.parcel(label, route)
		restore := b.breakFlow(linked, flowLinkOther)
		b.refusesOnly(label+": a send", b.sending(p), "FLOW_UNAVAILABLE")
		b.refusesOnly(label+": a retry", b.retrying(taken), "FLOW_UNAVAILABLE")
		restore()
		b.status(label + ": restored")
		b.accepts(label+": the same send", b.sending(p), p)
		b.accepts(label+": the same retry", b.retrying(taken), taken)
		b.status(label + ": sent")
	}
}

// linkedAfterASend: what lies behind a link says nothing about a transfer, and
// nothing is written there.
func linkedAfterASend(t testing.TB, prog judge.Program) {
	t.Helper()
	for _, route := range []string{high, low} {
		label := "a linked " + flowOf(route)
		b := newSourceBench(t, prog)
		p := b.sends(label, route)
		restore := b.breakFlow(route, flowAbsent)
		flow := b.flowPath(route)
		for _, sub := range []string{"sent", "rejected"} {
			behind := b.elsewhere()
			b.write(filepath.Join(behind, sub, p.name()), []byte("behind the link"))
			b.remove(flow)
			b.check(os.Symlink(behind, flow))
			label := label + " to a directory with " + sub + "/<id>.pkg"
			b.status(label)
			b.refusesOnly(label+": retry", b.retrying(p), "FLOW_UNAVAILABLE")
		}
		restore()
		b.remove(b.flowPath(route, p.name()))
		b.status(label + ": restored, the pending copy removed")
		b.good(label)
		b.accepts(label+": retry", b.retrying(p), p)
		b.status(label + ": retried")
	}
}

// unavailableSpool: no spool, no run.
func unavailableSpool(t testing.TB, prog judge.Program) {
	t.Helper()
	b := newSourceBench(t, prog)
	taken := b.sendsTaken("the accepted case", high)
	file := filepath.Join(b.root, "spool-file")
	b.write(file, []byte("not a directory"))
	for _, spool := range []string{filepath.Join(b.root, "no-spool"), file} {
		label := "--spool " + filepath.Base(spool)
		p := b.parcel(label, high)
		for _, c := range []sourceCall{b.sending(p), b.retrying(taken), b.asking()} {
			c.spool = spool
			b.refuses(label+": "+c.command, c, "SPOOL_UNAVAILABLE")
		}
		b.accepts(label+": the same send with the spool", b.sending(p), p)
	}
}
