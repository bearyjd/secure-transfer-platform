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
func Test_AT_10(t *testing.T) {
	t.Parallel()
	at10(t, judge.Build(t, sourcePackage))
}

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
	b.sourceMkdir(filepath.Join(dir, "sent"), filepath.Join(dir, "rejected"))
	return dir
}

// breakFlow makes the route's flow directory unavailable and returns what puts
// it back as it was.
func (b *sourceBench) breakFlow(route, kind string) (restore func()) {
	b.t.Helper()
	b.made++
	flow := b.sourceFlowPath(route)
	held := filepath.Join(b.aside, "held-"+strconv.Itoa(b.made))
	b.move(flow, held)
	switch kind {
	case flowFile:
		b.sourceWrite(flow, []byte("not a directory"))
	case flowLinkOther:
		b.sourcePrepare(os.Symlink(b.sourceFlowPath(otherRoute(route)), flow))
	case flowLinkElsewhere:
		b.sourcePrepare(os.Symlink(b.elsewhere(), flow))
	}
	return func() {
		b.t.Helper()
		b.sourceRemove(flow)
		b.move(held, flow)
	}
}

// sourceHolds fails the test unless the route's flow directory holds sent/, rejected/
// and exactly these packages, and sent/ and rejected/ nothing.
func (b *sourceBench) sourceHolds(label, route string, packs ...parcelOut) {
	b.t.Helper()
	list := func(dir string) []string {
		entries, err := os.ReadDir(dir)
		b.sourcePrepare(err)
		names := []string{}
		for _, e := range entries {
			names = append(names, e.Name())
		}
		return names
	}
	want := []string{"rejected", "sent"}
	for _, p := range packs {
		want = append(want, p.pkgName())
	}
	slices.Sort(want)
	got := slices.DeleteFunc(list(b.sourceFlowPath(route)), temporary)
	if !slices.Equal(got, want) {
		b.t.Fatalf("%s: %s holds %q, want %q", label, flowOf(route), got, want)
	}
	for _, sub := range []string{"sent", "rejected"} {
		if got := list(b.sourceFlowPath(route, sub)); len(got) != 0 {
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
		p := b.sourceParcel(label, high)
		restore := b.breakFlow(high, kind)
		// The judge watches the whole spool and what a link leads to: nothing is
		// created there, route-high included.
		b.refusesOnly(label+": a HIGH send", b.sourceSending(p), "FLOW_UNAVAILABLE")
		other := b.sourceParcel(label+": a LOW send meanwhile", low)
		// What route-low holds: the LOW transfer sent meanwhile, if one may be.
		var lows []parcelOut
		if kind == flowLinkOther {
			// What would be put in route-low would also lie under route-high.
			b.refusesOnly(label+": a LOW send meanwhile", b.sourceSending(other), "FLOW_UNAVAILABLE")
		} else {
			b.sourceAccepts(label+": a LOW send meanwhile", b.sourceSending(other), other)
			lows = append(lows, other)
		}
		b.sourceHolds(label+": a LOW send meanwhile", low, lows...)
		restore()
		b.sourceHolds(label+": restored", low, lows...)
		b.sourceStatus(label + ": restored")
		good := b.sourceSends(label+": a good LOW send", low)
		lows = append(lows, good)
		b.sourceHolds(label+": nothing was queued", high)
		b.sourceHolds(label+": a good LOW send", low, lows...)
		if kind == flowLinkOther {
			// The refusal used nothing: the same authorization is accepted.
			b.sourceAccepts(label+": the same LOW send", b.sourceSending(other), other)
			lows = append(lows, other)
		}
		b.sourceAccepts(label+": the same HIGH send", b.sourceSending(p), p)
		b.sourceHolds(label+": the same HIGH send", high, p)
		b.sourceHolds(label+": the same HIGH send", low, lows...)
		b.sourceStatus(label + ": sent")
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
		b.sourceRefuses(label, b.retrying(p), "FLOW_UNAVAILABLE", restore)
		b.sourceAccepts(label+": restored", b.retrying(p), p)
		b.sourceStatus(label)
	}
}

// unavailableLow: a LOW transfer that also goes to the HIGH recipients still has
// only its LOW flow.
func unavailableLow(t testing.TB, prog judge.Program) {
	t.Helper()
	b := newSourceBench(t, prog)
	b.sourceSends("the accepted case", low)
	for _, kind := range unavailableKinds() {
		label := "route-low " + kind
		p := b.sourceParcel(label, low)
		restore := b.breakFlow(low, kind)
		b.sourceRefuses(label+": a LOW send, promotable", b.sourceSending(p), "FLOW_UNAVAILABLE", restore)
		b.sourceAccepts(label+": restored", b.sourceSending(p), p)
		retried := b.sendsTaken(label+": for a retry", low)
		restore = b.breakFlow(low, kind)
		b.sourceRefuses(label+": a retry", b.retrying(retried), "FLOW_UNAVAILABLE", restore)
		b.sourceAccepts(label+": the retry restored", b.retrying(retried), retried)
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
		p := b.sourceParcel(label, route)
		restore := b.breakFlow(linked, flowLinkOther)
		b.refusesOnly(label+": a send", b.sourceSending(p), "FLOW_UNAVAILABLE")
		b.refusesOnly(label+": a retry", b.retrying(taken), "FLOW_UNAVAILABLE")
		restore()
		b.sourceStatus(label + ": restored")
		b.sourceAccepts(label+": the same send", b.sourceSending(p), p)
		b.sourceAccepts(label+": the same retry", b.retrying(taken), taken)
		b.sourceStatus(label + ": sent")
	}
}

// linkedAfterASend: what lies behind a link says nothing about a transfer, and
// nothing is written there.
func linkedAfterASend(t testing.TB, prog judge.Program) {
	t.Helper()
	for _, route := range []string{high, low} {
		label := "a linked " + flowOf(route)
		b := newSourceBench(t, prog)
		p := b.sourceSends(label, route)
		restore := b.breakFlow(route, flowAbsent)
		flow := b.sourceFlowPath(route)
		for _, sub := range []string{"sent", "rejected"} {
			behind := b.elsewhere()
			b.sourceWrite(filepath.Join(behind, sub, p.pkgName()), []byte("behind the link"))
			b.sourceRemove(flow)
			b.sourcePrepare(os.Symlink(behind, flow))
			label := label + " to a directory with " + sub + "/<id>.pkg"
			b.sourceStatus(label)
			b.refusesOnly(label+": retry", b.retrying(p), "FLOW_UNAVAILABLE")
		}
		restore()
		b.sourceRemove(b.sourceFlowPath(route, p.pkgName()))
		b.sourceStatus(label + ": restored, the pending copy removed")
		b.sourceGood(label)
		b.sourceAccepts(label+": retry", b.retrying(p), p)
		b.sourceStatus(label + ": retried")
	}
}

// unavailableSpool: no spool, no run.
func unavailableSpool(t testing.TB, prog judge.Program) {
	t.Helper()
	b := newSourceBench(t, prog)
	taken := b.sendsTaken("the accepted case", high)
	file := filepath.Join(b.root, "spool-file")
	b.sourceWrite(file, []byte("not a directory"))
	for _, spool := range []string{filepath.Join(b.root, "no-spool"), file} {
		label := "--spool " + filepath.Base(spool)
		p := b.sourceParcel(label, high)
		for _, c := range []sourceCall{b.sourceSending(p), b.retrying(taken), b.asking()} {
			c.spool = spool
			b.sourceRefuses(label+": "+c.command, c, "SPOOL_UNAVAILABLE")
		}
		b.sourceAccepts(label+": the same send with the spool", b.sourceSending(p), p)
	}
}
