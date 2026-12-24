package acceptance

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/judge"
)

// Test_AT_07: authorized retry is idempotent (docs/ACCEPTANCE.md section 10,
// through the real clapet-sim). A retry writes the first package again, byte for
// byte, into the same flow, at most as often as the policy allows, also across
// kills.
//
// What a retry is, and what it sends, are proposals that nobody has approved
// (docs/requests/T-006.md, items 1, 2 and 4; D-11); the second is a
// cryptographic choice that needs a person.
func Test_AT_07(t *testing.T) {
	t.Parallel()
	at07(t, judge.Build(t, sourcePackage))
}

func at07(t testing.TB, prog judge.Program) {
	retriedTransfers(t, prog)
	retriesAfterRemoval(t, prog)
	retriedTwiceAtOnce(t, prog)
	killedSends(t, prog)
	killedRetries(t, prog)
	retriesThroughTheDevice(t, prog)
}

// retriedTransfers is the accepted case: a retry of a taken package writes the
// same bytes and counts an attempt.
func retriedTransfers(t testing.TB, prog judge.Program) {
	t.Helper()
	b := newSourceBench(t, prog)
	for _, route := range []string{high, low} {
		p := b.sendsTaken("a transfer "+route, route)
		later := b.retrying(p)
		later.now = seconds(testNow + 100)
		b.sourceAccepts(route+": a retry later", later, p)
		b.sourceStatus(route + ": after the retry")

		q := b.sendsTaken("a transfer seen in sent "+route, route)
		b.sourceStatus(route + ": in sent")
		b.sourceRemove(b.sourceFlowPath(route, "sent", q.pkgName()))
		b.sourceStatus(route + ": the entry in sent removed")
		b.sourceAccepts(route+": a retry of a transfer seen in sent", b.retrying(q), q)
		b.sourceStatus(route + ": after that retry")

		r := b.sourceSends("a pending transfer "+route, route)
		b.sourceRefuses(route+": a retry while the package is pending", b.retrying(r), "ALREADY_PENDING")
	}

	// status lists the transfers by id, not in the order they were sent.
	sorted := newSourceBench(t, prog)
	first, second := sorted.sourceParcel("one of two", high), sorted.sourceParcel("the other of two", low)
	if first.parcelID() < second.parcelID() {
		first, second = second, first
	}
	sorted.sourceAccepts("the higher id, sent first", sorted.sourceSending(first), first)
	sorted.sourceAccepts("the lower id, sent second", sorted.sourceSending(second), second)
	sorted.sourceStatus("two transfers")
}

// retriesAfterRemoval: only the recorded flow, and in it only what is of the
// right kind, says what became of a transfer.
func retriesAfterRemoval(t testing.TB, prog judge.Program) {
	t.Helper()
	b := newSourceBench(t, prog)
	outside := filepath.Join(b.aside, "a regular file")
	b.sourceWrite(outside, nil)
	for _, c := range []struct {
		label string
		leave func(p parcelOut)
	}{
		{"nothing else done", func(parcelOut) {}},
		{"a directory in sent", func(p parcelOut) { b.sourceMkdir(b.sourceFlowPath(p.route(), "sent", p.pkgName())) }},
		{"a link in sent", func(p parcelOut) {
			b.sourcePrepare(os.Symlink(outside, b.sourceFlowPath(p.route(), "sent", p.pkgName())))
		}},
		{"files in sent and rejected of the other flow", func(p parcelOut) {
			b.sourceWrite(b.sourceFlowPath(otherRoute(p.route()), "sent", p.pkgName()), nil)
			b.sourceWrite(b.sourceFlowPath(otherRoute(p.route()), "rejected", p.pkgName()), nil)
		}},
	} {
		for _, route := range []string{high, low} {
			label := route + ", " + c.label
			p := b.sourceSends(label, route)
			b.sourceRemove(b.sourceFlowPath(route, p.pkgName()))
			c.leave(p)
			b.sourceStatus(label)
			b.sourceAccepts(label+": retry", b.retrying(p), p)
		}
	}
	b.sourceStatus("after all of them")
}

// retriedTwiceAtOnce: of two retries at once, one writes.
func retriedTwiceAtOnce(t testing.TB, prog judge.Program) {
	t.Helper()
	b := newSourceBench(t, prog)
	b.sendsTaken("the accepted case", high)
	for i, route := range []string{high, low, high} {
		label := fmt.Sprintf("two retry runs at once (%d)", i+1)
		p := b.holding(b.record(label, route), b.content(label, 300_000))
		b.sourceAccepts(label+": the send", b.sourceSending(p), p)
		b.toSent(p)
		b.twice(label, b.retrying(p), p, "ALREADY_PENDING")
		b.sourceStatus(label)
		b.sourceGood(label)
	}
}

// killedSends: a send killed after its record leaves one package to retry, and
// one killed after its write leaves it pending.
func killedSends(t testing.TB, prog judge.Program) {
	t.Helper()
	b := newSourceBench(t, prog)
	for _, route := range []string{high, low} {
		label := route + ": send killed at recorded"
		p := b.sourceParcel(label, route)
		b.crashes(label, b.sourceSending(p), p, crashRecorded)
		b.sourceStatus(label)
		b.sourceRefuses(label+": send again", b.sourceSending(p), "REPLAYED")
		retry := b.retrying(p)
		retry.now = seconds(testNow + 100)
		b.sourceAccepts(label+": retry later", retry, p)
		b.sourceStatus(label + ": retried")

		label = route + ": send killed at written"
		q := b.sourceParcel(label, route)
		b.crashes(label, b.sourceSending(q), q, crashWritten)
		b.sourceStatus(label)
		b.sourceRefuses(label+": retry while pending", b.retrying(q), "ALREADY_PENDING")
		b.toSent(q)
		b.sourceAccepts(label+": retry after the CDS took it", b.retrying(q), q)
		b.sourceStatus(label + ": retried")
	}
}

// killedRetries: an attempt recorded is an attempt made, whether or not its run
// wrote the package.
func killedRetries(t testing.TB, prog judge.Program) {
	t.Helper()
	b := newSourceBench(t, prog)
	for _, route := range []string{high, low} {
		label := route + ": retry killed at recorded"
		p := b.sendsTaken(label, route)
		b.crashes(label, b.retrying(p), p, crashRecorded)
		b.sourceStatus(label)
		b.sourceAccepts(label+": the next retry is the third attempt", b.retrying(p), p)
		b.sourceRefuses(label+": the one after it", b.retrying(p), "ATTEMPTS_EXHAUSTED")
		b.toSent(p)
		b.sourceRefuses(label+": and after the CDS took it", b.retrying(p), "ATTEMPTS_EXHAUSTED")

		label = route + ": retry killed at written"
		q := b.sendsTaken(label, route)
		b.crashes(label, b.retrying(q), q, crashWritten)
		b.sourceStatus(label)
		b.sourceRefuses(label+": retry while pending", b.retrying(q), "ALREADY_PENDING")
		b.toSent(q)
		b.sourceAccepts(label+": the third attempt", b.retrying(q), q)
		b.sourceStatus(label + ": retried")
	}
}

// retriesThroughTheDevice: the egress side receives the same bytes, whether the
// first copy was lost before the device or taken from where it was released.
func retriesThroughTheDevice(t testing.TB, prog judge.Program) {
	t.Helper()
	b := newSourceBench(t, prog)
	for _, route := range []string{high, low} {
		label := route + ": a lost copy retried"
		p := b.sendsTaken(label, route)
		b.sourceAccepts(label, b.retrying(p), p)
		// The entry in sent/ is the lost copy's: it goes, with no device
		// running, so that the next one shows.
		b.sourceRemove(b.sourceFlowPath(route, "sent", p.pkgName()))
		b.crosses(label, p)
		b.sourceStatus(label)

		label = route + ": a released copy taken away"
		q := b.sendsThrough(label, route)
		// With the device stopped the judge takes the released file, and the
		// entry in sent/ so that the next one shows.
		b.sourceRemove(b.sourceFlowPath(route, "sent", q.pkgName()), filepath.Join(b.egress(route), q.pkgName()))
		b.runsThrough(label+": retried", b.retrying(q), q)
		b.sourceStatus(label)
	}
}
