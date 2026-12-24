package acceptance

import (
	"context"
	"testing"

	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/judge"
	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/netkit"
	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/records"
)

// Test_AT_17: after a power interruption the gateway is in a recoverable state
// (docs/ACCEPTANCE.md section 6.5). The gateway is killed at each of its crash
// points, while its receiver is still reading a request, and while the receiver
// has read one and not answered; run again, it loses nothing, and it sends a
// package again only while it holds no record of an answer.
//
// A SIGKILL is not a power failure: nothing here shows that anything was synced
// to storage. A crash point is the program's own word that it stopped there; the
// test checks what can be seen afterwards. The crash points are provisional
// (docs/requests/T-005.md, item 6).
func Test_AT_17(t *testing.T) {
	t.Parallel()
	at17(t, judge.Build(t, gatewayPackage))
}

func at17(t testing.TB, prog judge.Program) {
	killedAtPoints(t, prog)
	killedDuringRequests(t, prog)
	pointsNotReached(t, prog)
}

// highGateway is a gateway whose accepted case has been shown.
func highGateway(t testing.TB, prog judge.Program) *gatewayBench {
	t.Helper()
	b := newGatewayBench(t, prog, records.HighGateway)
	b.accepted("the accepted case")
	return b
}

func killedAtPoints(t testing.TB, prog judge.Program) {
	t.Helper()
	killedAtItsPoints(highGateway(t, prog))
}

func killedDuringRequests(t testing.TB, prog judge.Program) {
	t.Helper()
	killedDuringARequest(highGateway(t, prog))
}

func pointsNotReached(t testing.TB, prog judge.Program) {
	t.Helper()
	pointNotReached(highGateway(t, prog))
}

// fresh gives the gateway an empty state directory.
func (b *gatewayBench) fresh() {
	b.t.Helper()
	b.state = b.directory("state")
	b.model = gatewayModel{}
}

// crash delivers content under the name to a gateway with an empty state, and
// has it killed at the point. The spool is empty afterwards.
func (b *gatewayBench) crash(point, name string, content []byte) {
	b.t.Helper()
	b.fresh()
	b.deliver(name, content)
	label := "killed at " + point
	flags := b.gatewayFlags(b.to(b.drop), [2]string{"--crash-at", point})
	if b.runs%2 == 0 {
		flags = append(flags, [2]string{"--now", decimal(testTime)})
	}
	b.prog.Crashed(b.t, label, b.arguments("run-once", flags)...)
	b.spoolIsEmpty(label + ": the spool lacks the entry")
}

func killedAtItsPoints(b *gatewayBench) {
	t := b.t
	t.Helper()

	// Taken in and not yet recorded.
	p := b.own("killed at taken")
	b.crash("taken", p.name(), p.bytes)
	b.holdsModel("killed at taken: listed nowhere")
	b.uploads("killed at taken: no request was sent", b.drop)
	b.run("the run after a kill at taken", b.drop, collectedNow(p))
	b.uploads("the run after a kill at taken", b.drop, p)
	b.nothing("a second run after a kill at taken")
	b.holdsModel("after a kill at taken")

	// The same for an entry that would not be queued.
	w := b.routeParcel("refused, killed at taken", b.other())
	b.crash("taken", w.name(), w.bytes)
	b.holdsModel("killed at taken with an entry to refuse: listed nowhere")
	b.uploads("killed at taken with an entry to refuse: no request was sent", b.drop)
	b.run("the run after a kill at taken with an entry to refuse", b.drop,
		report{quarantined: []quarantine{{w.name(), "WRONG_ROUTE"}}})
	b.uploads("the run after a kill at taken with an entry to refuse", b.drop)
	b.holdsModel("after a kill at taken with an entry to refuse")
	b.accepted("after a kill at taken with an entry to refuse")

	// Queued, before any attempt.
	p = b.own("killed at queued")
	b.crash("queued", p.name(), p.bytes)
	b.model.queued = []pack{p}
	b.holdsModel("killed at queued: listed in queued")
	b.uploads("killed at queued: no request was sent", b.drop)
	b.run("the run after a kill at queued", b.drop, report{acknowledged: []coded{{p, records.Collected}}})
	b.uploads("the run after a kill at queued", b.drop, p)
	b.nothing("a second run after a kill at queued")
	b.holdsModel("after a kill at queued")

	// Quarantined.
	w = b.routeParcel("killed at quarantined", b.other())
	b.crash("quarantined", w.name(), w.bytes)
	b.model.quarantined = []quarantine{{w.name(), "WRONG_ROUTE"}}
	b.holdsModel("killed at quarantined: listed in quarantined")
	b.uploads("killed at quarantined: no request was sent", b.drop)
	b.nothing("the run after a kill at quarantined")
	b.holdsModel("after a kill at quarantined")
	b.accepted("after a kill at quarantined")

	// An answer read and not yet recorded: the package is sent once more, which
	// a receiver that stored it answers DUPLICATE.
	p = b.own("killed at upload-answered")
	b.crash("upload-answered", p.name(), p.bytes)
	b.model.queued = []pack{p}
	b.uploads("killed at upload-answered: one request arrived", b.drop, p)
	b.holdsModel("killed at upload-answered: listed in queued")
	b.run("the run after a kill at upload-answered", b.drop,
		report{acknowledged: []coded{{p, records.Duplicate}}})
	b.uploads("the run after a kill at upload-answered: one more request", b.drop, p)
	b.nothing("a second run after a kill at upload-answered")
	b.holdsModel("after a kill at upload-answered")

	// An answer recorded.
	p = b.own("killed at ack-recorded")
	b.crash("ack-recorded", p.name(), p.bytes)
	b.model.acknowledged = []pack{p}
	b.uploads("killed at ack-recorded: one request arrived", b.drop, p)
	b.holdsModel("killed at ack-recorded: listed in acknowledged")
	b.nothing("the run after a kill at ack-recorded")
	b.holdsModel("after a kill at ack-recorded")
	b.accepted("after a kill at ack-recorded")
}

// held has the judge's receiver stop in the middle of an upload, after reading
// as much as said, and say so on the channel it returns. It does not answer.
func (b *gatewayBench) held(whole bool) <-chan struct{} {
	reached := make(chan struct{}, 1)
	b.drop.behave(func(x *netkit.Exchange) {
		if whole {
			_, digest, err := uploaded(x)
			if err != nil {
				return
			}
			// The receiver has stored it; only its answer is lost.
			b.drop.store(digest)
		} else if err := x.Read(1000); err != nil {
			return
		}
		select {
		case reached <- struct{}{}:
		default:
		}
		x.AwaitClose()
	})
	return reached
}

// killedDuring runs the gateway and kills it while the receiver holds its
// request.
func (b *gatewayBench) killedDuring(label string, p pack, whole bool) {
	b.t.Helper()
	b.fresh()
	b.send(p)
	reached := b.held(whole)
	running := b.prog.Spawn(b.t, b.arguments("run-once", b.gatewayFlags(b.to(b.drop)))...)
	ctx, cancel := context.WithTimeout(b.t.Context(), netkit.Wait)
	defer cancel()
	select {
	case <-reached:
	case <-running.Done():
		b.t.Fatalf("%s: the program ended while its receiver had not answered it", label)
	case <-ctx.Done():
		b.t.Fatalf("%s: no request reached the receiver within %s", label, netkit.Wait)
	}
	running.Kill(b.t, label)
	b.drop.behave(b.drop.collects)
	b.model.queued = []pack{p}
	b.spoolIsEmpty(label)
	requests := b.drop.server.Requests(b.t)
	if len(requests) != b.drop.seen+1 || requests[len(requests)-1].Complete != whole {
		b.t.Fatalf("%s: %d request(s) arrived", label, len(requests)-b.drop.seen)
	}
	b.drop.seen = len(requests)
	b.holdsModel(label + ": listed in queued")
}

func killedDuringARequest(b *gatewayBench) {
	t := b.t
	t.Helper()
	// A package larger than the receiver reads before the kill.
	p := b.pack("killed while its body is read", b.route, 200<<10)
	label := "killed while the receiver reads the body"
	b.killedDuring(label, p, false)
	b.run("the run after: "+label, b.drop, report{acknowledged: []coded{{p, records.Collected}}})
	b.uploads("the run after: "+label, b.drop, p)
	b.nothing("a second run after: " + label)
	b.holdsModel("after: " + label)

	p = b.own("killed while the answer is awaited")
	label = "killed while the receiver has not answered"
	b.killedDuring(label, p, true)
	b.run("the run after: "+label, b.drop, report{acknowledged: []coded{{p, records.Duplicate}}})
	b.uploads("the run after: "+label, b.drop, p)
	b.nothing("a second run after: " + label)
	b.holdsModel("after: " + label)
	b.accepted("after: " + label)
}

// pointNotReached: a run that never reaches its point behaves as without the
// flag.
func pointNotReached(b *gatewayBench) {
	b.t.Helper()
	b.fresh()
	p := b.own("a point that is not reached")
	b.send(p)
	flags := b.gatewayFlags(b.to(b.drop), [2]string{"--crash-at", "quarantined"})
	b.runWith("a run that does not reach its crash point", flags, collectedNow(p))
	b.uploads("a run that does not reach its crash point", b.drop, p)
	b.holdsModel("a run that does not reach its crash point")
	b.accepted("after a run that does not reach its crash point")
}
