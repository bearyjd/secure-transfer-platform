package soak

import (
	"context"
	"fmt"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/cdssim"
	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/judge"
	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/netkit"
	"github.com/bearyjd/secure-transfer-platform/tests/soak/ledger"
)

// fault is one thing the suite does to the platform: a round introduces new
// synthetic transfers, injects the fault, mends it, and leaves what has to
// follow to the drain and the audit.
type fault struct {
	name   string
	routes []string
	inject func(w *world, route string)
	// kills names, in order, the processes the fault kills on a route; nil is a
	// fault that kills none. A round whose fault killed others is a failure.
	kills func(route string) []string
}

// killing is a fault that kills the same processes on each of its routes.
func killing(names ...string) func(string) []string {
	return func(string) []string { return names }
}

// killingItsDrop is a fault that kills the drop of the round's route.
func killingItsDrop(route string) []string { return []string{route + "-DROP"} }

// requireStruck requires the fault to have killed exactly what it says it
// kills.
func (w *world) requireStruck(f fault, route string) {
	var want []string
	if f.kills != nil {
		want = f.kills(route)
	}
	if !slices.Equal(w.struck, want) {
		w.found(unexplained, "", "the fault %s was to kill %q and killed %q", f.name, want, w.struck)
	}
}

// lowOnly is for the faults of the promotion path, which only LOW transfers
// take, and for a fault that does both routes in one round.
func lowOnly() []string { return []string{low} }

// repeats sets how many DUPLICATE receipts the fault explains at a drop.
func repeats(x *transfer, drop string, allowed ledger.Range) {
	if drop == high {
		x.HighRepeats = allowed
	} else {
		x.LowRepeats = allowed
	}
}

// once is an upload the fault may or may not make the platform repeat: where the
// fault lands decides it.
func once() ledger.Range { return ledger.Range{Min: 0, Max: 1} }

// later has the drop sign by a clock a day on, until the round is over.
// A receiver keeps one copy of receipts that are alike, and two signed in one
// second are alike; so the receipts of a repeated upload are kept apart from the
// first's, and a drop that collected twice would show two collections.
func (w *world) later(drop string) {
	w.restartDrop(drop, dropOptions{now: now() + day})
	w.skewed = append(w.skewed, drop)
}

// uploaded sends a new transfer and has its gateway upload it.
func (w *world) uploaded(route string) *transfer {
	x := w.sent(route)
	if x != nil {
		w.acknowledged(w.gateway(route), x, "the gateway")
	}
	return x
}

// intercept stands where a drop should, with the drop's own certificate. It
// reads a request, all of it or its first bytes, and with forward gives it to
// the real drop as the identity does, so that the drop stores it. It answers
// nothing.
type intercept struct {
	forward bool
	// first, when set, is how many bytes of the body are read.
	first int
	// hold keeps the connection open until the program ends, instead of closing
	// it.
	hold bool
}

func (w *world) intercept(route, identity string, how intercept) (url string, arrived <-chan error, done func()) {
	reached := make(chan error, 1)
	client := w.clients[identity]
	real := netkit.Client{
		Address: w.address(route), Roots: w.authority, Server: w.servers[route], Identity: &client,
	}
	server := netkit.Serve(w.t, netkit.ServerConfig{
		Identity: w.servers[route], Clients: w.authority, Pinned: []netkit.Identity{client},
		Handle: func(x *netkit.Exchange) {
			report := func(err error) {
				select {
				case reached <- err:
				default: // a second request: the first is what the round is about
				}
			}
			var err error
			if how.first > 0 {
				err = x.Read(how.first)
			} else {
				_, err = x.ReadAll()
			}
			if err == nil && how.forward {
				err = w.pass(real, x.Request())
			}
			report(err)
			if how.hold {
				x.AwaitClose()
			}
		},
	})
	return server.URL, reached, server.Shutdown
}

// pass gives a request to the real drop and requires it to take it.
func (w *world) pass(drop netkit.Client, request netkit.Request) error {
	ctx, cancel := context.WithTimeout(context.Background(), judge.RunDeadline)
	defer cancel()
	response, err := drop.Exchange(ctx, request.Method, request.Target, request.Header.Get("Content-Type"), request.Body)
	if err != nil {
		return fmt.Errorf("pass the request on: %w", err)
	}
	if response.Status != http.StatusOK {
		return fmt.Errorf("the drop answered %s", response.Describe())
	}
	return nil
}

// arrive waits for an interceptor to have had its request.
func (w *world) arrive(id string, arrived <-chan error) bool {
	ctx, cancel := context.WithTimeout(w.t.Context(), judge.RunDeadline)
	defer cancel()
	select {
	case err := <-arrived:
		if err != nil {
			w.found(unexplained, id, "the request did not arrive as expected: %v", err)
		}
		return err == nil
	case <-ctx.Done():
		w.found(unexplained, id, "no request arrived")
		return false
	}
}

// killDuring starts a program against an interceptor and kills it once its
// request is there and unanswered.
func (w *world) killDuring(id, program string, args []string, arrived <-chan error) {
	process := w.programs[program].Spawn(w.t, args...)
	w.arrive(id, arrived)
	verdict := judge.Record(w.t, func(tb testing.TB) { process.Kill(tb, program+" during its request") })
	if verdict.Failed {
		w.found(unexplained, id, "%s could not be killed during its request: %s", program, w.short(verdict.Text()))
		return
	}
	w.struck = append(w.struck, program)
}

// pendingName is where SOURCE's package of x is while the CDS has not taken it.
func (w *world) pendingName(x *transfer) string {
	return filepath.Join(w.ingress, flow(x.Route), x.name())
}

func (w *world) egressName(x *transfer) string { return filepath.Join(w.egress[x.Route], x.name()) }

// gatewayKill kills the route's gateway at one of its crash points.
func gatewayKill(point string, repeat int) fault {
	return fault{name: "kill-gateway-" + point, routes: routes(), kills: killing("gateway"), inject: func(w *world, route string) {
		x := w.sent(route)
		if x == nil {
			return
		}
		repeats(x, route, ledger.Exactly(repeat))
		w.crash(x.ID, "gateway", w.gatewayArgs(route, w.url(route), "--crash-at", point)...)
		if repeat != 0 {
			w.later(route)
		}
	}}
}

// killFaults kill a process, at a crash point it offers, at a moment a request
// is in the air, or between two stages.
func killFaults() []fault {
	return []fault{
		{name: "kill-source-recorded", routes: routes(), kills: killing("source"), inject: func(w *world, route string) {
			x := w.issue(route)
			if x == nil {
				return
			}
			w.crash(x.ID, "source", w.sendArgs(x, "--crash-at", "recorded")...)
			if w.exists(w.pendingName(x)) {
				w.found(unexplained, x.ID, "a package is in the spool before SOURCE finished recording")
			}
			w.refused(w.ask("source", w.sendArgs(x)...), x.ID, "REPLAYED", "a second send")
			attempted(x, 2)
			if w.retry(x) {
				w.release(x)
			}
		}},
		{name: "kill-source-written", routes: routes(), kills: killing("source"), inject: func(w *world, route string) {
			x := w.issue(route)
			if x == nil {
				return
			}
			w.stopCDS()
			w.crash(x.ID, "source", w.sendArgs(x, "--crash-at", "written")...)
			w.refused(w.ask("source", w.retryArgs(x)...), x.ID, "ALREADY_PENDING", "a retry of a pending package")
			w.startCDS()
			w.release(x)
		}},
		{name: "kill-source-retry", routes: routes(), kills: killing("source", "source"), inject: func(w *world, route string) {
			x := w.issue(route)
			if x == nil {
				return
			}
			w.stopCDS()
			w.crash(x.ID, "source", w.sendArgs(x, "--crash-at", "recorded")...)
			w.crash(x.ID, "source", w.retryArgs(x, "--crash-at", "written")...)
			attempted(x, 2)
			w.startCDS()
			w.release(x)
		}},
		gatewayKill("taken", 0),
		gatewayKill("queued", 0),
		gatewayKill("upload-answered", 1),
		gatewayKill("ack-recorded", 0),
		{name: "kill-gateway-quarantined", routes: routes(), kills: killing("gateway"), inject: func(w *world, route string) {
			x := w.sent(route)
			if x == nil {
				return
			}
			// A damaged copy takes the package's place, and the good one
			// follows once the gateway has died over the damaged one.
			aside := w.path("aside", x.name())
			w.rename(w.egressName(x), aside)
			damaged := w.read(aside)
			damaged[len(damaged)-1] ^= 1
			w.rename(w.write(w.egressName(x)+".tmp", damaged), w.egressName(x))
			x.Quarantined = []string{"INCONSISTENT"}
			w.crash(x.ID, "gateway", w.gatewayArgs(route, w.url(route), "--crash-at", "quarantined")...)
			w.rename(aside, w.egressName(x))
		}},
		{name: "kill-gateway-sending", routes: routes(), kills: killing("gateway"), inject: func(w *world, route string) {
			x := w.sent(route)
			if x == nil {
				return
			}
			url, arrived, done := w.intercept(route, strings.ToLower(route)+"-gateway",
				intercept{first: contentSize / 2, hold: true})
			defer done()
			w.killDuring(x.ID, "gateway", w.gatewayArgs(route, url), arrived)
		}},
		{name: "kill-gateway-answer-lost", routes: routes(), kills: killing("gateway"), inject: func(w *world, route string) {
			x := w.sent(route)
			if x == nil {
				return
			}
			repeats(x, route, ledger.Exactly(1))
			url, arrived, done := w.intercept(route, strings.ToLower(route)+"-gateway",
				intercept{forward: true, hold: true})
			defer done()
			w.killDuring(x.ID, "gateway", w.gatewayArgs(route, url), arrived)
			w.later(route)
		}},
		{name: "kill-drop-after-storing", routes: routes(), kills: killingItsDrop, inject: func(w *world, route string) {
			if x := w.uploaded(route); x != nil {
				w.strikeDrop(route)
				w.startDrop(route, dropOptions{})
			}
		}},
		{name: "kill-drop-receiving", routes: routes(), kills: killingItsDrop, inject: func(w *world, route string) {
			x := w.sent(route)
			if x == nil {
				return
			}
			body := w.read(w.egressName(x))
			identity := w.clients[strings.ToLower(route)+"-gateway"]
			client := netkit.Client{
				Address: w.address(route), Roots: w.authority, Server: w.servers[route], Identity: &identity,
			}
			half := client.Dial(w.t)
			defer half.Disconnect()
			err := half.Head(http.MethodPost, "/v1/ingest/direct", "application/octet-stream", int64(len(body)),
				"Expect: 100-continue")
			if err == nil {
				// The drop asks for the body when it begins to read it: from
				// here on it is inside this request.
				err = half.Continue()
			}
			if err == nil {
				err = half.Write(body[:len(body)/2])
			}
			if err != nil {
				w.found(unexplained, x.ID, "the drop was not given half an upload: %v", err)
			}
			w.strikeDrop(route)
			w.startDrop(route, dropOptions{})
		}},
		{name: "kill-low-drop-storing", routes: lowOnly(), kills: killing(low + "-DROP"), inject: func(w *world, route string) {
			x := w.sent(route)
			if x == nil {
				return
			}
			// The outbox entry appears before the drop answers, so the drop dies
			// somewhere between storing the package and the gateway's record.
			repeats(x, low, once())
			program, args := w.programs["gateway"], w.gatewayArgs(route, w.url(route))
			ran := make(chan error, 1)
			ctx := w.t.Context()
			go func() {
				_, err := program.Invoke(ctx, args...)
				ran <- err
			}()
			w.await(x.ID, w.path("outbox", x.ID+".promote"), "LOW-DROP filling its outbox")
			w.strikeDrop(low)
			if err := <-ran; err != nil {
				w.found(unexplained, x.ID, "the gateway broke a common rule: %s", w.short(err.Error()))
			}
			w.startDrop(low, dropOptions{})
			w.later(low)
		}},
		{name: "kill-promotion-sending", routes: lowOnly(), kills: killing("promotion"), inject: func(w *world, route string) {
			x := w.uploaded(route)
			if x == nil {
				return
			}
			url, arrived, done := w.intercept(high, "promotion", intercept{first: contentSize / 2, hold: true})
			defer done()
			w.killDuring(x.ID, "promotion", w.promotionArgs(url), arrived)
		}},
		{name: "kill-promotion-answer-lost", routes: lowOnly(), kills: killing("promotion"), inject: func(w *world, route string) {
			x := w.uploaded(route)
			if x == nil {
				return
			}
			repeats(x, high, ledger.Exactly(1))
			url, arrived, done := w.intercept(high, "promotion", intercept{forward: true, hold: true})
			defer done()
			w.killDuring(x.ID, "promotion", w.promotionArgs(url), arrived)
			w.later(high)
		}},
		{name: "kill-high-drop-after-promotion", routes: lowOnly(), kills: killing(high + "-DROP"), inject: func(w *world, route string) {
			if x := w.uploaded(route); x != nil {
				w.acknowledged(w.promote(), x, "promotion")
				w.strikeDrop(high)
				w.startDrop(high, dropOptions{})
			}
		}},
		{name: "kill-control-syncing", routes: routes(), kills: killing("control"), inject: func(w *world, route string) {
			x := w.uploaded(route)
			if x == nil {
				return
			}
			url, arrived, done := w.intercept(high, "high-management", intercept{hold: true})
			defer done()
			w.killDuring(x.ID, "control", w.syncArgs(url), arrived)
		}},
	}
}

// slowCDS is clapet-sim with flows of one cell a second: a transfer takes it far
// longer than a test waits for anything, so one it has begun is never finished.
func (w *world) slowCDS() string {
	return cdssim.Build(w.t, cdssim.Policy{
		cdssim.RouteHigh: {Rate: 1}, cdssim.RouteLow: {Rate: 1},
	})
}

// cdsFaults are what the simulated cross-domain step may do to a file.
func cdsFaults() []fault {
	return []fault{
		{name: "cds-killed-midway", routes: routes(), kills: killing("clapet-sim"), inject: func(w *world, route string) {
			x := w.issue(route)
			if x == nil {
				return
			}
			w.stopCDS()
			if !w.send(x) {
				return
			}
			w.startCDSWith(w.slowCDS())
			w.await(x.ID, filepath.Join(w.egress[route], ".partial", x.ID+".part"), "the CDS beginning to write")
			w.strikeCDS()
			if w.exists(w.egressName(x)) {
				w.found(unexplained, x.ID, "the CDS released the package before it was killed")
			}
			w.startCDS()
			w.release(x)
		}},
		{name: "cds-loses-file", routes: routes(), inject: func(w *world, route string) {
			x := w.issue(route)
			if x == nil || !w.swallow(x) {
				return
			}
			attempted(x, 2)
			if w.retry(x) {
				w.release(x)
			}
		}},
		{name: "cds-sends-twice", routes: routes(), inject: func(w *world, route string) {
			x := w.uploaded(route)
			if x == nil {
				return
			}
			// A new simulator remembers nothing it has released, so the
			// authorized retry's identical bytes arrive a second time.
			w.stopCDS()
			w.startCDS()
			attempted(x, 2)
			if !w.retry(x) || !w.release(x) {
				return
			}
			if a := w.gateway(route); w.accepted(a, x.ID, "the gateway given the same bytes again") &&
				!a.lists("duplicates", "name", x.name()) {
				w.found(unexplained, x.ID, "the gateway did not drop the second copy: %v", a.line)
			}
		}},
	}
}

// partitionFaults are a destination nobody answers at.
func partitionFaults() []fault {
	return []fault{
		{name: "partition-gateway", routes: routes(), inject: func(w *world, route string) {
			if x := w.sent(route); x != nil {
				a := w.ask("gateway", w.gatewayArgs(route, netkit.RefusedURL(w.t))...)
				w.pending(a, x, "SERVER_UNAVAILABLE", "a gateway with no receiver")
			}
		}},
		{name: "partition-promotion", routes: lowOnly(), inject: func(w *world, route string) {
			if x := w.uploaded(route); x != nil {
				a := w.ask("promotion", w.promotionArgs(netkit.RefusedURL(w.t))...)
				w.pending(a, x, "SERVER_UNAVAILABLE", "promotion with no HIGH-DROP")
			}
		}},
		{name: "partition-control", routes: routes(), inject: func(w *world, route string) {
			if x := w.uploaded(route); x != nil {
				a := w.ask("control", w.syncArgs(netkit.RefusedURL(w.t))...)
				w.refused(a, x.ID, "SERVER_UNAVAILABLE", "a sync with no HIGH-DROP")
			}
		}},
	}
}
