package soak

import (
	"os"
	"path/filepath"
	"strings"

	"github.com/bearyjd/secure-transfer-platform/tests/soak/ledger"
)

// canary loses, duplicates or misroutes a transfer on purpose. A report that
// does not say so could not be believed when it says nothing is lost. Each runs
// in a world of its own, which it leaves broken.
type canary struct {
	fault
	// shows are the kinds the report must find about the round's transfer.
	shows []ledger.Kind
}

func canaries() []canary {
	return []canary{
		{
			shows: []ledger.Kind{ledger.Lost},
			fault: fault{name: "induced-loss-in-cds", routes: routes(), inject: func(w *world, route string) {
				// Nobody retries: SOURCE says CDS_SUBMITTED and no more.
				if x := w.issue(route); x != nil {
					w.swallow(x)
				}
			}},
		},
		{
			shows: []ledger.Kind{ledger.Lost},
			fault: fault{name: "induced-loss-expired", routes: routes(), inject: func(w *world, route string) {
				// By SOURCE's clock the authorization has run out when the loss
				// is noticed, so no retry can make it good.
				if x := w.issue(route); x != nil && w.swallow(x) {
					a := w.ask("source", w.retryArgs(x, at(x.issued+validity)...)...)
					w.refused(a, x.ID, "EXPIRED", "a retry after expiry")
				}
			}},
		},
		{
			shows: []ledger.Kind{ledger.Duplicated, ledger.Withdrawn},
			fault: fault{name: "induced-duplicate-after-state-loss", routes: routes(), inject: duplicate},
		},
		{
			shows: []ledger.Kind{ledger.WrongRoute, ledger.Lost},
			fault: fault{name: "induced-wrong-route", routes: routes(), inject: misroute},
		},
	}
}

// duplicate has HIGH-DROP forget a transfer and collect it again: it loses its
// state, as does the program that gives it transfers of this route.
func duplicate(w *world, route string) {
	x := w.uploaded(route)
	if x == nil {
		return
	}
	if route == low {
		w.acknowledged(w.promote(), x, "promotion")
	}
	// The report has seen the first receipts.
	w.drain()
	if o, ok := w.observe(); ok {
		w.findings = append(w.findings, w.book.Audit(o)...)
	}
	lost := "gateway-high-state"
	if route == low {
		lost = "promotion-state"
	}
	w.killDrop(high)
	for _, dir := range []string{"drop-high-state", lost} {
		if err := os.RemoveAll(w.path(dir)); err != nil {
			w.t.Fatalf("lose a state directory: %v", err)
		}
		w.mkdir(dir)
	}
	// A later clock makes the second receipt another one than the first.
	w.startDrop(high, dropOptions{now: now() + day})
	if route == low {
		w.acknowledged(w.promote(), x, "promotion to a drop that forgot")
		return
	}
	w.stopCDS()
	w.startCDS()
	attempted(x, 2)
	if w.retry(x) && w.release(x) {
		w.acknowledged(w.gateway(route), x, "a gateway that forgot")
	}
}

// misroute plays a CDS that releases a package on the other route. The gateway
// there refuses it, and the report says where it was seen.
func misroute(w *world, route string) {
	x := w.issue(route)
	if x == nil {
		return
	}
	wrong := high
	if route == high {
		wrong = low
	}
	w.stopCDS()
	if !w.send(x) {
		return
	}
	w.rename(w.pendingName(x), filepath.Join(w.ingress, flow(wrong), x.name()))
	w.startCDS()
	if !w.await(x.ID, filepath.Join(w.egress[wrong], x.name()), "the CDS releasing the misrouted package") {
		return
	}
	a := w.gateway(wrong)
	if a.ok && !strings.Contains(strings.Join(a.names("quarantined", "code"), " "), "WRONG_ROUTE") {
		w.found(unexplained, x.ID, "the %s gateway did not refuse a %s package: %v", wrong, route, a.line)
	}
}
