package soak

import (
	"strings"

	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/netkit"
	"github.com/bearyjd/secure-transfer-platform/tests/soak/ledger"
)

// The skews: a clock long behind, one a day out either way, and one ten years
// ahead.
const (
	longAgo  = int64(1000000000)
	day      = int64(86400)
	tenYears = 3650 * day
)

// sendAt is a send by a SOURCE whose clock says seconds.
func (w *world) sendAt(x *transfer, seconds int64) answer {
	return w.ask("source", w.sendArgs(x, at(seconds)...)...)
}

// refusedAt requires a send at a skewed clock to be refused and to leave nothing
// behind in the spool.
func (w *world) refusedAt(x *transfer, seconds int64, code string) {
	w.refused(w.sendAt(x, seconds), x.ID, code, "a send by a skewed clock")
	if w.exists(w.pendingName(x)) {
		w.found(unexplained, x.ID, "a refused send left a package in the spool")
	}
}

// signedAt requires a time a program signed to be the skewed one it was given:
// any other shows that its clock was not skewed.
func (w *world) signedAt(id, what string, got uint64, err error, want int64) {
	switch {
	case err != nil:
		w.found(unexplained, id, "%s cannot be read: %s", what, w.short(err.Error()))
	case want < 0 || got != uint64(want):
		w.found(unexplained, id, "%s is signed at %d, not by the skewed clock's %d", what, got, want)
	}
}

// clockFaults skew the clock a program's checks use, with its --now. They do not
// move the machine's clock, by which TLS judges certificates; the last of them
// shows a certificate that has run out by that clock. No check of a gateway
// reads a clock, so none is skewed, and CONTROL's sync and status take no
// --now.
func clockFaults() []fault {
	return []fault{
		{name: "clock-source-behind", routes: routes(), inject: func(w *world, route string) {
			if x := w.issue(route); x != nil {
				w.refusedAt(x, x.issued-1, "NOT_YET_VALID")
				if w.send(x) {
					w.release(x)
				}
			}
		}},
		{name: "clock-source-ahead", routes: routes(), inject: func(w *world, route string) {
			if x := w.issue(route); x != nil {
				w.refusedAt(x, x.issued+validity, "EXPIRED")
				if w.send(x) {
					w.release(x)
				}
			}
		}},
		{name: "clock-source-edges", routes: routes(), inject: func(w *world, route string) {
			// The first and the last second at which an authorization is valid.
			for _, offset := range []int64{0, validity - 1} {
				x := w.issue(route)
				if x != nil && w.pend(w.sendAt(x, x.issued+offset), x, "a send at an edge") && w.release(x) {
					at, err := w.processedAt(x)
					w.signedAt(x.ID, "SOURCE's package at an edge", at, err, x.issued+offset)
				}
			}
		}},
		{name: "clock-source-retry", routes: routes(), inject: func(w *world, route string) {
			x := w.issue(route)
			if x == nil || !w.swallow(x) {
				return
			}
			for _, skew := range []struct {
				now  int64
				code string
			}{{x.issued - 1, "NOT_YET_VALID"}, {x.issued + validity, "EXPIRED"}} {
				a := w.ask("source", w.retryArgs(x, at(skew.now)...)...)
				w.refused(a, x.ID, skew.code, "a retry by a skewed clock")
			}
			attempted(x, 2)
			if w.retry(x) {
				w.release(x)
			}
		}},
		{name: "clock-control-issuing", routes: routes(), inject: func(w *world, route string) {
			for _, skew := range []struct {
				offset int64
				code   string
			}{{day, "NOT_YET_VALID"}, {-day, "EXPIRED"}} {
				if x := w.issueAt(route, now()+skew.offset); x != nil {
					x.Fate = ledger.NeverSent
					w.refused(w.sendAt(x, 0), x.ID, skew.code, "an authorization of a skewed CONTROL")
				}
			}
			w.sent(route)
		}},
		// A round of this fault sends a transfer of each route, so that each
		// drop's clock shows however the run chooses routes: LOW is the one that
		// reaches both.
		{name: "clock-drops", routes: lowOnly(), inject: func(w *world, route string) {
			ahead := now() + tenYears
			w.restartDrop(high, dropOptions{now: ahead})
			w.restartDrop(low, dropOptions{now: longAgo})
			direct := w.uploaded(high)
			promoted := w.uploaded(route)
			if promoted != nil {
				w.acknowledged(w.promote(), promoted, "promotion to a drop with a skewed clock")
			}
			w.accepted(w.sync(), "", "a sync of receipts from drops with skewed clocks")
			if direct != nil {
				w.receivedAt(high, direct, ahead)
			}
			if promoted != nil {
				w.receivedAt(low, promoted, longAgo)
				w.receivedAt(high, promoted, ahead)
			}
			w.restartDrop(high, dropOptions{})
			w.restartDrop(low, dropOptions{})
		}},
		{name: "clock-promotion", routes: lowOnly(), inject: func(w *world, route string) {
			for _, skewed := range []int64{now() + tenYears, longAgo} {
				if x := w.uploaded(route); x != nil {
					a := w.ask("promotion", w.promotionArgs(w.url(high), at(skewed)...)...)
					w.acknowledged(a, x, "promotion with a skewed clock")
					promoted, err := w.promotedAt(x)
					w.signedAt(x.ID, "the promotion record", promoted, err, skewed)
				}
			}
		}},
		{name: "clock-certificate-expired", routes: routes(), inject: func(w *world, route string) {
			x := w.sent(route)
			if x == nil {
				return
			}
			name := strings.ToLower(route) + "-drop"
			dropName := netkit.HighDropName
			if route == low {
				dropName = netkit.LowDropName
			}
			current := w.servers[route]
			w.keep(name, w.authority.Server(w.t, netkit.Names(dropName), netkit.Expired()))
			w.restartDrop(route, dropOptions{})
			w.pending(w.gateway(route), x, "SERVER_UNTRUSTED", "a gateway shown an expired certificate")
			w.keep(name, current)
			w.restartDrop(route, dropOptions{})
		}},
	}
}
