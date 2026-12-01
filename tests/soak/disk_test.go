package soak

import (
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/cdssim"
	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/netkit"
	"github.com/bearyjd/secure-transfer-platform/tests/soak/fullfs"
	"github.com/bearyjd/secure-transfer-platform/tests/soak/ledger"
)

// disk is how a program is kept from writing. With full, the world's file
// system, a small tmpfs, is filled until only room bytes are free, and a write
// fails because no space is left. Without, the stand-in that needs no special
// file system: the program may make no file longer than room bytes, and a write
// past that fails with "file too large".
type disk struct {
	full bool
	room uint64
}

// cause is the system's error that shows a write was stopped by this fault.
func (d disk) cause() string {
	if d.full {
		return "no space left on device"
	}
	return "file too large"
}

func (d disk) String() string {
	if d.full {
		return fmt.Sprintf("full-%d", d.room)
	}
	return fmt.Sprintf("limit-%d", d.room)
}

// fill fills the world's file system and returns what frees it again.
func (w *world) fill(room uint64) func() {
	release, err := fullfs.Fill(w.root, room)
	if err != nil {
		w.t.Fatalf("fill the disk: %v", err)
	}
	freed := false
	free := func() {
		if freed {
			return
		}
		freed = true
		if err := release(); err != nil {
			w.t.Fatalf("free the disk: %v", err)
		}
	}
	w.t.Cleanup(free)
	return free
}

// starved runs a program once while its disk takes no more.
func (w *world) starved(id string, d disk, program string, args []string) (raw, bool) {
	p := w.programs[program]
	if d.full {
		defer w.fill(d.room)()
		return w.disturbed(id, program, p, args)
	}
	limit, limited := w.limited(p, d.room, args)
	return w.disturbed(id, program, limit, limited)
}

// bit requires that the program under the disk fault failed for it: a fault of
// its own that names the system's error. A run that finished, or failed for
// another reason, shows that the fault was not injected, and the round then
// proves nothing.
func (w *world) bit(id string, d disk, r raw, program string) {
	if r.status != exitFault || !strings.Contains(r.stderr, d.cause()) {
		w.found(unexplained, id, "%s did not fail for its disk (%s): exit status %d, %s%s",
			program, d, r.status, w.short(r.stdout), w.short(r.stderr))
	}
}

// issuedIDs are the transfers CONTROL says it issued.
func (w *world) issuedIDs() []string {
	a := w.ask("control", "status", "--appliance", w.record("control-01"), "--state", w.path("control-state"))
	w.accepted(a, "", "CONTROL status")
	return a.names("transfers", "transfer_id")
}

// disturbedDrop has the gateway or promotion give a drop something while the
// drop cannot write it, and mends the drop. The sender is to reach the drop and
// be told no, so that the package stays queued: that shows the fault met the
// drop and not the sender. A full disk is the sender's too, and it needs to
// write nothing for an upload that is not acknowledged.
func (w *world) disturbedDrop(x *transfer, d disk, drop, program string, args func() []string) {
	if d.full {
		defer w.fill(d.room)()
	} else {
		w.restartDrop(drop, dropOptions{limit: &d.room})
	}
	w.pending(w.ask(program, args()...), x, "NOT_ACKNOWLEDGED", program+" to a "+drop+"-DROP that cannot write")
	if !d.full {
		w.restartDrop(drop, dropOptions{})
	}
}

// diskFaults are one fault for each program that writes, under one way of
// keeping it from writing. A round that follows mends the disk and does what an
// operator would: run the stage again, or retry.
func diskFaults(d disk) []fault {
	name := func(what string) string { return "disk-" + what + "-" + d.String() }
	faults := []fault{
		{name: name("source-send"), routes: routes(), inject: func(w *world, route string) {
			x := w.issue(route)
			if x == nil {
				return
			}
			// No CDS runs, so the spool shows what the starved run left.
			w.stopCDS()
			if r, ok := w.starved(x.ID, d, "source", w.sendArgs(x)); ok {
				w.bit(x.ID, d, r, "SOURCE send")
			}
			x.Attempts = ledger.Range{Min: 1, Max: 2}
			if !w.exists(w.pendingName(x)) {
				switch w.sourceStatus(x) {
				case "":
					w.send(x)
				default:
					w.retry(x)
				}
			}
			w.startCDS()
			w.release(x)
		}},
		{name: name("source-retry"), routes: routes(), inject: func(w *world, route string) {
			x := w.issue(route)
			if x == nil || !w.swallow(x) {
				return
			}
			w.stopCDS()
			if r, ok := w.starved(x.ID, d, "source", w.retryArgs(x)); ok {
				w.bit(x.ID, d, r, "SOURCE retry")
			}
			x.Attempts = ledger.Range{Min: 2, Max: 3}
			if !w.exists(w.pendingName(x)) {
				w.retry(x)
			}
			w.startCDS()
			w.release(x)
		}},
		{name: name("gateway"), routes: routes(), inject: func(w *world, route string) {
			x := w.sent(route)
			if x == nil {
				return
			}
			repeats(x, route, once())
			if r, ok := w.starved(x.ID, d, "gateway", w.gatewayArgs(route, w.url(route))); ok {
				w.bit(x.ID, d, r, "the gateway")
			}
		}},
		{name: name("drop"), routes: routes(), inject: func(w *world, route string) {
			x := w.sent(route)
			if x == nil {
				return
			}
			// The gateway takes the package in first, with nobody to give it to.
			w.pending(w.ask("gateway", w.gatewayArgs(route, netkit.RefusedURL(w.t))...), x,
				"SERVER_UNAVAILABLE", "a gateway with no receiver")
			repeats(x, route, once())
			w.disturbedDrop(x, d, route, "gateway", func() []string { return w.gatewayArgs(route, w.url(route)) })
		}},
		{name: name("high-drop-promotion"), routes: lowOnly(), inject: func(w *world, route string) {
			x := w.uploaded(route)
			if x == nil {
				return
			}
			w.pending(w.ask("promotion", w.promotionArgs(netkit.RefusedURL(w.t))...), x,
				"SERVER_UNAVAILABLE", "promotion with no HIGH-DROP")
			repeats(x, high, once())
			w.disturbedDrop(x, d, high, "promotion", func() []string { return w.promotionArgs(w.url(high)) })
		}},
		{name: name("promotion"), routes: lowOnly(), inject: func(w *world, route string) {
			x := w.uploaded(route)
			if x == nil {
				return
			}
			repeats(x, high, once())
			if r, ok := w.starved(x.ID, d, "promotion", w.promotionArgs(w.url(high))); ok {
				w.bit(x.ID, d, r, "promotion")
			}
		}},
		{name: name("control-issue"), routes: routes(), inject: func(w *world, route string) {
			before := w.issuedIDs()
			if r, ok := w.starved("", d, "control", w.issueArgs(route, w.outFile(), now())); ok {
				w.bit("", d, r, "CONTROL issue")
			}
			// CONTROL may have recorded the authorization it could not hand
			// out. Nobody has it, so nothing may come of it.
			for _, id := range w.issuedIDs() {
				if !slices.Contains(before, id) {
					if _, err := w.book.Expect(ledger.Transfer{ID: id, Route: route, Fate: ledger.NeverSent}); err != nil {
						w.found(ledger.Duplicated, id, "%v", err)
					}
				}
			}
			w.sent(route)
		}},
		{name: name("control-sync"), routes: routes(), inject: func(w *world, route string) {
			x := w.uploaded(route)
			if x == nil {
				return
			}
			if route == low {
				w.acknowledged(w.promote(), x, "promotion")
			}
			if r, ok := w.starved(x.ID, d, "control", w.syncArgs(w.url(high))); ok {
				w.bit(x.ID, d, r, "CONTROL sync")
			}
		}},
	}
	if d.full {
		faults = append(faults, fault{name: name("cds"), routes: routes(), inject: cdsDiskFull(d)})
	}
	return faults
}

// writesSmall reports whether a disk fault's program writes only small records:
// room for part of a package is room for all it writes, so only less room than
// that stops it.
func writesSmall(f fault) bool {
	return slices.ContainsFunc([]string{"disk-control-", "disk-promotion-"}, func(prefix string) bool {
		return strings.HasPrefix(f.name, prefix)
	})
}

// packageWriters are the faults of d that stop a program with room for its small
// records and not for a package.
func packageWriters(d disk) []fault {
	return slices.DeleteFunc(diskFaults(d), writesSmall)
}

// recordWriters are the faults of d for the programs that write small records
// alone.
func recordWriters(d disk) []fault {
	return slices.DeleteFunc(diskFaults(d), func(f fault) bool { return !writesSmall(f) })
}

// cdsDiskFull has the CDS take a package while nothing can be written to its
// egress spool, which only a full file system shows: the simulator's own memory
// is under any file size limit.
func cdsDiskFull(d disk) func(w *world, route string) {
	return func(w *world, route string) {
		x := w.issue(route)
		if x == nil {
			return
		}
		w.stopCDS()
		if !w.send(x) {
			return
		}
		free := w.fill(d.room)
		w.startCDS()
		w.cds.WaitRecord(w.t, "the CDS taking the package", func(r cdssim.Record) bool {
			return r.Component == "ingress:source" && r.Word() == "submitted" && r.Field("id") == x.ID
		})
		// The file the CDS began to write stays: with no room for the whole
		// package, it can never be finished and released.
		w.await(x.ID, filepath.Join(w.egress[route], ".partial", x.ID+".part"), "the CDS beginning to write")
		w.stopCDS()
		free()
		if w.exists(w.egressName(x)) {
			w.found(unexplained, x.ID, "the CDS released a package onto a full disk (%s)", d)
		}
		x.Attempts = ledger.Range{Min: 1, Max: 2}
		if !w.exists(w.pendingName(x)) {
			w.startCDS()
			if !w.retry(x) {
				return
			}
		} else {
			w.startCDS()
		}
		w.release(x)
	}
}
