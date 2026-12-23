package acceptance

import (
	"testing"

	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/judge"
	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/records"
)

// Test_AT_09: a package at the wrong gateway is rejected (docs/ACCEPTANCE.md
// section 6, through the real clapet-sim). A gateway takes only packages whose
// signed route is its own and whose signed transfer id is the one in their name;
// what it refuses it never sends, in that run or a later one.
func Test_AT_09(t *testing.T) {
	t.Parallel()
	at09(t, judge.Build(t, gatewayPackage))
}

func at09(t testing.TB, prog judge.Program) {
	for _, role := range []string{records.HighGateway, records.LowGateway} {
		wrongGateway(t, prog, role)
	}
}

func wrongGateway(t testing.TB, prog judge.Program, role string) {
	t.Helper()
	b := newGatewayBench(t, prog, role)
	first := b.accepted(role + ": the accepted case")

	// A package of the other route, in this gateway's spool.
	other := b.routeParcel("of the other route", b.other())
	b.quarantines(role+": a "+b.other()+" package", other.name(), other.bytes, "WRONG_ROUTE")
	// It plays no part afterwards: a package of this route under the same id is
	// accepted.
	own := b.pack("of this route, under the refused id", b.route, 300,
		func(m *records.Manifest) { m.TransferID = other.manifest.TransferID })
	b.send(own)
	b.run(role+": this route's package under the id refused before", b.drop, collectedNow(own))
	b.uploads(role+": this route's package under the id refused before", b.drop, own)

	// A LOW package encrypted to both recipient sets is still a LOW package.
	if b.route == high {
		dual := b.pack("for both recipient sets", low, 300)
		b.quarantines(role+": a LOW package for both recipient sets", dual.name(), dual.bytes, "WRONG_ROUTE")
	}

	// A name that carries another id than the manifest's.
	named, inner := b.own("whose name is used"), b.own("whose content is renamed")
	b.quarantines(role+": a package under another id's name", named.name(), inner.bytes, "ID_MISMATCH")
	b.send(named)
	b.run(role+": the package whose name was used", b.drop, collectedNow(named))
	b.uploads(role+": the package whose name was used", b.drop, named)
	b.send(inner)
	b.run(role+": the package that was renamed", b.drop, collectedNow(inner))
	b.uploads(role+": the package that was renamed", b.drop, inner)

	// An acknowledged package under another name is not a duplicate: the id is
	// checked before anything the gateway knows.
	borrowed := b.own("an id that borrows content")
	b.quarantines(role+": an acknowledged package under another name", borrowed.name(), first.bytes, "ID_MISMATCH")

	// Of the two faults, the id is checked first.
	both, name := b.routeParcel("renamed and of the other route", b.other()), b.own("the name of both faults")
	b.quarantines(role+": another route's package under another name", name.name(), both.bytes, "ID_MISMATCH")

	// The wrong ones among good ones, in one run.
	good, wrong, renamed := b.own("among wrong ones"), b.routeParcel("among good ones", b.other()),
		b.own("renamed among good ones")
	alias := b.own("alias among good ones")
	b.send(good)
	b.send(wrong)
	b.deliver(alias.name(), renamed.bytes)
	b.run(role+": wrong packages beside a good one", b.drop, report{
		received:     []pack{good},
		acknowledged: []coded{{good, records.Collected}},
		quarantined:  []quarantine{{wrong.name(), "WRONG_ROUTE"}, {alias.name(), "ID_MISMATCH"}},
	})
	b.uploads(role+": wrong packages beside a good one", b.drop, good)
	b.nothing(role + ": the run after wrong packages beside a good one")
	b.holdsModel(role + ": at the end")
	b.accepted(role + ": at the end")
}
