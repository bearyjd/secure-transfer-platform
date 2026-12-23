package acceptance

import (
	"testing"

	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/judge"
	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/netkit"
	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/records"
)

// Test_AT_28: a gateway refuses a package over its limit (docs/ACCEPTANCE.md
// section 6, through the real clapet-sim). The limit is the max_package_size of
// the gateway's own record 10. clapet-sim here allows far more, so what is
// refused is refused by the gateway: it is quarantined and never sent, in that
// run or a later one, and it keeps no package within the limit out.
func Test_AT_28(t *testing.T) {
	t.Parallel()
	at28(t, judge.Build(t, gatewayPackage))
}

func at28(t testing.TB, prog judge.Program) {
	for _, role := range []string{records.HighGateway, records.LowGateway} {
		overTheLimit(t, prog, role)
		overTheLimitAndFaulty(t, prog, role)
	}
	overTheLimitWhileAway(t, prog, records.LowGateway)
	largerLimit(t, prog, records.HighGateway)
}

// The two limits a gateway of AT-28 is given, both far below the parser ceiling
// and the example policy of clapet-sim.
const (
	smallerLimit = 4096
	greaterLimit = 8192
)

// limitedBench is a gateway whose max_package_size is the limit.
func limitedBench(t testing.TB, prog judge.Program, role string, limit uint64) *gatewayBench {
	t.Helper()
	b := newGatewayBench(t, prog, role)
	b.appliance = b.file("appliance-limited", b.world.appliance(role, limit).Bytes())
	return b
}

// sized is a new package of the route whose whole file has the length.
func (b *gatewayBench) sized(seed, route string, length int) pack {
	b.t.Helper()
	return b.packOfLength(b.t, b.role+" "+seed, route, length)
}

// overTheLimit holds a gateway to its limit to the byte.
func overTheLimit(t testing.TB, prog judge.Program, role string) {
	t.Helper()
	b := limitedBench(t, prog, role, smallerLimit)
	b.accepted(role + ": the accepted case")
	exact := b.sized("exactly at the limit", b.route, smallerLimit)
	label := role + ": a package exactly at the limit"
	b.send(exact)
	b.run(label, b.drop, collectedNow(exact))
	b.uploads(label, b.drop, exact)
	for _, c := range []struct {
		label  string
		length int
	}{{"one byte over the limit", smallerLimit + 1}, {"twenty times the limit", 20 * smallerLimit}} {
		label := role + ": a package " + c.label
		over := b.sized(c.label, b.route, c.length)
		b.quarantines(label, over.name(), over.bytes, "PACKAGE_OVER_LIMIT")
		b.quarantines(label+", released again", over.name(), over.bytes, "PACKAGE_OVER_LIMIT")
		within := b.pack(role+" within the limit under that id, "+c.label, b.route, 300,
			func(m *records.Manifest) { m.TransferID = over.manifest.TransferID })
		label += ": then a package within the limit under that id"
		b.send(within)
		b.run(label, b.drop, collectedNow(within))
		b.uploads(label, b.drop, within)
		b.holdsModel(label)
	}
}

// overTheLimitAndFaulty: the limit is checked before the package is read, so a
// package over it is refused for that whatever else is wrong with it.
func overTheLimitAndFaulty(t testing.TB, prog judge.Program, role string) {
	t.Helper()
	b := limitedBench(t, prog, role, smallerLimit)
	b.accepted(role + ": the accepted case under the limit")
	forged := b.sized("over, signature changed", b.route, smallerLimit+1).forged()
	b.quarantines(role+": over the limit with a changed signature", forged.name(), forged.bytes,
		"PACKAGE_OVER_LIMIT")
	foreign := b.sized("over, other route", b.other(), smallerLimit+1)
	b.quarantines(role+": over the limit and of the other route", foreign.name(), foreign.bytes,
		"PACKAGE_OVER_LIMIT")
	name, content := b.own("over, name used"), b.sized("over, renamed", b.route, smallerLimit+1)
	b.quarantines(role+": over the limit under another id's name", name.name(), content.bytes,
		"PACKAGE_OVER_LIMIT")
	noise := b.own("over, no package")
	b.quarantines(role+": over the limit and no package", noise.name(),
		records.Content(role+" noise", smallerLimit+1), "PACKAGE_OVER_LIMIT")
}

// overTheLimitWhileAway: a package over the limit that arrives while the
// receiver is away is not queued.
func overTheLimitWhileAway(t testing.TB, prog judge.Program, role string) {
	t.Helper()
	b := limitedBench(t, prog, role, smallerLimit)
	b.accepted(role + ": the accepted case before the receiver is away")
	within := b.own("within, receiver away")
	over := b.sized("over, receiver away", b.route, smallerLimit+1)
	away := peer(netkit.RefusedURL(b.t), b.ca, b.server, b.client)
	b.send(within)
	b.send(over)
	label := role + ": over the limit while the receiver is away"
	b.runWith(label, b.gatewayFlags(away), report{
		received: []pack{within}, pending: pendingAll("SERVER_UNAVAILABLE", within),
		quarantined: []quarantine{{over.name(), "PACKAGE_OVER_LIMIT"}},
	})
	label += ": the receiver is back"
	b.run(label, b.drop, report{acknowledged: []coded{{within, records.Collected}}})
	b.uploads(label, b.drop, within)
	b.nothing(label + ": the run after")
	b.holdsModel(label)
}

// largerLimit gives a gateway another limit: what is over the smaller one
// passes, to the byte of its own.
func largerLimit(t testing.TB, prog judge.Program, role string) {
	t.Helper()
	b := limitedBench(t, prog, role, greaterLimit)
	b.accepted(role + ": the accepted case under a larger limit")
	for _, c := range []struct {
		label  string
		length int
	}{{"one byte over the smaller limit", smallerLimit + 1}, {"exactly at the larger limit", greaterLimit}} {
		label := role + ": a package " + c.label
		p := b.sized(c.label, b.route, c.length)
		b.send(p)
		b.run(label, b.drop, collectedNow(p))
		b.uploads(label, b.drop, p)
	}
	over := b.sized("over the larger limit", b.route, greaterLimit+1)
	b.quarantines(role+": a package one byte over the larger limit", over.name(), over.bytes,
		"PACKAGE_OVER_LIMIT")
}
