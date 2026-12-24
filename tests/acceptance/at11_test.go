package acceptance

import (
	"testing"

	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/judge"
	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/netkit"
	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/records"
)

// Test_AT_11: corrupted ciphertext is rejected or quarantined
// (docs/ACCEPTANCE.md section 6, through the real clapet-sim). The gateway
// checks the signed manifest and binds the ciphertext to it before anything
// else; a package that fails is quarantined with the contract's code and never
// sent, and it keeps no good package under its id out.
func Test_AT_11(t *testing.T) {
	t.Parallel()
	at11(t, judge.Build(t, gatewayPackage))
}

func at11(t testing.TB, prog judge.Program) {
	corruptedAtIntake(t, prog, records.HighGateway)
	corruptedAfterwards(t, prog, records.LowGateway)
}

// corruptedAtIntake delivers broken packages of ids the gateway has never seen.
func corruptedAtIntake(t testing.TB, prog judge.Program, role string) {
	t.Helper()
	b := newGatewayBench(t, prog, role)
	b.accepted(role + ": the accepted case")
	for _, c := range []struct {
		label, code string
		corrupt     func(p pack) []byte
	}{
		{"the first byte of the ciphertext changed", "INCONSISTENT", func(p pack) []byte { return p.corrupted(0).bytes }},
		{"a byte inside the ciphertext changed", "INCONSISTENT", func(p pack) []byte { return p.corrupted(150).bytes }},
		{"the last byte of the ciphertext changed", "INCONSISTENT", func(p pack) []byte { return p.corrupted(-1).bytes }},
		{"a byte added to the ciphertext", "INCONSISTENT", func(p pack) []byte {
			return records.Package(p.signed, append(p.ciphertext[:len(p.ciphertext):len(p.ciphertext)], 0))
		}},
		{"a ciphertext a byte short", "INCONSISTENT", func(p pack) []byte {
			return records.Package(p.signed, p.ciphertext[:len(p.ciphertext)-1])
		}},
		{"the manifest's signature changed", "BAD_SIGNATURE", func(p pack) []byte { return p.forged().bytes }},
		{"the signature and the ciphertext changed", "BAD_SIGNATURE", func(p pack) []byte {
			return p.forged().corrupted(3).bytes
		}},
		{"a file cut short", "MALFORMED", func(p pack) []byte { return p.bytes[:len(p.bytes)-1] }},
		{"a byte after the package", "MALFORMED", func(p pack) []byte {
			return append(p.bytes[:len(p.bytes):len(p.bytes)], 0)
		}},
	} {
		label := role + ": " + c.label
		p := b.own(c.label)
		if c.code != "MALFORMED" {
			// It is a package all the same.
			b.secrets.Add(judge.PackageMade, c.corrupt(p))
		}
		b.quarantines(label, p.name(), c.corrupt(p), c.code)
		// The unchanged package, through a device started again, is then queued
		// and sent.
		b.send(p)
		label += ": then the unchanged package"
		b.run(label, b.drop, collectedNow(p))
		b.uploads(label, b.drop, p)
		b.holdsModel(label)
	}
}

// corruptedAfterwards delivers broken copies of packages the gateway holds
// already: acknowledged, and still queued. The contract's checks come before
// any comparison with what is held.
func corruptedAfterwards(t testing.TB, prog judge.Program, role string) {
	t.Helper()
	b := newGatewayBench(t, prog, role)
	acknowledged := b.accepted(role + ": the accepted case")
	b.quarantines(role+": a corrupted copy of an acknowledged package", acknowledged.name(),
		acknowledged.corrupted(10).bytes, "INCONSISTENT")

	// The receiver is away: a good package is queued, and a corrupted copy of it
	// arrives.
	waiting := b.own("queued while a copy is corrupted")
	b.send(waiting)
	away := peer(netkit.RefusedURL(b.t), b.ca, b.server, b.client)
	b.runWith(role+": queued while the receiver is away", b.gatewayFlags(away), report{
		received: []pack{waiting}, pending: pendingAll("SERVER_UNAVAILABLE", waiting),
	})
	b.deliver(waiting.name(), waiting.corrupted(0).bytes)
	label := role + ": a corrupted copy of a queued package"
	b.run(label, b.drop, report{
		quarantined:  []quarantine{{waiting.name(), "INCONSISTENT"}},
		acknowledged: []coded{{waiting, records.Collected}},
	})
	b.uploads(label+": the queued bytes are sent, once", b.drop, waiting)
	b.nothing(label + ": the run after")
	b.holdsModel(label)

	// A corrupted package that arrives while the receiver is away is not queued:
	// nothing of it is sent when the receiver is back.
	broken := b.own("corrupted while the receiver is away")
	b.deliver(broken.name(), broken.corrupted(1).bytes)
	label = role + ": corrupted while the receiver is away"
	b.runWith(label, b.gatewayFlags(away), report{quarantined: []quarantine{{broken.name(), "INCONSISTENT"}}})
	b.nothing(label + ": the receiver back")
	b.holdsModel(label)
	b.accepted(label)
}
