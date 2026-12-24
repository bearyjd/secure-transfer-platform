package acceptance

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/judge"
	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/records"
)

// Test_AT_31: offline export of a collected package (docs/ACCEPTANCE.md section
// 12). The two files are the bytes the drop collected and its COLLECTED
// receipt; nothing else is exported, a refused run makes nothing, and nothing is
// written under the state.
func Test_AT_31(t *testing.T) {
	t.Parallel()
	at31(t, judge.Build(t, receiverPackage))
}

func at31(t testing.TB, prog judge.Program) {
	for _, isHigh := range []bool{true, false} {
		collectedExports(t, prog, isHigh)
		exportsRefused(t, prog, isHigh)
		exportsRefusedForRecords(t, prog, isHigh)
		exportOutputsRefused(t, prog, isHigh)
	}
	promotedExport(t, prog)
}

// collectedExports exports collected packages while the receiver serves and
// after it has stopped.
func collectedExports(t testing.TB, prog judge.Program, isHigh bool) {
	t.Helper()
	b := startDrop(t, prog, isHigh)
	label := b.name() + ": "
	first := b.routePackage("exported first")
	receipt := b.collects(label+"a package to export", first)
	want := b.direct(first, receipt)
	b.exports(label+"the accepted case, while the receiver serves", b.exportOf(first.id()), want)
	b.unchanged(label + "after an export")

	b.duplicate(label+"the same package again", first)
	b.exports(label+"a package sent twice: the COLLECTED receipt, not the DUPLICATE one",
		b.exportOf(first.id()), want)

	other := b.pack(b.name()+" other bytes under a collected id", b.route, 400,
		func(m *records.Manifest) { m.TransferID = first.manifest.TransferID })
	b.quarantines(label+"other bytes under a collected id", other, "CONFLICT")
	b.exports(label+"after a conflict: the first package and its receipt", b.exportOf(first.id()), want)

	second := b.routePackage("exported second")
	secondWant := b.direct(second, b.collects(label+"a second package", second))
	b.exports(label+"the second package", b.exportOf(second.id()), secondWant)
	b.unchanged(label + "after the exports")
	b.stop(label + "stopped")

	check := unwritten(t, b.state)
	b.exports(label+"after the receiver has stopped", b.exportOf(first.id()), want)
	b.exports(label+"after the receiver has stopped: the second", b.exportOf(second.id()), secondWant)
	check(label + "export writes nothing under --state")

	restore := b.readOnly(b.state)
	b.exports(label+"with the state read-only", b.exportOf(first.id()), want)
	restore()

	b.startServing(label + "started again")
	b.unchanged(label + "the receipts are served as before the exports")
	b.stop(label + "the end")
}

// promotedExport exports at HIGH-DROP a package that came by promotion, whose
// receipt says so.
func promotedExport(t testing.TB, prog judge.Program) {
	t.Helper()
	b := startDrop(t, prog, true)
	p := b.unusedLow("promoted, to export")
	b.received("HIGH-DROP: a bundle", b.bundleOf(p))
	want := exported{
		pkg: p.bytes, receipt: b.collectedReceipt("HIGH-DROP: the promoted package", p.id()),
		route: low, collection: high, ingest: records.Promoted,
	}
	b.exports("HIGH-DROP: a promoted package, while the receiver serves", b.exportOf(p.id()), want)
	direct := b.routePackage("beside a promoted one")
	receipt := b.collects("HIGH-DROP: a direct package beside it", direct)
	b.exports("HIGH-DROP: a direct package beside a promoted one", b.exportOf(direct.id()), b.direct(direct, receipt))
	b.stop("HIGH-DROP: stopped")
	b.exports("HIGH-DROP: a promoted package, after the receiver has stopped", b.exportOf(p.id()), want)
}

// exportsRefused are the refusals for what is asked for and for the state.
func exportsRefused(t testing.TB, prog judge.Program, isHigh bool) {
	t.Helper()
	b := startDrop(t, prog, isHigh)
	label := b.name() + ": "
	p := b.routePackage("exported among refusals")

	b.exports(label+"the accepted case", b.exportOf(p.id()),
		b.direct(p, b.collects(label+"the package", p)))

	// A state that holds no receipt, and then the same command once it does.
	empty := startDrop(t, prog, isHigh)
	q := empty.routePackage("exported from a state that was empty")
	early := empty.exportOf(q.id())
	if err := empty.export(label+"a state that holds no receipt", early).RefusesWith("NOT_COLLECTED"); err != nil {
		t.Fatalf("%sa state that holds no receipt: %v", label, err)
	}
	if got := empty.dirNames(filepath.Dir(early.out)); len(got) != 0 {
		t.Fatalf("%sa refused export made %q", label, got)
	}
	empty.exports(label+"the same command once it is collected", early,
		empty.direct(q, empty.collects(label+"the package at the drop that was empty", q)))
	empty.stop(label + "the drop that was empty")
	want := b.direct(p, b.collectedReceipt(label+"the receipt", p.id()))

	held := b.routePackage("held apart only")
	b.quarantines(label+"a package that is only held apart", held.corrupted(5), "INCONSISTENT")
	b.stop(label + "stopped")

	refuses := func(what string, change func(c *exportRun), code string) {
		t.Helper()
		c := b.exportOf(p.id())
		change(&c)
		b.refusesExport(label+what, c, code, p.id(), want)
	}
	refuses("an id never sent", func(c *exportRun) {
		c.id = records.NewTransferID("never sent to a drop").String()
	}, "NOT_COLLECTED")
	refuses("an id whose only package was quarantined", func(c *exportRun) { c.id = held.id() }, "NOT_COLLECTED")
	refuses("a transfer id in capitals", func(c *exportRun) { c.id = strings.ToUpper(c.id) }, "BAD_TRANSFER_ID")
	refuses("a transfer id without hyphens",
		func(c *exportRun) { c.id = strings.ReplaceAll(c.id, "-", "") }, "BAD_TRANSFER_ID")
	refuses("a UUID that is not version 7",
		func(c *exportRun) { c.id = c.id[:14] + "4" + c.id[15:] }, "BAD_TRANSFER_ID")

	file := b.file("not-a-directory", []byte("synthetic"))
	link := filepath.Join(b.directory("links"), "state")
	b.mustPrepare(os.Symlink(b.state, link))
	for _, c := range []struct{ what, state string }{
		{"--state that is a file", file},
		{"--state that is not there", filepath.Join(b.root, "no-state")},
		{"--state that is a link to the state", link},
	} {
		refuses(c.what, func(r *exportRun) { r.state = c.state }, "STATE_UNAVAILABLE")
	}
}

// exportsRefusedForRecords are the refusals for the drop's record, and which of
// two faults is named.
func exportsRefusedForRecords(t testing.TB, prog judge.Program, isHigh bool) {
	t.Helper()
	b := startDrop(t, prog, isHigh)
	label := b.name() + ": "
	p := b.routePackage("exported under other records")
	want := b.direct(p, b.collects(label+"the accepted case", p))
	b.exports(label+"the accepted case", b.exportOf(p.id()), want)
	b.stop(label + "stopped")

	role, other := records.LowDrop, records.HighDrop
	if isHigh {
		role, other = records.HighDrop, records.LowDrop
	}
	record := func(change func(a *records.Appliance)) string {
		a := b.world.appliance(role, dropLimit)
		change(&a)
		return b.file("record", a.Bytes())
	}
	production := record(func(a *records.Appliance) { a.Environment = records.Production })
	control := b.file("control", b.world.appliance(records.Control, dropLimit).Bytes())
	stranger := records.NewSigningKey(t)
	for _, c := range []struct{ what, appliance, code string }{
		{"CONTROL's record", control, "CONFIG_INVALID"},
		{"an appliance file that is not there", filepath.Join(b.root, "no-appliance"), "CONFIG_INVALID"},
		{"an appliance file that is not a record", b.file("junk", []byte("synthetic")), "CONFIG_INVALID"},
		{"a manifest-signing key of small order", record(func(a *records.Appliance) {
			a.Trusted = append(a.Trusted, records.Trusted(otherSource, records.ManifestSigning, smallOrderKey()))
		}), "CONFIG_INVALID"},
		{"a production record", production, "PRODUCTION_REFUSED"},
		{"the other drop's record with this state",
			b.file("other-drop", b.world.appliance(other, dropLimit).Bytes()), "STATE_UNAVAILABLE"},
		{"a record that trusts another manifest-signing key", record(func(a *records.Appliance) {
			a.Trusted[0] = records.Trusted(sourceID, records.ManifestSigning, stranger.Public)
		}), "UNTRUSTED_KEY"},
	} {
		run := b.exportOf(p.id())
		run.appliance = c.appliance
		b.refusesExport(label+c.what, run, c.code, p.id(), want)
	}

	// Checks run in the order of the table.
	taken := b.exportOf(p.id())
	b.mustPrepare(os.Mkdir(taken.out, 0o700))
	capitals := strings.ToUpper(p.id())
	never := records.NewTransferID("never sent, order of checks").String()
	for _, c := range []struct {
		what, code string
		change     func(r *exportRun)
	}{
		{"CONTROL's record and capitals", "CONFIG_INVALID",
			func(r *exportRun) { r.appliance, r.id = control, capitals }},
		{"a production record and capitals", "PRODUCTION_REFUSED",
			func(r *exportRun) { r.appliance, r.id = production, capitals }},
		{"capitals and no state", "BAD_TRANSFER_ID",
			func(r *exportRun) { r.id, r.state = capitals, filepath.Join(b.root, "no-state") }},
		{"no state and --out taken", "STATE_UNAVAILABLE",
			func(r *exportRun) { r.state, r.out = filepath.Join(b.root, "no-state"), taken.out }},
		{"--out taken and an id never sent", "OUTPUT_EXISTS",
			func(r *exportRun) { r.out, r.id = taken.out, never }},
	} {
		run := b.exportOf(p.id())
		c.change(&run)
		b.refusesExport(label+c.what, run, c.code, p.id(), want)
	}
}

// exportOutputsRefused are the refusals for --out.
func exportOutputsRefused(t testing.TB, prog judge.Program, isHigh bool) {
	t.Helper()
	b := startDrop(t, prog, isHigh)
	label := b.name() + ": "
	p := b.routePackage("exported to a name that is taken")
	want := b.direct(p, b.collects(label+"the accepted case", p))
	b.exports(label+"the accepted case", b.exportOf(p.id()), want)
	b.stop(label + "stopped")

	elsewhere := b.directory("elsewhere")
	refuses := func(what, code string, arrange func(out string) string) {
		t.Helper()
		run := b.exportOf(p.id())
		run.out = arrange(run.out)
		b.refusesExport(label+what, run, code, p.id(), want)
		if got := b.dirNames(elsewhere); len(got) != 0 {
			t.Fatalf("%s%s: written through a link: %q", label, what, got)
		}
	}
	made := func(err error, out string) string {
		t.Helper()
		b.mustPrepare(err)
		return out
	}
	refuses("--out that is an empty directory", "OUTPUT_EXISTS",
		func(out string) string { return made(os.Mkdir(out, 0o700), out) })
	refuses("--out that is a directory with a file", "OUTPUT_EXISTS", func(out string) string {
		b.mustPrepare(os.Mkdir(out, 0o700))
		return made(os.WriteFile(filepath.Join(out, "package.pkg"), []byte("synthetic"), 0o600), out)
	})
	refuses("--out that is a file", "OUTPUT_EXISTS",
		func(out string) string { return made(os.WriteFile(out, []byte("synthetic"), 0o600), out) })
	refuses("--out that is a link to a directory", "OUTPUT_EXISTS",
		func(out string) string { return made(os.Symlink(elsewhere, out), out) })
	refuses("--out that is a link to nothing", "OUTPUT_EXISTS",
		func(out string) string { return made(os.Symlink(filepath.Join(elsewhere, "nothing"), out), out) })

	refuses("--out in a directory that is not there", "OUTPUT_UNAVAILABLE",
		func(out string) string { return filepath.Join(filepath.Dir(out), "missing", "export") })
	refuses("--out under a file", "OUTPUT_UNAVAILABLE", func(out string) string {
		file := filepath.Join(filepath.Dir(out), "file")
		return made(os.WriteFile(file, []byte("synthetic"), 0o600), filepath.Join(file, "export"))
	})
	refuses("--out inside --state", "OUTPUT_UNAVAILABLE",
		func(string) string { return filepath.Join(b.state, "export") })
	refuses("--out inside --state through a link", "OUTPUT_UNAVAILABLE", func(out string) string {
		link := filepath.Join(filepath.Dir(out), "link")
		return made(os.Symlink(b.state, link), filepath.Join(link, "export"))
	})
}
