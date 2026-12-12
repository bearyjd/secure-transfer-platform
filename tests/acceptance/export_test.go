package acceptance

// The bench of AT-31: the receiver's offline export of docs/ACCEPTANCE.md
// section 12, from the state of the receiver of section 7.
//
//	receiver export --appliance <file> --state <dir> --transfer <id> --out <new dir>
//
// The whole of section 12 is provisional (docs/requests/T-150.md). An export is
// ciphertext and a signed record; nothing here calls a package delivered.

import (
	"io/fs"
	"os"
	"path/filepath"
	"slices"

	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/judge"
	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/records"
)

// exportRun is what one run of export is given.
type exportRun struct{ appliance, state, id, out string }

// exportOf is the ordinary export of an id, to a name in a directory of its own.
func (b *dropBench) exportOf(id string) exportRun {
	return exportRun{
		appliance: b.appliance, state: b.state, id: id, out: filepath.Join(b.directory("exports"), "export"),
	}
}

func (b *dropBench) export(label string, c exportRun) judge.Result {
	b.t.Helper()
	return b.invokeOnce(label, "export", [][2]string{
		{"--appliance", c.appliance}, {"--state", c.state}, {"--transfer", c.id}, {"--out", c.out},
	})
}

// exported is what an accepted export must give.
type exported struct {
	pkg, receipt              []byte
	route, collection, ingest string
}

// direct is what the export of a package the gateway sent must give.
func (b *dropBench) direct(p pack, receipt []byte) exported {
	return exported{pkg: p.bytes, receipt: receipt, route: b.route, collection: b.route, ingest: records.Direct}
}

// exports expects the run accepted: the line, the two files of section 12.2 in a
// directory that appeared by one rename, and nothing else beside it.
func (b *dropBench) exports(label string, c exportRun, want exported) {
	t := b.t
	t.Helper()
	parent, name := filepath.Dir(c.out), filepath.Base(c.out)
	before := b.dirNames(parent)
	watch := judge.Watch(t, parent)
	result := b.export(label, c)
	events := watch.Events(t)
	watch.Close(t)
	if err := result.Accepts(map[string]any{
		"transfer_id": c.id, "route": want.route, "collection": want.collection, "ingest": want.ingest,
		"package_digest": hexDigest(want.pkg),
	}); err != nil {
		t.Fatalf("%s: %v", label, err)
	}
	arrivedByRename(t, label, name, events)
	after := append(slices.Clone(before), name)
	slices.Sort(after)
	if got := b.dirNames(parent); !slices.Equal(got, after) {
		t.Fatalf("%s: beside --out are %q, want %q", label, got, after)
	}
	holdsExactly(t, label, c.out, map[string][]byte{"package.pkg": want.pkg, "receipt.cose": want.receipt})
}

// existing is the first directory at or above path that is there, links
// followed.
func (b *dropBench) existing(path string) string {
	b.t.Helper()
	for {
		resolved, err := filepath.EvalSymlinks(path)
		if err == nil {
			info, err := os.Stat(resolved)
			b.mustPrepare(err)
			if info.IsDir() {
				return resolved
			}
		}
		path = filepath.Dir(path)
	}
}

// refusesExport expects the run refused with the code, with nothing written at
// --out, beside it or under the state, and then the good export accepted.
func (b *dropBench) refusesExport(label string, c exportRun, code string, goodID string, want exported) {
	t := b.t
	t.Helper()
	roots := []string{b.state}
	if beside := b.existing(filepath.Dir(c.out)); beside != b.state {
		roots = append(roots, beside)
	}
	check := unwritten(t, roots...)
	result := b.export(label, c)
	if err := result.RefusesWith(code); err != nil {
		t.Fatalf("%s: %v", label, err)
	}
	check(label)
	b.exports(label+": then without the fault", b.exportOf(goodID), want)
}

// collectedReceipt is the COLLECTED receipt the receiver serves for an id.
func (b *dropBench) collectedReceipt(label, id string) []byte {
	b.t.Helper()
	for i, envelope := range b.list(label, receiptsPath+"/"+id) {
		if b.receipt(label, i, envelope).Outcome == records.Collected {
			return envelope
		}
	}
	b.t.Fatalf("%s: no COLLECTED receipt of %s", label, id)
	return nil
}

// readOnly takes the write permission from everything under a directory and
// returns what gives it back.
func (b *dropBench) readOnly(root string) func() {
	b.t.Helper()
	modes := map[string]fs.FileMode{}
	var paths []string
	b.mustPrepare(filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.Type()&fs.ModeSymlink != 0 {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		modes[path] = info.Mode().Perm()
		paths = append(paths, path)
		return nil
	}))
	restore := func() {
		b.t.Helper()
		for _, path := range paths {
			b.mustPrepare(os.Chmod(path, modes[path]))
		}
	}
	b.t.Cleanup(restore)
	for _, path := range slices.Backward(paths) {
		b.mustPrepare(os.Chmod(path, modes[path]&^0o222))
	}
	return restore
}
