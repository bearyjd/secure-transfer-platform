package main

import (
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/bearyjd/secure-transfer-platform/internal/audit"
	"github.com/bearyjd/secure-transfer-platform/internal/receipts"
)

func (b *bench) retireArguments(inbox, archive string, changes flags) []string {
	return arguments("retire", map[string]string{
		"--appliance": b.appliance,
		"--state":     b.state,
		"--inbox":     inbox,
		"--archive":   archive,
	}, changes)
}

// line of retire: the number of entries moved, the entries kept and the names
// that were left alone.
func retiredLine(retired int, kept []string, ignored int) string {
	return fmt.Sprintf(`{"retired":%d,"kept":[%s],"ignored":%d}`, retired, strings.Join(kept, ","), ignored)
}

// put writes an entry of an inbox.
func (b *bench) put(inbox, name string, data []byte) {
	b.t.Helper()
	if err := os.WriteFile(filepath.Join(inbox, name), data, 0o600); err != nil {
		b.t.Fatal(err)
	}
}

// The names that mark what retire may remove from and write to (section 9.6),
// written out here and not taken from the program.
const (
	inboxMark   = ".retire-inbox"
	archiveMark = ".retire-archive"
	// asMarked is what holds and tree say of a marker as mark makes it.
	asMarked = "-rw------- "
)

func (b *bench) mark(dir, name string) {
	b.t.Helper()
	b.put(dir, name, nil)
}

// markFor marks a directory until the test t ends.
func (b *bench) markFor(t *testing.T, dir, name string) {
	t.Helper()
	b.mark(dir, name)
	t.Cleanup(func() {
		if err := os.Remove(filepath.Join(dir, name)); err != nil {
			t.Error(err)
		}
	})
}

func (b *bench) inboxDir() string {
	b.t.Helper()
	dir := b.mkdir("inbox")
	b.mark(dir, inboxMark)
	return dir
}

func (b *bench) archiveDir() string {
	b.t.Helper()
	dir := b.mkdir("archive")
	b.mark(dir, archiveMark)
	return dir
}

// holds is every name directly in a directory with the bytes of each regular
// file, but for a marker that is as mark made it.
func (b *bench) holds(dir string) map[string]string {
	b.t.Helper()
	found := map[string]string{}
	for path, held := range b.inside(dir) {
		name := filepath.Base(path)
		if path != dir && (held != asMarked || (name != inboxMark && name != archiveMark)) {
			found[strings.TrimPrefix(path, dir+string(os.PathSeparator))] = held
		}
	}
	return found
}

// Batches that import has taken are moved to the archive, byte for byte, and
// counted. Before the import nothing is moved. What status shows and what the
// state holds are the same before and after.
func TestRetireMovesImportedBatches(t *testing.T) {
	t.Parallel()
	b := newBench(t)
	x, y := b.transfer("HIGH"), b.transfer("LOW")
	inbox, archive := b.inboxDir(), b.archiveDir()
	oneName, oneData := b.batch(b.receipt(x, receipts.High))
	twoName, twoData := b.batch(b.receipt(y, receipts.Low), b.receipt(y, receipts.High))
	b.put(inbox, oneName, oneData)
	b.put(inbox, twoName, twoData)
	b.put(inbox, ".unfinished-1", []byte("half a batch"))

	// Not imported yet: both stay.
	before := b.tree()
	answered(t, b.run(b.retireArguments(inbox, archive, nil)), exitRefused,
		retiredLine(0, []string{refusedEntry(0, "NOT_IMPORTED"), refusedEntry(1, "NOT_IMPORTED")}, 1))
	if !mapsEqual(before, b.tree()) {
		t.Error("a run that retired nothing changed a file")
	}

	if got := b.run(b.importArguments(inbox, nil)); got.status != exitDone {
		t.Fatalf("import: %d %q %q", got.status, got.stdout, got.stderr)
	}
	b.wantState(x, audit.Reconciled)
	b.wantState(y, audit.Reconciled)
	state, states := b.inside(b.state), b.states()

	answered(t, b.run(b.retireArguments(inbox, archive, nil)), exitDone, retiredLine(2, nil, 1))
	if got := b.holds(inbox); len(got) != 1 || !strings.HasSuffix(got[".unfinished-1"], "half a batch") {
		t.Errorf("the inbox holds %v", slices.Sorted(maps.Keys(got)))
	}
	got := b.holds(archive)
	if len(got) != 2 || got[oneName] != "-rw------- "+string(oneData) || got[twoName] != "-rw------- "+string(twoData) {
		t.Errorf("the archive holds %v", slices.Sorted(maps.Keys(got)))
	}
	if !mapsEqual(state, b.inside(b.state)) {
		t.Error("retire changed the state")
	}
	if !maps.Equal(states, b.states()) {
		t.Error("retire changed what status shows")
	}

	// A second run on the inbox it emptied.
	before = b.tree()
	answered(t, b.run(b.retireArguments(inbox, archive, nil)), exitDone, retiredLine(0, nil, 1))
	if !mapsEqual(before, b.tree()) {
		t.Error("a run with nothing to retire changed a file")
	}

	// An emptied archive changes no state.
	if err := os.RemoveAll(archive); err != nil {
		t.Fatal(err)
	}
	if !maps.Equal(states, b.states()) {
		t.Error("an emptied archive changed what status shows")
	}
}

// A batch of which the state holds only a part, junk, a link and a directory
// stay where they are, each with its code; the imported batch beside them goes.
func TestRetireKeepsTheRest(t *testing.T) {
	t.Parallel()
	b := newBench(t)
	x, y := b.transfer("HIGH"), b.transfer("HIGH")
	inbox, archive := b.inboxDir(), b.archiveDir()
	goodName, goodData := b.batch(b.receipt(x, receipts.High))
	b.put(inbox, goodName, goodData)
	if got := b.run(b.importArguments(inbox, nil)); got.status != exitDone {
		t.Fatalf("import: %d %q %q", got.status, got.stdout, got.stderr)
	}

	halfName, halfData := b.batch(b.receipt(x, receipts.High), b.receipt(y, receipts.High))
	b.put(inbox, halfName, halfData)
	want := map[string]string{goodName: "", halfName: "NOT_IMPORTED"}
	junk := digestName(t, []byte("what the name says"))
	b.put(inbox, junk, []byte("junk"))
	want[junk] = "ENTRY_DIGEST"
	b.put(inbox, "a-batch.receipts", goodData)
	want["a-batch.receipts"] = "ENTRY_NAME"
	linked := digestName(t, []byte("linked"))
	if err := os.Symlink(filepath.Join(inbox, goodName), filepath.Join(inbox, linked)); err != nil {
		t.Fatal(err)
	}
	want[linked] = "ENTRY_NOT_REGULAR"
	directory := digestName(t, []byte("directory"))
	if err := os.Mkdir(filepath.Join(inbox, directory), 0o700); err != nil {
		t.Fatal(err)
	}
	want[directory] = "ENTRY_NOT_REGULAR"

	var kept []string
	for position, name := range slices.Sorted(maps.Keys(want)) {
		if want[name] != "" {
			kept = append(kept, refusedEntry(position, want[name]))
		}
	}
	before, state := b.holds(inbox), b.inside(b.state)
	got := b.run(b.retireArguments(inbox, archive, nil))
	answered(t, got, exitRefused, retiredLine(1, kept, 0))
	if strings.Contains(got.stdout, ".receipts") {
		t.Errorf("a file name in the line: %q", got.stdout)
	}
	delete(before, goodName)
	if !mapsEqual(before, b.holds(inbox)) {
		t.Error("an entry that was kept was changed")
	}
	if held := b.holds(archive); len(held) != 1 || held[goodName] != "-rw------- "+string(goodData) {
		t.Errorf("the archive holds %v", slices.Sorted(maps.Keys(held)))
	}
	if !mapsEqual(state, b.inside(b.state)) {
		t.Error("retire changed the state")
	}
	b.wantState(y, audit.AwaitingReceipt)
}

// What the archive holds under a batch's name is never replaced.
func TestRetireArchiveConflict(t *testing.T) {
	t.Parallel()
	b := newBench(t)
	x := b.transfer("HIGH")
	inbox, archive := b.inboxDir(), b.archiveDir()
	name, data := b.batch(b.receipt(x, receipts.High))
	b.put(inbox, name, data)
	if got := b.run(b.importArguments(inbox, nil)); got.status != exitDone {
		t.Fatalf("import: %d %q %q", got.status, got.stdout, got.stderr)
	}
	b.put(archive, name, []byte("something else"))
	before := b.tree()
	answered(t, b.run(b.retireArguments(inbox, archive, nil)), exitRefused,
		retiredLine(0, []string{refusedEntry(0, "ARCHIVE_CONFLICT")}, 0))
	if !mapsEqual(before, b.tree()) {
		t.Error("a conflict changed a file")
	}

	// The batch itself, as a stopped run leaves it: the entry goes.
	b.put(archive, name, data)
	answered(t, b.run(b.retireArguments(inbox, archive, nil)), exitDone, retiredLine(1, nil, 0))
	if len(b.holds(inbox)) != 0 || len(b.holds(archive)) != 1 {
		t.Error("the entry was not retired")
	}
}

// 257 imported entries: one run retires 256 and the next the last.
func TestRetireLimit(t *testing.T) {
	t.Parallel()
	b := newBench(t)
	x := b.transfer("HIGH")
	inbox, archive := b.inboxDir(), b.archiveDir()
	for i := range audit.MaxInboxEntries + 1 {
		// Receipts of one transfer that differ in the time alone do not conflict.
		name, data := b.batch(b.receipt(x, receipts.High, func(r *receipts.Receipt) { r.ReceivedAt += uint64(i) })) //nolint:gosec // i is small.
		b.put(inbox, name, data)
	}
	all := b.holds(inbox)
	// Two imports take them all: the first stops at the limit.
	if got := b.run(b.importArguments(inbox, nil)); got.status != exitRefused || !strings.Contains(got.stdout, "INBOX_LIMIT") {
		t.Fatalf("import: %d %q", got.status, got.stderr)
	}
	answered(t, b.run(b.retireArguments(inbox, archive, nil)), exitRefused,
		retiredLine(audit.MaxInboxEntries, []string{refusedEntry(audit.MaxInboxEntries, "INBOX_LIMIT")}, 0))
	if got := b.run(b.importArguments(inbox, nil)); got.status != exitDone {
		t.Fatalf("the second import: %d %q %q", got.status, got.stdout, got.stderr)
	}
	answered(t, b.run(b.retireArguments(inbox, archive, nil)), exitDone, retiredLine(1, nil, 0))
	if len(b.holds(inbox)) != 0 || !mapsEqual(all, b.holds(archive)) {
		t.Error("the archive does not hold every batch as it was")
	}
	b.wantState(x, audit.Reconciled)
}

func TestRetireRefusesAWholeRun(t *testing.T) {
	t.Parallel()
	b := newBench(t)
	x := b.transfer("HIGH")
	inbox, archive := b.inboxDir(), b.archiveDir()
	name, data := b.batch(b.receipt(x, receipts.High))
	b.put(inbox, name, data)
	if got := b.run(b.importArguments(inbox, nil)); got.status != exitDone {
		t.Fatalf("import: %d %q %q", got.status, got.stdout, got.stderr)
	}
	file := b.write("a-file", nil)
	gone := b.path("gone")
	for link, to := range map[string]string{"inbox-link": inbox, "state-link": b.state, "archive-link": archive} {
		if err := os.Symlink(to, b.path(link)); err != nil {
			t.Fatal(err)
		}
	}
	for name, c := range map[string]struct {
		changes flags
		code    string
	}{
		"no appliance file":         {flags{"--appliance": &gone}, "CONFIG_INVALID"},
		"no state":                  {flags{"--state": &gone}, "STATE_UNAVAILABLE"},
		"a state that is a file":    {flags{"--state": &file}, "STATE_UNAVAILABLE"},
		"a state that is a link":    {flags{"--state": value(b.path("state-link"))}, "STATE_UNAVAILABLE"},
		"no inbox":                  {flags{"--inbox": &gone}, "STATE_UNAVAILABLE"},
		"an inbox that is a file":   {flags{"--inbox": &file}, "STATE_UNAVAILABLE"},
		"an inbox that is a link":   {flags{"--inbox": value(b.path("inbox-link"))}, "STATE_UNAVAILABLE"},
		"no archive":                {flags{"--archive": &gone}, "STATE_UNAVAILABLE"},
		"an archive that is a file": {flags{"--archive": &file}, "STATE_UNAVAILABLE"},
		"an archive that is a link": {flags{"--archive": value(b.path("archive-link"))}, "STATE_UNAVAILABLE"},
		"the inbox as the archive":  {flags{"--archive": &inbox}, "STATE_UNAVAILABLE"},
		"the inbox by another way":  {flags{"--archive": value(filepath.Join(archive, "..", "inbox"))}, "STATE_UNAVAILABLE"},
		"the state as the archive":  {flags{"--archive": &b.state}, "STATE_UNAVAILABLE"},
		"the ledger as the archive": {flags{"--archive": value(filepath.Join(b.state, "receipts"))}, "STATE_UNAVAILABLE"},
		// What sync is given: the ledger of the state is the inbox.
		"the ledger as the inbox and the archive": {flags{
			"--inbox": value(filepath.Join(b.state, "receipts")), "--archive": value(filepath.Join(b.state, "receipts")),
		}, "STATE_UNAVAILABLE"},
	} {
		t.Run(name, func(t *testing.T) {
			switch name {
			case "the state as the archive":
				b.markFor(t, b.state, archiveMark)
			case "the ledger as the archive":
				b.markFor(t, filepath.Join(b.state, "receipts"), archiveMark)
			}
			b.refused(b.retireArguments(inbox, archive, c.changes), c.code)
		})
	}

	for _, args := range [][]string{
		{"retire"},
		{"retire", "--appliance", b.appliance, "--state", b.state, "--inbox", inbox},
		{"retire", "--appliance", b.appliance, "--state", b.state, "--inbox", inbox, "--archive", archive, "--now", "1"},
		{"retire", "--appliance", b.appliance, "--state", b.state, "--inbox", inbox, "--archive", ""},
		{"import", "--appliance", b.appliance, "--state", b.state, "--inbox", inbox, "--archive", archive},
		{"sync", "--appliance", b.appliance, "--state", b.state, "--high-drop", "https://127.0.0.1:8443",
			"--server-ca", file, "--server-cert", file, "--client-cert", file, "--client-key", file, "--archive", archive},
	} {
		before := b.tree()
		if r := b.run(args); r.status != exitUsage || r.stdout != "" {
			t.Errorf("%q: %+v", args, r)
		}
		if !mapsEqual(before, b.tree()) {
			t.Errorf("%q changed a file", args)
		}
	}

	// A state that does not verify is refused before the inbox is read.
	if err := os.WriteFile(filepath.Join(b.state, "receipts", "junk"), []byte("junk"), 0o600); err != nil {
		t.Fatal(err)
	}
	b.refused(b.retireArguments(inbox, archive, nil), "STATE_INVALID")
}

// Retire reads the state and writes nothing in it, so a state that it cannot
// write is read as well.
func TestRetireNeedsNoWriteToTheState(t *testing.T) {
	t.Parallel()
	b := newBench(t)
	x := b.transfer("HIGH")
	inbox, archive := b.inboxDir(), b.archiveDir()
	name, data := b.batch(b.receipt(x, receipts.High))
	b.put(inbox, name, data)
	if got := b.run(b.importArguments(inbox, nil)); got.status != exitDone {
		t.Fatalf("import: %d %q %q", got.status, got.stdout, got.stderr)
	}
	readOnly := []string{b.state, filepath.Join(b.state, "issued"), filepath.Join(b.state, "receipts")}
	for _, path := range readOnly {
		if err := os.Chmod(path, 0o500); err != nil { //nolint:gosec // A directory, made unwritable.
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		for _, path := range readOnly {
			_ = os.Chmod(path, 0o700) //nolint:gosec // A directory, made writable again.
		}
	})
	answered(t, b.run(b.retireArguments(inbox, archive, nil)), exitDone, retiredLine(1, nil, 0))
}

// A fault is neither done nor refused: it has no line, and what it could not
// read stays where it is.
func TestRetireFaults(t *testing.T) {
	t.Parallel()
	b := newBench(t)
	x := b.transfer("HIGH")
	inbox, archive := b.inboxDir(), b.archiveDir()
	name, data := b.batch(b.receipt(x, receipts.High))
	b.put(inbox, name, data)
	if got := b.run(b.importArguments(inbox, nil)); got.status != exitDone {
		t.Fatalf("import: %d %q %q", got.status, got.stdout, got.stderr)
	}
	if err := os.Chmod(inbox, 0); err != nil {
		t.Fatal(err)
	}
	got := b.run(b.retireArguments(inbox, archive, nil))
	if err := os.Chmod(inbox, 0o700); err != nil { //nolint:gosec // A directory, made readable again.
		t.Fatal(err)
	}
	if got.status != exitFault || got.stdout != "" || strings.Count(got.stderr, "\n") != 1 {
		t.Errorf("an inbox that cannot be read: %+v", got)
	}
	if len(b.holds(inbox)) != 1 || len(b.holds(archive)) != 0 {
		t.Error("a fault moved an entry")
	}
}

// Sync retires nothing: an inbox that holds imported batches still holds them
// after a sync, whatever the drop serves.
func TestSyncRetiresNothing(t *testing.T) {
	t.Parallel()
	b := newBench(t)
	x := b.transfer("HIGH")
	auth, seen := b.state, b.mkdir("seen")
	// The state sync sees: the authorizations, and its own receipts directory.
	if err := os.CopyFS(filepath.Join(seen, "issued"), os.DirFS(filepath.Join(auth, "issued"))); err != nil {
		t.Fatal(err)
	}
	inbox := filepath.Join(seen, "receipts")
	one := b.receipt(x, receipts.High)
	b.state = seen
	if got := b.sync(serves(one), b.syncArguments(nil)); got.status != exitDone {
		t.Fatalf("sync: %d %q %q", got.status, got.stdout, got.stderr)
	}
	b.state = auth
	if got := b.run(b.importArguments(inbox, nil)); got.status != exitDone {
		t.Fatalf("import: %d %q %q", got.status, got.stdout, got.stderr)
	}
	before := b.holds(inbox)
	if len(before) != 1 {
		t.Fatalf("the inbox holds %d entries", len(before))
	}
	b.state = seen
	later := b.receipt(x, receipts.High, func(r *receipts.Receipt) { r.ReceivedAt++ })
	for _, served := range []*standIn{serves(one), serves(), serves(one, later)} {
		if got := b.sync(served, b.syncArguments(nil)); got.status != exitDone {
			t.Fatalf("sync: %d %q %q", got.status, got.stdout, got.stderr)
		}
		for name, held := range before {
			if b.holds(inbox)[name] != held {
				t.Errorf("sync removed or changed %s", name)
			}
		}
	}
	b.state = auth
}

// A name in the archive's path that makes a run fault is shown without a byte
// that a terminal acts on, and a fault is one line.
func TestRetireErrorsQuoteNames(t *testing.T) {
	t.Parallel()
	b := newBench(t)
	inbox := b.mkdir("inbox")
	for _, args := range [][]string{
		b.retireArguments(inbox, b.path("no\x1b[2K\nsuch"), nil),
		b.retireArguments(b.path("no\x1b[2K\nsuch"), b.mkdir("archive"), nil),
	} {
		got := b.run(args)
		if got.status == exitDone || strings.ContainsAny(strings.TrimSuffix(got.stderr, "\n"), "\x1b\n\x7f") ||
			!strings.HasSuffix(got.stderr, "\n") {
			t.Errorf("status %d, stderr %q", got.status, got.stderr)
		}
	}
}
