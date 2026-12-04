package main

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/bearyjd/secure-transfer-platform/internal/audit"
)

// copyOfState is another state that verifies and holds what the state holds.
func (b *bench) copyOfState() string {
	b.t.Helper()
	backup := b.path("backup")
	if err := os.CopyFS(backup, os.DirFS(b.state)); err != nil {
		b.t.Fatal(err)
	}
	return backup
}

// stillHeld requires that the ledger of the state holds its one batch and that
// the transfer is reconciled.
func (b *bench) stillHeld(x transferred, ledger string) {
	b.t.Helper()
	if got := b.holds(ledger); len(got) != 1 {
		b.t.Errorf("the ledger holds %d files, want 1", len(got))
	}
	b.wantState(x, audit.Reconciled)
}

// A retire that is given an older copy of the state knows nothing of the live
// one: the live ledger must not pass as an inbox.
func TestRetireRefusesAStaleStateWithTheLiveLedger(t *testing.T) {
	t.Parallel()
	b, x, inbox, archive := importedBench(t)
	backup := b.copyOfState()
	ledger := filepath.Join(b.state, "receipts")
	b.refused(b.retireArguments(inbox, archive, flags{"--state": &backup, "--inbox": &ledger}), "STATE_UNAVAILABLE")
	b.stillHeld(x, ledger)
}

func TestRetireRefusesAnotherLedgerAsInbox(t *testing.T) {
	t.Parallel()
	b, x, inbox, archive := importedBench(t)
	other := filepath.Join(b.copyOfState(), "receipts")
	b.refused(b.retireArguments(inbox, archive, flags{"--inbox": &other}), "STATE_UNAVAILABLE")
	if got := b.holds(other); len(got) != 1 {
		t.Errorf("the other ledger holds %d files, want 1", len(got))
	}
	b.stillHeld(x, filepath.Join(b.state, "receipts"))
}

func TestRetireRefusesAnotherLedgerAsArchive(t *testing.T) {
	t.Parallel()
	b, x, inbox, archive := importedBench(t)
	other := filepath.Join(b.copyOfState(), "receipts")
	b.refused(b.retireArguments(inbox, archive, flags{"--archive": &other}), "STATE_UNAVAILABLE")
	b.stillHeld(x, filepath.Join(b.state, "receipts"))
}

// The inbox holds its marker and not the archive's, and the archive the
// reverse. A marker is a regular file and not a link.
func TestRetireRefusesDirectoriesNotMarked(t *testing.T) {
	t.Parallel()
	none := func(string) error { return nil }
	file := func(path string) error { return os.WriteFile(path, nil, 0o600) }
	directory := func(path string) error { return os.Mkdir(path, 0o700) }
	for why, c := range map[string]struct {
		// What stands under each name of the inbox and of the archive.
		inInbox, inInboxOther, inArchive, inArchiveOther func(string) error
	}{
		"no mark of the inbox":                  {none, none, file, none},
		"no mark of the archive":                {file, none, none, none},
		"a mark of the inbox that is a link":    {linkToFile, none, file, none},
		"a mark of the archive that is a link":  {file, none, linkToFile, none},
		"a mark of the inbox that is a dir":     {directory, none, file, none},
		"a mark of the archive that is a dir":   {file, none, directory, none},
		"both marks in the inbox":               {file, file, file, none},
		"both marks in the archive":             {file, none, file, file},
		"the other name in the inbox as a link": {file, linkToFile, file, none},
		"the inbox and the archive swapped":     {none, file, none, file},
	} {
		t.Run(why, func(t *testing.T) {
			t.Parallel()
			b, x, inbox, archive := importedBench(t)
			for _, mark := range []string{filepath.Join(inbox, inboxMark), filepath.Join(archive, archiveMark)} {
				if err := os.Remove(mark); err != nil {
					t.Fatal(err)
				}
			}
			for path, make := range map[string]func(string) error{
				filepath.Join(inbox, inboxMark):     c.inInbox,
				filepath.Join(inbox, archiveMark):   c.inInboxOther,
				filepath.Join(archive, archiveMark): c.inArchive,
				filepath.Join(archive, inboxMark):   c.inArchiveOther,
			} {
				if err := make(path); err != nil {
					t.Fatal(err)
				}
			}
			b.refused(b.retireArguments(inbox, archive, nil), "STATE_UNAVAILABLE")
			b.wantState(x, audit.Reconciled)
		})
	}
}

func linkToFile(path string) error {
	to := path + "-to"
	if err := os.WriteFile(to, nil, 0o600); err != nil {
		return err
	}
	return os.Symlink(to, path)
}

// The two names of the markers are not counted as names that were left alone,
// by import or by retire. Every other name with a dot is.
func TestMarkersAreNotCounted(t *testing.T) {
	t.Parallel()
	b := newBench(t)
	inbox, archive := b.inboxDir(), b.archiveDir()
	b.put(inbox, ".unfinished-1", []byte("half a batch"))
	b.put(inbox, inboxMark+"-not", nil)
	answered(t, b.run(b.importArguments(inbox, nil)), exitDone, imported(nil, nil, 2))
	answered(t, b.run(b.retireArguments(inbox, archive, nil)), exitDone, retiredLine(0, nil, 2))
	b.mark(inbox, archiveMark)
	answered(t, b.run(b.importArguments(inbox, nil)), exitDone, imported(nil, nil, 2))
}

// One retire at a time uses an archive: while it is held, another is a fault
// that changes nothing.
func TestRetireFaultsWhereTheArchiveIsHeld(t *testing.T) {
	t.Parallel()
	b, x, inbox, archive := importedBench(t)
	held, err := os.Open(archive) //nolint:gosec // A directory of the test.
	if err != nil {
		t.Fatal(err)
	}
	if err := syscall.Flock(int(held.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil { //nolint:gosec // A descriptor fits.
		t.Fatal(err)
	}
	before := b.tree()
	got := b.run(b.retireArguments(inbox, archive, nil))
	if got.status != exitFault || got.stdout != "" || got.stderr == "" {
		t.Errorf("%+v; want a fault", got)
	}
	if !mapsEqual(before, b.tree()) {
		t.Error("a fault changed a file")
	}
	if err := held.Close(); err != nil {
		t.Fatal(err)
	}
	answered(t, b.run(b.retireArguments(inbox, archive, nil)), exitDone, retiredLine(1, nil, 0))
	b.wantState(x, audit.Reconciled)
}
