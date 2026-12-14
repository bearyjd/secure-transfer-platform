package main

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/bearyjd/secure-transfer-platform/internal/audit"
	"github.com/bearyjd/secure-transfer-platform/internal/receipts"
)

// importedBench is a bench with one transfer whose receipt import took from the
// inbox, and an empty archive.
func importedBench(t *testing.T) (b *bench, x transferred, inbox, archive string) {
	t.Helper()
	b = newBench(t)
	x = b.transfer("HIGH")
	inbox, archive = b.inboxDir(), b.archiveDir()
	name, data := b.batch(b.receipt(x, receipts.High))
	b.put(inbox, name, data)
	if got := b.run(b.importArguments(inbox, nil)); got.status != exitDone {
		t.Fatalf("import: %d %q %q", got.status, got.stdout, got.stderr)
	}
	b.wantState(x, audit.Reconciled)
	return b, x, inbox, archive
}

// The ledger of the state has the layout of an inbox, and it holds every
// batch of its own. A retire that is given it as the inbox, with an archive
// apart from both, must move nothing: the receipt stays in the state and the
// transfer stays reconciled (section 9.6).
func TestRetireRefusesTheStateAsTheInbox(t *testing.T) {
	t.Parallel()
	b, x, inbox, archive := importedBench(t)
	ledger := filepath.Join(b.state, "receipts")
	way := b.path("way")
	if err := os.Symlink(b.state, way); err != nil {
		t.Fatal(err)
	}
	for name, path := range map[string]string{
		"the ledger":                    ledger,
		"the state":                     b.state,
		"the records of the state":      filepath.Join(b.state, "issued"),
		"the ledger by a link on a way": filepath.Join(way, "receipts"),
	} {
		t.Run(name, func(t *testing.T) {
			// Marked, so that it is the check of the directories that refuses.
			b.markFor(t, path, inboxMark)
			b.refused(b.retireArguments(inbox, archive, flags{"--inbox": &path}), "STATE_UNAVAILABLE")
		})
	}
	if got := b.holds(ledger); len(got) != 1 {
		t.Errorf("the ledger holds %d files, want 1", len(got))
	}
	if got := b.holds(archive); len(got) != 0 {
		t.Errorf("the archive holds %d files, want none", len(got))
	}
	b.wantState(x, audit.Reconciled)
	// The same directories, apart, are a run that works.
	answered(t, b.run(b.retireArguments(inbox, archive, nil)), exitDone, retiredLine(1, nil, 0))
	b.wantState(x, audit.Reconciled)
}

// No one of the three directories may lie below another, at any depth and by
// any way.
func TestRetireRefusesDirectoriesBelowEachOther(t *testing.T) {
	t.Parallel()
	b, x, inbox, archive := importedBench(t)
	for _, dir := range []string{
		filepath.Join(inbox, "below"), filepath.Join(archive, "below"), filepath.Join(archive, "below", "deeper"),
		filepath.Join(b.state, "below"),
	} {
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	way := b.path("way")
	if err := os.Symlink(inbox, way); err != nil {
		t.Fatal(err)
	}
	for name, changes := range map[string]flags{
		"the archive in the inbox":           {"--archive": value(filepath.Join(inbox, "below"))},
		"the archive in the inbox by a link": {"--archive": value(filepath.Join(way, "below"))},
		"the inbox in the archive":           {"--inbox": value(filepath.Join(archive, "below"))},
		"the inbox deep in the archive":      {"--inbox": value(filepath.Join(archive, "below", "deeper"))},
		"the archive in the state":           {"--archive": value(filepath.Join(b.state, "below"))},
		"the archive in the records":         {"--archive": value(filepath.Join(b.state, "issued"))},
		"the inbox in the state":             {"--inbox": value(filepath.Join(b.state, "below"))},
		"the state in the inbox":             {"--inbox": &b.dir},
		"the state in the archive":           {"--archive": &b.dir},
		"the state in the inbox as given":    {"--state": value(filepath.Join(inbox, "below"))},
		"the state in the archive as given":  {"--state": value(filepath.Join(archive, "below"))},
	} {
		t.Run(name, func(t *testing.T) {
			markTargets(t, b, inbox, changes)
			b.refused(b.retireArguments(inbox, archive, changes), "STATE_UNAVAILABLE")
		})
	}
	b.wantState(x, audit.Reconciled)
}

// markTargets marks the inbox or the archive that changes names, where it is
// not marked already, so that it is the check of the directories that refuses
// and not the check of the markers. A run that gives one directory as both
// cannot be marked for both: either check refuses it.
func markTargets(t *testing.T, b *bench, inbox string, changes flags) {
	t.Helper()
	in, to := changes["--inbox"], changes["--archive"]
	if to != nil && *to == "inbox" || to != nil && *to == inbox {
		return
	}
	for dir, mark := range map[*string]string{in: inboxMark, to: archiveMark} {
		if dir == nil {
			continue
		}
		if _, err := os.Lstat(filepath.Join(*dir, mark)); errors.Is(err, fs.ErrNotExist) {
			b.markFor(t, *dir, mark)
		}
	}
}

// A link is a link however its name is written, for each of the three
// directories (as import has it for two), and a path with a ".." element is
// refused whatever it names.
func TestRetireRefusesALinkWrittenWithAnEndingAndDots(t *testing.T) {
	t.Parallel()
	b, x, inbox, archive := importedBench(t)
	links := map[string]string{"--inbox": inbox, "--state": b.state, "--archive": archive}
	for flag, to := range links {
		if err := os.Symlink(to, b.path("link"+flag)); err != nil {
			t.Fatal(err)
		}
	}
	sep := string(os.PathSeparator)
	for flag, to := range links {
		for _, ending := range []string{sep, sep + ".", sep + sep, sep + "." + sep, sep + "." + sep + "."} {
			t.Run(flag+" link"+ending, func(t *testing.T) {
				b.refused(b.retireArguments(inbox, archive, flags{flag: value(b.path("link"+flag) + ending)}), "STATE_UNAVAILABLE")
			})
		}
		// The directory itself, named by way of its parent.
		for _, dots := range []string{
			to + sep + ".." + sep + filepath.Base(to),
			b.dir + sep + "state" + sep + ".." + sep + filepath.Base(to),
			to + sep + "..",
		} {
			t.Run(flag+" "+dots[len(b.dir):], func(t *testing.T) {
				b.refused(b.retireArguments(inbox, archive, flags{flag: &dots}), "STATE_UNAVAILABLE")
			})
		}
	}
	b.wantState(x, audit.Reconciled)
	// A directory written with an ending is the directory.
	answered(t, b.run(b.retireArguments(inbox+sep, archive+sep+".", flags{"--state": value(b.state + sep)})),
		exitDone, retiredLine(1, nil, 0))
	b.wantState(x, audit.Reconciled)
}

// A relative path is judged as the directory it names. This test changes the
// working directory, so it is not run beside the others.
func TestRetireJudgesRelativePathsAsDirectories(t *testing.T) {
	b, x, inbox, archive := importedBench(t)
	t.Chdir(b.dir)
	if err := os.Mkdir(filepath.Join(inbox, "below"), 0o700); err != nil {
		t.Fatal(err)
	}
	dot := "." + string(os.PathSeparator)
	for name, changes := range map[string]flags{
		"the ledger as the inbox":            {"--inbox": value(filepath.Join("state", "receipts"))},
		"the ledger as the inbox, all three": {"--state": value("state"), "--inbox": value(dot + filepath.Join("state", "receipts")), "--archive": value("archive")},
		"the state as the inbox":             {"--inbox": value("state")},
		"the state as the archive":           {"--archive": value(dot + "state")},
		"the inbox as the archive":           {"--archive": value("inbox")},
		"the archive in the inbox":           {"--archive": value(filepath.Join("inbox", "below"))},
		"the working directory as the inbox": {"--inbox": value(".")},
		"a relative state in the inbox":      {"--state": value("state"), "--inbox": &b.dir},
	} {
		t.Run(name, func(t *testing.T) {
			markTargets(t, b, inbox, changes)
			b.refused(b.retireArguments(inbox, archive, changes), "STATE_UNAVAILABLE")
		})
	}
	b.wantState(x, audit.Reconciled)
	// Relative paths of directories that are apart are a run that works. The
	// directory that is in the inbox is kept as what it is.
	answered(t, b.run(b.retireArguments("inbox", dot+"archive", flags{"--state": value("state")})),
		exitRefused, retiredLine(1, []string{refusedEntry(0, "ENTRY_NOT_REGULAR")}, 0))
	b.wantState(x, audit.Reconciled)
}
