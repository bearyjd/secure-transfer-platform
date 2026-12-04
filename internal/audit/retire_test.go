package audit

import (
	"encoding/binary"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/bearyjd/secure-transfer-platform/internal/authorization/wire"
	"github.com/bearyjd/secure-transfer-platform/internal/receipts"
)

// held says of every batch that the state holds it, and unheld of none.
func held([][]byte) (bool, error)   { return true, nil }
func unheld([][]byte) (bool, error) { return false, nil }

// plainBatch is a well-formed batch of one element that no key signed, the
// n-th of its kind: enough for the checks that need only bytes.
func plainBatch(t testing.TB, n int) (name string, data []byte) {
	t.Helper()
	element := binary.BigEndian.AppendUint64(make([]byte, MinEnvelopeBytes), uint64(n)) //nolint:gosec // n is small.
	return batchOf(t, element)
}

// retiredFile is what snapshot says of a batch in an archive.
func retiredFile(data []byte) string { return "-rw------- " + string(data) }

func TestLedgerHolds(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	one, two := w.signed(t, 1, receipts.High), w.signed(t, 2, receipts.Low)
	l, err := Open(t.TempDir(), w.keys, w.authorizations)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.Record([][]byte{one}); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		why       string
		envelopes [][]byte
		want      bool
	}{
		{"what was recorded", [][]byte{one}, true},
		{"the same twice", [][]byte{one, one}, true},
		{"what was not", [][]byte{two}, false},
		{"one of each", [][]byte{one, two}, false},
		{"a changed byte", [][]byte{append(slices.Clone(one[:len(one)-1]), one[len(one)-1]^1)}, false},
		{"nothing", nil, false},
	} {
		got, err := l.Holds(c.envelopes)
		if err != nil || got != c.want {
			t.Errorf("%s: %v, %v; want %v", c.why, got, err, c.want)
		}
	}
	var none *Ledger
	if got, err := none.Holds([][]byte{one}); err == nil || got {
		t.Errorf("no ledger: %v, %v", got, err)
	}
	if got, err := (&Ledger{}).Holds([][]byte{one}); err == nil || got {
		t.Errorf("a ledger that was not opened: %v, %v", got, err)
	}
}

// What the state holds is moved, byte for byte; what it does not hold, what is
// not a batch and what is unfinished stays as it is.
func TestRetireMovesWhatIsHeld(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	state := t.TempDir()
	l, err := Open(state, w.keys, w.authorizations)
	if err != nil {
		t.Fatal(err)
	}
	one, two, three := w.signed(t, 1, receipts.High), w.signed(t, 2, receipts.Low), w.signed(t, 2, receipts.High, promoted(t))
	if _, err := l.Record([][]byte{one, two}); err != nil {
		t.Fatal(err)
	}
	heldName, heldData := batchOf(t, one, two)
	alsoName, alsoData := batchOf(t, two)
	newName, newData := batchOf(t, three)
	halfName, halfData := batchOf(t, one, three)
	junk := nameOf(t, []byte("not what the name says"))
	dir := inbox(t, map[string][]byte{
		heldName: heldData, alsoName: alsoData, newName: newData, halfName: halfData,
		junk: []byte("junk"), "not-a-digest": heldData, ".unfinished-1": []byte("half"),
	})
	outside := filepath.Join(t.TempDir(), "outside")
	if err := os.WriteFile(outside, heldData, 0o600); err != nil {
		t.Fatal(err)
	}
	linked, directory := nameOf(t, []byte("linked")), nameOf(t, []byte("directory"))
	if err := os.Symlink(outside, filepath.Join(dir, linked)); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, directory), 0o700); err != nil {
		t.Fatal(err)
	}
	want := map[string]wire.Code{
		heldName: "", alsoName: "", newName: NotImported, halfName: NotImported, junk: EntryDigest,
		"not-a-digest": EntryName, linked: EntryNotRegular, directory: EntryNotRegular,
	}
	before, stateBefore := snapshot(t, dir), snapshot(t, filepath.Join(state, "receipts"))
	archive := t.TempDir()

	retired, kept, ignored, err := Retire(dir, archive, l.Holds)
	if err != nil {
		t.Fatal(err)
	}
	var wantKept []Kept
	for position, name := range slices.Sorted(maps.Keys(want)) {
		if want[name] != "" {
			wantKept = append(wantKept, Kept{Position: position, Code: want[name]})
		}
	}
	if retired != 2 || ignored != 1 || !slices.Equal(kept, wantKept) {
		t.Errorf("retired %d, kept %v, ignored %d; want 2, %v, 1", retired, kept, ignored, wantKept)
	}
	delete(before, heldName)
	delete(before, alsoName)
	if after := snapshot(t, dir); !maps.Equal(before, after) {
		t.Errorf("the inbox: %v, want %v", slices.Sorted(maps.Keys(after)), slices.Sorted(maps.Keys(before)))
	}
	wantArchive := map[string]string{heldName: retiredFile(heldData), alsoName: retiredFile(alsoData)}
	if got := snapshot(t, archive); !maps.Equal(got, wantArchive) {
		t.Errorf("the archive holds %v", slices.Sorted(maps.Keys(got)))
	}
	if !maps.Equal(stateBefore, snapshot(t, filepath.Join(state, "receipts"))) {
		t.Error("the ledger was changed")
	}

	// Again: nothing is left to retire, and nothing changes.
	retired, kept, ignored, err = Retire(dir, archive, l.Holds)
	if err != nil || retired != 0 || ignored != 1 || len(kept) != len(wantKept) {
		t.Errorf("again: retired %d, kept %v, ignored %d, %v", retired, kept, ignored, err)
	}
	if !maps.Equal(before, snapshot(t, dir)) || !maps.Equal(wantArchive, snapshot(t, archive)) {
		t.Error("a run with nothing to retire changed a file")
	}
}

// A name the archive holds already: the same bytes are what a stopped run left,
// and anything else is kept out of it.
func TestRetireWhereTheArchiveHasTheName(t *testing.T) {
	t.Parallel()
	name, data := plainBatch(t, 1)
	other := filepath.Join(t.TempDir(), "other")
	if err := os.WriteFile(other, data, 0o600); err != nil {
		t.Fatal(err)
	}
	for why, c := range map[string]struct {
		make    func(path string) error
		retired int
	}{
		"the same bytes": {func(path string) error { return os.WriteFile(path, data, 0o400) }, 1},
		"other bytes":    {func(path string) error { return os.WriteFile(path, append(slices.Clone(data), 0), 0o600) }, 0},
		"fewer bytes":    {func(path string) error { return os.WriteFile(path, data[:len(data)-1], 0o600) }, 0},
		"changed bytes":  {func(path string) error { return os.WriteFile(path, make([]byte, len(data)), 0o600) }, 0},
		"a link to them": {func(path string) error { return os.Symlink(other, path) }, 0},
		"a link nowhere": {func(path string) error { return os.Symlink(other+"-gone", path) }, 0},
		"a directory":    {func(path string) error { return os.Mkdir(path, 0o700) }, 0},
		"a pipe":         {func(path string) error { return syscall.Mkfifo(path, 0o600) }, 0},
		"nothing there":  {nil, 1},
	} {
		t.Run(why, func(t *testing.T) {
			t.Parallel()
			dir, archive := inbox(t, map[string][]byte{name: data}), t.TempDir()
			// A file beside the name does not matter.
			if err := os.WriteFile(filepath.Join(archive, "beside"), make([]byte, 10), 0o600); err != nil {
				t.Fatal(err)
			}
			if c.make != nil {
				if err := c.make(filepath.Join(archive, name)); err != nil {
					t.Fatal(err)
				}
			}
			inboxBefore, archiveBefore := snapshot(t, dir), snapshot(t, archive)
			retired, kept, _, err := Retire(dir, archive, held)
			if err != nil {
				t.Fatal(err)
			}
			if retired != c.retired {
				t.Fatalf("retired %d, kept %v; want %d", retired, kept, c.retired)
			}
			if c.retired == 1 {
				if len(kept) != 0 || len(snapshot(t, dir)) != 0 {
					t.Errorf("kept %v, the inbox holds %v", kept, snapshot(t, dir))
				}
				if c.make == nil {
					archiveBefore[name] = retiredFile(data)
				}
				if !maps.Equal(archiveBefore, snapshot(t, archive)) {
					t.Error("the archive is not what it was and the batch")
				}
				return
			}
			if !slices.Equal(kept, []Kept{{Position: 0, Code: ArchiveConflict}}) {
				t.Errorf("kept %v", kept)
			}
			if !maps.Equal(inboxBefore, snapshot(t, dir)) || !maps.Equal(archiveBefore, snapshot(t, archive)) {
				t.Error("a conflict changed a file")
			}
		})
	}
}

// An unfinished write that a stopped run left in the archive does not stop the
// next run, and is not left behind.
func TestRetireAfterAStoppedRun(t *testing.T) {
	t.Parallel()
	name, data := plainBatch(t, 1)
	dir, archive := inbox(t, map[string][]byte{name: data}), t.TempDir()
	if err := os.WriteFile(filepath.Join(archive, unfinishedRetire+name), []byte("half"), 0o600); err != nil {
		t.Fatal(err)
	}
	retired, kept, _, err := Retire(dir, archive, held)
	if err != nil || retired != 1 || len(kept) != 0 {
		t.Fatalf("retired %d, kept %v, %v", retired, kept, err)
	}
	if got := snapshot(t, archive); !maps.Equal(got, map[string]string{name: retiredFile(data)}) {
		t.Errorf("the archive holds %v", slices.Sorted(maps.Keys(got)))
	}
}

// 256 entries are read; the next is kept with INBOX_LIMIT, and a second run
// goes on from there.
func TestRetireLimits(t *testing.T) {
	t.Parallel()
	entries := map[string][]byte{}
	for i := range MaxInboxEntries + 1 {
		name, data := plainBatch(t, i)
		entries[name] = data
	}
	dir, archive := inbox(t, entries), t.TempDir()
	retired, kept, _, err := Retire(dir, archive, held)
	if err != nil {
		t.Fatal(err)
	}
	if retired != MaxInboxEntries || !slices.Equal(kept, []Kept{{Position: MaxInboxEntries, Code: InboxLimit}}) {
		t.Fatalf("retired %d, kept %v", retired, kept)
	}
	last := slices.Sorted(maps.Keys(entries))[MaxInboxEntries]
	if got := snapshot(t, dir); len(got) != 1 || got[last] == "" {
		t.Fatalf("the inbox holds %v", slices.Sorted(maps.Keys(got)))
	}
	retired, kept, _, err = Retire(dir, archive, held)
	if err != nil || retired != 1 || len(kept) != 0 {
		t.Fatalf("the second run: retired %d, kept %v, %v", retired, kept, err)
	}
	got := snapshot(t, archive)
	for name, data := range entries {
		if got[name] != retiredFile(data) {
			t.Fatalf("the archive does not hold %s as it was", name)
		}
	}
	if len(got) != len(entries) || len(snapshot(t, dir)) != 0 {
		t.Errorf("%d in the archive, %d in the inbox", len(got), len(snapshot(t, dir)))
	}
}

func TestRetireRefusesDirectories(t *testing.T) {
	t.Parallel()
	name, data := plainBatch(t, 1)
	dir, archive := inbox(t, map[string][]byte{name: data}), t.TempDir()
	scratch := t.TempDir()
	file := filepath.Join(scratch, "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	inboxLink, archiveLink := filepath.Join(scratch, "inbox-link"), filepath.Join(scratch, "archive-link")
	if err := os.Symlink(dir, inboxLink); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(archive, archiveLink); err != nil {
		t.Fatal(err)
	}
	inboxBefore := snapshot(t, dir)
	for why, c := range map[string][2]string{
		"no archive":                {dir, filepath.Join(scratch, "gone")},
		"an archive that is a file": {dir, file},
		"an archive that is a link": {dir, archiveLink},
		"the inbox as the archive":  {dir, dir},
		"the inbox by another way":  {dir, filepath.Join(dir, ".")},
		"no inbox":                  {filepath.Join(scratch, "gone"), archive},
		"an inbox that is a file":   {file, archive},
		"an inbox that is a link":   {inboxLink, archive},
	} {
		retired, kept, _, err := Retire(c[0], c[1], held)
		if err == nil || retired != 0 || kept != nil {
			t.Errorf("%s: retired %d, kept %v, %v", why, retired, kept, err)
		}
	}
	if _, _, _, err := Retire(dir, archive, nil); err == nil {
		t.Error("no way to ask what the state holds")
	}
	if !maps.Equal(inboxBefore, snapshot(t, dir)) || len(snapshot(t, archive)) != 0 {
		t.Error("a refused run changed a file")
	}
}

// A link is not taken as the archive it leads to, however its name is written:
// a trailing separator or a final "." element makes the system follow it.
func TestRetireRefusesAnArchiveLinkWrittenWithAnEnding(t *testing.T) {
	t.Parallel()
	name, data := plainBatch(t, 1)
	dir, archive := inbox(t, map[string][]byte{name: data}), t.TempDir()
	scratch := t.TempDir()
	inboxLink, archiveLink := filepath.Join(scratch, "inbox-link"), filepath.Join(scratch, "archive-link")
	if err := os.Symlink(dir, inboxLink); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(archive, archiveLink); err != nil {
		t.Fatal(err)
	}
	sep := string(os.PathSeparator)
	for _, ending := range []string{sep, sep + ".", sep + sep, sep + "." + sep, sep + "." + sep + "."} {
		for why, c := range map[string][2]string{
			"an archive that is a link": {dir, archiveLink + ending},
			"an inbox that is a link":   {inboxLink + ending, archive},
			"the inbox as the archive":  {dir, dir + ending},
		} {
			retired, kept, _, err := Retire(c[0], c[1], held)
			if err == nil || retired != 0 || kept != nil {
				t.Errorf("%s, ending %q: retired %d, kept %v, %v", why, ending, retired, kept, err)
			}
		}
	}
	if len(snapshot(t, dir)) != 1 || len(snapshot(t, archive)) != 0 {
		t.Error("a refused run changed a file")
	}
	// The same directories written with such an ending are used.
	if retired, kept, _, err := Retire(dir+sep+".", archive+sep, held); err != nil || retired != 1 || kept != nil {
		t.Errorf("directories written with an ending: retired %d, kept %v, %v", retired, kept, err)
	}
}

// A fault stops the run. What the archive got stays there, the entry stays in
// the inbox, and the next run finishes.
func TestRetireFaults(t *testing.T) {
	t.Parallel()
	t.Run("the question fails", func(t *testing.T) {
		t.Parallel()
		name, data := plainBatch(t, 1)
		dir, archive := inbox(t, map[string][]byte{name: data}), t.TempDir()
		before := snapshot(t, dir)
		broken := errors.New("synthetic: the state cannot say")
		_, _, _, err := Retire(dir, archive, func([][]byte) (bool, error) { return false, broken })
		if !errors.Is(err, broken) {
			t.Fatalf("got %v", err)
		}
		if !maps.Equal(before, snapshot(t, dir)) || len(snapshot(t, archive)) != 0 {
			t.Error("a fault changed a file")
		}
	})
	t.Run("an inbox that cannot be written", func(t *testing.T) {
		t.Parallel()
		name, data := plainBatch(t, 1)
		dir, archive := inbox(t, map[string][]byte{name: data}), t.TempDir()
		before := snapshot(t, dir)
		if err := os.Chmod(dir, 0o500); err != nil { //nolint:gosec // A directory, made unwritable.
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(dir, 0o700) }) //nolint:gosec // A directory, made writable again.
		if retired, _, _, err := Retire(dir, archive, held); err == nil || retired != 0 {
			t.Fatalf("retired %d, %v", retired, err)
		}
		if !maps.Equal(before, snapshot(t, dir)) {
			t.Error("the inbox was changed")
		}
		if err := os.Chmod(dir, 0o700); err != nil { //nolint:gosec // A directory, made writable again.
			t.Fatal(err)
		}
		retired, kept, _, err := Retire(dir, archive, held)
		if err != nil || retired != 1 || len(kept) != 0 || len(snapshot(t, dir)) != 0 {
			t.Fatalf("the next run: retired %d, kept %v, %v", retired, kept, err)
		}
		if got := snapshot(t, archive); !maps.Equal(got, map[string]string{name: retiredFile(data)}) {
			t.Errorf("the archive holds %v", slices.Sorted(maps.Keys(got)))
		}
	})
	t.Run("a file of the archive that cannot be read", func(t *testing.T) {
		t.Parallel()
		name, data := plainBatch(t, 1)
		dir, archive := inbox(t, map[string][]byte{name: data}), t.TempDir()
		before := snapshot(t, dir)
		if err := os.WriteFile(filepath.Join(archive, name), data, 0); err != nil {
			t.Fatal(err)
		}
		// Whether it is the batch is not known, so the entry stays.
		if retired, _, _, err := Retire(dir, archive, held); err == nil || retired != 0 {
			t.Fatalf("retired %d, %v", retired, err)
		}
		if !maps.Equal(before, snapshot(t, dir)) {
			t.Error("the inbox was changed")
		}
		if names, err := os.ReadDir(archive); err != nil || len(names) != 1 {
			t.Errorf("the archive holds %v, %v", names, err)
		}
	})
	t.Run("an archive that cannot be written", func(t *testing.T) {
		t.Parallel()
		name, data := plainBatch(t, 1)
		dir, archive := inbox(t, map[string][]byte{name: data}), t.TempDir()
		before := snapshot(t, dir)
		if err := os.Chmod(archive, 0o500); err != nil { //nolint:gosec // A directory, made unwritable.
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(archive, 0o700) }) //nolint:gosec // A directory, made writable again.
		if retired, _, _, err := Retire(dir, archive, held); err == nil || retired != 0 {
			t.Fatalf("retired %d, %v", retired, err)
		}
		if !maps.Equal(before, snapshot(t, dir)) || len(snapshot(t, archive)) != 0 {
			t.Error("a fault changed a file")
		}
	})
}

// Nothing is retired that the state does not hold.
func TestRetireKeepsWhatIsNotHeld(t *testing.T) {
	t.Parallel()
	name, data := plainBatch(t, 1)
	dir, archive := inbox(t, map[string][]byte{name: data}), t.TempDir()
	before := snapshot(t, dir)
	retired, kept, _, err := Retire(dir, archive, unheld)
	if err != nil || retired != 0 || !slices.Equal(kept, []Kept{{Position: 0, Code: NotImported}}) {
		t.Fatalf("retired %d, kept %v, %v", retired, kept, err)
	}
	if !maps.Equal(before, snapshot(t, dir)) || len(snapshot(t, archive)) != 0 {
		t.Error("an entry that is kept changed a file")
	}
}

// Retire moves an entry only if it is a batch under its own name that the state
// holds, and then the archive has its bytes and the inbox has it no more.
// Anything else leaves the inbox and the archive as they were.
func FuzzRetire(f *testing.F) {
	w := newWorld(f)
	name, data := batchOf(f, w.signed(f, 1, receipts.High))
	f.Add(name, data, uint8(0), true, true)
	f.Add(name, data, uint8(0), true, false)
	f.Add(name, data, uint8(1), true, true)
	f.Add(name, data, uint8(2), true, true)
	f.Add("x", []byte("junk"), uint8(0), false, true)
	f.Add("x", []byte("junk"), uint8(0), true, true)
	f.Add(".x", data, uint8(0), false, true)
	f.Fuzz(func(t *testing.T, name string, data []byte, kind uint8, own, has bool) {
		if own {
			name = nameOf(t, data)
		}
		dir, archive := t.TempDir(), t.TempDir()
		path := filepath.Join(dir, name)
		if name == "" || strings.ContainsAny(name, "/\x00") || filepath.Dir(path) != dir {
			return
		}
		var err error
		switch kind % 3 {
		case 0:
			err = os.WriteFile(path, data, 0o600)
		case 1:
			err = os.Symlink(string(data), path)
		default:
			err = os.Mkdir(path, 0o700)
		}
		if err != nil {
			return
		}
		before := snapshot(t, dir)
		_, batch := ParseEntry(name, data)
		asked := 0
		retired, kept, ignored, err := Retire(dir, archive, func(envelopes [][]byte) (bool, error) {
			asked++
			if len(envelopes) == 0 {
				t.Error("asked about no receipt")
			}
			return has, nil
		})
		if err != nil {
			t.Fatalf("Retire: %v", err)
		}
		if retired+len(kept)+ignored != 1 {
			t.Fatalf("one name: retired %d, kept %v, ignored %d", retired, kept, ignored)
		}
		if want := kind%3 == 0 && batch == "" && has; (retired == 1) != want {
			t.Fatalf("retired %d of a batch refused with %q, held %v, kind %d", retired, batch, has, kind%3)
		}
		if retired == 0 {
			if !maps.Equal(before, snapshot(t, dir)) || len(snapshot(t, archive)) != 0 {
				t.Fatal("an entry that is not retired changed a file")
			}
			if asked > 0 && batch != "" {
				t.Fatalf("asked about an entry refused with %q", batch)
			}
			return
		}
		if len(snapshot(t, dir)) != 0 {
			t.Fatal("a retired entry is still in the inbox")
		}
		if got := snapshot(t, archive); !maps.Equal(got, map[string]string{name: retiredFile(data)}) {
			t.Fatalf("the archive holds %v", slices.Sorted(maps.Keys(got)))
		}
	})
}
