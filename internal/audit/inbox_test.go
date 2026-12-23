package audit

import (
	"bytes"
	"fmt"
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

// batchOf is the bytes of a batch of these envelopes, and the name that holds
// them.
func batchOf(t testing.TB, envelopes ...[]byte) (name string, data []byte) {
	t.Helper()
	list := make([]any, len(envelopes))
	for i, e := range envelopes {
		list[i] = e
	}
	data, err := wire.Encode(list)
	if err != nil {
		t.Fatal(err)
	}
	return nameOf(t, data), data
}

// ReadInbox is WalkInbox with the entries in a list.
func ReadInbox(dir string) (entries []InboxEntry, ignored int, err error) {
	ignored, err = WalkInbox(dir, func(_ int, entry InboxEntry) error {
		entries = append(entries, entry)
		return nil
	})
	if err != nil {
		return nil, 0, err
	}
	return entries, ignored, nil
}

func TestParseEntry(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	one, two := w.signed(t, 1, receipts.High), w.signed(t, 2, receipts.Low)
	name, data := batchOf(t, one, two)

	got, code := ParseEntry(name, data)
	if code != "" || len(got) != 2 || !bytes.Equal(got[0], one) || !bytes.Equal(got[1], two) {
		t.Fatalf("a good batch: %q, %d envelopes", code, len(got))
	}
	// The result shares no memory with the input.
	data[len(data)-1] ^= 1
	if !bytes.Equal(got[1], two) {
		t.Error("the envelopes are views of the input")
	}
	data[len(data)-1] ^= 1

	notArray, err := wire.Encode(uint64(7))
	if err != nil {
		t.Fatal(err)
	}
	empty, err := wire.Encode([]any{})
	if err != nil {
		t.Fatal(err)
	}
	numbers, err := wire.Encode([]any{uint64(1)})
	if err != nil {
		t.Fatal(err)
	}
	// An array that is not in the deterministic form: a length written in two
	// bytes where one is enough.
	loose := append([]byte{0x98, 0x01, 0x40}, nil...)
	for _, c := range []struct {
		why  string
		name string
		data []byte
		code wire.Code
	}{
		{"a name that is not a digest", "batch.receipts", data, EntryName},
		{"capital digits", strings.ToUpper(strings.TrimSuffix(name, ".receipts")) + ".receipts", data, EntryName},
		{"another suffix", strings.TrimSuffix(name, ".receipts") + ".receipt", data, EntryName},
		{"a short digest", name[1:], data, EntryName},
		{"a long digest", "0" + name, data, EntryName},
		{"a dot name", "." + name, data, EntryName},
		{"a name with a path", "x/" + name, data, EntryName},
		{"no name", "", data, EntryName},
		{"over 8 MiB", nameOf(t, make([]byte, MaxEntryBytes+1)), make([]byte, MaxEntryBytes+1), EntryTooLarge},
		{"over 8 MiB, with a name that is no digest", name[1:], make([]byte, MaxEntryBytes+1), EntryName},
		{"another content", nameOf(t, data[1:]), data, EntryDigest},
		{"nothing", nameOf(t, nil), nil, EntryMalformed},
		{"not CBOR", nameOf(t, []byte("junk")), []byte("junk"), EntryMalformed},
		{"not an array", nameOf(t, notArray), notArray, EntryMalformed},
		{"an empty array", nameOf(t, empty), empty, EntryMalformed},
		{"not byte strings", nameOf(t, numbers), numbers, EntryMalformed},
		{"not canonical", nameOf(t, loose), loose, EntryMalformed},
		{"something left over", nameOf(t, append(bytes.Clone(data), 0)), append(bytes.Clone(data), 0), EntryMalformed},
		{"two arrays", nameOf(t, slices.Concat(data, data)), slices.Concat(data, data), EntryMalformed},
	} {
		got, code := ParseEntry(c.name, c.data)
		if code != c.code || got != nil {
			t.Errorf("%s: %q with %d envelopes, want %q", c.why, code, len(got), c.code)
		}
	}
}

// Whatever the name and the bytes, an entry is taken only as a batch whose name
// is its digest, and the envelopes are what its array holds.
func FuzzParseEntry(f *testing.F) {
	w := newWorld(f)
	name, data := batchOf(f, w.signed(f, 1, receipts.High), w.signed(f, 2, receipts.Low))
	f.Add(name, data, false)
	f.Add(name, data, true)
	f.Add("", []byte(nil), true)
	f.Add("x.receipts", []byte("junk"), true)
	f.Add(name, data[:len(data)-1], false)
	f.Fuzz(func(t *testing.T, name string, data []byte, own bool) {
		if own {
			name = nameOf(t, data)
		}
		envelopes, code := ParseEntry(name, data)
		if code != "" {
			if envelopes != nil {
				t.Fatal("envelopes came with a refusal")
			}
			return
		}
		if name != nameOf(t, data) || len(envelopes) == 0 {
			t.Fatalf("taken: name %q, %d envelopes", name, len(envelopes))
		}
		again, err := wire.Encode(func() []any {
			list := make([]any, len(envelopes))
			for i, e := range envelopes {
				list[i] = e
			}
			return list
		}())
		if err != nil || !bytes.Equal(again, data) {
			t.Fatalf("the envelopes are not what the bytes hold: %v", err)
		}
	})
}

// inbox is a directory of entries.
func inbox(t testing.TB, entries map[string][]byte) string {
	t.Helper()
	dir := t.TempDir()
	for name, data := range entries {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestReadInbox(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	goodName, goodData := batchOf(t, w.signed(t, 1, receipts.High), w.signed(t, 2, receipts.Low))
	otherName, otherData := batchOf(t, w.signed(t, 1, receipts.High, outcome(receipts.Quarantined)))
	junk := nameOf(t, []byte("not what the name says"))
	dir := inbox(t, map[string][]byte{
		goodName:        goodData,
		otherName:       otherData,
		junk:            []byte("junk"),
		"not-a-digest":  goodData,
		".unfinished-1": []byte("half"),
		".unfinished-2": nil,
	})
	// The same batch as a good name, behind a link; a directory and a pipe under
	// names that are digests.
	outside := filepath.Join(t.TempDir(), "outside")
	if err := os.WriteFile(outside, goodData, 0o600); err != nil {
		t.Fatal(err)
	}
	linked := nameOf(t, []byte("linked"))
	if err := os.Symlink(outside, filepath.Join(dir, linked)); err != nil {
		t.Fatal(err)
	}
	directory, pipe := nameOf(t, []byte("directory")), nameOf(t, []byte("pipe"))
	if err := os.Mkdir(filepath.Join(dir, directory), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(dir, pipe), 0o600); err != nil {
		t.Fatal(err)
	}
	before := snapshot(t, dir)

	want := map[string]wire.Code{
		goodName: "", otherName: "", junk: EntryDigest, "not-a-digest": EntryName,
		linked: EntryNotRegular, directory: EntryNotRegular, pipe: EntryNotRegular,
	}
	names := slices.Sorted(maps.Keys(want))
	entries, ignored, err := ReadInbox(dir)
	if err != nil {
		t.Fatal(err)
	}
	if ignored != 2 || len(entries) != len(names) {
		t.Fatalf("ignored %d, %d entries, want 2 and %d", ignored, len(entries), len(names))
	}
	for position, name := range names {
		got := entries[position]
		if got.Refused != want[name] || (got.Refused == "") != (len(got.Envelopes) > 0) {
			t.Errorf("position %d (%d): %q with %d envelopes, want %q", position, len(name), got.Refused, len(got.Envelopes), want[name])
		}
	}
	for position, name := range names {
		if name == goodName && len(entries[position].Envelopes) != 2 {
			t.Errorf("the good batch holds %d envelopes", len(entries[position].Envelopes))
		}
	}
	if after := snapshot(t, dir); !maps.Equal(before, after) {
		t.Errorf("reading changed the inbox: %v, then %v", before, after)
	}
}

// snapshot is every name in a directory with its mode, and what a regular file
// holds. It opens nothing else, so it does not wait on a pipe or follow a link.
func snapshot(t testing.TB, dir string) map[string]string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	found := map[string]string{}
	for _, e := range entries {
		info, err := os.Lstat(filepath.Join(dir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		holds := info.Mode().String()
		if info.Mode().IsRegular() && info.Size() < 1<<20 {
			data, err := os.ReadFile(filepath.Join(dir, e.Name())) //nolint:gosec // A file under the test's own directory.
			if err != nil {
				t.Fatal(err)
			}
			holds += " " + string(data)
		}
		found[e.Name()] = holds
	}
	return found
}

// fill makes n files of this size, numbered from `from` and named so that the
// order of the names is that of the numbers. None is a batch: each is refused
// for its digest.
func fill(t testing.TB, dir string, from, n int, size int64) {
	t.Helper()
	for i := from; i < from+n; i++ {
		path := filepath.Join(dir, fmt.Sprintf("%064x.receipts", i))
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Truncate(path, size); err != nil {
			t.Fatal(err)
		}
	}
}

func TestReadInboxLimits(t *testing.T) {
	t.Parallel()
	t.Run("entries", func(t *testing.T) {
		t.Parallel()
		for _, n := range []int{MaxInboxEntries, MaxInboxEntries + 1, MaxInboxEntries + 300} {
			dir := t.TempDir()
			fill(t, dir, 0, n, 0)
			entries, _, err := ReadInbox(dir)
			if err != nil {
				t.Fatal(err)
			}
			wantLen := min(n, MaxInboxEntries+1)
			if len(entries) != wantLen {
				t.Fatalf("%d files: %d entries, want %d", n, len(entries), wantLen)
			}
			for position, e := range entries {
				want := EntryDigest
				if position == MaxInboxEntries {
					want = InboxLimit
				}
				if e.Refused != want {
					t.Fatalf("%d files: position %d is %q, want %q", n, position, e.Refused, want)
				}
			}
		}
	})
	t.Run("the first names are the ones read", func(t *testing.T) {
		t.Parallel()
		// More names than one read of the directory returns, made in the
		// reverse of their order.
		dir := t.TempDir()
		for i := 2500; i >= 0; i-- {
			fill(t, dir, i, 1, 0)
		}
		entries, _, err := ReadInbox(dir)
		if err != nil || len(entries) != MaxInboxEntries+1 || entries[MaxInboxEntries].Refused != InboxLimit {
			t.Fatalf("%d entries, %v", len(entries), err)
		}
		for position, e := range entries[:MaxInboxEntries] {
			if e.Refused != EntryDigest {
				t.Fatalf("position %d: %q", position, e.Refused)
			}
		}
	})
	t.Run("bytes", func(t *testing.T) {
		t.Parallel()
		// Eight entries of the largest size are 64 MiB; the ninth is not read.
		dir := t.TempDir()
		fill(t, dir, 0, 12, MaxEntryBytes)
		entries, _, err := ReadInbox(dir)
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) != MaxInboxBytes/MaxEntryBytes+1 {
			t.Fatalf("%d entries", len(entries))
		}
		for position, e := range entries {
			want := EntryDigest
			if position == len(entries)-1 {
				want = InboxLimit
			}
			if e.Refused != want {
				t.Fatalf("position %d is %q, want %q", position, e.Refused, want)
			}
		}
	})
	t.Run("an entry over the limit is not read and adds nothing", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		fill(t, dir, 0, 20, MaxEntryBytes+1)
		entries, _, err := ReadInbox(dir)
		if err != nil || len(entries) != 20 {
			t.Fatalf("%d entries, %v", len(entries), err)
		}
		for position, e := range entries {
			if e.Refused != EntryTooLarge {
				t.Fatalf("position %d is %q", position, e.Refused)
			}
		}
	})
}

// A directory that is not one, or is one only through a link, is not read.
func TestReadInboxNeedsADirectory(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	real := filepath.Join(dir, "real")
	if err := os.Mkdir(real, 0o700); err != nil {
		t.Fatal(err)
	}
	link, file := filepath.Join(dir, "link"), filepath.Join(dir, "file")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{link, file, filepath.Join(dir, "none")} {
		if entries, _, err := ReadInbox(path); err == nil || entries != nil {
			t.Errorf("%s: %v, %v", filepath.Base(path), entries, err)
		}
	}
}

// A link is not read as the directory it leads to, however its name is written:
// a trailing separator or a final "." element makes the system follow it.
func TestReadInboxRefusesALinkWrittenWithAnEnding(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	real := filepath.Join(dir, "real")
	if err := os.Mkdir(real, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	sep := string(os.PathSeparator)
	for _, path := range []string{link + sep, link + sep + ".", link + sep + sep, link + sep + "." + sep, link + sep + "." + sep + "."} {
		if entries, _, err := ReadInbox(path); err == nil || entries != nil {
			t.Errorf("%q: %v, %v", path, entries, err)
		}
	}
	// The same directory written with such an ending is read.
	if _, _, err := ReadInbox(real + sep + "."); err != nil {
		t.Errorf("a directory written with an ending: %v", err)
	}
}

// Whatever one entry holds, reading it gives no more than a refusal or the
// envelopes of its array, and leaves the inbox as it was.
func FuzzReadInbox(f *testing.F) {
	w := newWorld(f)
	name, data := batchOf(f, w.signed(f, 1, receipts.High))
	f.Add(name, data, uint8(0), true)
	f.Add(name, data, uint8(1), true)
	f.Add(name, data, uint8(2), true)
	f.Add("x", []byte("junk"), uint8(0), false)
	f.Add(".x", []byte("junk"), uint8(0), false)
	f.Fuzz(func(t *testing.T, name string, data []byte, kind uint8, own bool) {
		if own {
			name = nameOf(t, data)
		}
		dir := t.TempDir()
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
		entries, ignored, err := ReadInbox(dir)
		if err != nil {
			t.Fatal(err)
		}
		if strings.HasPrefix(name, ".") {
			if ignored != 1 || len(entries) != 0 {
				t.Fatalf("a dot name: %d ignored, %d entries", ignored, len(entries))
			}
		} else if len(entries) != 1 || ignored != 0 {
			t.Fatalf("%d entries, %d ignored", len(entries), ignored)
		}
		for _, e := range entries {
			if (e.Refused == "") != (len(e.Envelopes) > 0) {
				t.Fatalf("%q with %d envelopes", e.Refused, len(e.Envelopes))
			}
			if e.Refused == "" && (kind%3 != 0 || name != nameOf(t, data)) {
				t.Fatal("taken, but not a file of its digest")
			}
		}
		if !maps.Equal(before, snapshot(t, dir)) {
			t.Fatal("reading changed the inbox")
		}
	})
}

func TestRecordAll(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	dir := t.TempDir()
	l := w.open(t, dir)
	one, other := w.signed(t, 1, receipts.High), w.signed(t, 1, receipts.High, func(r *receipts.Receipt) {
		r.CiphertextDigest = digestOf(t, "other")
	})
	bad := w.signed(t, 1, receipts.Low)

	// One that fails keeps the others out, so two receipts that disagree are
	// kept together or not at all.
	verdicts, code, err := l.RecordAll([][]byte{one, other, bad})
	if err != nil || code != RouteMismatch || verdicts != nil {
		t.Fatalf("%+v, %q, %v", verdicts, code, err)
	}
	if len(files(t, dir)) != 0 {
		t.Fatal("a refused entry wrote")
	}
	wantState(t, l, 1, AwaitingReceipt)

	verdicts, code, err = l.RecordAll([][]byte{one, other, one})
	if err != nil || code != "" || len(verdicts) != 3 || !verdicts[0].New || !verdicts[1].New || verdicts[2].New {
		t.Fatalf("%+v, %q, %v", verdicts, code, err)
	}
	if len(files(t, dir)) != 1 {
		t.Fatalf("one batch for one entry, got %v", files(t, dir))
	}
	wantState(t, l, 1, Conflict)
	wantState(t, w.open(t, dir), 1, Conflict)

	// What is held is not recorded again, and is not an error.
	before := tree(t, dir)
	verdicts, code, err = l.RecordAll([][]byte{other, one})
	if err != nil || code != "" || len(verdicts) != 2 || verdicts[0].New || verdicts[1].New {
		t.Fatalf("%+v, %q, %v", verdicts, code, err)
	}
	if !maps.Equal(before, tree(t, dir)) {
		t.Error("what is held was recorded again")
	}
}
