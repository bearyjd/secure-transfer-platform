package audit

import (
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/bearyjd/secure-transfer-platform/internal/authorization/wire"
	"github.com/bearyjd/secure-transfer-platform/internal/crypto"
	"github.com/bearyjd/secure-transfer-platform/internal/receipts"
)

// These tests measure the memory an entry costs. They do not run in parallel:
// the counters are those of the whole process, and the parallel tests wait until
// the others are done.

// manyItems is an entry of n items under the head of an array: the head is the
// five bytes 0x9a and a count, then each item is item, repeated.
func manyItems(t testing.TB, n int, item []byte) (name string, data []byte) {
	t.Helper()
	data = binary.BigEndian.AppendUint32([]byte{0x9a}, uint32(n)) //nolint:gosec // n is small.
	for range n {
		data = append(data, item...)
	}
	return nameOf(t, data), data
}

// allocated is the bytes that f allocated, the process over.
func allocated(f func()) uint64 {
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	f()
	runtime.ReadMemStats(&after)
	return after.TotalAlloc - before.TotalAlloc
}

// An 8 MiB entry of millions of empty byte strings is refused, and costs a
// small multiple of its size, not the hundreds of MiB the decoder would take to
// make a value of each item.
func TestParseEntryOfTinyItemsCostsLittle(t *testing.T) {
	for _, c := range []struct {
		why  string
		item []byte
		n    int
	}{
		{"empty byte strings", []byte{0x40}, MaxEntryBytes - 5},
		{"empty arrays inside one element", []byte{0x80}, MaxEntryBytes - 10},
	} {
		name, data := manyItems(t, c.n, c.item)
		if c.why != "empty byte strings" {
			// One element that holds the empty arrays: the count of the outer
			// array is 1 and the inner array has the items.
			inner := binary.BigEndian.AppendUint32([]byte{0x9a}, uint32(c.n)) //nolint:gosec // n is small.
			data = append(append([]byte{0x81}, inner...), data[5:]...)
			name = nameOf(t, data)
		}
		var code wire.Code
		var envelopes [][]byte
		cost := allocated(func() { envelopes, code = ParseEntry(name, data) })
		if code != EntryMalformed || envelopes != nil {
			t.Errorf("%s: %q with %d envelopes", c.why, code, len(envelopes))
		}
		if limit := uint64(2 * MaxEntryBytes); cost > limit {
			t.Errorf("%s: %d bytes allocated for %d bytes, limit %d", c.why, cost, len(data), limit)
		}
	}
}

// An envelope of fewer bytes than a signature cannot be a signed receipt: the
// entry that holds one is malformed, and one of exactly that many is not yet
// judged.
func TestParseEntryNeedsEnvelopesTheSizeOfASignature(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		size int
		code wire.Code
	}{
		{0, EntryMalformed},
		{1, EntryMalformed},
		{crypto.SignatureSize - 1, EntryMalformed},
		{crypto.SignatureSize, ""},
		{receipts.ReceiptLimit, ""},
	} {
		name, data := batchOf(t, make([]byte, crypto.SignatureSize), make([]byte, c.size))
		got, code := ParseEntry(name, data)
		if code != c.code || (code == "") != (len(got) == 2) {
			t.Errorf("a second envelope of %d bytes: %q with %d envelopes, want %q", c.size, code, len(got), c.code)
		}
	}
}

// The most envelopes that an entry of the largest size can hold are taken, and
// cost a small multiple of its size.
func TestParseEntryOfTheMostEnvelopesCostsLittle(t *testing.T) {
	var envelopes [][]byte
	count := (MaxEntryBytes - 5) / (crypto.SignatureSize + 2)
	item := append([]byte{0x58, crypto.SignatureSize}, make([]byte, crypto.SignatureSize)...)
	name, data := manyItems(t, count, item)
	var code wire.Code
	cost := allocated(func() { envelopes, code = ParseEntry(name, data) })
	if code != "" || len(envelopes) != count {
		t.Fatalf("%q with %d envelopes, want %d", code, len(envelopes), count)
	}
	if limit := uint64(12 * len(data)); cost > limit {
		t.Errorf("%d bytes allocated for %d bytes, limit %d", cost, len(data), limit)
	}
}

// WalkInbox passes the entries in the order of their names, as ReadInbox lists
// them, and keeps none of them: a run over nine entries of the largest size,
// each of the kind that costs most, has about the memory of one.
func TestWalkInboxKeepsNoEntry(t *testing.T) {
	dir := t.TempDir()
	for k := range 9 {
		name, data := manyItems(t, MaxEntryBytes-5-k, []byte{0x40})
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var held uint64
	var seen []int
	ignored, err := WalkInbox(dir, func(position int, entry InboxEntry) error {
		seen = append(seen, position)
		if entry.Refused != EntryMalformed || entry.Envelopes != nil {
			t.Errorf("position %d: %q with %d envelopes", position, entry.Refused, len(entry.Envelopes))
		}
		var m runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&m)
		held = max(held, m.HeapAlloc)
		return nil
	})
	if err != nil || ignored != 0 || len(seen) != 9 {
		t.Fatalf("%d entries, %d ignored, %v", len(seen), ignored, err)
	}
	for i, position := range seen {
		if position != i {
			t.Fatalf("positions %v", seen)
		}
	}
	if limit := uint64(3 * MaxEntryBytes); held > limit {
		t.Errorf("%d bytes held after an entry, limit %d", held, limit)
	}
}

// What the function returns stops the walk, and is returned.
func TestWalkInboxStopsWhereTheFunctionFails(t *testing.T) {
	t.Parallel()
	dir := inbox(t, nil)
	for i := range 3 {
		fill(t, dir, i, 1, 0)
	}
	stop := os.ErrDeadlineExceeded
	var visited int
	_, err := WalkInbox(dir, func(int, InboxEntry) error {
		visited++
		return stop
	})
	if !errors.Is(err, stop) || visited != 1 {
		t.Errorf("%d visits, %v", visited, err)
	}
}
