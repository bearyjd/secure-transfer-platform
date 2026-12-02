package main

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/bearyjd/secure-transfer-platform/internal/audit"
)

// An inbox of 72 MiB that costs gigabytes to decode is refused entry by entry
// and costs the memory of about one entry: nine entries of the largest size,
// each of millions of empty byte strings, are 9 ENTRY_MALFORMED, and the
// process allocates a small multiple of their bytes, not hundreds of MiB for
// each. It does not run in parallel, since it counts the allocations of the
// whole process, which the parallel tests wait out.
func TestImportOfManyTinyItemsCostsLittle(t *testing.T) {
	b := newBench(t)
	x := b.transfer("HIGH")
	inbox := b.mkdir("inbox")
	var refusedLines []string
	for k := range 9 {
		data := binary.BigEndian.AppendUint32([]byte{0x9a}, uint32(audit.MaxEntryBytes-5-k)) //nolint:gosec // Small.
		data = append(data, strings.Repeat("\x40", audit.MaxEntryBytes-5-k)...)
		if err := os.WriteFile(filepath.Join(inbox, digestName(t, data)), data, 0o600); err != nil {
			t.Fatal(err)
		}
		refusedLines = append(refusedLines, refusedEntry(k, "ENTRY_MALFORMED"))
	}
	args := b.importArguments(inbox, nil)
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	got := b.run(args)
	runtime.ReadMemStats(&after)
	answered(t, got, exitRefused, imported(nil, refusedLines, 0))
	b.wantState(x, audit.AwaitingReceipt)
	if cost, limit := after.TotalAlloc-before.TotalAlloc, uint64(9*4*audit.MaxEntryBytes); cost > limit {
		t.Errorf("%d bytes allocated for 9 entries of %d bytes, limit %d", cost, audit.MaxEntryBytes, limit)
	}
}
