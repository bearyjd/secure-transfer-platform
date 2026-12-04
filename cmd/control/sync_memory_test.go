package main

import (
	"encoding/base64"
	"runtime"
	"runtime/metrics"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/bearyjd/secure-transfer-platform/internal/audit"
	"github.com/bearyjd/secure-transfer-platform/internal/receipts"
)

// peakHeap measures the most memory that live objects held at the end of any
// garbage collection while it ran. Memory allocated and dropped at once costs
// time, not memory; what an answer must not do is hold a place for each of its
// elements. stop returns the peak.
func peakHeap() (stop func() uint64) {
	var peak atomic.Uint64
	var done atomic.Bool
	sample := []metrics.Sample{{Name: "/gc/heap/live:bytes"}}
	var watch func()
	watch = func() {
		if done.Load() {
			return
		}
		metrics.Read(sample)
		if now := sample[0].Value.Uint64(); now > peak.Load() {
			peak.Store(now)
		}
		// The next collection runs this again.
		runtime.SetFinalizer(new([16]byte), func(*[16]byte) { watch() })
	}
	watch()
	return func() uint64 {
		done.Store(true)
		return peak.Load()
	}
}

// An answer of 8 MiB in which every element is empty or a few bytes long costs
// the memory of a small multiple of its bytes, not of its element count: a
// verdict, an error and a slice for each of millions of elements held
// gigabytes before. The answer is a fault, since its line is over 1 MiB, and
// the good receipt at its end is recorded all the same. It does not run in
// parallel, since it counts the allocations of the whole process, which the
// parallel tests wait out.
func TestSyncOfManyTinyElementsCostsLittle(t *testing.T) {
	for _, c := range []struct{ name, element string }{
		{"empty", `"",`},
		{"four characters", `"AAAA",`},
	} {
		t.Run(c.name, func(t *testing.T) {
			b := newBench(t)
			x := b.transfer("HIGH")
			good := `"` + base64.StdEncoding.EncodeToString(b.receipt(x, receipts.High)) + `"]}`
			head := `{"receipts":[`
			body := head + strings.Repeat(c.element, (audit.MaxListBytes-len(head)-len(good))/len(c.element)) + good
			if len(body) > audit.MaxListBytes {
				t.Fatalf("the body is %d bytes", len(body))
			}
			runtime.GC()
			stop := peakHeap()
			got := b.sync(answers(200, "application/json", strings.NewReader(body)), b.syncArguments(nil))
			peak := stop()
			if got.status != exitFault || got.stdout != "" || !strings.Contains(got.stderr, "1 MiB") {
				t.Fatalf("status %d, %d bytes of line, stderr %q", got.status, len(got.stdout), got.stderr)
			}
			b.wantState(x, audit.Reconciled)
			// The list of the answer itself holds a slice header of 24 bytes for
			// each element, and an element is 3 bytes at least: 8 times the
			// bytes, and growing it holds 2 lists for a moment. A verdict and an
			// error for each element came to 190 times the bytes.
			if limit := uint64(24 * audit.MaxListBytes); peak > limit {
				t.Errorf("%d bytes held for an answer of %d bytes, limit %d", peak, len(body), limit)
			}
		})
	}
}
