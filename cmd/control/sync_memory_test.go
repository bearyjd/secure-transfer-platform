package main

import (
	"encoding/base64"
	"os"
	"os/exec"
	"runtime"
	"runtime/metrics"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bearyjd/secure-transfer-platform/internal/audit"
	"github.com/bearyjd/secure-transfer-platform/internal/receipts"
)

// aloneVariable, set to 1 in the environment, tells a test that this process
// runs nothing else.
const aloneVariable = "STP_CONTROL_TEST_ALONE"

// alone runs body, the whole of the test t, in a process of its own, so that
// body can measure the memory of its process while other tests run in this one.
// t passes only if the other process says that it ran t and that t passed.
func alone(t *testing.T, body func(t *testing.T)) {
	t.Helper()
	if os.Getenv(aloneVariable) == "1" {
		body(t)
		return
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	only := "^" + strings.ReplaceAll(t.Name(), "/", "$/^") + "$"
	args := []string{"-test.run=" + only, "-test.count=1", "-test.v"}
	// The other process gives up before this one does, or it would go on after
	// it. A limit of 0 would be none.
	if deadline, ok := t.Deadline(); ok {
		args = append(args, "-test.timeout="+max(time.Until(deadline)*9/10, time.Millisecond).String())
	}
	command := exec.CommandContext(t.Context(), self, args...) //nolint:gosec // This test binary, with the test's own name.
	command.Env = append(os.Environ(), aloneVariable+"=1")
	output, err := command.CombinedOutput()
	if err != nil || !strings.Contains(string(output), "--- PASS: "+t.Name()+" (") {
		t.Errorf("in a process of its own: %v\n%s", err, output)
	}
}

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
// the good receipt at its end is recorded all the same. Each case has a
// process of its own, since it counts what the whole process holds.
func TestSyncOfManyTinyElementsCostsLittle(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ name, element string }{
		{"empty", `"",`},
		{"four characters", `"AAAA",`},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			alone(t, func(t *testing.T) {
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
		})
	}
}
