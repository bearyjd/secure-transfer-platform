package judge

import (
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
)

// A self-test runs an acceptance test's body against a fake program and has to
// see whether the body failed, without failing itself. Record is how: it hands
// the body a testing value that keeps failures to itself.

// Verdict is how a recorded body ended.
type Verdict struct {
	// Failed says whether the body failed.
	Failed bool
	// Messages holds what it reported with Error and Fatal, in order.
	Messages []string
}

// Text is every failure message.
func (v Verdict) Text() string { return strings.Join(v.Messages, "\n") }

// stop unwinds a recorded body at Fatal or FailNow.
type stop struct{ owner *recorder }

// recorder is the testing value of a recorded body. Everything that does not
// fail a test (Helper, Log, TempDir, Context, Name) is the outer test's. It
// has nothing for skipping: make verify fails a test that skips.
type recorder struct {
	testing.TB
	mu       sync.Mutex
	failed   bool
	messages []string
	cleanups []func()
}

// Record runs body with a testing value of its own, on the calling goroutine,
// and returns how it ended. Cleanups the body registers run before Record
// returns, last first. The body must call Fatal and FailNow only on the
// goroutine it was given, as with any testing value.
func Record(t testing.TB, body func(testing.TB)) Verdict {
	t.Helper()
	r := &recorder{TB: t}
	r.protect(func() { body(r) })
	for {
		r.mu.Lock()
		if len(r.cleanups) == 0 {
			r.mu.Unlock()
			break
		}
		f := r.cleanups[len(r.cleanups)-1]
		r.cleanups = r.cleanups[:len(r.cleanups)-1]
		r.mu.Unlock()
		r.protect(f)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return Verdict{Failed: r.failed, Messages: slices.Clone(r.messages)}
}

// protect runs f and stops the unwinding this recorder started. Any other panic
// goes on.
func (r *recorder) protect(f func()) {
	defer func() {
		if p := recover(); p != nil {
			if s, ok := p.(stop); !ok || s.owner != r {
				panic(p)
			}
		}
	}()
	f()
}

func (r *recorder) record(message string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.failed = true
	if message != "" {
		r.messages = append(r.messages, message)
	}
}

// Fail marks the body failed.
func (r *recorder) Fail() { r.record("") }

// FailNow marks the body failed and ends it.
func (r *recorder) FailNow() {
	r.record("")
	panic(stop{r})
}

// Failed reports whether the body has failed.
func (r *recorder) Failed() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.failed
}

// Error records a failure.
func (r *recorder) Error(args ...any) { r.record(strings.TrimSuffix(fmt.Sprintln(args...), "\n")) }

// Errorf records a failure.
func (r *recorder) Errorf(format string, args ...any) { r.record(fmt.Sprintf(format, args...)) }

// Fatal records a failure and ends the body.
func (r *recorder) Fatal(args ...any) {
	r.record(strings.TrimSuffix(fmt.Sprintln(args...), "\n"))
	panic(stop{r})
}

// Fatalf records a failure and ends the body.
func (r *recorder) Fatalf(format string, args ...any) {
	r.record(fmt.Sprintf(format, args...))
	panic(stop{r})
}

// Cleanup keeps f to run when the body has ended.
func (r *recorder) Cleanup(f func()) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.cleanups = append(r.cleanups, f)
}
