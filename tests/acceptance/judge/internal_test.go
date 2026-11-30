package judge

import (
	"encoding/binary"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestRaceWatchFindsTheReportAnywhere(t *testing.T) {
	t.Parallel()
	text := strings.Repeat("a", 3*stderrKept) + raceMarker + strings.Repeat("b", 3*stderrKept)
	for _, size := range []int{1, 7, len(raceMarker) - 1, len(raceMarker), 4096, len(text)} {
		w := &raceWatch{}
		for rest := []byte(text); len(rest) > 0; {
			n := min(size, len(rest))
			if written, err := w.Write(rest[:n]); err != nil || written != n {
				t.Fatalf("write: %d, %v", written, err)
			}
			rest = rest[n:]
		}
		if !w.raced {
			t.Errorf("writes of %d bytes: no race report seen", size)
		}
		if got := w.text(); !strings.HasPrefix(got, "aaa") || !strings.HasSuffix(got, "bbb") ||
			len(got) > 2*stderrKept+len("\n[...]\n") {
			t.Errorf("writes of %d bytes: kept %d bytes", size, len(got))
		}
	}
	clean := &raceWatch{}
	for _, part := range []string{"WARNING: DATA ", "no RACE", "DATA RACE"} {
		if _, err := clean.Write([]byte(part)); err != nil {
			t.Fatal(err)
		}
	}
	if clean.raced {
		t.Error("a race report seen where there is none")
	}
	if got := clean.text(); got != "WARNING: DATA no RACEDATA RACE" {
		t.Errorf("kept %q", got)
	}
}

func TestBoundedBuffer(t *testing.T) {
	t.Parallel()
	b := &boundedBuffer{limit: 5}
	for _, part := range []string{"abc", "de"} {
		if n, err := b.Write([]byte(part)); err != nil || n != len(part) {
			t.Fatalf("write: %d, %v", n, err)
		}
	}
	if b.overflowed || b.buf.String() != "abcde" {
		t.Fatalf("at the limit: %v %q", b.overflowed, b.buf.String())
	}
	for _, part := range []string{"f", strings.Repeat("g", 100)} {
		if n, err := b.Write([]byte(part)); err != nil || n != len(part) {
			t.Fatalf("write: %d, %v", n, err)
		}
	}
	if !b.overflowed || b.buf.String() != "abcde" {
		t.Fatalf("over the limit: %v %q", b.overflowed, b.buf.String())
	}
}

func TestWaitForGivesUpAtItsDeadline(t *testing.T) {
	t.Parallel()
	err := waitFor(filepath.Join(t.TempDir(), "never"), 200*time.Millisecond)
	if err == nil || !strings.Contains(err.Error(), "did not appear within 200ms") {
		t.Fatalf("error %v", err)
	}
}

func TestDecodeRefusesWhatItCannotRead(t *testing.T) {
	t.Parallel()
	w := &Watcher{dirs: map[int32]string{1: "d"}}
	event := func(wd, mask, length uint32, name string) []byte {
		b := make([]byte, 0, eventHeader+len(name))
		for _, v := range []uint32{wd, mask, 0, length} {
			b = binary.NativeEndian.AppendUint32(b, v)
		}
		return append(b, name...)
	}
	good, err := w.decode(append(event(1, syscall.IN_CREATE, 4, "a\x00\x00\x00"), event(1, syscall.IN_IGNORED, 0, "")...))
	if err != nil || len(good) != 1 || good[0].Name != "a" || good[0].Dir != "d" {
		t.Fatalf("events %v, %v", good, err)
	}
	for name, b := range map[string][]byte{
		"a short header": event(1, syscall.IN_CREATE, 0, "")[:eventHeader-1],
		"a short name":   event(1, syscall.IN_CREATE, 8, "abc"),
		"an overflow":    event(1, syscall.IN_Q_OVERFLOW, 0, ""),
		"another watch":  event(9, syscall.IN_CREATE, 0, ""),
	} {
		if events, err := w.decode(b); err == nil {
			t.Errorf("%s: read as %v", name, events)
		}
	}
}
