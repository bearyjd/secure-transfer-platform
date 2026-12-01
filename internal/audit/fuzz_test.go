package audit

import (
	"bytes"
	"os"
	"slices"
	"testing"

	"github.com/bearyjd/secure-transfer-platform/internal/receipts"
)

// fuzzSeeds are the good receipts of a world and some that are refused.
func fuzzSeeds(f *testing.F) (w world, good [][]byte) {
	f.Helper()
	w = newWorld(f)
	good = [][]byte{
		w.signed(f, 1, receipts.High), w.signed(f, 2, receipts.Low), w.signed(f, 2, receipts.High, promoted(f)),
	}
	for _, envelope := range good {
		f.Add(envelope)
	}
	for _, c := range w.refusedCases(f) {
		f.Add(c.envelope)
	}
	return w, good
}

// Whatever the bytes, only a receipt that was signed passes.
func FuzzCheck(f *testing.F) {
	w, good := fuzzSeeds(f)
	f.Fuzz(func(t *testing.T, envelope []byte) {
		r, err := Check(envelope, w.keys, w.issued)
		signed := slices.ContainsFunc(good, func(g []byte) bool { return bytes.Equal(g, envelope) })
		if (err == nil) != signed {
			t.Fatalf("passed %v, signed %v: %v", err == nil, signed, err)
		}
		if err != nil && r != (receipts.Receipt{}) {
			t.Fatal("a receipt came with a refusal")
		}
	})
}

// A refused envelope writes nothing and moves no state.
func FuzzRecord(f *testing.F) {
	w, good := fuzzSeeds(f)
	f.Fuzz(func(t *testing.T, envelope []byte) {
		if slices.ContainsFunc(good, func(g []byte) bool { return bytes.Equal(g, envelope) }) {
			return
		}
		dir := t.TempDir()
		l, err := Open(dir, w.keys, w.authorizations)
		if err != nil {
			t.Fatal(err)
		}
		verdicts, err := l.Record([][]byte{envelope})
		if err != nil || len(verdicts) != 1 || verdicts[0].Refused == "" || verdicts[0].New {
			t.Fatalf("%+v, %v", verdicts, err)
		}
		if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
			t.Fatalf("a refusal wrote: %v, %v", entries, err)
		}
		for id := range w.issued {
			if state, ok := l.State(id); !ok || state != AwaitingReceipt {
				t.Fatalf("state %s", state)
			}
		}
	})
}
