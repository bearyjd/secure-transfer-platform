package audit

import (
	"bytes"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/bearyjd/secure-transfer-platform/internal/receipts"
)

// RecordAll takes receipts together or not at all: a batch with one envelope
// that was not signed records nothing and says which code refused it, and a
// batch of receipts that were signed records them whole.
func FuzzRecordAll(f *testing.F) {
	w := newWorld(f)
	good := [][]byte{
		w.signed(f, 1, receipts.High), w.signed(f, 2, receipts.Low), w.signed(f, 2, receipts.High, promoted(f)),
	}
	for i, envelope := range good {
		f.Add(envelope, uint8(i*2+1))
		f.Add(envelope, uint8(0))
	}
	for _, c := range w.refusedCases(f) {
		f.Add(c.envelope, uint8(1))
	}
	f.Add([]byte(nil), uint8(0))
	f.Fuzz(func(t *testing.T, envelope []byte, extra uint8) {
		batch := [][]byte{envelope}
		if extra%2 == 1 {
			batch = append(batch, good[int(extra/2)%len(good)])
		}
		valid := slices.ContainsFunc(good, func(g []byte) bool { return bytes.Equal(g, envelope) })
		dir := t.TempDir()
		l, err := Open(dir, w.keys, w.authorizations)
		if err != nil {
			t.Fatal(err)
		}
		verdicts, code, err := l.RecordAll(batch)
		if err != nil {
			t.Fatalf("RecordAll: %v", err)
		}
		if !valid {
			if code == "" || verdicts != nil {
				t.Fatalf("a batch with a refused envelope: %+v, %q", verdicts, code)
			}
			if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
				t.Fatalf("a refusal wrote: %v, %v", entries, err)
			}
			return
		}
		if code != "" || len(verdicts) != len(batch) {
			t.Fatalf("a batch of signed receipts: %+v, %q", verdicts, code)
		}
		for _, v := range verdicts {
			if v.Refused != "" {
				t.Fatalf("a refused verdict %+v without a code", v)
			}
		}
		again, code, err := l.RecordAll(batch)
		if err != nil || code != "" || len(again) != len(batch) {
			t.Fatalf("the same batch again: %+v, %q, %v", again, code, err)
		}
		for _, v := range again {
			if v.New {
				t.Fatalf("a receipt recorded twice: %+v", v)
			}
		}
	})
}

// WalkInbox passes each entry once, in order, and stops with the error of the
// function that refuses; it changes nothing in the inbox.
func FuzzWalkInbox(f *testing.F) {
	w := newWorld(f)
	name, data := batchOf(f, w.signed(f, 1, receipts.High))
	f.Add(name, data, uint8(0), true, uint8(0))
	f.Add(name, data, uint8(1), true, uint8(1))
	f.Add(name, data, uint8(2), true, uint8(0))
	f.Add("x", []byte("junk"), uint8(0), false, uint8(0))
	f.Add(".x", []byte("junk"), uint8(0), false, uint8(1))
	f.Fuzz(func(t *testing.T, name string, data []byte, kind uint8, own bool, stopAt uint8) {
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
		stop := errors.New("synthetic: the function stops")
		var seen []int
		ignored, err := WalkInbox(dir, func(position int, entry InboxEntry) error {
			seen = append(seen, position)
			if (entry.Refused == "") != (len(entry.Envelopes) > 0) {
				t.Errorf("%q with %d envelopes", entry.Refused, len(entry.Envelopes))
			}
			if stopAt%2 == 1 {
				return stop
			}
			return nil
		})
		if stopAt%2 == 1 && len(seen) > 0 {
			if !errors.Is(err, stop) || len(seen) != 1 {
				t.Fatalf("a function that stops: %v after %v", err, seen)
			}
		} else if err != nil {
			t.Fatalf("WalkInbox: %v", err)
		}
		if strings.HasPrefix(name, ".") && (len(seen) != 0 || (err == nil && ignored != 1)) {
			t.Fatalf("a dot name: %v seen, %d ignored, %v", seen, ignored, err)
		}
		for i, position := range seen {
			if position != i {
				t.Fatalf("positions %v are not in order", seen)
			}
		}
		if !maps.Equal(before, snapshot(t, dir)) {
			t.Fatal("walking changed the inbox")
		}
	})
}
