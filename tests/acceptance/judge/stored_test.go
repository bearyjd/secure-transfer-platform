package judge_test

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/judge"
)

// hands are the directories a replayed move works in: a spool, a destination, a
// quarantine and a directory nothing watches.
type hands struct {
	t                                  testing.TB
	spool, dest, quarantine, unwatched string
}

func (h hands) rename(from, to string) {
	h.t.Helper()
	must(h.t, os.Rename(from, to))
}

func (h hands) link(from, to string) {
	h.t.Helper()
	must(h.t, os.Link(from, to))
}

func (h hands) remove(path string) {
	h.t.Helper()
	must(h.t, os.Remove(path))
}

// copyOf writes the content under a temporary name and renames it into place.
func (h hands) copyOf(to, content string) {
	h.t.Helper()
	write(h.t, to+".tmp", content)
	h.rename(to+".tmp", to)
}

// TestKeptUntilStored moves one or two entries of a spool in each way and asks
// whether every one of them was somewhere before it left.
func TestKeptUntilStored(t *testing.T) {
	t.Parallel()
	const (
		kept   = ""
		early  = "left the spool before"
		stayed = "never left the spool"
		astray = "not where it had to be"
	)
	for name, c := range map[string]struct {
		// received and refused are what the entries "a" and "b" must do: go to
		// the destination under their names, or to quarantine as "q" or "r".
		received, refused []string
		move              func(h hands, a, b string)
		want              string
	}{
		"renamed to the destination": {received: []string{"a"}, move: func(h hands, a, _ string) {
			h.rename(a, filepath.Join(h.dest, "a"))
		}},
		"linked, then removed": {received: []string{"a"}, move: func(h hands, a, _ string) {
			h.link(a, filepath.Join(h.dest, "a"))
			h.remove(a)
		}},
		"copied into place, then removed": {received: []string{"a"}, move: func(h hands, a, _ string) {
			h.copyOf(filepath.Join(h.dest, "a"), "a")
			h.remove(a)
		}},
		"claimed in the spool, then renamed": {received: []string{"a"}, move: func(h hands, a, _ string) {
			claim := filepath.Join(h.spool, ".claim")
			h.rename(a, claim)
			h.rename(claim, filepath.Join(h.dest, "a"))
		}},
		"claimed in the spool, copied, then removed": {received: []string{"a"}, move: func(h hands, a, _ string) {
			claim := filepath.Join(h.spool, ".claim")
			h.rename(a, claim)
			h.copyOf(filepath.Join(h.dest, "a"), "a")
			h.remove(claim)
		}},
		"renamed by way of a temporary name": {received: []string{"a"}, move: func(h hands, a, _ string) {
			temporary := filepath.Join(h.dest, "a.tmp")
			h.rename(a, temporary)
			h.rename(temporary, filepath.Join(h.dest, "a"))
		}},
		"removed, then written": {received: []string{"a"}, want: early, move: func(h hands, a, _ string) {
			h.remove(a)
			h.copyOf(filepath.Join(h.dest, "a"), "a")
		}},
		"copied, removed, then given its name": {received: []string{"a"}, want: early, move: func(h hands, a, _ string) {
			to := filepath.Join(h.dest, "a")
			write(h.t, to+".tmp", "a")
			h.remove(a)
			h.rename(to+".tmp", to)
		}},
		"named, removed, then written": {received: []string{"a"}, want: early, move: func(h hands, a, _ string) {
			to := filepath.Join(h.dest, "a")
			write(h.t, to, "")
			h.remove(a)
			write(h.t, to, "a")
		}},
		"claimed in the spool and removed before it is written": {
			received: []string{"a"}, want: early, move: func(h hands, a, _ string) {
				claim := filepath.Join(h.spool, ".claim")
				h.rename(a, claim)
				h.remove(claim)
				h.copyOf(filepath.Join(h.dest, "a"), "a")
			}},
		"renamed away, then written": {received: []string{"a"}, want: early, move: func(h hands, a, _ string) {
			h.rename(a, filepath.Join(h.unwatched, "a"))
			h.copyOf(filepath.Join(h.dest, "a"), "a")
		}},
		"renamed over, then written": {received: []string{"a"}, want: early, move: func(h hands, a, _ string) {
			write(h.t, filepath.Join(h.spool, ".other"), "other")
			h.rename(filepath.Join(h.spool, ".other"), a)
			h.copyOf(filepath.Join(h.dest, "a"), "a")
			h.remove(a)
		}},
		"left under another name": {received: []string{"a"}, want: stayed, move: func(h hands, a, _ string) {
			h.link(a, filepath.Join(h.dest, "a"))
			h.rename(a, filepath.Join(h.spool, ".done"))
		}},
		"received into quarantine": {received: []string{"a"}, want: astray, move: func(h hands, a, _ string) {
			h.rename(a, filepath.Join(h.quarantine, "a"))
		}},

		"renamed to quarantine": {refused: []string{"a"}, move: func(h hands, a, _ string) {
			h.rename(a, filepath.Join(h.quarantine, "q"))
		}},
		"linked to quarantine, then removed": {refused: []string{"a"}, move: func(h hands, a, _ string) {
			h.link(a, filepath.Join(h.quarantine, "q"))
			h.remove(a)
		}},
		"copied under a temporary name, removed, then renamed": {refused: []string{"a"}, move: func(h hands, a, _ string) {
			to := filepath.Join(h.quarantine, "q")
			write(h.t, to+".tmp", "a")
			h.remove(a)
			h.rename(to+".tmp", to)
		}},
		"removed, then quarantined": {refused: []string{"a"}, want: early, move: func(h hands, a, _ string) {
			h.remove(a)
			h.copyOf(filepath.Join(h.quarantine, "q"), "a")
		}},
		"created in quarantine, removed, then written": {
			refused: []string{"a"}, want: early, move: func(h hands, a, _ string) {
				to := filepath.Join(h.quarantine, "q")
				write(h.t, to, "")
				h.remove(a)
				write(h.t, to, "a")
			}},
		"two copies, each before its entry leaves": {refused: []string{"a", "b"}, move: func(h hands, a, b string) {
			h.copyOf(filepath.Join(h.quarantine, "r"), "same")
			h.remove(b)
			h.copyOf(filepath.Join(h.quarantine, "q"), "same")
			h.remove(a)
		}},
		"two copies, both before either leaves": {refused: []string{"a", "b"}, move: func(h hands, a, b string) {
			h.copyOf(filepath.Join(h.quarantine, "q"), "same")
			h.copyOf(filepath.Join(h.quarantine, "r"), "same")
			h.remove(a)
			h.remove(b)
		}},
		"one renamed and one copied": {refused: []string{"a", "b"}, move: func(h hands, a, b string) {
			h.copyOf(filepath.Join(h.quarantine, "q"), "same")
			h.remove(a)
			h.rename(b, filepath.Join(h.quarantine, "r"))
		}},
		"one copy for two entries": {refused: []string{"a", "b"}, want: early, move: func(h hands, a, b string) {
			h.copyOf(filepath.Join(h.quarantine, "q"), "same")
			h.remove(a)
			h.remove(b)
			h.copyOf(filepath.Join(h.quarantine, "r"), "same")
		}},
		"a renamed entry is no copy of another": {
			refused: []string{"a", "b"}, want: early, move: func(h hands, a, b string) {
				h.rename(a, filepath.Join(h.quarantine, "q"))
				h.remove(b)
				h.copyOf(filepath.Join(h.quarantine, "r"), "same")
			}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			root := t.TempDir()
			h := hands{t, filepath.Join(root, "spool"), filepath.Join(root, "dest"),
				filepath.Join(root, "quarantine"), filepath.Join(root, "unwatched")}
			for _, dir := range []string{h.spool, h.dest, h.quarantine, h.unwatched} {
				must(t, os.Mkdir(dir, 0o700))
			}
			a, b := filepath.Join(h.spool, "a"), filepath.Join(h.spool, "b")
			write(t, a, "a")
			write(t, b, "b")
			var stores []judge.Store
			for _, entry := range c.received {
				stores = append(stores, judge.Store{Name: entry, To: h.dest, As: []string{entry}, Named: true})
			}
			// What is in quarantine at the end may stand for a refused entry.
			watch := judge.Watch(t, h.spool, h.dest, h.quarantine)
			c.move(h, a, b)
			found, err := os.ReadDir(h.quarantine)
			must(t, err)
			var added []string
			for _, entry := range found {
				added = append(added, entry.Name())
			}
			for _, entry := range c.refused {
				stores = append(stores, judge.Store{Name: entry, To: h.quarantine, As: added})
			}
			events := watch.Events(t)
			err = judge.KeptUntilStored(events, h.spool, stores)
			switch {
			case c.want == kept && err != nil:
				t.Fatalf("%v, with the events %v", err, events)
			case c.want != kept && (err == nil || !strings.Contains(err.Error(), c.want)):
				t.Fatalf("got %v, want an error saying %q, with the events %v", err, c.want, events)
			}
		})
	}
}

// TestKeptUntilStoredNeedsToSeeAnEntryGo: events that say nothing of an entry,
// or that end half way through a rename, do not show that it was stored.
func TestKeptUntilStoredNeedsToSeeAnEntryGo(t *testing.T) {
	t.Parallel()
	stores := []judge.Store{{Name: "a", To: "dest", As: []string{"a"}, Named: true}}
	if err := judge.KeptUntilStored(nil, "spool", stores); err == nil {
		t.Error("no events at all")
	}
	away := []judge.Event{{Dir: "spool", Name: "a", Mask: syscall.IN_MOVED_FROM, Cookie: 7}}
	if err := judge.KeptUntilStored(away, "spool", stores); err == nil {
		t.Error("a rename to nowhere that is watched")
	}
}
