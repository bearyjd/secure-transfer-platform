package judge_test

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/judge"
	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/unnamed"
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
			case c.want == kept && judge.NotWrittenOnceStored(events, h.spool, stores) != nil:
				t.Fatalf("%v, with the events %v", judge.NotWrittenOnceStored(events, h.spool, stores), events)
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

// openFile opens a file for adding to it, creating it if it is not there.
func (h hands) openFile(path string) *os.File {
	h.t.Helper()
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600) //nolint:gosec // A file of the test.
	must(h.t, err)
	return f
}

// add writes more at the end of a file.
func (h hands) add(path, content string) {
	h.t.Helper()
	f := h.openFile(path)
	h.more(f, content)
	must(h.t, f.Close())
}

// more writes through a file that is open.
func (h hands) more(f *os.File, content string) {
	h.t.Helper()
	_, err := f.WriteString(content)
	must(h.t, err)
}

// unnamedIn opens a file in dir that has no name.
func (h hands) unnamedIn(dir string) *os.File {
	h.t.Helper()
	f, err := unnamed.Open(dir)
	must(h.t, err)
	return f
}

// give gives an open file a name.
func (h hands) give(f *os.File, path string) {
	h.t.Helper()
	must(h.t, unnamed.Link(f, path))
}

// publish writes the content to a file without a name in the directory of path
// and then gives it that name.
func (h hands) publish(path, content string) {
	h.t.Helper()
	f := h.unnamedIn(filepath.Dir(path))
	h.more(f, content)
	h.give(f, path)
	must(h.t, f.Close())
}

// TestNotWrittenOnceStored stores one or two entries of a spool while writing
// to files, and asks whether any write may have gone into a stored file after
// it had to be complete.
func TestNotWrittenOnceStored(t *testing.T) {
	t.Parallel()
	const (
		fine    = ""
		gone    = "may have been another name"
		same    = "it is the same file as"
		deleted = "had been deleted"
		nameles = "opened without a name"
	)
	for name, c := range map[string]struct {
		// received and refused are as in TestKeptUntilStored.
		received, refused []string
		move              func(h hands, a, b string)
		want              string
	}{
		"a note kept from before and added to": {refused: []string{"a"}, move: func(h hands, a, _ string) {
			note := filepath.Join(h.quarantine, "note")
			h.add(note, "one")
			h.link(a, filepath.Join(h.quarantine, "q"))
			h.remove(a)
			h.add(note, "two")
		}},
		"a file made afterwards, written and removed": {received: []string{"a"}, move: func(h hands, a, _ string) {
			h.rename(a, filepath.Join(h.dest, "a"))
			other := filepath.Join(h.dest, "other.tmp")
			write(h.t, other, "other")
			h.remove(other)
		}},
		"copies all written before any is named": {received: []string{"a", "b"}, move: func(h hands, a, b string) {
			first, second := filepath.Join(h.dest, "a"), filepath.Join(h.dest, "b")
			write(h.t, first+".tmp", "a")
			write(h.t, second+".tmp", "b")
			h.rename(first+".tmp", first)
			h.remove(a)
			h.rename(second+".tmp", second)
			h.remove(b)
		}},
		"the next copy written after the one before": {received: []string{"a", "b"}, move: func(h hands, a, b string) {
			h.copyOf(filepath.Join(h.dest, "a"), "a")
			h.remove(a)
			h.copyOf(filepath.Join(h.dest, "b"), "b")
			h.remove(b)
		}},
		"two like copies written in place in turn": {refused: []string{"a", "b"}, move: func(h hands, a, b string) {
			write(h.t, filepath.Join(h.quarantine, "q"), "same")
			h.remove(a)
			write(h.t, filepath.Join(h.quarantine, "r"), "same")
			h.remove(b)
		}},

		"linked early, written through the first name": {
			received: []string{"a"}, want: gone, move: func(h hands, a, _ string) {
				to := filepath.Join(h.dest, "a")
				f := h.openFile(to + ".tmp")
				h.link(to+".tmp", to)
				h.more(f, "a")
				must(h.t, f.Close())
				h.remove(to + ".tmp")
				h.remove(a)
			}},
		"linked early, the first name kept": {received: []string{"a"}, want: same, move: func(h hands, a, _ string) {
			to := filepath.Join(h.dest, "a")
			write(h.t, to+".tmp", "")
			h.link(to+".tmp", to)
			h.remove(a)
			h.add(to+".tmp", "a")
		}},
		"renamed into place under a second name": {
			received: []string{"a"}, want: gone, move: func(h hands, a, _ string) {
				to := filepath.Join(h.dest, "a")
				write(h.t, to+".tmp", "")
				h.link(to+".tmp", to+".2.tmp")
				h.rename(to+".2.tmp", to)
				h.add(to+".tmp", "a")
				h.remove(to + ".tmp")
				h.remove(a)
			}},
		"written through a name that is gone": {
			received: []string{"a"}, want: deleted, move: func(h hands, a, _ string) {
				to := filepath.Join(h.dest, "a")
				f := h.openFile(to + ".tmp")
				h.link(to+".tmp", to)
				h.remove(to + ".tmp")
				h.more(f, "a")
				must(h.t, f.Close())
				h.remove(a)
			}},
		"written through a name in the spool": {received: []string{"a"}, want: gone, move: func(h hands, a, _ string) {
			claim := filepath.Join(h.spool, ".claim")
			write(h.t, claim, "")
			h.link(claim, filepath.Join(h.dest, "a"))
			h.remove(a)
			h.add(claim, "a")
			h.remove(claim)
		}},
		"the entry written after it was linked": {received: []string{"a"}, want: gone, move: func(h hands, a, _ string) {
			h.link(a, filepath.Join(h.dest, "a"))
			h.add(a, "more")
			h.remove(a)
		}},
		"a link made afterwards and kept": {received: []string{"a"}, want: same, move: func(h hands, a, _ string) {
			to := filepath.Join(h.dest, "a")
			h.rename(a, to)
			h.link(to, to+".tmp")
			h.add(to+".tmp", "more")
		}},
		"published from unnamed files, each once complete": {received: []string{"a", "b"}, move: func(h hands, a, b string) {
			h.publish(filepath.Join(h.dest, "a"), "a")
			h.remove(a)
			h.publish(filepath.Join(h.dest, "b"), "b")
			h.remove(b)
		}},
		"quarantined from unnamed files, each once complete": {
			refused: []string{"a", "b"}, move: func(h hands, a, b string) {
				h.publish(filepath.Join(h.quarantine, "q"), "same")
				h.remove(a)
				h.publish(filepath.Join(h.quarantine, "r"), "same")
				h.remove(b)
			}},
		"an unnamed file used afterwards and never named": {received: []string{"a"}, move: func(h hands, a, _ string) {
			h.rename(a, filepath.Join(h.dest, "a"))
			f := h.unnamedIn(h.dest)
			h.more(f, "scratch")
			must(h.t, f.Close())
		}},
		"published from an unnamed file half written": {
			received: []string{"a"}, want: nameles, move: func(h hands, a, _ string) {
				f := h.unnamedIn(h.dest)
				h.more(f, "ha")
				h.give(f, filepath.Join(h.dest, "a"))
				h.more(f, "lf")
				must(h.t, f.Close())
				h.remove(a)
			}},
		"published from an unnamed file after the entry went": {
			received: []string{"a"}, want: nameles, move: func(h hands, a, _ string) {
				f := h.unnamedIn(h.dest)
				h.give(f, filepath.Join(h.dest, "a"))
				h.remove(a)
				h.more(f, "a")
				must(h.t, f.Close())
			}},
		"an unnamed file of the spool, linked half written": {
			received: []string{"a"}, want: nameles, move: func(h hands, a, _ string) {
				f := h.unnamedIn(h.spool)
				h.give(f, filepath.Join(h.dest, "a"))
				h.more(f, "a")
				must(h.t, f.Close())
				h.remove(a)
			}},
		"an unnamed file named, renamed into place, then written": {
			received: []string{"a"}, want: nameles, move: func(h hands, a, _ string) {
				to := filepath.Join(h.dest, "a")
				f := h.unnamedIn(h.dest)
				h.give(f, to+".tmp")
				h.rename(to+".tmp", to)
				h.more(f, "a")
				must(h.t, f.Close())
				h.remove(a)
			}},
		"quarantined from an unnamed file half written": {
			refused: []string{"a"}, want: nameles, move: func(h hands, a, _ string) {
				f := h.unnamedIn(h.quarantine)
				h.give(f, filepath.Join(h.quarantine, "q"))
				h.remove(a)
				h.more(f, "a")
				must(h.t, f.Close())
			}},
		"quarantined half written": {refused: []string{"a"}, want: gone, move: func(h hands, a, _ string) {
			to := filepath.Join(h.quarantine, "q")
			f := h.openFile(to + ".tmp")
			h.link(to+".tmp", to)
			h.remove(a)
			h.more(f, "a")
			must(h.t, f.Close())
			h.remove(to + ".tmp")
		}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			root := t.TempDir()
			h := hands{t, filepath.Join(root, "spool"), filepath.Join(root, "dest"),
				filepath.Join(root, "quarantine"), filepath.Join(root, "unwatched")}
			for _, dir := range []string{h.spool, h.dest, h.quarantine} {
				must(t, os.Mkdir(dir, 0o700))
			}
			a, b := filepath.Join(h.spool, "a"), filepath.Join(h.spool, "b")
			write(t, a, "a")
			write(t, b, "b")
			var stores []judge.Store
			for _, entry := range c.received {
				stores = append(stores, judge.Store{Name: entry, To: h.dest, As: []string{entry}, Named: true})
			}
			watch := judge.Watch(t, h.spool, h.dest, h.quarantine)
			c.move(h, a, b)
			// Of what is in quarantine at the end, the copies stand for the
			// refused entries; the note stands for none.
			for _, entry := range c.refused {
				stores = append(stores, judge.Store{Name: entry, To: h.quarantine, As: []string{"q", "r"}})
			}
			events := watch.Events(t)
			err := judge.NotWrittenOnceStored(events, h.spool, stores)
			switch {
			case c.want == fine && err != nil:
				t.Fatalf("%v, with the events %v", err, events)
			case c.want != fine && (err == nil || !strings.Contains(err.Error(), c.want)):
				t.Fatalf("got %v, want an error saying %q, with the events %v", err, c.want, events)
			}
		})
	}
}
