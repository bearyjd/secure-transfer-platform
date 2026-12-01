package judge

import (
	"cmp"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"syscall"
)

// Store is one entry of a directory that may leave it only once it is somewhere
// else.
type Store struct {
	// Name is the entry in the directory it leaves.
	Name string
	// To is the directory that has to hold it, as given to Watch, and As the
	// names there that may stand for it.
	To string
	As []string
	// Named says that a copy must have its name in To before the entry leaves.
	// Without it, a copy that is complete in To under any name is enough, if it
	// ends under one of the names of As.
	Named bool
}

// KeptUntilStored replays the events of one watch on from and on every To, in
// their order, and returns an error if an entry left from before it was stored.
// No two stores may name one entry of from.
//
// An entry is stored if it is renamed, itself, to one of its names, also by way
// of other names in the watched directories. Otherwise it is removed, or renamed
// to where nothing watches, or renamed over, and then a copy or another link has
// to be there already: created or moved into To, and last written, before that.
// A rename inside from keeps the entry there. One copy stands for one entry.
//
// Only what the events show is judged: nothing is said of the entries inside a
// directory that is copied, nor of whether anything reached a disk.
func KeptUntilStored(events []Event, from string, stores []Store) error {
	return replayed(events, from, stores).judge(stores)
}

// NotWrittenOnceStored replays the same events and returns an error if
// something was written that may be a stored file under another name, after the
// moment from which the file had to be complete: when a Named store first had
// its name in To, and when an entry left from other than as itself.
//
// A write is reported under the name the file was opened by, and the events do
// not say which names are links to one file. So after such a moment a write is
// an error
//
//   - to a name that had been deleted;
//   - to what was there at that moment and is under no watched name at the end;
//   - to what is at the end the same file as one under another name that stands
//     for the entry, which is looked up in the file system as it is now.
//
// A write to what is there at the end as a different file is not: a note or a
// lock file may be kept and added to. What this does not see: a write through a
// name outside the watched directories, through a memory mapping, or through a
// link that was made after the moment and removed again.
//
// A file that was opened without a name (O_TMPFILE) is written under "#" and
// its inode number, also once it has been given a name, and no event joins the
// two. So after such a moment a write is also an error
//
//   - to the unnamed form of a file that at the end is under a name that stands
//     for the entry and that it already had at that moment, renames aside.
//
// This is looked up in the file system as it is now, so it does not see a
// half-written file that by the end has lost every such name it had then.
//
// A write under the name that stands for the entry is for the caller, or for
// KeptUntilStored, to judge.
func NotWrittenOnceStored(events []Event, from string, stores []Store) error {
	r := replayed(events, from, stores)
	// moments[s] are the indexes of the events from which stores[s] had to be
	// complete.
	moments := map[int][]int{}
	for s, store := range stores {
		if at, left := r.left[s]; left {
			moments[s] = append(moments[s], at)
		}
		if !store.Named {
			continue
		}
		if at := slices.IndexFunc(events, func(e Event) bool {
			return e.Dir == store.To && slices.Contains(store.As, e.Name) &&
				e.Mask&(syscall.IN_CREATE|syscall.IN_MOVED_TO) != 0
		}); at >= 0 {
			moments[s] = append(moments[s], at)
		}
	}
	ends := map[*thing][]place{}
	for p, t := range r.there {
		ends[t] = append(ends[t], p)
	}
	for _, w := range r.writes {
		for s, store := range stores {
			for _, moment := range moments[s] {
				if w.at <= moment {
					continue
				}
				if err := mayBeStored(w, moment, store, ends[w.to], r.there); err != nil {
					return fmt.Errorf("%q in %s was written after %q was to be complete: %w",
						w.where.name, w.where.dir, store.Name, err)
				}
			}
		}
	}
	return nil
}

// mayBeStored returns why a write after the moment may have gone into the file
// stored for an entry, or nil if it did not.
func mayBeStored(w written, moment int, store Store, ends []place, there map[place]*thing) error {
	switch {
	case w.removed:
		return errors.New("through a name that had been deleted")
	case len(ends) == 0 && w.to.born <= moment:
		return errors.New("it was there then and is gone, so it may have been another name of the stored file")
	}
	for _, name := range store.As {
		stored := place{store.To, name}
		if t := there[stored]; t == nil || t.born > moment {
			continue
		}
		unnamed, err := unnamedForm(stored)
		if err != nil {
			return err
		}
		if w.where.name == unnamed {
			return fmt.Errorf("it is %q in %s, written through a file that was opened without a name", name, store.To)
		}
	}
	for _, end := range ends {
		for _, name := range store.As {
			stored := place{store.To, name}
			if stored == end {
				continue
			}
			same, err := sameEntry(end, stored)
			if err != nil {
				return err
			}
			if same {
				return fmt.Errorf("it is the same file as %q in %s", name, store.To)
			}
		}
	}
	return nil
}

// sameEntry reports whether two names hold one file now. A name that holds
// nothing holds no file.
func sameEntry(a, b place) (bool, error) {
	var found [2]fs.FileInfo
	for i, p := range []place{a, b} {
		info, err := os.Lstat(filepath.Join(p.dir, p.name))
		if errors.Is(err, fs.ErrNotExist) {
			return false, nil
		}
		if err != nil {
			return false, fmt.Errorf("compare the files: %w", err)
		}
		found[i] = info
	}
	return os.SameFile(found[0], found[1]), nil
}

// unnamedForm returns the name under which the kernel reports writes to the file
// that p holds now, if that file was opened without a name. It is empty if p
// holds nothing.
func unnamedForm(p place) (string, error) {
	info, err := os.Lstat(filepath.Join(p.dir, p.name))
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("look at the stored file: %w", err)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return "", fmt.Errorf("look at the stored file: no inode number for %s in %s", p.name, p.dir)
	}
	return "#" + strconv.FormatUint(stat.Ino, 10), nil
}

// replayed is the state after the events.
func replayed(events []Event, from string, stores []Store) *replay {
	r := newReplay(from, stores)
	for i, e := range events {
		if e.Name != "" {
			r.apply(i, e)
		}
	}
	// What was renamed and has not come to a watched name has left.
	for _, m := range r.moving {
		r.leave(m.thing, m.at)
	}
	return r
}

// place is a name in a watched directory.
type place struct{ dir, name string }

// thing is what a name holds, followed through renames.
type thing struct {
	// store is the index of the entry of from that this is, or -1.
	store int
	// since is the index of the event that last wrote it or brought it into its
	// directory, named of the one that gave it its present name, and born of the
	// one that first showed it. All are -1 for what was there before the watch.
	since, named, born int
}

// moved is a thing renamed away whose new name has not been reported.
type moved struct {
	*thing
	dir string
	at  int
}

type replay struct {
	from   string
	there  map[place]*thing
	moving map[uint32]moved
	// left is the index of the event at which an entry of from left it other
	// than as itself to another watched name.
	left map[int]int
	// removed holds the names that were deleted and hold nothing since.
	removed map[place]bool
	// writes are the writes seen, in order.
	writes []written
}

// written is one write: the event, what the name held and whether the name had
// been deleted, so that the write went to a file through a descriptor that was
// still open.
type written struct {
	at      int
	to      *thing
	where   place
	removed bool
}

func newReplay(from string, stores []Store) *replay {
	r := &replay{from: from, there: map[place]*thing{}, moving: map[uint32]moved{}, left: map[int]int{},
		removed: map[place]bool{}}
	for i, s := range stores {
		r.there[place{from, s.Name}] = &thing{store: i, since: -1, named: -1, born: -1}
	}
	return r
}

func (r *replay) leave(t *thing, at int) {
	if t != nil && t.store >= 0 {
		r.left[t.store] = at
	}
}

// at returns what the name holds; a name not seen before held something that was
// there before the watch.
func (r *replay) at(p place) *thing {
	t, ok := r.there[p]
	if !ok {
		t = &thing{store: -1, since: -1, named: -1, born: -1}
		r.there[p] = t
	}
	return t
}

func (r *replay) apply(i int, e Event) {
	p := place{e.Dir, e.Name}
	switch {
	case e.Mask&syscall.IN_MOVED_FROM != 0:
		r.moving[e.Cookie] = moved{thing: r.at(p), dir: e.Dir, at: i}
		delete(r.there, p)
	case e.Mask&syscall.IN_MOVED_TO != 0:
		m, ok := r.moving[e.Cookie]
		delete(r.moving, e.Cookie)
		if !ok {
			m = moved{thing: &thing{store: -1, born: i}}
		}
		if m.dir != e.Dir {
			m.since = i
		}
		m.named = i
		r.leave(r.there[p], i) // renamed over
		r.there[p] = m.thing
		delete(r.removed, p)
	case e.Mask&syscall.IN_CREATE != 0:
		r.there[p] = &thing{store: -1, since: i, named: i, born: i}
		delete(r.removed, p)
	case e.Mask&syscall.IN_DELETE != 0:
		r.leave(r.there[p], i)
		delete(r.there, p)
		r.removed[p] = true
	case e.Mask&syscall.IN_MODIFY != 0:
		if r.removed[p] {
			r.writes = append(r.writes, written{at: i, where: p, removed: true})
			return
		}
		t := r.at(p)
		t.since = i
		r.writes = append(r.writes, written{at: i, to: t, where: p})
	}
}

func (r *replay) judge(stores []Store) error {
	where := map[int]place{}
	for p, t := range r.there {
		if t.store >= 0 {
			where[t.store] = p
		}
	}
	// The entries that are themselves somewhere stand for themselves.
	taken := map[place]bool{}
	var gone []int
	for i, s := range stores {
		if _, left := r.left[i]; left {
			gone = append(gone, i)
			continue
		}
		p, ok := where[i]
		switch {
		case !ok:
			return fmt.Errorf("%q: the events do not say where it went", s.Name)
		case p.dir == r.from:
			return fmt.Errorf("%q never left the spool: it is there as %q", s.Name, p.name)
		case p.dir != s.To || !slices.Contains(s.As, p.name):
			return fmt.Errorf("%q left the spool and is %q in %s, not where it had to be", s.Name, p.name, p.dir)
		}
		taken[p] = true
	}
	// The others need a copy each, there before they left. Those that left first
	// choose first: whatever was there for one is there for those after it.
	slices.SortFunc(gone, func(a, b int) int { return cmp.Compare(r.left[a], r.left[b]) })
	for _, i := range gone {
		s, left := stores[i], r.left[i]
		found := false
		for _, name := range s.As {
			p := place{s.To, name}
			t := r.there[p]
			if t == nil || taken[p] || t.since < 0 || t.since >= left || s.Named && t.named >= left {
				continue
			}
			taken[p], found = true, true
			break
		}
		if !found {
			return fmt.Errorf("%q left the spool before it was stored in %s as one of %q", s.Name, s.To, s.As)
		}
	}
	return nil
}
