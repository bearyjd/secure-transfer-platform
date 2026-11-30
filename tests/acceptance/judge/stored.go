package judge

import (
	"cmp"
	"fmt"
	"slices"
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
	return r.judge(stores)
}

// place is a name in a watched directory.
type place struct{ dir, name string }

// thing is what a name holds, followed through renames.
type thing struct {
	// store is the index of the entry of from that this is, or -1.
	store int
	// since is the index of the event that last wrote it or brought it into its
	// directory, and named of the one that gave it its present name. Both are -1
	// for what was there before the watch.
	since, named int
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
}

func newReplay(from string, stores []Store) *replay {
	r := &replay{from: from, there: map[place]*thing{}, moving: map[uint32]moved{}, left: map[int]int{}}
	for i, s := range stores {
		r.there[place{from, s.Name}] = &thing{store: i, since: -1, named: -1}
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
		t = &thing{store: -1, since: -1, named: -1}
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
			m = moved{thing: &thing{store: -1}}
		}
		if m.dir != e.Dir {
			m.since = i
		}
		m.named = i
		r.leave(r.there[p], i) // renamed over
		r.there[p] = m.thing
	case e.Mask&syscall.IN_CREATE != 0:
		r.there[p] = &thing{store: -1, since: i, named: i}
	case e.Mask&syscall.IN_DELETE != 0:
		r.leave(r.there[p], i)
		delete(r.there, p)
	case e.Mask&syscall.IN_MODIFY != 0:
		r.at(p).since = i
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
