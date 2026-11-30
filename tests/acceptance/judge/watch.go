package judge

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

const (
	// EventDeadline is how long a test waits for something to happen.
	EventDeadline = 60 * time.Second

	// everything is every event that creates, removes, renames, writes or
	// changes an entry, and closing an entry that was open for writing.
	everything = syscall.IN_CREATE | syscall.IN_DELETE | syscall.IN_MOVED_FROM | syscall.IN_MOVED_TO |
		syscall.IN_MODIFY | syscall.IN_ATTRIB | syscall.IN_CLOSE_WRITE |
		syscall.IN_DELETE_SELF | syscall.IN_MOVE_SELF

	// Changes is every event that changes what a directory holds.
	Changes = everything &^ syscall.IN_CLOSE_WRITE

	eventHeader = 16 // the fixed part of struct inotify_event
)

// Event is one thing the file system reported about a watched directory.
type Event struct {
	// Dir is the watched directory, as it was given to Watch.
	Dir string
	// Name is the entry in it, empty for the directory itself.
	Name string
	// Mask holds the syscall.IN_* bits.
	Mask uint32
	// Cookie joins the two halves of a rename.
	Cookie uint32
}

func (e Event) String() string {
	var bits []string
	for _, b := range []struct {
		bit  uint32
		name string
	}{
		{syscall.IN_CREATE, "created"}, {syscall.IN_DELETE, "deleted"}, {syscall.IN_MOVED_FROM, "renamed away"},
		{syscall.IN_MOVED_TO, "renamed here"}, {syscall.IN_MODIFY, "written"},
		{syscall.IN_ATTRIB, "attributes changed"}, {syscall.IN_CLOSE_WRITE, "closed after being open for writing"},
		{syscall.IN_DELETE_SELF, "itself deleted"}, {syscall.IN_MOVE_SELF, "itself renamed"},
	} {
		if e.Mask&b.bit != 0 {
			bits = append(bits, b.name)
		}
	}
	return fmt.Sprintf("%q in %s: %s", e.Name, e.Dir, strings.Join(bits, ", "))
}

// Watcher reports what happens in some directories, in order and without
// missing anything, from the moment it is made. It reads no clock: it waits for
// the kernel's events.
type Watcher struct {
	file    *os.File
	fd      int
	dirs    map[int32]string
	pending []Event
}

// Watch starts watching the directories. Each must exist and be a directory;
// a link is not followed. The watch is closed by Close, or when the test ends.
// A system allows a user only so many watches at once, so a test that makes
// many closes each when it has read it.
func Watch(t testing.TB, dirs ...string) *Watcher {
	t.Helper()
	w, err := newWatcher(dirs)
	if err != nil {
		t.Fatalf("watch: %v", err)
	}
	t.Cleanup(func() { w.Close(t) })
	return w
}

// Close ends the watch. Closing twice does nothing.
func (w *Watcher) Close(t testing.TB) {
	t.Helper()
	if w.file == nil {
		return
	}
	file := w.file
	w.file = nil
	if err := file.Close(); err != nil {
		t.Errorf("close the watch: %v", err)
	}
}

func newWatcher(dirs []string) (*Watcher, error) {
	fd, err := syscall.InotifyInit1(syscall.IN_CLOEXEC | syscall.IN_NONBLOCK)
	if err != nil {
		return nil, fmt.Errorf("inotify (a user may hold only fs.inotify.max_user_instances at once): %w", err)
	}
	// A descriptor that does not block gives a file that has read deadlines.
	w := &Watcher{file: os.NewFile(uintptr(fd), "inotify"), fd: fd, dirs: map[int32]string{}}
	for _, dir := range dirs {
		wd, err := syscall.InotifyAddWatch(fd, dir, everything|syscall.IN_ONLYDIR|syscall.IN_DONT_FOLLOW)
		if err != nil {
			return nil, errors.Join(fmt.Errorf("watch %s: %w", dir, err), w.file.Close())
		}
		if previous, twice := w.dirs[int32(wd)]; twice { //nolint:gosec // Watch descriptors are small positive numbers.
			return nil, errors.Join(fmt.Errorf("watch %s: the same directory as %s", dir, previous), w.file.Close())
		}
		w.dirs[int32(wd)] = dir //nolint:gosec // Watch descriptors are small positive numbers.
	}
	return w, nil
}

// next returns the next event, waiting until the deadline for one.
func (w *Watcher) next(deadline time.Time) (Event, error) {
	if w.file == nil {
		return Event{}, errors.New("watch: closed")
	}
	if len(w.pending) == 0 {
		if err := w.file.SetReadDeadline(deadline); err != nil {
			return Event{}, fmt.Errorf("watch: %w", err)
		}
		buf := make([]byte, 64<<10)
		n, err := w.file.Read(buf)
		if err != nil {
			return Event{}, fmt.Errorf("watch: %w", err)
		}
		events, err := w.decode(buf[:n])
		if err != nil {
			return Event{}, err
		}
		w.pending = events
	}
	e := w.pending[0]
	w.pending = w.pending[1:]
	return e, nil
}

// decode reads the kernel's struct inotify_event records.
func (w *Watcher) decode(b []byte) ([]Event, error) {
	var events []Event
	for len(b) > 0 {
		if len(b) < eventHeader {
			return nil, errors.New("watch: a short event")
		}
		wd := int32(binary.NativeEndian.Uint32(b)) //nolint:gosec // The field is a signed 32-bit number.
		mask := binary.NativeEndian.Uint32(b[4:])
		cookie := binary.NativeEndian.Uint32(b[8:])
		length := int(binary.NativeEndian.Uint32(b[12:]))
		if length > len(b)-eventHeader {
			return nil, errors.New("watch: a short event")
		}
		name := string(b[eventHeader : eventHeader+length])
		b = b[eventHeader+length:]
		if mask&syscall.IN_Q_OVERFLOW != 0 {
			return nil, errors.New("watch: the kernel dropped events")
		}
		if mask&everything == 0 {
			continue // notices that a watch ended, not that something happened
		}
		dir, ok := w.dirs[wd]
		if !ok {
			return nil, fmt.Errorf("watch: an event for the unknown watch %d", wd)
		}
		events = append(events, Event{Dir: dir, Name: strings.TrimRight(name, "\x00"), Mask: mask, Cookie: cookie})
	}
	return events, nil
}

// drain returns every event queued up to now, without waiting for more. The
// kernel queues an event while the call that caused it runs, so everything a
// program that has exited did is there.
func (w *Watcher) drain() ([]Event, error) {
	if w.file == nil {
		return nil, errors.New("watch: closed")
	}
	events := w.pending
	w.pending = nil
	buf := make([]byte, 64<<10)
	for {
		// The descriptor does not block: with nothing queued, Read says so.
		n, err := syscall.Read(w.fd, buf)
		if errors.Is(err, syscall.EAGAIN) {
			return events, nil
		}
		if err != nil {
			return nil, fmt.Errorf("watch: %w", err)
		}
		more, err := w.decode(buf[:n])
		if err != nil {
			return nil, err
		}
		events = append(events, more...)
	}
}

// Events returns everything that happened in the watched directories since the
// watch began or since the last call, up to now. A program that has exited has
// had all its events reported.
func (w *Watcher) Events(t testing.TB) []Event {
	t.Helper()
	events, err := w.drain()
	if err != nil {
		t.Fatalf("%v", err)
	}
	return events
}

// WaitFor returns when the entry at path exists, of any type. The directory
// that is to hold it must exist. Failing after EventDeadline, it reports what
// was waited for.
func WaitFor(t testing.TB, path, what string) {
	t.Helper()
	if err := waitFor(path, EventDeadline); err != nil {
		t.Fatalf("waiting for %s: %v", what, err)
	}
}

func waitFor(path string, limit time.Duration) (err error) {
	// Watch first, then look: nothing that happens in between is missed.
	w, err := newWatcher([]string{filepath.Dir(path)})
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, w.file.Close()) }()
	_, err = os.Lstat(path)
	if err == nil {
		return nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	deadline := time.Now().Add(limit)
	name := filepath.Base(path)
	for {
		e, err := w.next(deadline)
		if errors.Is(err, os.ErrDeadlineExceeded) {
			return fmt.Errorf("%s did not appear within %s", path, limit)
		}
		if err != nil {
			return err
		}
		if e.Name == name && e.Mask&(syscall.IN_CREATE|syscall.IN_MOVED_TO) != 0 {
			return nil
		}
	}
}
