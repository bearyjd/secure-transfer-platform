package cds

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"syscall"
)

// directory is a directory held open: what is done through it is done in that
// directory, whatever happens to its name meanwhile.
type directory struct {
	// root reaches the entries. No name leads out of the directory.
	root *os.Root
	// file is the directory itself, to list, lock, sync and rename through.
	file *os.File
	info fs.FileInfo
}

// openDirectory opens the directory at path, which may be reached through a
// symbolic link. It creates nothing.
func openDirectory(path string) (*directory, error) {
	if path == "" {
		// Joined with anything, an empty path would name some other place.
		return nil, errors.New("open directory: no path")
	}
	// "/." makes the system refuse whatever is not a directory before it opens
	// it; opening a named pipe would wait for a writer.
	root, err := os.OpenRoot(path + "/.")
	if err != nil {
		return nil, fmt.Errorf("open directory %q: %w", path, err)
	}
	file, err := root.Open(".")
	if err != nil {
		return nil, errors.Join(fmt.Errorf("open directory %q: %w", path, err), root.Close())
	}
	d := &directory{root: root, file: file}
	if d.info, err = file.Stat(); err != nil {
		return nil, errors.Join(fmt.Errorf("open directory %q: %w", path, err), d.close())
	}
	return d, nil
}

// close releases the directory and any lock on it.
func (d *directory) close() error {
	return errors.Join(d.file.Close(), d.root.Close())
}

// lock waits for the exclusive advisory lock on the directory. Closing the
// directory releases it. It binds only those who take it.
func (d *directory) lock() error {
	for {
		err := syscall.Flock(int(d.file.Fd()), syscall.LOCK_EX)
		if errors.Is(err, syscall.EINTR) {
			continue // a signal came while it waited
		}
		if err != nil {
			return fmt.Errorf("lock directory: %w", err)
		}
		return nil
	}
}

// sync makes the directory's entries durable.
func (d *directory) sync() error {
	if err := d.file.Sync(); err != nil {
		return fmt.Errorf("sync directory: %w", err)
	}
	return nil
}

// lookup returns what the name holds, a link not followed, or nil if it holds
// nothing: there is no such entry, or what the name goes through is not a
// directory. Anything else that stops the look is an error.
func (d *directory) lookup(name string) (fs.FileInfo, error) {
	info, err := d.root.Lstat(name)
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("look at %q: %w", name, err)
	}
	return info, nil
}

// openEntry opens, to read, the regular file that was seen under the name. It
// fails if the name holds something else by now. It never waits for the writer
// of a named pipe.
func (d *directory) openEntry(name string, seen fs.FileInfo) (*os.File, error) {
	f, err := d.root.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, fmt.Errorf("open %q: %w", name, err)
	}
	if err := sameFileStill(f, seen); err != nil {
		return nil, errors.Join(fmt.Errorf("open %q: %w", name, err), f.Close())
	}
	return f, nil
}

// errChanged says that a file or an entry is not what it was a moment ago.
var errChanged = errors.New("changed while it was being handled")

// sameFileStill returns nil only if the open file is the regular file seen.
func sameFileStill(f *os.File, seen fs.FileInfo) error {
	got, err := f.Stat()
	if err != nil {
		return err
	}
	if !got.Mode().IsRegular() || !os.SameFile(seen, got) {
		return errChanged
	}
	return nil
}

// unchanged returns nil only if the name still holds the file seen, with the
// length and modification time it had then.
func (d *directory) unchanged(name string, seen fs.FileInfo) error {
	got, err := d.root.Lstat(name)
	if err != nil {
		return fmt.Errorf("look at %q again: %w", name, err)
	}
	if !got.Mode().IsRegular() || !os.SameFile(seen, got) || got.Size() != seen.Size() ||
		!got.ModTime().Equal(seen.ModTime()) {
		return fmt.Errorf("%q: %w", name, errChanged)
	}
	return nil
}

// remove removes the name if it holds something.
func (d *directory) remove(name string) error {
	if err := d.root.Remove(name); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("remove %q: %w", name, err)
	}
	return nil
}

// temporaryName is where a package is written before it gets the name. The
// device and Receive ignore it.
func temporaryName(name string) string { return "." + name + ".stp.tmp" }

// writeTemporary copies at most limit+1 bytes of src into a new file under the
// temporary name for name, replacing one an earlier run left, and syncs and
// closes it. It returns how many bytes it copied: more than limit says that
// there is more than the limit allows. Unless it returns an error, the caller
// has to give the file its name or remove it; after an error nothing is left.
func (d *directory) writeTemporary(name string, src io.Reader, limit uint64, perm fs.FileMode) (n uint64, err error) {
	temporary := temporaryName(name)
	if err := d.remove(temporary); err != nil {
		return 0, err
	}
	f, err := d.root.OpenFile(temporary, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
	if err != nil {
		return 0, fmt.Errorf("create %q: %w", temporary, err)
	}
	defer func() {
		if err != nil {
			n, err = 0, errors.Join(err, d.remove(temporary))
		}
	}()
	// Only Read is passed on, so that the bytes are read and written here and
	// counted: a copy inside the kernel trusts the length a file reports.
	copied, copyErr := io.Copy(f, io.LimitReader(struct{ io.Reader }{src}, int64(limit)+1)) //nolint:gosec // A valid limit is at most 64 MiB.
	if copyErr == nil {
		copyErr = f.Sync()
	}
	if err := errors.Join(copyErr, f.Close()); err != nil {
		return 0, fmt.Errorf("write %q: %w", temporary, err)
	}
	return uint64(copied), nil //nolint:gosec // A count of bytes copied is not negative.
}
