package queue

import (
	"errors"
	"fmt"
	"io/fs"
	"os"

	"github.com/bearyjd/secure-transfer-platform/integration/cds"
)

// Everything a run changes on disk, it changes through the methods of this file,
// and each tells before it acts. A test stops a run there, as a kill would,
// before any one operation, and a test holds the other files to this one. The
// program gives nothing to tell. What the adapter does inside its one call is
// not told.

// step tells that the operation is next.
func (s *store) step(operation string) {
	if s.before != nil {
		s.before(operation)
	}
}

// receive has the adapter move what is in the spool.
func (s *store) receive(r cds.Reception) (cds.Report, error) {
	s.step("receive")
	return cds.Receive(r)
}

func (s *store) mkdir(name string) error {
	s.step("mkdir " + name)
	return s.root.Mkdir(name, 0o700)
}

// create makes a new file to write.
func (s *store) create(rel string) (*os.File, error) {
	s.step("create " + rel)
	return s.root.OpenFile(rel, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
}

// fill writes the data to a file made by create.
func (s *store) fill(f *os.File, rel string, data []byte) error {
	s.step("write " + rel)
	_, err := f.Write(data)
	return err
}

// flush makes the content of a file durable.
func (s *store) flush(f *os.File, rel string) error {
	s.step("fsync " + rel)
	return f.Sync()
}

func (s *store) rename(from, to string) error {
	s.step("rename " + from + " to " + to)
	return s.root.Rename(from, to)
}

// takeIn moves the entry at the path, which lies outside the state directory, to
// rel inside it. The entry itself moves, never what a link points to.
func (s *store) takeIn(path, rel string) error {
	s.step("take in " + rel)
	return os.Rename(path, s.full(rel))
}

func (s *store) link(from, to string) error {
	s.step("link " + from + " to " + to)
	return s.root.Link(from, to)
}

// remove removes the name if it holds something. It does not sync.
func (s *store) remove(rel string) error {
	s.step("remove " + rel)
	if err := s.root.Remove(rel); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("remove %s: %w", rel, err)
	}
	return nil
}

// sync makes a directory's entries durable.
func (s *store) sync(dir string) error {
	s.step("sync " + dir)
	f, err := s.root.Open(dir)
	if err != nil {
		return fmt.Errorf("sync %s: %w", dir, err)
	}
	if err := errors.Join(f.Sync(), f.Close()); err != nil {
		return fmt.Errorf("sync %s: %w", dir, err)
	}
	return nil
}

// syncSpool makes the entries of the spool durable.
func (s *store) syncSpool(path string) error {
	s.step("sync the spool")
	f, err := os.Open(path + "/.") //nolint:gosec // The spool the caller named.
	if err != nil {
		return fmt.Errorf("sync the spool: %w", err)
	}
	if err := errors.Join(f.Sync(), f.Close()); err != nil {
		return fmt.Errorf("sync the spool: %w", err)
	}
	return nil
}
