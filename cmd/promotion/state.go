package main

// What the program has queued and sent: its --state directory.
//
//	lock                    held while a run uses the state
//	records/<id>.cose       the signed promotion record of a queued transfer
//	acknowledged/<id>       an empty file: HIGH-DROP said it took the bundle
//	tmp/                    files being written
//
// A record is stored whole and durably before it is first sent, and is never
// changed. The mark of an acknowledgement is made only after the answer. A
// program killed at any moment and run again therefore sends the same bytes
// again, and only for what it holds no mark for. The layout is PROVISIONAL
// (docs/requests/T-090.md).

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"github.com/bearyjd/secure-transfer-platform/internal/receipts"
)

const (
	recordsDir      = "records"
	acknowledgedDir = "acknowledged"
	temporaryDir    = "tmp"
	lockFile        = "lock"
	recordSuffix    = ".cose"

	dirMode  = 0o700
	fileMode = 0o600
)

// stored is what the state holds under one transfer id.
type stored struct {
	// envelope is the signed promotion record, the bytes every attempt sends.
	envelope     []byte
	promotion    receipts.Promotion
	acknowledged bool
}

// state is an open state directory.
type state struct {
	dir     string
	lock    *os.File
	records map[receipts.ID]stored
	// verify gives what a promotion record says if it verifies under an own
	// promotion key.
	verify func(envelope []byte) (receipts.Promotion, error)
	temps  int
}

// openState opens the state directory, which must exist, and holds it until
// close: no second run opens it. Every record found must verify and be one this
// program writes, under the name of its transfer; every mark must have its
// record. A state that is not so is not opened.
func openState(dir string, verify func([]byte) (receipts.Promotion, error)) (*state, error) {
	if verify == nil {
		return nil, errors.New("state: no way to verify records")
	}
	lock, err := os.OpenFile(filepath.Join(dir, lockFile), os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, fileMode) //nolint:gosec // The program's own directory.
	if err != nil {
		return nil, fmt.Errorf("state: lock: %w", err)
	}
	s := &state{dir: dir, lock: lock, verify: verify, records: map[receipts.ID]stored{}}
	if err := s.load(); err != nil {
		return nil, errors.Join(fmt.Errorf("state: %w", err), lock.Close())
	}
	return s, nil
}

func (s *state) load() error {
	if err := syscall.Flock(int(s.lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return fmt.Errorf("in use: %w", err)
	}
	for _, name := range []string{recordsDir, acknowledgedDir, temporaryDir} {
		path := filepath.Join(s.dir, name)
		if err := os.Mkdir(path, dirMode); err != nil && !errors.Is(err, fs.ErrExist) {
			return fmt.Errorf("make %s: %w", name, err)
		}
		// What is read below may have been named just before a kill: make it
		// durable before anything is done on the strength of it.
		if err := syncDir(path); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
	}
	if err := syncDir(s.dir); err != nil {
		return err
	}
	if err := s.loadRecords(); err != nil {
		return err
	}
	if err := s.loadMarks(); err != nil {
		return err
	}
	// Only a state that was accepted is cleared of what was left half written.
	left, err := list(filepath.Join(s.dir, temporaryDir))
	if err != nil {
		return err
	}
	for _, name := range left {
		if err := os.Remove(filepath.Join(s.dir, temporaryDir, name)); err != nil {
			return fmt.Errorf("remove a temporary file: %w", err)
		}
	}
	return nil
}

func (s *state) loadRecords() error {
	names, err := list(filepath.Join(s.dir, recordsDir))
	if err != nil {
		return err
	}
	for _, name := range names {
		text, named := strings.CutSuffix(name, recordSuffix)
		id, err := receipts.ParseID(text)
		if !named || err != nil {
			return fmt.Errorf("%s holds a file that is no record", recordsDir)
		}
		envelope, err := readOwn(filepath.Join(s.dir, recordsDir, name), receipts.PromotionLimit)
		if err != nil {
			return fmt.Errorf("record of %s: %w", id, err)
		}
		p, err := s.check(id, envelope)
		if err != nil {
			return fmt.Errorf("record of %s: %w", id, err)
		}
		s.records[id] = stored{envelope: envelope, promotion: p}
	}
	return nil
}

// check verifies a record and that it is one this program writes for the id.
func (s *state) check(id receipts.ID, envelope []byte) (receipts.Promotion, error) {
	p, err := s.verify(envelope)
	if err != nil {
		return receipts.Promotion{}, err
	}
	if p.TransferID != id || p.Mode != receipts.Automatic || p.Approver != "" {
		return receipts.Promotion{}, errors.New("not the record of this transfer that this program writes")
	}
	return p, nil
}

func (s *state) loadMarks() error {
	names, err := list(filepath.Join(s.dir, acknowledgedDir))
	if err != nil {
		return err
	}
	for _, name := range names {
		id, err := receipts.ParseID(name)
		if err != nil {
			return fmt.Errorf("%s holds a file that is no mark", acknowledgedDir)
		}
		held, ok := s.records[id]
		if !ok {
			return fmt.Errorf("a mark of %s without its record", id)
		}
		if _, err := readOwn(filepath.Join(s.dir, acknowledgedDir, name), 0); err != nil {
			return fmt.Errorf("mark of %s: %w", id, err)
		}
		held.acknowledged = true
		s.records[id] = held
	}
	return nil
}

// close gives the state directory up.
func (s *state) close() error {
	if err := s.lock.Close(); err != nil {
		return fmt.Errorf("state: close: %w", err)
	}
	return nil
}

// held returns what the state holds under an id.
func (s *state) held(id receipts.ID) (stored, bool) {
	found, ok := s.records[id]
	return found, ok
}

// add stores the promotion record of a transfer that has none, durably. After
// an error the record must not be sent.
func (s *state) add(id receipts.ID, envelope []byte) (stored, error) {
	if _, ok := s.records[id]; ok {
		return stored{}, fmt.Errorf("state: %s has a record already", id)
	}
	owned := bytes.Clone(envelope)
	p, err := s.check(id, owned)
	if err != nil {
		return stored{}, fmt.Errorf("state: %w", err)
	}
	s.temps++
	temp := filepath.Join(s.dir, temporaryDir, strconv.Itoa(s.temps))
	if err := writeNew(temp, owned); err != nil {
		return stored{}, fmt.Errorf("state: %w", err)
	}
	// A link, unlike a rename, never replaces a record that is there.
	if err := os.Link(temp, filepath.Join(s.dir, recordsDir, id.String()+recordSuffix)); err != nil {
		return stored{}, errors.Join(fmt.Errorf("state: name the record: %w", err), os.Remove(temp))
	}
	if err := syncDir(filepath.Join(s.dir, recordsDir)); err != nil {
		return stored{}, fmt.Errorf("state: %w", err)
	}
	if err := os.Remove(temp); err != nil {
		return stored{}, fmt.Errorf("state: %w", err)
	}
	s.records[id] = stored{envelope: owned, promotion: p}
	return s.records[id], nil
}

// acknowledge marks, durably, that the transfer's bundle was taken.
func (s *state) acknowledge(id receipts.ID) error {
	held, ok := s.records[id]
	if !ok || held.acknowledged {
		return fmt.Errorf("state: %s is not queued", id)
	}
	dir := filepath.Join(s.dir, acknowledgedDir)
	if err := writeNew(filepath.Join(dir, id.String()), nil); err != nil {
		return fmt.Errorf("state: %w", err)
	}
	if err := syncDir(dir); err != nil {
		return fmt.Errorf("state: %w", err)
	}
	held.acknowledged = true
	s.records[id] = held
	return nil
}

// list returns the names in a directory, which must itself be one.
func list(path string) (names []string, err error) {
	dir, err := openDirectory(path)
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, dir.Close()) }()
	return dir.Readdirnames(-1)
}

// readOwn reads a file of the state: itself a regular file of at most limit
// bytes.
func readOwn(path string, limit int) (data []byte, err error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) //nolint:gosec // The program's own files.
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	data, err = io.ReadAll(io.LimitReader(f, int64(limit)+1))
	if err != nil {
		return nil, err
	}
	if len(data) > limit {
		return nil, fmt.Errorf("longer than %d bytes", limit)
	}
	return data, nil
}

// writeNew makes a new file that holds data, durably but for its name.
func writeNew(path string, data []byte) (err error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, fileMode) //nolint:gosec // The program's own files.
	if err != nil {
		return fmt.Errorf("create: %w", err)
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	if _, err := f.Write(data); err != nil {
		return fmt.Errorf("write: %w", err)
	}
	if err := f.Sync(); err != nil {
		return fmt.Errorf("sync: %w", err)
	}
	return nil
}

// syncDir makes the names in a directory durable. A link is refused.
func syncDir(path string) (err error) {
	dir, err := openDirectory(path)
	if err != nil {
		return fmt.Errorf("sync directory: %w", err)
	}
	defer func() { err = errors.Join(err, dir.Close()) }()
	if err := dir.Sync(); err != nil {
		return fmt.Errorf("sync directory: %w", err)
	}
	return nil
}
