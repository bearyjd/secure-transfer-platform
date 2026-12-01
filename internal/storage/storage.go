// Package storage keeps what a receiver must remember, in files: the packages
// it collected, those it holds apart, every receipt it signed in the order it
// signed them, its audit records, and LOW-DROP's promotion outbox
// (docs/ACCEPTANCE.md sections 7.2 and 7.6).
//
// What a method reports is durably stored when it returns: every file is
// written under a temporary name, synced, given its name in one step, and its
// directory synced. A collection is committed by the one step that gives its
// COLLECTED receipt its name; a process killed before that step has collected
// nothing, and one killed after it has the package and the receipt.
//
// Everything fails closed. A state that is not as this package left it is not
// opened, and after a write whose outcome is unknown the store refuses all
// further use until it is opened again.
//
// The records themselves are opaque here: the caller verifies and signs them.
package storage

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
)

// The directories of a state directory.
const (
	packagesDir = "packages"
	heldDir     = "held"
	receiptsDir = "receipts"
	auditDir    = "audit"
	tempDir     = "tmp"
	lockFile    = "lock"
)

const (
	dirMode  = 0o700
	fileMode = 0o600

	// maxRecord bounds a receipt or an audit record: the contract's limit.
	maxRecord = 1024
	// maxPackage bounds a stored package: the contract's parser ceiling.
	maxPackage = 64 << 20
	// sequenceDigits is the length of a record's number in its file name.
	sequenceDigits = 20

	receiptSuffix = ".cose"
	auditSuffix   = ".cbor"
	packageSuffix = ".pkg"
)

var (
	// transferID is the form of the only names that are made from input.
	transferID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	// digestText is the form of a digest, which names a held package.
	digestText = regexp.MustCompile(`^[0-9a-f]{64}$`)

	// ErrBroken reports a store whose last write may or may not have happened.
	ErrBroken = errors.New("the store is unusable until it is opened again")
)

// Receipt is what the store needs to know of a signed receipt.
type Receipt struct {
	TransferID string
	// Collected says that the receipt's outcome is COLLECTED.
	Collected bool
	// Manifest is the digest of the signed manifest the receipt names, in
	// lowercase hexadecimal.
	Manifest string
}

// Package is a package that passed the receiver's checks.
type Package struct {
	TransferID string
	// Bytes is the whole package file.
	Bytes []byte
	// Digest is the SHA-256 of Bytes and Manifest that of the signed manifest
	// in them, both in lowercase hexadecimal. A package is made of its signed
	// manifest and the ciphertext that names, so two packages with one
	// manifest are the same bytes.
	Digest, Manifest string
}

func (p Package) usable() bool {
	return transferID.MatchString(p.TransferID) && len(p.Bytes) > 0 && len(p.Bytes) <= maxPackage &&
		digestText.MatchString(p.Digest) && digestText.MatchString(p.Manifest)
}

// Outcome is how a package stands to what is collected.
type Outcome int

// The outcomes of Commit.
const (
	// Collected: no package had this id; it is collected now.
	Collected Outcome = iota + 1
	// Duplicate: these very bytes were collected under this id before.
	Duplicate
	// Conflict: other bytes are collected under this id. This one is held.
	Conflict
)

// collection is what the store holds of a collected id: its COLLECTED receipt
// and the manifest that receipt names.
type collection struct {
	receipt  []byte
	manifest string
}

type record struct {
	transferID string
	envelope   []byte
}

// Store is a receiver's state directory. Its methods may be called at once.
type Store struct {
	dir  string
	lock *os.File

	mu       sync.Mutex
	broken   bool
	receipts []record
	// signed holds every receipt's bytes, so that one that says the same
	// again is listed once.
	signed map[string]bool
	// collected holds every collected id.
	collected map[string]collection
	audits    uint64
	temps     uint64
}

// Open opens the state directory, which must exist, and holds it until Close:
// no second store opens it. Every receipt found must satisfy inspect, which
// verifies it and says what it is; the numbers of the records must be without a
// gap; no id may have two COLLECTED receipts; and every collected package must
// be there. What was left half written is removed.
func Open(dir string, inspect func(envelope []byte) (Receipt, error)) (*Store, error) {
	if inspect == nil {
		return nil, errors.New("storage: no way to verify receipts")
	}
	if err := requireDir(dir); err != nil {
		return nil, fmt.Errorf("storage: state: %w", err)
	}
	lock, err := os.OpenFile(filepath.Join(dir, lockFile), os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, fileMode) //nolint:gosec // The receiver's own directory.
	if err != nil {
		return nil, fmt.Errorf("storage: lock: %w", err)
	}
	s := &Store{dir: dir, lock: lock, signed: map[string]bool{}, collected: map[string]collection{}}
	if err := s.load(inspect); err != nil {
		return nil, errors.Join(fmt.Errorf("storage: %w", err), lock.Close())
	}
	return s, nil
}

func (s *Store) load(inspect func([]byte) (Receipt, error)) error {
	if err := syscall.Flock(int(s.lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return fmt.Errorf("the state is in use: %w", err)
	}
	for _, name := range []string{packagesDir, heldDir, receiptsDir, auditDir, tempDir} {
		path := filepath.Join(s.dir, name)
		if err := os.Mkdir(path, dirMode); err != nil && !errors.Is(err, fs.ErrExist) {
			return fmt.Errorf("make %s: %w", name, err)
		}
		if err := requireDir(path); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		// What is read below may have been named just before a kill: make
		// it durable before anything is reported from it.
		if err := syncDir(path); err != nil {
			return err
		}
	}
	if err := syncDir(s.dir); err != nil {
		return err
	}
	audits, err := sequence(filepath.Join(s.dir, auditDir), auditSuffix)
	if err != nil {
		return err
	}
	s.audits = audits
	count, err := sequence(filepath.Join(s.dir, receiptsDir), receiptSuffix)
	if err != nil {
		return err
	}
	for n := uint64(1); n <= count; n++ {
		envelope, err := readFile(s.recordPath(receiptsDir, n, receiptSuffix), maxRecord)
		if err != nil {
			return fmt.Errorf("receipt %d: %w", n, err)
		}
		r, err := inspect(envelope)
		if err != nil {
			return fmt.Errorf("receipt %d: %w", n, err)
		}
		if !transferID.MatchString(r.TransferID) || !digestText.MatchString(r.Manifest) {
			return fmt.Errorf("receipt %d: no transfer id or manifest digest", n)
		}
		if r.Collected {
			if _, twice := s.collected[r.TransferID]; twice {
				return fmt.Errorf("receipt %d: a second COLLECTED receipt of one transfer", n)
			}
			if err := requireFile(s.packagePath(r.TransferID)); err != nil {
				return fmt.Errorf("receipt %d: the collected package: %w", n, err)
			}
			s.collected[r.TransferID] = collection{receipt: envelope, manifest: r.Manifest}
		}
		s.keep(r.TransferID, envelope)
	}
	// Only a state that was accepted is cleared of what was left half written.
	return removeEntries(filepath.Join(s.dir, tempDir), "")
}

// Close gives the state directory up.
func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.broken = true
	if err := s.lock.Close(); err != nil {
		return fmt.Errorf("storage: close: %w", err)
	}
	return nil
}

// Commit takes a package that passed every check of the receiver. It decides in
// one step, against everything committed before, whether the package is
// collected, a duplicate or in conflict with the one collected under its id;
// asks sign for the receipt that says so; and stores the package and the
// receipt. A package in conflict is held apart and leaves what is collected as
// it was.
//
// For Collected and Duplicate it also returns the COLLECTED receipt of the id.
// Nothing is claimed when it returns an error.
func (s *Store) Commit(p Package, sign func(Outcome) (envelope []byte, err error)) (Outcome, []byte, error) {
	if !p.usable() || sign == nil {
		return 0, nil, errors.New("storage: commit: bad arguments")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.broken {
		return 0, nil, ErrBroken
	}
	outcome := Collected
	held, taken := s.collected[p.TransferID]
	if taken {
		stored, err := readFile(s.packagePath(p.TransferID), maxPackage)
		switch {
		case err != nil:
			return 0, nil, fmt.Errorf("storage: the collected package: %w", err)
		case bytes.Equal(stored, p.Bytes):
			outcome = Duplicate
		case held.manifest == p.Manifest:
			// The very package that was collected, and the file differs.
			return 0, nil, errors.New("storage: the collected package is damaged")
		default:
			outcome = Conflict
		}
	}
	envelope, err := sign(outcome)
	if err != nil {
		return 0, nil, fmt.Errorf("storage: receipt: %w", err)
	}
	switch outcome {
	case Collected:
		// Before the receipt: a package without one is not collected, and the
		// next attempt writes over it.
		err = s.write(s.packagePath(p.TransferID), p.Bytes, true)
	case Conflict:
		err = s.write(s.heldPath(p.Digest), p.Bytes, true)
	}
	if err != nil {
		return 0, nil, fmt.Errorf("storage: package: %w", err)
	}
	if err := s.append(p.TransferID, envelope); err != nil {
		return 0, nil, err
	}
	switch outcome {
	case Collected:
		held = collection{receipt: bytes.Clone(envelope), manifest: p.Manifest}
		s.collected[p.TransferID] = held
	case Conflict:
		return outcome, nil, nil
	}
	return outcome, bytes.Clone(held.receipt), nil
}

// Hold stores a package apart, never as collected, with the receipt that says
// it is quarantined.
func (s *Store) Hold(p Package, envelope []byte) error {
	if !p.usable() {
		return errors.New("storage: hold: bad arguments")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.broken {
		return ErrBroken
	}
	if err := s.write(s.heldPath(p.Digest), p.Bytes, true); err != nil {
		return fmt.Errorf("storage: held package: %w", err)
	}
	return s.append(p.TransferID, envelope)
}

// Receipts returns every receipt in the order signed, or those of one id if id
// is not empty. The result is empty, not nil, when there is none.
func (s *Store) Receipts(id string) ([][]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.broken {
		return nil, ErrBroken
	}
	out := [][]byte{}
	for _, r := range s.receipts {
		if id == "" || r.transferID == id {
			out = append(out, bytes.Clone(r.envelope))
		}
	}
	return out, nil
}

// Audit appends one audit record. build is given the record's sequence number,
// which starts at 1 and increases by one.
func (s *Store) Audit(build func(sequence uint64) ([]byte, error)) error {
	if build == nil {
		return errors.New("storage: audit: no record")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.broken {
		return ErrBroken
	}
	next := s.audits + 1
	data, err := build(next)
	if err != nil {
		return fmt.Errorf("storage: audit record: %w", err)
	}
	if len(data) == 0 || len(data) > maxRecord {
		return fmt.Errorf("storage: audit record of %d bytes", len(data))
	}
	if err := s.write(s.recordPath(auditDir, next, auditSuffix), data, false); err != nil {
		return fmt.Errorf("storage: audit record: %w", err)
	}
	s.audits = next
	return nil
}

// append commits a receipt under the next number. One that has the very bytes
// of an earlier receipt is already there. The caller holds the lock.
func (s *Store) append(id string, envelope []byte) error {
	if len(envelope) == 0 || len(envelope) > maxRecord {
		return fmt.Errorf("storage: receipt of %d bytes", len(envelope))
	}
	if s.signed[string(envelope)] {
		return nil
	}
	path := s.recordPath(receiptsDir, uint64(len(s.receipts))+1, receiptSuffix)
	if err := s.write(path, envelope, false); err != nil {
		return fmt.Errorf("storage: receipt: %w", err)
	}
	s.keep(id, envelope)
	return nil
}

func (s *Store) keep(id string, envelope []byte) {
	owned := bytes.Clone(envelope)
	s.receipts = append(s.receipts, record{transferID: id, envelope: owned})
	s.signed[string(owned)] = true
}

// write gives data the name path durably. Without replace the name must be
// free. If the name may have been given and the write then failed, the store is
// broken. The caller holds the lock.
func (s *Store) write(path string, data []byte, replace bool) error {
	s.temps++
	temp := filepath.Join(s.dir, tempDir, strconv.FormatUint(s.temps, 10))
	if err := writeSynced(temp, data); err != nil {
		return errors.Join(err, removeIfThere(temp))
	}
	var err error
	if replace {
		err = os.Rename(temp, path)
	} else {
		err = os.Link(temp, path)
	}
	if err != nil {
		return errors.Join(fmt.Errorf("name the file: %w", err), removeIfThere(temp))
	}
	if err := syncDir(filepath.Dir(path)); err != nil {
		s.broken = true
		return err
	}
	if !replace {
		// The file has its name; a temporary name left over is removed at
		// the next Open.
		_ = removeIfThere(temp)
	}
	return nil
}

func (s *Store) packagePath(id string) string {
	return filepath.Join(s.dir, packagesDir, id+packageSuffix)
}

func (s *Store) heldPath(digest string) string {
	return filepath.Join(s.dir, heldDir, digest+packageSuffix)
}

func (s *Store) recordPath(dir string, n uint64, suffix string) string {
	return filepath.Join(s.dir, dir, fmt.Sprintf("%0*d%s", sequenceDigits, n, suffix))
}

// sequence returns the number of records of a directory, which holds nothing
// but records numbered from 1 without a gap.
func sequence(dir, suffix string) (uint64, error) {
	names, err := list(dir)
	if err != nil {
		return 0, err
	}
	slices.Sort(names)
	for i, name := range names {
		number, ok := strings.CutSuffix(name, suffix)
		n, err := strconv.ParseUint(number, 10, 64)
		if !ok || len(number) != sequenceDigits || err != nil || n != uint64(i)+1 {
			return 0, fmt.Errorf("%s: the records are not numbered from 1 without a gap", filepath.Base(dir))
		}
	}
	return uint64(len(names)), nil
}

func list(dir string) ([]string, error) {
	f, err := os.Open(dir) //nolint:gosec // The receiver's own directory.
	if err != nil {
		return nil, fmt.Errorf("list %s: %w", filepath.Base(dir), err)
	}
	names, err := f.Readdirnames(-1)
	if err = errors.Join(err, f.Close()); err != nil {
		return nil, fmt.Errorf("list %s: %w", filepath.Base(dir), err)
	}
	return names, nil
}

// removeEntries removes the entries of dir whose names start with prefix.
func removeEntries(dir, prefix string) error {
	names, err := list(dir)
	if err != nil {
		return err
	}
	for _, name := range names {
		if strings.HasPrefix(name, prefix) {
			if err := os.RemoveAll(filepath.Join(dir, name)); err != nil {
				return fmt.Errorf("remove a temporary file: %w", err)
			}
		}
	}
	return nil
}

func removeIfThere(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("remove a temporary file: %w", err)
	}
	return nil
}

// requireDir refuses what is not itself a directory: a link to one too.
func requireDir(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return errors.New("not a directory")
	}
	return nil
}

// requireFile refuses what is not itself a regular file.
func requireFile(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return errors.New("not a regular file")
	}
	return nil
}

var errTooLong = errors.New("the file is longer than expected")

// readFile reads a regular file of at most limit bytes. It follows no link and
// does not wait for the other end of a pipe.
func readFile(path string, limit int) (data []byte, err error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) //nolint:gosec // The receiver's own files.
	if err != nil {
		return nil, fmt.Errorf("read: %w", err)
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("read: %w", err)
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("read: not a regular file")
	}
	data, err = io.ReadAll(io.LimitReader(f, int64(limit)+1))
	if err != nil {
		return nil, fmt.Errorf("read: %w", err)
	}
	if len(data) > limit {
		return nil, errTooLong
	}
	return data, nil
}

// writeSynced makes a new file that holds data, durably but for its name.
func writeSynced(path string, data []byte) (err error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, fileMode) //nolint:gosec // The receiver's own files.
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

// syncDir makes the names in a directory durable.
func syncDir(path string) (err error) {
	f, err := os.Open(path) //nolint:gosec // The receiver's own directory.
	if err != nil {
		return fmt.Errorf("sync directory: %w", err)
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	if err := f.Sync(); err != nil {
		return fmt.Errorf("sync directory: %w", err)
	}
	return nil
}
