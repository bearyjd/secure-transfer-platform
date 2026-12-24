// Package journal is SOURCE's memory: the state directory, which holds one
// record of every transfer SOURCE has taken on, and the finished package of it.
//
// A transfer id that has a record is used for ever: nothing here removes one
// (retention is D-26, open). The record is the only memory there is: a SOURCE
// that loses its state directory does not know what it has sent. The directory
// must therefore survive reimaging of the appliance, which is the deployment's to
// provide: nothing here tells a lost directory, or an older copy put back, from
// the right one (docs/requests/T-006.md, item 2).
//
// The layout is SOURCE's own and not part of any interface:
//
//	<state>/<transfer id>/record    what is known of the transfer, as JSON
//	<state>/<transfer id>/package   the package, byte for byte
//	<state>/.<transfer id>.new/     a record that is being made; it counts for
//	                                nothing
//
// A record and its package appear together, by one rename of a directory that
// is complete and synced. A record is changed by replacing its file. Neither
// holds content or provenance in clear: the package's contents are encrypted
// before they get here.
//
// Runs on one state directory take effect one at a time: Open waits for a lock
// on the directory, which a run that dies releases. The lock binds only those
// who take it.
//
// Whatever is not exactly in this form under the name of a transfer id is an
// error and never "no record": an id that cannot be read is not taken for
// unused.
package journal

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"slices"
	"syscall"

	"github.com/bearyjd/secure-transfer-platform/internal/authorization"
	"github.com/bearyjd/secure-transfer-platform/internal/authorization/wire"
	"github.com/bearyjd/secure-transfer-platform/internal/crypto"
)

const (
	// RecordLimit is more than the longest record: 64 recipient keys and the
	// rest.
	RecordLimit = 16 << 10
	// MaxAttempts is the most attempts a record counts: the contract's most
	// copies of one transfer.
	MaxAttempts = 16

	recordVersion = 1

	recordName  = "record"
	packageName = "package"

	dirMode  fs.FileMode = 0o700
	fileMode fs.FileMode = 0o600
)

// Record is what SOURCE remembers of one transfer.
type Record struct {
	TransferID authorization.TransferID
	// Route is the signed route. The transfer is written into no other flow.
	Route authorization.Route
	// AuthorizationDigest is SHA-256 of the envelope the transfer was recorded
	// with.
	AuthorizationDigest crypto.Digest
	// PackageDigest is SHA-256 of the package.
	PackageDigest crypto.Digest
	// Recipients are the raw public keys the package is encrypted to, sorted.
	Recipients [][crypto.PublicKeySize]byte
	// Attempts counts the writes into the flow that were recorded before they
	// were made, and so bounds them, kills included.
	Attempts uint64
	// Written is the last attempt SOURCE saw put into the flow directory. That
	// says nothing about the device having taken it.
	Written uint64
	// Failed says that the device was seen to reject the transfer.
	Failed bool
	// Submitted says that the package was seen in the flow's sent/ directory:
	// CDS_SUBMITTED, and nothing more.
	Submitted bool
}

// onDisk is a record as it is written. The order of the members is fixed.
type onDisk struct {
	Version             int      `json:"version"`
	TransferID          string   `json:"transfer_id"`
	Route               string   `json:"route"`
	AuthorizationDigest string   `json:"authorization_digest"`
	PackageDigest       string   `json:"package_digest"`
	Recipients          []string `json:"recipients"`
	Attempts            uint64   `json:"attempts"`
	Written             uint64   `json:"written"`
	Failed              bool     `json:"failed"`
	Submitted           bool     `json:"submitted"`
}

// check returns nil only if the record is one this package may write.
func (r Record) check() error {
	if _, err := parseID(r.TransferID.String()); err != nil {
		return err
	}
	switch {
	case r.Route != authorization.High && r.Route != authorization.Low:
		return errors.New("the route is neither HIGH nor LOW")
	case r.Attempts < 1 || r.Attempts > MaxAttempts:
		return fmt.Errorf("the attempts are not from 1 to %d", MaxAttempts)
	case r.Written > r.Attempts:
		return errors.New("more is written than was attempted")
	case len(r.Recipients) < 1 || len(r.Recipients) > crypto.MaxRecipients:
		return fmt.Errorf("the recipients are not from 1 to %d", crypto.MaxRecipients)
	}
	for i := 1; i < len(r.Recipients); i++ {
		if bytes.Compare(r.Recipients[i-1][:], r.Recipients[i][:]) >= 0 {
			return errors.New("the recipients are not sorted and different")
		}
	}
	return nil
}

// encode returns the bytes of the record's file.
func encode(r Record) ([]byte, error) {
	if err := r.check(); err != nil {
		return nil, fmt.Errorf("record: %w", err)
	}
	d := onDisk{
		Version:             recordVersion,
		TransferID:          r.TransferID.String(),
		Route:               string(r.Route),
		AuthorizationDigest: hex.EncodeToString(r.AuthorizationDigest[:]),
		PackageDigest:       hex.EncodeToString(r.PackageDigest[:]),
		Attempts:            r.Attempts,
		Written:             r.Written,
		Failed:              r.Failed,
		Submitted:           r.Submitted,
	}
	for _, key := range r.Recipients {
		d.Recipients = append(d.Recipients, hex.EncodeToString(key[:]))
	}
	data, err := json.Marshal(d)
	if err != nil {
		return nil, fmt.Errorf("record: %w", err)
	}
	return append(data, '\n'), nil
}

// decode reads the bytes of a record's file. It accepts only what encode
// writes, so that nothing is guessed at: no other spelling, order, member or
// space.
func decode(data []byte) (Record, error) {
	if len(data) > RecordLimit {
		return Record{}, fmt.Errorf("record: over %d bytes", RecordLimit)
	}
	var d onDisk
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&d); err != nil {
		return Record{}, fmt.Errorf("record: %w", err)
	}
	if d.Version != recordVersion {
		return Record{}, errors.New("record: an unknown version")
	}
	r := Record{
		Route: authorization.Route(d.Route), Attempts: d.Attempts, Written: d.Written,
		Failed: d.Failed, Submitted: d.Submitted,
	}
	var err error
	if r.TransferID, err = parseID(d.TransferID); err != nil {
		return Record{}, fmt.Errorf("record: %w", err)
	}
	for _, field := range []struct {
		into []byte
		text string
	}{{r.AuthorizationDigest[:], d.AuthorizationDigest}, {r.PackageDigest[:], d.PackageDigest}} {
		if err := fixedHex(field.into, field.text); err != nil {
			return Record{}, fmt.Errorf("record: a digest: %w", err)
		}
	}
	for _, text := range d.Recipients {
		var key [crypto.PublicKeySize]byte
		if err := fixedHex(key[:], text); err != nil {
			return Record{}, fmt.Errorf("record: a recipient: %w", err)
		}
		r.Recipients = append(r.Recipients, key)
	}
	again, err := encode(r)
	if err != nil {
		return Record{}, err
	}
	if !bytes.Equal(again, data) {
		return Record{}, errors.New("record: not in the form it is written in")
	}
	return r, nil
}

// fixedHex fills into from exactly that many bytes written in hexadecimal.
func fixedHex(into []byte, text string) error {
	if len(text) != hex.EncodedLen(len(into)) {
		return errors.New("not of the right length")
	}
	if _, err := hex.Decode(into, []byte(text)); err != nil {
		return fmt.Errorf("not hexadecimal: %w", err)
	}
	return nil
}

// parseID reads the 36-character lowercase form of a UUIDv7.
func parseID(text string) (authorization.TransferID, error) {
	var id authorization.TransferID
	errForm := errors.New("not the lowercase text form of a UUIDv7")
	if len(text) != 36 || text[8] != '-' || text[13] != '-' || text[18] != '-' || text[23] != '-' {
		return id, errForm
	}
	digits := text[:8] + text[9:13] + text[14:18] + text[19:23] + text[24:]
	if err := fixedHex(id[:], digits); err != nil {
		return authorization.TransferID{}, errForm
	}
	// String is lowercase, so it differs for capitals.
	if id.String() != text || id[6]>>4 != 7 || id[8]>>6 != 0b10 {
		return authorization.TransferID{}, errForm
	}
	return id, nil
}

// Journal is a state directory held open and locked.
type Journal struct {
	path string
	root *os.Root
	// lock is the directory itself, locked, to list and sync through.
	lock *os.File
}

// Open opens the state directory, which must exist and may be reached through a
// symbolic link, and waits for its lock. It creates nothing.
func Open(path string) (*Journal, error) {
	if path == "" {
		return nil, errors.New("open state: no directory")
	}
	// "/." makes the system refuse whatever is not a directory before it opens
	// it.
	root, err := os.OpenRoot(path + "/.")
	if err != nil {
		return nil, fmt.Errorf("open state: %w", err)
	}
	dir, err := root.Open(".")
	if err != nil {
		return nil, errors.Join(fmt.Errorf("open state: %w", err), root.Close())
	}
	j := &Journal{path: path, root: root, lock: dir}
	if err := lock(dir); err != nil {
		return nil, errors.Join(fmt.Errorf("open state: lock: %w", err), j.Close())
	}
	return j, nil
}

// lock waits for the exclusive advisory lock on the open directory.
func lock(dir *os.File) error {
	for {
		err := syscall.Flock(int(dir.Fd()), syscall.LOCK_EX)
		if !errors.Is(err, syscall.EINTR) {
			return err
		}
		// A signal came while it waited.
	}
}

// Close releases the lock and the directory.
func (j *Journal) Close() error {
	return errors.Join(j.lock.Close(), j.root.Close())
}

// Load returns the record of the transfer, and false if there is none: the
// state directory holds nothing under the transfer's id. Anything under it that
// is not that transfer's record is an error.
func (j *Journal) Load(id authorization.TransferID) (Record, bool, error) {
	name := id.String()
	info, err := j.root.Lstat(name)
	if errors.Is(err, fs.ErrNotExist) {
		return Record{}, false, nil
	}
	if err != nil {
		return Record{}, false, fmt.Errorf("record of %s: %w", name, err)
	}
	if !info.IsDir() {
		return Record{}, false, fmt.Errorf("record of %s: the state holds something else under the id", name)
	}
	data, err := j.read(name+"/"+recordName, RecordLimit)
	if err != nil {
		return Record{}, false, fmt.Errorf("record of %s: %w", name, err)
	}
	r, err := decode(data)
	if err != nil {
		return Record{}, false, fmt.Errorf("record of %s: %w", name, err)
	}
	if r.TransferID != id {
		return Record{}, false, fmt.Errorf("record of %s: it is the record of another transfer", name)
	}
	return r, true, nil
}

// read returns the content of a regular file of the state directory, which may
// be at most limit bytes.
func (j *Journal) read(name string, limit int) (data []byte, err error) {
	// Without O_NONBLOCK, opening a pipe nobody writes to would not return.
	f, err := j.root.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := f.Close(); closeErr != nil && err == nil {
			data, err = nil, closeErr
		}
	}()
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
		return nil, fmt.Errorf("over %d bytes", limit)
	}
	return data, nil
}

// List returns every record, sorted by the text of the transfer id. Entries
// that are not under a transfer id are not records. One under a transfer id
// that cannot be read as its record is an error.
func (j *Journal) List() (records []Record, err error) {
	dir, err := j.root.Open(".")
	if err != nil {
		return nil, fmt.Errorf("list the state: %w", err)
	}
	defer func() {
		if closeErr := dir.Close(); closeErr != nil && err == nil {
			records, err = nil, fmt.Errorf("list the state: %w", closeErr)
		}
	}()
	names, err := dir.Readdirnames(-1)
	if err != nil {
		return nil, fmt.Errorf("list the state: %w", err)
	}
	slices.Sort(names)
	for _, name := range names {
		id, notID := parseID(name)
		if notID != nil {
			continue
		}
		r, ok, err := j.Load(id)
		if err != nil {
			return nil, err
		}
		if !ok {
			return nil, fmt.Errorf("list the state: the record of %s went away", name)
		}
		records = append(records, r)
	}
	return records, nil
}

// Create records a transfer that has no record, with its package, whose digest
// the record must hold. When it returns nil, both are durable. When it returns
// an error, the record may or may not be there: nothing may be sent for it.
func (j *Journal) Create(r Record, pkg []byte) (err error) {
	if err := crypto.CheckDigest(pkg, r.PackageDigest[:]); err != nil {
		return fmt.Errorf("create a record: the package: %w", err)
	}
	if len(pkg) > wire.ParserCeiling {
		return errors.New("create a record: the package is over the parser ceiling")
	}
	data, err := encode(r)
	if err != nil {
		return fmt.Errorf("create a record: %w", err)
	}
	name := r.TransferID.String()
	switch _, err := j.root.Lstat(name); {
	case err == nil:
		return fmt.Errorf("create a record of %s: the id is not free", name)
	case !errors.Is(err, fs.ErrNotExist):
		return fmt.Errorf("create a record of %s: %w", name, err)
	}
	staging := "." + name + ".new"
	// A run that was killed may have left one.
	if err := j.root.RemoveAll(staging); err != nil {
		return fmt.Errorf("create a record of %s: %w", name, err)
	}
	if err := j.root.Mkdir(staging, dirMode); err != nil {
		return fmt.Errorf("create a record of %s: %w", name, err)
	}
	renamed := false
	defer func() {
		if renamed {
			return
		}
		if removeErr := j.root.RemoveAll(staging); removeErr != nil {
			err = errors.Join(err, removeErr)
		}
	}()
	if err := j.write(staging+"/"+packageName, pkg); err != nil {
		return fmt.Errorf("create a record of %s: %w", name, err)
	}
	if err := j.write(staging+"/"+recordName, data); err != nil {
		return fmt.Errorf("create a record of %s: %w", name, err)
	}
	if err := j.sync(staging); err != nil {
		return fmt.Errorf("create a record of %s: %w", name, err)
	}
	if err := j.root.Rename(staging, name); err != nil {
		return fmt.Errorf("create a record of %s: %w", name, err)
	}
	renamed = true
	if err := j.lock.Sync(); err != nil {
		return fmt.Errorf("create a record of %s: sync the state: %w", name, err)
	}
	return nil
}

// Save replaces the record of a transfer that has one. When it returns nil, the
// new record is durable, and so is the name of the transfer's directory, which a
// run that ended in Create may have left unsynced. It changes no package.
func (j *Journal) Save(r Record) error {
	data, err := encode(r)
	if err != nil {
		return fmt.Errorf("save a record: %w", err)
	}
	name := r.TransferID.String()
	old, ok, err := j.Load(r.TransferID)
	if err != nil {
		return fmt.Errorf("save a record: %w", err)
	}
	switch {
	case !ok:
		return fmt.Errorf("save a record of %s: there is none", name)
	// What a record says of the transfer itself does not change, an attempt is
	// not taken back and a failure is not forgotten.
	case old.Route != r.Route || old.AuthorizationDigest != r.AuthorizationDigest ||
		old.PackageDigest != r.PackageDigest || !slices.Equal(old.Recipients, r.Recipients):
		return fmt.Errorf("save a record of %s: it would be another transfer's", name)
	case r.Attempts < old.Attempts || r.Written < old.Written ||
		(old.Failed && !r.Failed) || (old.Submitted && !r.Submitted):
		return fmt.Errorf("save a record of %s: it would forget something", name)
	}
	next := name + "/." + recordName + ".new"
	// A run that was killed may have left one.
	if err := j.root.Remove(next); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("save a record of %s: %w", name, err)
	}
	if err := j.write(next, data); err != nil {
		return fmt.Errorf("save a record of %s: %w", name, err)
	}
	if err := j.root.Rename(next, name+"/"+recordName); err != nil {
		return errors.Join(fmt.Errorf("save a record of %s: %w", name, err), j.root.Remove(next))
	}
	if err := j.sync(name); err != nil {
		return fmt.Errorf("save a record of %s: %w", name, err)
	}
	if err := j.lock.Sync(); err != nil {
		return fmt.Errorf("save a record of %s: sync the state: %w", name, err)
	}
	return nil
}

// write makes a new file with the content and syncs it.
func (j *Journal) write(name string, content []byte) (err error) {
	f, err := j.root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, fileMode)
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := f.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	if _, err := f.Write(content); err != nil {
		return err
	}
	return f.Sync()
}

// sync makes the entries of a directory of the state durable.
func (j *Journal) sync(name string) (err error) {
	dir, err := j.root.Open(name)
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := dir.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	return dir.Sync()
}

// Package returns the package of a record, which must still have the recorded
// digest, and the file that holds it.
func (j *Journal) Package(r Record) (path string, content []byte, err error) {
	name := r.TransferID.String()
	content, err = j.read(name+"/"+packageName, wire.ParserCeiling)
	if err != nil {
		return "", nil, fmt.Errorf("package of %s: %w", name, err)
	}
	if err := crypto.CheckDigest(content, r.PackageDigest[:]); err != nil {
		return "", nil, fmt.Errorf("package of %s: not the one recorded: %w", name, err)
	}
	// Not cleaned: a ".." after a link must mean what it meant to Open.
	return j.path + "/" + name + "/" + packageName, content, nil
}
