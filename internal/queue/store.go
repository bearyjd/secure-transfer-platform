package queue

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strings"
	"syscall"

	"github.com/bearyjd/secure-transfer-platform/integration/cds"
	"github.com/bearyjd/secure-transfer-platform/internal/authorization"
	"github.com/bearyjd/secure-transfer-platform/internal/authorization/wire"
	"github.com/bearyjd/secure-transfer-platform/internal/crypto"
)

// The layout of a state directory. It is not part of any interface.
const (
	// inboxDir takes what the adapter receives until it is recorded.
	inboxDir = "inbox"
	// refusedDir holds the content of everything quarantined.
	refusedDir = "refused"
	// packagesDir holds the bytes of the queued, acknowledged and held
	// packages.
	packagesDir = "packages"
	// recordsDir holds one record a transfer id: queued, acknowledged or held.
	recordsDir = "records"
	// quarantineDir holds one record for each quarantined entry.
	quarantineDir = "quarantine"
	// namesDir holds the name of an entry that is being moved and whose stored
	// name does not tell it.
	namesDir = "names"
	// routeFile says which route the directory belongs to.
	routeFile = "route"
)

func layout() []string {
	return []string{inboxDir, refusedDir, packagesDir, recordsDir, quarantineDir, namesDir}
}

// The states of a record.
const (
	stateQueued       = "queued"
	stateAcknowledged = "acknowledged"
	stateHeld         = "held"
)

// maxStateFile bounds a record read back.
const maxStateFile = 4096

// maxStored bounds the search for a free name.
const maxStored = 1_000_000

// record is what the gateway records of a package under its transfer id.
type record struct {
	State  string `json:"state"`
	Digest string `json:"digest"`
	Size   uint64 `json:"size"`
	// Code is that of the answer that holds a held package.
	Code string `json:"code,omitempty"`
}

// verdict is the record of a quarantined entry. The name is bytes: a file name
// need not be UTF-8.
type verdict struct {
	Name []byte `json:"name"`
	Code string `json:"code"`
}

// intent keeps the name of an entry while it moves.
type intent struct {
	Name []byte `json:"name"`
}

// store is a state directory held open and locked.
type store struct {
	// path is the directory as it was given, and root reaches inside it.
	path    string
	root    *os.Root
	lock    *os.File
	records map[string]record
}

// checkDirectories refuses a spool or a state directory that is not there, and
// a pair of which one is or holds the other.
func checkDirectories(spool, state string) error {
	spoolInfo, err := directory(spool)
	if err != nil {
		return refuse(CodeSpoolUnavailable, "%w", err)
	}
	stateInfo, err := directory(state)
	if err != nil {
		return refuse(CodeStateUnavailable, "%w", err)
	}
	for _, pair := range []struct {
		path  string
		outer fs.FileInfo
	}{{state, spoolInfo}, {spool, stateInfo}} {
		inside, err := lies(pair.path, pair.outer)
		if err != nil {
			return refuse(CodeStateUnavailable, "%w", err)
		}
		if inside {
			return refuse(CodeStateUnavailable, "the state directory and the spool are not two separate directories")
		}
	}
	return nil
}

// directory returns what is at path, which must be a directory or a link to
// one.
func directory(path string) (fs.FileInfo, error) {
	if path == "" {
		return nil, errors.New("no path")
	}
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("%q is not a directory", path)
	}
	return info, nil
}

// lies reports whether the directory at path is the outer one or lies in it. The
// system resolves each "..", so that links in the path lead where they lead.
func lies(path string, outer fs.FileInfo) (bool, error) {
	info, err := os.Stat(path)
	if err != nil {
		return false, fmt.Errorf("look above %q: %w", path, err)
	}
	for above := path; ; {
		if os.SameFile(info, outer) {
			return true, nil
		}
		above += "/.."
		parent, err := os.Stat(above)
		if err != nil {
			return false, fmt.Errorf("look above %q: %w", path, err)
		}
		if os.SameFile(parent, info) {
			return false, nil // the root is its own parent
		}
		info = parent
	}
}

// openStore locks the state directory against other runs, binds it to the route
// and reads its records. A directory that belongs to another route is refused
// and left as it is. A record that cannot be read in full stops the run.
func openStore(path string, route authorization.Route) (_ *store, err error) {
	root, err := os.OpenRoot(path + "/.")
	if err != nil {
		return nil, refuse(CodeStateUnavailable, "%w", err)
	}
	s := &store{path: path, root: root}
	defer func() {
		if err != nil {
			err = errors.Join(err, s.close())
		}
	}()
	if s.lock, err = root.Open("."); err != nil {
		return nil, refuse(CodeStateUnavailable, "%w", err)
	}
	if err := syscall.Flock(int(s.lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return nil, fmt.Errorf("queue: lock the state directory, which another run may hold: %w", err)
	}
	bound, err := s.bound(route)
	if err != nil {
		return nil, err
	}
	for _, name := range layout() {
		if err := s.makeDirectory(name); err != nil {
			return nil, fmt.Errorf("queue: %w", err)
		}
	}
	if err := s.sync("."); err != nil {
		return nil, fmt.Errorf("queue: %w", err)
	}
	if !bound {
		if err := s.write(".", routeFile, []byte(route)); err != nil {
			return nil, fmt.Errorf("queue: %w", err)
		}
	}
	if s.records, err = readRecords(root); err != nil {
		return nil, fmt.Errorf("queue: %w", err)
	}
	return s, nil
}

// bound reports whether the directory says it belongs to the route. It refuses
// one that belongs to another, and one with records that belongs to none.
func (s *store) bound(route authorization.Route) (bool, error) {
	data, err := readState(s.root, routeFile)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		for _, dir := range []string{recordsDir, packagesDir} {
			names, err := list(s.root, dir)
			if err != nil {
				return false, refuse(CodeStateUnavailable, "%w", err)
			}
			if len(names) != 0 {
				return false, refuse(CodeStateUnavailable, "the state directory holds packages and names no route")
			}
		}
		return false, nil
	case err != nil:
		return false, refuse(CodeStateUnavailable, "the route of the state directory: %w", err)
	case string(data) != string(route):
		return false, refuse(CodeStateUnavailable, "the state directory does not belong to the route %s", route)
	}
	return true, nil
}

func (s *store) close() error {
	var errs []error
	if s.lock != nil {
		errs = append(errs, s.lock.Close()) // releases the lock
	}
	return errors.Join(append(errs, s.root.Close())...)
}

// full is the path of a file of the state directory, for what works by path.
func (s *store) full(rel string) string { return s.path + "/" + rel }

func (s *store) makeDirectory(name string) error {
	if err := s.root.Mkdir(name, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return fmt.Errorf("make %s: %w", name, err)
	}
	info, err := s.root.Lstat(name)
	if err != nil {
		return fmt.Errorf("look at %s: %w", name, err)
	}
	if !info.IsDir() {
		return fmt.Errorf("%s is not a directory", name)
	}
	return nil
}

// sync makes a directory's entries durable.
func (s *store) sync(dir string) error {
	f, err := s.root.Open(dir)
	if err != nil {
		return fmt.Errorf("sync %s: %w", dir, err)
	}
	if err := errors.Join(f.Sync(), f.Close()); err != nil {
		return fmt.Errorf("sync %s: %w", dir, err)
	}
	return nil
}

// write puts data under the name in dir: complete and durable, or not at all.
func (s *store) write(dir, name string, data []byte) (err error) {
	temporary := dir + "/." + name + ".tmp"
	if err := s.remove(temporary); err != nil {
		return err
	}
	f, err := s.root.OpenFile(temporary, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("write %s: %w", name, err)
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if err := errors.Join(err, f.Close()); err != nil {
		return fmt.Errorf("write %s: %w", name, err)
	}
	if err := s.root.Rename(temporary, dir+"/"+name); err != nil {
		return fmt.Errorf("write %s: %w", name, err)
	}
	return s.sync(dir)
}

func (s *store) writeJSON(dir, name string, v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return fmt.Errorf("encode %s: %w", name, err)
	}
	return s.write(dir, name, data)
}

// remove removes the name if it holds something. It does not sync.
func (s *store) remove(rel string) error {
	if err := s.root.Remove(rel); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("remove %s: %w", rel, err)
	}
	return nil
}

// drop removes a file durably.
func (s *store) drop(dir, name string) error {
	if err := s.remove(dir + "/" + name); err != nil {
		return err
	}
	return s.sync(dir)
}

// lookup returns what the name holds, a link not followed, or nil if nothing.
func (s *store) lookup(rel string) (fs.FileInfo, error) {
	info, err := s.root.Lstat(rel)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("look at %s: %w", rel, err)
	}
	return info, nil
}

// put records a package under its transfer id.
func (s *store) put(id string, rec record) error {
	if err := s.writeJSON(recordsDir, id+".json", rec); err != nil {
		return err
	}
	s.records[id] = rec
	return nil
}

func (s *store) forget(id string) error {
	if err := s.drop(recordsDir, id+".json"); err != nil {
		return err
	}
	delete(s.records, id)
	return nil
}

// packagePath is where the bytes of a recorded package are.
func packagePath(id string) string { return packagesDir + "/" + id + ".pkg" }

// quarantined records an entry as quarantined. It replaces no record.
func (s *store) quarantined(stored string, name, code string) error {
	there, err := s.lookup(quarantineDir + "/" + stored + ".json")
	if err != nil {
		return err
	}
	if there != nil {
		return fmt.Errorf("%q already has a quarantine record", stored)
	}
	return s.writeJSON(quarantineDir, stored+".json", verdict{Name: []byte(name), Code: code})
}

// The endings of the stored names that this package chooses. The adapter's end
// in ".quarantined".
const (
	// suffixRefused is an entry the gateway moved out of the way itself.
	suffixRefused = "refused"
	// suffixUnsent is a file taken out of the queue.
	suffixUnsent = "unsent"
	// suffixMissing is the name of the record of a queued file that is gone.
	suffixMissing = "missing"
)

// freeStored returns a stored name that nothing has. It begins with the name of
// a package, or with "entry": any other name may be hostile or too long.
func (s *store) freeStored(name, suffix string) (string, error) {
	start := "entry"
	if _, err := cds.ParsePackageName(name); err == nil {
		start = name
	}
next:
	for n := 1; n <= maxStored; n++ {
		stored := fmt.Sprintf("%s.%d.%s", start, n, suffix)
		for _, rel := range []string{
			refusedDir + "/" + stored,
			quarantineDir + "/" + stored + ".json",
			namesDir + "/" + stored + ".json",
		} {
			there, err := s.lookup(rel)
			if err != nil {
				return "", err
			}
			if there != nil {
				continue next
			}
		}
		return stored, nil
	}
	return "", errors.New("no free name in the quarantine")
}

// storedPackage reads a stored name that begins with a package's name.
func storedPackage(stored string) (name, suffix string, ok bool) {
	parts := strings.Split(stored, ".")
	if len(parts) != 4 {
		return "", "", false
	}
	name = parts[0] + "." + parts[1]
	if _, err := cds.ParsePackageName(name); err != nil {
		return "", "", false
	}
	return name, parts[3], true
}

// list returns the names in a directory, in ascending byte order. A directory
// that is not there holds none.
func list(root *os.Root, dir string) (names []string, err error) {
	f, err := root.Open(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("list %s: %w", dir, err)
	}
	return sortedNames(f)
}

// readRegular returns the content of the regular file under the name, which is
// not followed if it is a link, up to one byte more than limit.
func readRegular(root *os.Root, rel string, limit uint64) (data []byte, err error) {
	// Without O_NONBLOCK, opening a pipe nobody writes to would not return.
	f, err := root.OpenFile(rel, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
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
	return io.ReadAll(io.LimitReader(f, int64(min(limit, wire.ParserCeiling))+1))
}

// readState reads one of the gateway's own small files.
func readState(root *os.Root, rel string) ([]byte, error) {
	data, err := readRegular(root, rel, maxStateFile)
	if err != nil {
		return nil, err
	}
	if len(data) > maxStateFile {
		return nil, fmt.Errorf("%s is longer than %d bytes", rel, maxStateFile)
	}
	return data, nil
}

// decodeStrict reads exactly one JSON object with no unknown member.
func decodeStrict(data []byte, into any) error {
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err := d.Decode(into); err != nil {
		return err
	}
	if _, err := d.Token(); !errors.Is(err, io.EOF) {
		return errors.New("something follows the object")
	}
	return nil
}

// recordNames are the names of the records in dir: ".json" files. What a killed
// run left of a write begins with a dot and is no record.
func recordNames(root *os.Root, dir string) ([]string, error) {
	names, err := list(root, dir)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, name := range names {
		if strings.HasPrefix(name, ".") {
			continue
		}
		stem, ok := strings.CutSuffix(name, ".json")
		if !ok {
			return nil, fmt.Errorf("%s holds %q, which is no record", dir, name)
		}
		out = append(out, stem)
	}
	return out, nil
}

// readRecords reads every package record. One that is not whole and in its form
// is an error: what it says about a transfer id cannot be guessed.
func readRecords(root *os.Root) (map[string]record, error) {
	ids, err := recordNames(root, recordsDir)
	if err != nil {
		return nil, err
	}
	out := make(map[string]record, len(ids))
	for _, id := range ids {
		data, err := readState(root, recordsDir+"/"+id+".json")
		if errors.Is(err, fs.ErrNotExist) {
			continue // removed since it was listed: status takes no lock
		}
		if err != nil {
			return nil, fmt.Errorf("record %q: %w", id, err)
		}
		var rec record
		if err := decodeStrict(data, &rec); err != nil {
			return nil, fmt.Errorf("record %q: %w", id, err)
		}
		if err := rec.check(id); err != nil {
			return nil, fmt.Errorf("record %q: %w", id, err)
		}
		out[id] = rec
	}
	return out, nil
}

func (rec record) check(id string) error {
	if _, err := cds.ParseTransferID(id); err != nil {
		return errors.New("the name is no transfer id")
	}
	if len(rec.Digest) != 2*crypto.DigestSize || strings.Trim(rec.Digest, "0123456789abcdef") != "" {
		return errors.New("no digest")
	}
	if rec.Size < 1 || rec.Size > wire.ParserCeiling {
		return errors.New("no size")
	}
	switch {
	case (rec.State == stateQueued || rec.State == stateAcknowledged) && rec.Code == "":
	case rec.State == stateHeld && (rec.Code == CodeConflict || rec.Code == CodeInconsistent):
	default:
		return errors.New("no state")
	}
	return nil
}

func readVerdicts(root *os.Root) ([]verdict, error) {
	stored, err := recordNames(root, quarantineDir)
	if err != nil {
		return nil, err
	}
	var out []verdict
	for _, name := range stored {
		data, err := readState(root, quarantineDir+"/"+name+".json")
		if err != nil {
			return nil, fmt.Errorf("quarantine record %q: %w", name, err)
		}
		var v verdict
		if err := decodeStrict(data, &v); err != nil {
			return nil, fmt.Errorf("quarantine record %q: %w", name, err)
		}
		if len(v.Name) == 0 || v.Code == "" {
			return nil, fmt.Errorf("quarantine record %q: no name or no code", name)
		}
		out = append(out, v)
	}
	return out, nil
}
