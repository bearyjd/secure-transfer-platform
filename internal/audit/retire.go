package audit

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"

	"github.com/bearyjd/secure-transfer-platform/internal/authorization/wire"
	"github.com/bearyjd/secure-transfer-platform/internal/fileio"
)

// Retiring moves batches that the authoritative state holds out of an inbox
// into an archive (docs/ACCEPTANCE.md section 9.6; provisional,
// docs/requests/T-005.md item 24). It judges no receipt and records none: what
// the state holds is asked of the caller. Nothing reads the archive as
// evidence.
//
// The layout of the archive:
//
//	<archive>/<digest>.receipts
//
// Each file is the bytes of one batch as they were read from the inbox and
// checked, under the name it had there. A file appears under that name only
// when it is complete, and is never rewritten. Names beginning with a dot are
// unfinished writes and mean nothing, but for ArchiveMarker.

// The codes of an inbox entry that is kept, beside those of an entry that is
// not a batch.
const (
	// NotImported: the state does not hold every receipt of the batch.
	NotImported wire.Code = "NOT_IMPORTED"
	// ArchiveConflict: the archive has something else under the batch's name.
	ArchiveConflict wire.Code = "ARCHIVE_CONFLICT"
)

const (
	// unfinishedRetire begins the name of a batch that is being written to the
	// archive.
	unfinishedRetire = ".retiring-"
	archiveFileMode  = 0o600
)

// Kept is an entry of the inbox that was not retired.
type Kept struct {
	// Position is the entry's, as WalkInbox counts.
	Position int
	// Code is the first check that failed.
	Code wire.Code
}

// Retire reads the inbox as WalkInbox does, with its limits, and moves to the
// archive every entry that is a well-formed batch of which held reports true.
// held is asked once for each such batch, with its envelopes, which nobody has
// judged: it says whether the authoritative state holds every one of them
// (Ledger.Holds). Every other entry is kept as it is, with the code of the
// first check that fails: InboxLimit, the code of an entry that is not a
// batch, NotImported, or ArchiveConflict where the archive has anything under
// the entry's name but a regular file with the same bytes. kept is in the order
// of the positions. ignored counts the names beginning with a dot, which are
// left alone.
//
// The inbox must be marked with InboxMarker alone and the archive with
// ArchiveMarker alone (ErrNotMarked). The archive is locked for the whole run:
// a second run on it is an error.
//
// An entry is moved in two steps. The bytes that were read and checked are
// written to the archive under the entry's name, complete or not at all, and
// put on storage; the archive's file under the name is read again, found to be
// those bytes and put on storage; then the name is removed from the inbox. A run that stops
// between the two leaves the batch in both, and the next run removes it from
// the inbox. Where the archive has the same bytes already, nothing is written
// there.
//
// An error is a directory that is not one (a link to one included, however
// its name is written) or cannot be read, the same directory given as both, a file that cannot be read,
// written or removed, or the error of held. Entries retired before an error
// stay retired; retired and kept are not meaningful with one.
func Retire(inbox, archive string, held func(envelopes [][]byte) (bool, error)) (retired int, kept []Kept, ignored int, err error) {
	if held == nil {
		return 0, nil, 0, errors.New("audit: retire: no way to ask what the state holds")
	}
	// The path that is looked at is the path that is opened: with a trailing
	// separator or a final "." element, the system follows a link that Lstat
	// would otherwise report as one.
	inbox, archive = filepath.Clean(inbox), filepath.Clean(archive)
	to, err := openArchive(inbox, archive)
	if err != nil {
		return 0, nil, 0, err
	}
	defer func() {
		if closeErr := to.Close(); closeErr != nil && err == nil {
			retired, kept, ignored, err = 0, nil, 0, fmt.Errorf("audit: retire: %w", closeErr)
		}
	}()
	from, err := openInbox(inbox)
	if err != nil {
		return 0, nil, 0, err
	}
	defer func() {
		if closeErr := from.Close(); closeErr != nil && err == nil {
			retired, kept, ignored, err = 0, nil, 0, fmt.Errorf("audit: retire: %w", closeErr)
		}
	}()
	// What is checked is what is acted on: the directories that are open.
	if err := checkMarkers(from, to); err != nil {
		return 0, nil, 0, fmt.Errorf("audit: retire: %w", err)
	}
	lock, err := lockDirectory(to)
	if err != nil {
		return 0, nil, 0, fmt.Errorf("audit: retire: lock the archive: %w", err)
	}
	defer func() {
		if closeErr := lock.Close(); closeErr != nil && err == nil {
			retired, kept, ignored, err = 0, nil, 0, fmt.Errorf("audit: retire: %w", closeErr)
		}
	}()
	ignored, err = walkRoot(from, func(root *os.Root, position int, name string, data []byte, entry InboxEntry) error {
		code := entry.Refused
		if code == "" {
			has, err := held(entry.Envelopes)
			if err != nil {
				return fmt.Errorf("audit: retire: %w", err)
			}
			if !has {
				code = NotImported
			}
		}
		if code == "" {
			var err error
			if code, err = store(to, name, data); err != nil {
				return fmt.Errorf("audit: retire: write the archive: %w", err)
			}
		}
		if code != "" {
			kept = append(kept, Kept{Position: position, Code: code})
			return nil
		}
		// The archive has the batch on storage. Whatever the name holds now
		// goes: a batch's name says what its bytes are, so nothing else under
		// it is a batch.
		if err := root.Remove(name); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("audit: retire: remove an entry of the inbox: %w", err)
		}
		retired++
		return nil
	})
	// The names that were removed are put on storage whether or not the walk
	// went on to its end.
	if retired > 0 {
		if syncErr := fileio.SyncDir(inbox); syncErr != nil && err == nil {
			err = fmt.Errorf("audit: retire: the inbox: %w", syncErr)
		}
	}
	if err != nil {
		return 0, nil, 0, err
	}
	return retired, kept, ignored, nil
}

// openArchive opens the archive, which must be an existing directory, not a
// link, and not the inbox.
func openArchive(inbox, archive string) (*os.Root, error) {
	info, err := os.Lstat(archive)
	if err != nil {
		return nil, fmt.Errorf("audit: retire: the archive: %w", err)
	}
	if !info.IsDir() {
		return nil, errors.New("audit: retire: the archive is not a directory, or is a link")
	}
	// An archive that is the inbox would have every batch "there already", and
	// removing the entry would then remove the only copy.
	from, err := os.Lstat(inbox)
	if err != nil {
		return nil, fmt.Errorf("audit: read the inbox: %w", err)
	}
	if os.SameFile(info, from) {
		return nil, errors.New("audit: retire: the archive is the inbox")
	}
	root, err := os.OpenRoot(archive)
	if err != nil {
		return nil, fmt.Errorf("audit: retire: the archive: %w", err)
	}
	// What was opened is the directory that was looked at.
	if opened, statErr := root.Stat("."); statErr != nil || !os.SameFile(info, opened) {
		return nil, errors.Join(errors.New("audit: retire: the archive was replaced while it was opened"), root.Close())
	}
	return root, nil
}

// lockDirectory takes the lock of an opened directory, which closing what it
// returns gives up. It does not wait: where another has the lock, it is an
// error.
func lockDirectory(dir *os.Root) (*os.File, error) {
	d, err := dir.Open(".")
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(d.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return nil, errors.Join(fmt.Errorf("another run may hold it: %w", err), d.Close())
	}
	return d, nil
}

// store has the archive hold data under name, on storage, and returns only
// when it does: whoever wrote the file under the name, it is read again, found
// to be data and put on storage. Where the archive has those bytes under the
// name already, that file is left as it is. Where it has anything else there, store returns
// ArchiveConflict and has changed nothing.
func store(archive *os.Root, name string, data []byte) (code wire.Code, err error) {
	// What a run that stopped left behind is not a batch.
	temp := unfinishedRetire + name
	if err := archive.Remove(temp); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return "", err
	}
	f, err := archive.OpenFile(temp, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, archiveFileMode)
	if err != nil {
		return "", err
	}
	defer func() {
		if removeErr := archive.Remove(temp); removeErr != nil && err == nil {
			code, err = "", removeErr
		}
	}()
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return "", err
	}
	// A link, unlike a rename, fails where the name is taken.
	if err := archive.Link(temp, name); err != nil && !errors.Is(err, fs.ErrExist) {
		return "", err
	}
	// The name counts only if what has it is the batch: what this run linked
	// there, or what was there before, as a run that stopped leaves it.
	same, err := archived(archive, name, data)
	if err != nil {
		return "", err
	}
	if !same {
		return ArchiveConflict, nil
	}
	return "", syncRoot(archive)
}

// archived reports whether the archive has a regular file under name, not a
// link, that holds exactly data, and has such a file put on storage. It follows
// no link and reads no more than data is long, and one byte.
func archived(archive *os.Root, name string, data []byte) (same bool, err error) {
	info, err := archive.Lstat(name)
	if err != nil {
		return false, err
	}
	if !info.Mode().IsRegular() {
		return false, nil
	}
	// Without O_NONBLOCK, opening a pipe nobody writes to would not return;
	// without O_NOFOLLOW, the name could be changed into a link after it was
	// looked at.
	f, err := archive.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.ENXIO) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer func() {
		if closeErr := f.Close(); closeErr != nil && err == nil {
			same, err = false, closeErr
		}
	}()
	opened, err := f.Stat()
	if err != nil {
		return false, err
	}
	if !opened.Mode().IsRegular() || opened.Size() != int64(len(data)) {
		return false, nil
	}
	there, err := io.ReadAll(io.LimitReader(f, int64(len(data))+1))
	if err != nil {
		return false, err
	}
	if !bytes.Equal(there, data) {
		return false, nil
	}
	// A file that another wrote, by hand for one, may not be on storage yet.
	if err := f.Sync(); err != nil {
		return false, err
	}
	return true, nil
}

// syncRoot has the names in an opened directory put on storage.
func syncRoot(root *os.Root) error {
	d, err := root.Open(".")
	if err != nil {
		return fmt.Errorf("open a directory to sync it: %w", err)
	}
	err = d.Sync()
	if closeErr := d.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return fmt.Errorf("sync a directory: %w", err)
	}
	return nil
}
