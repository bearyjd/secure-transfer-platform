package audit

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
)

// What retire may remove from and write to is marked (docs/ACCEPTANCE.md
// section 9.6; provisional, docs/requests/T-005.md item 24): the directory is
// told what it is for, and is not taken for it because it is not the ledger the
// run was given. Nothing here makes a marker, and a ledger is never marked.
const (
	// InboxMarker is the name of the file that marks an inbox that retire may
	// remove from.
	InboxMarker = ".retire-inbox"
	// ArchiveMarker is the name of the file that marks an archive that retire
	// may write to.
	ArchiveMarker = ".retire-archive"
)

// ErrNotMarked reports a directory that is not marked for what retire would do
// in it.
var ErrNotMarked = errors.New("the directory is not marked for this use by retire")

// CheckMarkers reports whether inbox and archive are marked as Retire requires
// them to be: ErrNotMarked, wrapped, where one is not, and another error where
// it cannot be told. It changes nothing.
func CheckMarkers(inbox, archive string) (err error) {
	from, err := os.OpenRoot(inbox)
	if err != nil {
		return fmt.Errorf("audit: look at the inbox: %w", err)
	}
	defer func() { err = errors.Join(err, from.Close()) }()
	to, err := os.OpenRoot(archive)
	if err != nil {
		return fmt.Errorf("audit: look at the archive: %w", err)
	}
	defer func() { err = errors.Join(err, to.Close()) }()
	return checkMarkers(from, to)
}

func checkMarkers(inbox, archive *os.Root) error {
	if err := marked(inbox, InboxMarker, ArchiveMarker); err != nil {
		return fmt.Errorf("audit: the inbox: %w", err)
	}
	if err := marked(archive, ArchiveMarker, InboxMarker); err != nil {
		return fmt.Errorf("audit: the archive: %w", err)
	}
	return nil
}

// marked requires a regular file, not a link, under the name own, and nothing
// at all under the name other.
func marked(dir *os.Root, own, other string) error {
	info, err := dir.Lstat(own)
	if errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("no %s: %w", own, ErrNotMarked)
	}
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file: %w", own, ErrNotMarked)
	}
	switch _, err := dir.Lstat(other); {
	case err == nil:
		return fmt.Errorf("it has %s as well: %w", other, ErrNotMarked)
	case errors.Is(err, fs.ErrNotExist):
		return nil
	default:
		return err
	}
}
