package storage

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/bearyjd/secure-transfer-platform/internal/fileio"
)

// The files of an entry: one package and its receipt, as the outbox and an
// export hold them (docs/ACCEPTANCE.md sections 7.6 and 12.2).
const (
	entryPkg  = "package.pkg"
	entryRcpt = "receipt.cose"
	// exportTemp begins the temporary name of an export being made.
	exportTemp = ".stp-export-"
)

// ErrUnsynced reports an entry that has its name but is not known to be stored
// durably.
var ErrUnsynced = errors.New("the entry is made but may not be stored")

// Export makes the directory out with exactly the package and the receipt,
// complete, by one rename from a name beside it. The directory that is to hold
// it must exist. The caller has seen that out names nothing; what is a file, a
// link or a directory at that name by now is not replaced, except for an empty
// directory made in the instant before the rename. Whoever may write beside
// out is trusted. Nothing of what the files say is judged here.
func Export(out string, pkg, receipt []byte) error {
	final := strings.TrimRight(out, string(filepath.Separator))
	// Split and not filepath.Dir or Join, which drop ".." before the system
	// can follow a link.
	parent, name := filepath.Split(final)
	if name == "" || name == "." || name == ".." || len(pkg) == 0 || len(receipt) == 0 {
		return errors.New("storage: export: bad arguments")
	}
	if parent == "" {
		parent = "."
	}
	if err := makeEntry(parent, exportTemp, final, pkg, receipt); err != nil {
		return fmt.Errorf("storage: export: %w", err)
	}
	return nil
}

// makeEntry makes the directory final, which lies in parent, from a temporary
// directory there whose name begins with prefix. Its modes are those of the
// state whatever the umask says.
func makeEntry(parent, prefix, final string, pkg, receipt []byte) (err error) {
	temp, err := os.MkdirTemp(parent, prefix+"*")
	if err != nil {
		return err
	}
	// After the rename there is nothing under this name.
	defer func() { err = errors.Join(err, os.RemoveAll(temp)) }()
	if err := os.Chmod(temp, dirMode); err != nil {
		return err
	}
	for name, data := range map[string][]byte{entryPkg: pkg, entryRcpt: receipt} {
		path := filepath.Join(temp, name)
		if err := writeSynced(path, data); err != nil {
			return err
		}
		if err := os.Chmod(path, fileMode); err != nil {
			return err
		}
	}
	if err := fileio.SyncDir(temp); err != nil {
		return err
	}
	if err := os.Rename(temp, final); err != nil {
		return err
	}
	if err := fileio.SyncDir(parent); err != nil {
		return errors.Join(ErrUnsynced, err)
	}
	return nil
}
