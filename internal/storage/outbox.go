package storage

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sync"
)

// The names of the outbox (docs/ACCEPTANCE.md section 7.6).
const (
	entrySuffix = ".promote"
	entryPkg    = "package.pkg"
	entryRcpt   = "receipt.cose"
	// outboxTemp begins the temporary names of an entry being made. Only names
	// that begin so are ever removed.
	outboxTemp = ".stp-receiver-"
)

// Outbox is where LOW-DROP leaves collected packages for promotion. Entries
// are made whole and are never changed or removed here.
type Outbox struct {
	dir string
	mu  sync.Mutex
}

// OpenOutbox opens the directory, which must exist, and removes what an
// earlier process left half made. The caller holds the state directory that
// goes with it, so no other receiver is making an entry.
func OpenOutbox(dir string) (*Outbox, error) {
	if err := requireDir(dir); err != nil {
		return nil, fmt.Errorf("storage: outbox: %w", err)
	}
	if err := removeEntries(dir, outboxTemp); err != nil {
		return nil, fmt.Errorf("storage: outbox: %w", err)
	}
	if err := syncDir(dir); err != nil {
		return nil, fmt.Errorf("storage: outbox: %w", err)
	}
	return &Outbox{dir: dir}, nil
}

// Put sees that the entry of a collected package is there, durably. A missing
// one appears complete, by one rename. One that is there must hold exactly this
// package and this receipt; it is left as it is, and anything else is an error.
func (o *Outbox) Put(id string, pkg, receipt []byte) error {
	if !transferID.MatchString(id) || len(pkg) == 0 || len(receipt) == 0 || len(receipt) > maxRecord {
		return errors.New("storage: outbox: bad arguments")
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	final := filepath.Join(o.dir, id+entrySuffix)
	_, err := os.Lstat(final)
	switch {
	case err == nil:
		if err := checkEntry(final, pkg, receipt); err != nil {
			return fmt.Errorf("storage: outbox entry: %w", err)
		}
		// It may have been renamed just before a kill.
		if err := syncDir(o.dir); err != nil {
			return fmt.Errorf("storage: outbox: %w", err)
		}
		return nil
	case !errors.Is(err, fs.ErrNotExist):
		return fmt.Errorf("storage: outbox entry: %w", err)
	}
	if err := o.make(final, pkg, receipt); err != nil {
		return fmt.Errorf("storage: outbox entry: %w", err)
	}
	return nil
}

func (o *Outbox) make(final string, pkg, receipt []byte) (err error) {
	temp, err := os.MkdirTemp(o.dir, outboxTemp+"*")
	if err != nil {
		return err
	}
	// After the rename there is nothing under this name.
	defer func() { err = errors.Join(err, os.RemoveAll(temp)) }()
	if err := writeSynced(filepath.Join(temp, entryPkg), pkg); err != nil {
		return err
	}
	if err := writeSynced(filepath.Join(temp, entryRcpt), receipt); err != nil {
		return err
	}
	if err := syncDir(temp); err != nil {
		return err
	}
	if err := os.Rename(temp, final); err != nil {
		return err
	}
	return syncDir(o.dir)
}

func checkEntry(dir string, pkg, receipt []byte) error {
	if err := requireDir(dir); err != nil {
		return err
	}
	names, err := list(dir)
	if err != nil {
		return err
	}
	slices.Sort(names)
	if !slices.Equal(names, []string{entryPkg, entryRcpt}) {
		return errors.New("it does not hold exactly the package and the receipt")
	}
	for name, want := range map[string][]byte{entryPkg: pkg, entryRcpt: receipt} {
		got, err := readFile(filepath.Join(dir, name), len(want))
		if err != nil {
			return err
		}
		if !bytes.Equal(got, want) {
			return fmt.Errorf("%s is not the collected one", name)
		}
	}
	return nil
}
