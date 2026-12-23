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

	"github.com/bearyjd/secure-transfer-platform/internal/fileio"
)

// The names of the outbox (docs/ACCEPTANCE.md section 7.6).
const (
	entrySuffix = ".promote"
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
	if err := fileio.SyncDir(dir); err != nil {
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
		if err := fileio.SyncDir(o.dir); err != nil {
			return fmt.Errorf("storage: outbox: %w", err)
		}
		return nil
	case !errors.Is(err, fs.ErrNotExist):
		return fmt.Errorf("storage: outbox entry: %w", err)
	}
	if err := makeEntry(o.dir, outboxTemp, final, pkg, receipt); err != nil {
		return fmt.Errorf("storage: outbox entry: %w", err)
	}
	return nil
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
