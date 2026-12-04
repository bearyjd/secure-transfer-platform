package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"

	"github.com/bearyjd/secure-transfer-platform/internal/audit"
	"github.com/bearyjd/secure-transfer-platform/internal/authorization/wire"
)

// receiptsDir is the directory of the state that holds the ledger of
// internal/audit, which describes it.
const receiptsDir = "receipts"

// retireLine is the line of a retire: the number of entries it moved to the
// archive, the entries it kept, each with the code of the check that kept it,
// and the number of names it left alone (section 9.6). No file name is in it.
type retireLine struct {
	Retired int         `json:"retired"`
	Kept    []keptEntry `json:"kept"`
	Ignored int         `json:"ignored"`
}

type keptEntry struct {
	Position int       `json:"position"`
	Code     wire.Code `json:"code"`
}

// exitStatus is 3 if any entry was kept.
func (r retireLine) exitStatus() int {
	if len(r.Kept) > 0 {
		return exitRefused
	}
	return exitDone
}

// retire moves the batches that import has taken out of an inbox into an
// archive. It is offline: it reads no key that signs and opens no connection.
// It writes nothing under --state, records no receipt and judges none. Its
// checks of the whole run, in order, each of which changes nothing
// (docs/requests/T-005.md item 24, provisional):
//
//	CONFIG_INVALID      the appliance file
//	STATE_UNAVAILABLE   --state, --inbox or --archive is not an existing directory,
//	                    or is a link; or --archive is the directory of --inbox, of
//	                    --state or of its receipts
//	STATE_INVALID       a record or a receipt in the state does not verify
//
// Then each entry of the inbox is retired or kept on its own (audit.Retire):
// one goes only where it is a batch of which the state holds every receipt.
// An error after some entries were retired leaves them retired.
func retire(a retireArgs) (any, error) {
	config, err := loadConfig(a.appliance)
	if err != nil {
		return nil, err
	}
	if err := plainDirectory(a.state, "the state directory"); err != nil {
		return nil, err
	}
	if err := plainDirectory(a.inbox, "the inbox"); err != nil {
		return nil, err
	}
	if err := plainDirectory(a.archive, "the archive"); err != nil {
		return nil, err
	}
	for _, other := range []struct{ path, what string }{
		{a.inbox, "the inbox"},
		{a.state, "the state directory"},
		{within(a.state, receiptsDir), "the receipts of the state"},
	} {
		same, err := sameDirectory(a.archive, other.path)
		if err != nil {
			return nil, fmt.Errorf("retire: %w", err)
		}
		if same {
			return nil, refuse(stateUnavailable, "the archive is %s", other.what)
		}
	}
	state, err := openStore(a.state)
	if err != nil {
		return nil, err
	}
	_, ledger, err := state.accounts(config)
	if err != nil {
		return nil, err
	}
	retired, kept, ignored, err := audit.Retire(a.inbox, a.archive, ledger.Holds)
	if err != nil {
		return nil, fmt.Errorf("retire: %w", err)
	}
	line := retireLine{Retired: retired, Kept: make([]keptEntry, 0, len(kept)), Ignored: ignored}
	for _, k := range kept {
		line.Kept = append(line.Kept, keptEntry{Position: k.Position, Code: k.Code})
	}
	return line, nil
}

// sameDirectory reports whether two paths name one file. A second path that
// names nothing is not the first.
func sameDirectory(path, other string) (bool, error) {
	first, err := os.Stat(path)
	if err != nil {
		return false, fmt.Errorf("look at a directory: %w", err)
	}
	second, err := os.Stat(other)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("look at a directory: %w", err)
	}
	return os.SameFile(first, second), nil
}
