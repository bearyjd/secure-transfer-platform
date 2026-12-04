package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/bearyjd/secure-transfer-platform/internal/audit"
)

// importLine is the line of an import: the receipts it recorded, the entries it
// refused, and the number of names it left alone (section 9.4). The position
// of each is that of an entry of the inbox, not of a receipt. No file name is
// in it.
type importLine struct {
	Accepted []acceptedReceipt `json:"accepted"`
	Refused  []refusedReceipt  `json:"refused"`
	Ignored  int               `json:"ignored"`
}

// exitStatus is 3 if any entry was refused.
func (i importLine) exitStatus() int {
	if len(i.Refused) > 0 {
		return exitRefused
	}
	return exitDone
}

// importReceipts takes the receipts that sync left in an inbox into the state.
// It is offline: it reads no key that signs and opens no connection, and it
// never writes to or removes anything in the inbox. Its checks of the whole run,
// in order, each of which changes nothing (docs/requests/F1.md, provisional):
//
//	CONFIG_INVALID      the appliance file
//	STATE_UNAVAILABLE   --state or --inbox is not an existing directory, or is a link
//	STATE_INVALID       a record or a receipt in the state does not verify
//
// Then each entry of the inbox is taken or refused on its own (audit.WalkInbox
// and Ledger.RecordAll). A refused entry changes nothing and does not make the
// state invalid. An error after some entries were recorded leaves them
// recorded.
func importReceipts(a importArgs) (any, error) {
	config, err := loadConfig(a.appliance)
	if err != nil {
		return nil, err
	}
	// The path that is looked at is the path that is opened: with a trailing
	// separator or a final "." element, the system follows a link that Lstat
	// would otherwise report as one.
	a.state, a.inbox = filepath.Clean(a.state), filepath.Clean(a.inbox)
	if err := plainDirectory(a.state, "the state directory"); err != nil {
		return nil, err
	}
	if err := plainDirectory(a.inbox, "the inbox"); err != nil {
		return nil, err
	}
	state, err := openStore(a.state)
	if err != nil {
		return nil, err
	}
	_, ledger, err := state.accounts(config)
	if err != nil {
		return nil, err
	}
	line := importLine{Accepted: []acceptedReceipt{}, Refused: []refusedReceipt{}}
	// One entry at a time: what an entry holds is dropped before the next is read.
	line.Ignored, err = audit.WalkInbox(a.inbox, func(position int, entry audit.InboxEntry) error {
		code := entry.Refused
		if code == "" {
			verdicts, refusedWith, err := ledger.RecordAll(entry.Envelopes)
			if err != nil {
				return err
			}
			code = refusedWith
			for _, v := range verdicts {
				if v.New {
					line.Accepted = append(line.Accepted, acceptedReceipt{
						Position:   position,
						TransferID: v.Receipt.TransferID.String(),
						Collection: v.Receipt.Collection,
						Outcome:    v.Receipt.Outcome,
					})
				}
			}
		}
		if code != "" {
			line.Refused = append(line.Refused, refusedReceipt{Position: position, Code: code})
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("import: %w", err)
	}
	return line, nil
}

// plainDirectory refuses, with STATE_UNAVAILABLE, a path that is not an
// existing directory, a link to one included. The message holds no name.
func plainDirectory(path, what string) error {
	info, err := os.Lstat(path)
	if err != nil {
		var pathErr *fs.PathError
		if errors.As(err, &pathErr) {
			err = pathErr.Err
		}
		return refuse(stateUnavailable, "%s: %v", what, err)
	}
	if !info.IsDir() {
		return refuse(stateUnavailable, "%s is not a directory, or is a link", what)
	}
	return nil
}
