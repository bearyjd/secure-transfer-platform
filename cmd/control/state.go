package main

import (
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"

	"github.com/bearyjd/secure-transfer-platform/internal/audit"
	"github.com/bearyjd/secure-transfer-platform/internal/authorization"
	"github.com/bearyjd/secure-transfer-platform/internal/authorization/wire"
	"github.com/bearyjd/secure-transfer-platform/internal/fileio"
	"github.com/bearyjd/secure-transfer-platform/internal/receipts"
)

const (
	stateUnavailable wire.Code = "STATE_UNAVAILABLE"
	unknownTransfer  wire.Code = "UNKNOWN_TRANSFER"
)

// The layout of the state directory (provisional, docs/requests/T-060.md):
//
//	<state>/issued/<transfer-id>.authorization
//	<state>/receipts/
//
// Each file holds the bytes of one signed authorization this CONTROL issued,
// and is the whole record of it. A file appears under that name only when it is
// complete, and is never rewritten. Names beginning with a dot are unfinished
// writes and mean nothing. The receipts directory is the ledger of
// internal/audit, which describes it.
//
// The records hold the five Ws in clear (synthetic data only, D-13). Retention
// is not designed (D-26, open): nothing here removes a record.
const (
	issuedDir    = "issued"
	recordSuffix = ".authorization"
)

// store is the state directory.
type store struct{ dir string }

// openStore refuses, with STATE_UNAVAILABLE, a state directory that is not an
// existing directory. It changes nothing.
func openStore(dir string) (store, error) {
	info, err := os.Stat(dir)
	if err != nil {
		return store{}, refuse(stateUnavailable, "the state directory: %v", err)
	}
	if !info.IsDir() {
		return store{}, refuse(stateUnavailable, "the state path is not a directory")
	}
	return store{dir: dir}, nil
}

// record puts the signed authorization of the transfer on storage, and returns
// only when it is there. It never replaces a record: an id that has one is a
// fault.
func (s store) record(id authorization.TransferID, envelope []byte) (err error) {
	records := within(s.dir, issuedDir)
	if err := os.Mkdir(records, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return fmt.Errorf("record the authorization: %w", err)
	}
	info, err := os.Lstat(records)
	if err != nil {
		return fmt.Errorf("record the authorization: %w", err)
	}
	if !info.IsDir() {
		return errors.New("record the authorization: the record directory is not a directory")
	}
	// Every time, in case an earlier run stopped between making it and this.
	if err := fileio.SyncDir(s.dir); err != nil {
		return fmt.Errorf("record the authorization: %w", err)
	}

	unfinished, err := os.CreateTemp(records, ".unfinished-*")
	if err != nil {
		return fmt.Errorf("record the authorization: %w", err)
	}
	defer func() {
		if removeErr := os.Remove(unfinished.Name()); removeErr != nil && err == nil {
			err = fmt.Errorf("record the authorization: %w", removeErr)
		}
	}()
	_, err = unfinished.Write(envelope)
	if err == nil {
		err = unfinished.Sync()
	}
	if closeErr := unfinished.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return fmt.Errorf("record the authorization: %w", err)
	}
	// A link, unlike a rename, fails where the name is taken.
	if err := os.Link(unfinished.Name(), s.recordPath(id)); err != nil {
		return fmt.Errorf("record the authorization: %w", err)
	}
	if err := fileio.SyncDir(records); err != nil {
		return fmt.Errorf("record the authorization: %w", err)
	}
	return nil
}

// load returns the recorded bytes of a transfer, up to one byte more than a
// signed authorization may have. A transfer without a record is refused with
// UNKNOWN_TRANSFER. The bytes are not verified.
func (s store) load(id authorization.TransferID) ([]byte, error) {
	data, err := fileio.ReadCut(s.recordPath(id), authorization.Limit)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, refuse(unknownTransfer, "this CONTROL has no record of the transfer")
	}
	if err != nil {
		return nil, fmt.Errorf("read the record: %w", err)
	}
	return data, nil
}

// accounts reads and verifies everything the state holds: each issued
// authorization under this CONTROL's own keys, and each recorded receipt under
// the trusted receipt keys and against those authorizations. What does not
// verify is refused with STATE_INVALID: nothing is left out, since a receipt
// left out could hide a conflict. So removing a key a record or a receipt needs
// from the appliance file makes the state unreadable (rotation is D-19, open).
// It writes no file.
func (s store) accounts(config controlConfig) (audit.Issued, *audit.Ledger, error) {
	var issued audit.Issued
	ledger, err := audit.Open(s.dir, config.receiptKeys, func() (found audit.Issued, err error) {
		issued, err = s.issued(config.issuers)
		return issued, err
	})
	if errors.Is(err, audit.ErrInvalid) {
		return nil, nil, refuse(stateInvalid, "%v", err)
	}
	if err != nil {
		return nil, nil, fmt.Errorf("read the state: %w", err)
	}
	return issued, ledger, nil
}

// issued reads every record of an issued authorization. A state without the
// directory of records has issued nothing.
func (s store) issued(issuers wire.KeySet) (audit.Issued, error) {
	found := audit.Issued{}
	records := within(s.dir, issuedDir)
	info, err := os.Lstat(records)
	if errors.Is(err, fs.ErrNotExist) {
		return found, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read the records: %w", err)
	}
	if !info.IsDir() {
		return nil, refuse(stateInvalid, "the record directory is not a directory")
	}
	entries, err := os.ReadDir(records)
	if err != nil {
		return nil, fmt.Errorf("read the records: %w", err)
	}
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasPrefix(name, ".") {
			continue
		}
		text, suffixed := strings.CutSuffix(name, recordSuffix)
		id, ok := parseTransferID(text)
		if !suffixed || !ok || !entry.Type().IsRegular() {
			return nil, refuse(stateInvalid, "%q is not a record", name)
		}
		envelope, err := s.load(id)
		if err != nil {
			return nil, err
		}
		record, err := authorization.VerifyRecord(envelope, issuers)
		if err != nil {
			if _, refused := wire.CodeOf(err); refused {
				return nil, refuse(stateInvalid, "the record %q does not verify: %v", name, err)
			}
			return nil, fmt.Errorf("verify a record: %w", err)
		}
		if record.TransferID != id {
			return nil, refuse(stateInvalid, "the record %q is that of another transfer", name)
		}
		found[receipts.ID(id)] = audit.Authorization{Route: string(record.Route), Digest: record.Digest}
	}
	// A record may have been named just before its run was stopped: have it on
	// storage before anything is reported from it.
	if err := fileio.SyncDir(records); err != nil {
		return nil, fmt.Errorf("read the records: %w", err)
	}
	return found, nil
}

// recordPath is made only from a transfer id's own text, which holds no path
// separator.
func (s store) recordPath(id authorization.TransferID) string {
	return within(within(s.dir, issuedDir), id.String()+recordSuffix)
}

// parseTransferID reads the 36-character lowercase form of a UUIDv7, and
// nothing else.
func parseTransferID(text string) (authorization.TransferID, bool) {
	var id authorization.TransferID
	digits := strings.ReplaceAll(text, "-", "")
	if len(digits) != 2*len(id) {
		return id, false
	}
	if _, err := hex.Decode(id[:], []byte(digits)); err != nil {
		return authorization.TransferID{}, false
	}
	// Writing the id again leaves one text: the hyphens in their places and no
	// capital letter. Then the version and variant of a UUIDv7.
	if id.String() != text || id[6]>>4 != 7 || id[8]>>6 != 0b10 {
		return authorization.TransferID{}, false
	}
	return id, true
}
