package main

import (
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"

	"github.com/bearyjd/secure-transfer-platform/internal/authorization"
	"github.com/bearyjd/secure-transfer-platform/internal/authorization/wire"
)

const (
	stateUnavailable wire.Code = "STATE_UNAVAILABLE"
	unknownTransfer  wire.Code = "UNKNOWN_TRANSFER"
)

// The layout of the state directory (provisional, docs/requests/T-060.md):
//
//	<state>/issued/<transfer-id>.authorization
//
// Each file holds the bytes of one signed authorization this CONTROL issued,
// and is the whole record of it. A file appears under that name only when it is
// complete, and is never rewritten. Names beginning with a dot are unfinished
// writes and mean nothing.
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
	if err := syncDir(s.dir); err != nil {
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
	if err := syncDir(records); err != nil {
		return fmt.Errorf("record the authorization: %w", err)
	}
	return nil
}

// load returns the recorded bytes of a transfer, up to one byte more than a
// signed authorization may have. A transfer without a record is refused with
// UNKNOWN_TRANSFER. The bytes are not verified.
func (s store) load(id authorization.TransferID) ([]byte, error) {
	data, err := readFile(s.recordPath(id), authorization.Limit)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, refuse(unknownTransfer, "this CONTROL has no record of the transfer")
	}
	if err != nil {
		return nil, fmt.Errorf("read the record: %w", err)
	}
	return data, nil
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
