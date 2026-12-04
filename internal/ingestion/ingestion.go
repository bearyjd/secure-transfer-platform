// Package ingestion takes one collected file from SOURCE's ingest directory
// (docs/ACCEPTANCE.md section 10.4; D-07, provisional: a watched directory fed
// with synthetic files).
//
// A writer creates a file there under a temporary name, one starting "." or
// ending ".tmp", and renames it when it is complete.
//
// The content is opaque bytes. It is never executed, interpreted, unpacked or
// rendered, whatever it or its name looks like. Nothing in the directory is
// changed. Of the directory only the one entry asked for is looked at, and it is
// taken only if it is itself a regular file: no symbolic link is followed and
// nothing waits for the writer of a pipe. A hard link is a regular file and is
// not told apart: who may write the directory is a matter for installation.
//
// Errors name what was wrong, never the content.
package ingestion

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strings"
	"syscall"

	"github.com/bearyjd/secure-transfer-platform/internal/authorization/wire"
)

// The refusals, in the order the checks run (steps 9 to 13 of
// docs/ACCEPTANCE.md section 10.5, which is provisional).
const (
	BadName          wire.Code = "BAD_NAME"
	NoInput          wire.Code = "NO_INPUT"
	NotRegular       wire.Code = "NOT_REGULAR"
	ContentEmpty     wire.Code = "CONTENT_EMPTY"
	ContentOverLimit wire.Code = "CONTENT_OVER_LIMIT"
)

// MayTake reports whether an entry of this name may be taken: it is a name and
// not a path, and not that of an unfinished file. "." and ".." start with "." and
// may not.
func MayTake(name string) bool {
	return name != "" &&
		!strings.ContainsAny(name, "/\x00") &&
		!strings.HasPrefix(name, ".") &&
		!strings.HasSuffix(name, ".tmp")
}

// Take returns the content of the entry of the directory dir, which may itself
// be reached through a symbolic link. limit is the configured transfer limit:
// it must be at least 1, and no more than one byte beyond it is read.
//
// A *wire.Error says why the entry was refused. Any other error is a fault.
//
// The bytes returned are from one reading of one file. A writer that changes the
// file in place while it is read can make them a mix of its states; the limit
// holds for the bytes returned all the same.
func Take(dir, name string, limit uint64) (content []byte, err error) {
	if !MayTake(name) {
		return nil, wire.Refusef(BadName, "not the name of a complete entry")
	}
	if limit == 0 || limit > wire.ParserCeiling {
		return nil, fmt.Errorf("take: the limit is not from 1 to %d", wire.ParserCeiling)
	}
	if dir == "" {
		return nil, errors.New("take: no directory")
	}
	// No name leads out of the directory through the root.
	root, err := os.OpenRoot(dir + "/.")
	if err != nil {
		return nil, fmt.Errorf("take: %w", err)
	}
	defer func() {
		if closeErr := root.Close(); closeErr != nil && err == nil {
			content, err = nil, fmt.Errorf("take: %w", closeErr)
		}
	}()
	seen, err := root.Lstat(name)
	// A name too long for the file system names no entry.
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENAMETOOLONG) {
		return nil, wire.Refusef(NoInput, "no such entry")
	}
	if err != nil {
		return nil, fmt.Errorf("take: %w", err)
	}
	if !seen.Mode().IsRegular() {
		return nil, wire.Refusef(NotRegular, "the entry is not a regular file")
	}
	if err := within(seen.Size(), limit); err != nil {
		return nil, err
	}
	file, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, fmt.Errorf("take: open the entry: %w", err)
	}
	defer func() {
		if closeErr := file.Close(); closeErr != nil && err == nil {
			content, err = nil, fmt.Errorf("take: %w", closeErr)
		}
	}()
	return read(file, seen, limit)
}

// read reads the open file, which must be the regular file that was seen.
func read(file *os.File, seen fs.FileInfo, limit uint64) ([]byte, error) {
	opened, err := file.Stat()
	if err != nil {
		return nil, fmt.Errorf("take: %w", err)
	}
	// What was put under the name since it was looked at is not taken.
	if !opened.Mode().IsRegular() || !os.SameFile(seen, opened) {
		return nil, errors.New("take: the entry changed while it was opened")
	}
	data, err := io.ReadAll(io.LimitReader(file, int64(limit)+1)) //nolint:gosec // At most the parser ceiling.
	if err != nil {
		return nil, fmt.Errorf("take: read the entry: %w", err)
	}
	// The bytes read decide, whatever the file system said before.
	if err := within(int64(len(data)), limit); err != nil {
		return nil, err
	}
	return data, nil
}

// within refuses a length that is nothing or more than the limit.
func within(length int64, limit uint64) error {
	switch {
	case length <= 0:
		return wire.Refusef(ContentEmpty, "the entry is empty")
	case uint64(length) > limit:
		return wire.Refusef(ContentOverLimit, "the entry is longer than the limit of %d bytes", limit)
	}
	return nil
}
