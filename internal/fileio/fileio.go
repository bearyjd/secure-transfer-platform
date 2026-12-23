// Package fileio reads the files a program is given by name, up to a limit, and
// puts the names in a directory on storage. It takes nothing apart: what a file
// holds is for the caller to judge.
package fileio

import (
	"errors"
	"fmt"
	"io"
	"os"
	"syscall"
)

// ReadAtMost returns the content of a regular file, or of the file a link leads
// to. A file longer than limit bytes is an error.
func ReadAtMost(path string, limit int) ([]byte, error) {
	data, err := ReadCut(path, limit)
	if err != nil {
		return nil, err
	}
	if len(data) > limit {
		return nil, fmt.Errorf("longer than %d bytes", limit)
	}
	return data, nil
}

// ReadCut returns the content of a regular file, or of the file a link leads
// to, up to one byte more than limit: whoever judges the content sees that it
// is over.
func ReadCut(path string, limit int) (data []byte, err error) {
	// Without O_NONBLOCK, opening a pipe nobody writes to would not return.
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0) //nolint:gosec // Reading the files named is the purpose.
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := f.Close(); closeErr != nil && err == nil {
			data, err = nil, closeErr
		}
	}()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	return io.ReadAll(io.LimitReader(f, int64(limit)+1))
}

// SyncDir puts the names in a directory, or in the one a link leads to, on
// storage.
func SyncDir(path string) (err error) {
	d, err := os.Open(path) //nolint:gosec // A directory the program writes in.
	if err != nil {
		return fmt.Errorf("sync directory: %w", err)
	}
	defer func() { err = errors.Join(err, d.Close()) }()
	if err := d.Sync(); err != nil {
		return fmt.Errorf("sync directory: %w", err)
	}
	return nil
}
