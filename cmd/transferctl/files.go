package main

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"syscall"
)

// readFile returns at most one byte more than limit of the file's content, so
// that a longer file is seen to be longer. Only a regular file is read.
func readFile(path string, limit int) (data []byte, err error) {
	// Without O_NONBLOCK, opening a pipe nobody writes to would not return.
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0) //nolint:gosec // Reading the files named is the purpose.
	if err != nil {
		return nil, fmt.Errorf("open: %w", err)
	}
	defer func() {
		if closeErr := f.Close(); closeErr != nil && err == nil {
			data, err = nil, fmt.Errorf("close: %w", closeErr)
		}
	}()
	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat: %w", err)
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	data, err = io.ReadAll(io.LimitReader(f, int64(limit)+1))
	if err != nil {
		return nil, fmt.Errorf("read: %w", err)
	}
	return data, nil
}

// checkNewPath refuses, with OUTPUT_EXISTS, a path that names anything, a link
// that leads nowhere included. A path that cannot be looked at is a fault.
func checkNewPath(path string) error {
	_, err := os.Lstat(path)
	switch {
	case err == nil:
		return refuse(outputExists, "--out names something already")
	case errors.Is(err, fs.ErrNotExist):
		return nil
	}
	return fmt.Errorf("--out: %w", err)
}

// writeNewFile writes data to a file that did not exist, readable by its owner
// alone, and replaces nothing. A file that could not be written whole is
// removed.
func writeNewFile(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // The path a person named for the output.
	if errors.Is(err, fs.ErrExist) {
		return refuse(outputExists, "--out names something already")
	}
	if err != nil {
		return fmt.Errorf("create %s: %w", path, err)
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if err = errors.Join(err, f.Close()); err != nil {
		return errors.Join(fmt.Errorf("write %s: %w", path, err), os.Remove(path))
	}
	return nil
}
