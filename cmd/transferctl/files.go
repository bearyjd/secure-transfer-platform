package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
)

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
