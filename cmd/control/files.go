package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/bearyjd/secure-transfer-platform/internal/authorization/wire"
	"github.com/bearyjd/secure-transfer-platform/internal/fileio"
)

const outputExists wire.Code = "OUTPUT_EXISTS"

// checkNewFile refuses, with OUTPUT_EXISTS, a path that names anything: a link
// that leads nowhere included. A path that cannot be looked at is a fault.
func checkNewFile(path string) error {
	_, err := os.Lstat(path)
	switch {
	case err == nil:
		return refuse(outputExists, "--out names something already")
	case errors.Is(err, fs.ErrNotExist):
		return nil
	}
	return fmt.Errorf("look at the output: %w", err)
}

// newFile is a file this run created and has not finished.
type newFile struct {
	path string
	file *os.File
}

// createFile makes a new file that only its owner can read. It never opens
// anything that is already there.
func createFile(path string) (newFile, error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // Writing the file named is the purpose.
	if errors.Is(err, fs.ErrExist) {
		return newFile{}, refuse(outputExists, "--out names something already")
	}
	if err != nil {
		return newFile{}, fmt.Errorf("create the output: %w", err)
	}
	return newFile{path: path, file: f}, nil
}

// finish writes the whole content, has it and the file's name put on storage,
// and closes the file. On an error the file is removed.
func (n newFile) finish(data []byte) error {
	_, err := n.file.Write(data)
	if err == nil {
		err = n.file.Sync()
	}
	if closeErr := n.file.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		err = fileio.SyncDir(parent(n.path))
	}
	if err != nil {
		return errors.Join(fmt.Errorf("write the output: %w", err), os.Remove(n.path))
	}
	return nil
}

// abandon closes and removes a file that is not going to be finished.
func (n newFile) abandon() error {
	return errors.Join(n.file.Close(), os.Remove(n.path))
}

// parent is the directory of a path, as it is written: nothing is tidied away,
// since "link/.." need not be where the link stands.
func parent(path string) string {
	dir, _ := filepath.Split(path)
	if dir == "" {
		return "."
	}
	return dir
}

// within is the path of a name in a directory, the directory as it is written.
func within(dir, name string) string { return dir + string(os.PathSeparator) + name }
