package main

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/bearyjd/secure-transfer-platform/internal/authorization/wire"
	"github.com/bearyjd/secure-transfer-platform/internal/retrieval"
)

const (
	outputExists      wire.Code = "OUTPUT_EXISTS"
	outputUnavailable wire.Code = "OUTPUT_UNAVAILABLE"

	// The files of --out (docs/ACCEPTANCE.md section 13.2). Nothing from a
	// record names a file.
	contentName       = "content"
	authorizationName = "authorization.cose"

	// temporaryName begins the name beside --out under which it is made.
	temporaryName = ".stp-opener-"
)

// output is where --out is to be made: the directory that holds it, with every
// link resolved, and its name there.
type output struct{ parent, name string }

// checkOutput runs steps 4 and 5: out names nothing, the directory that is to
// hold it exists, and it does not lie in the export.
func checkOutput(out, export string) (output, error) {
	trimmed := strings.TrimRight(out, "/")
	if trimmed == "" {
		return output{}, wire.Refusef(outputExists, "--out is there")
	}
	_, err := os.Lstat(trimmed)
	if err == nil {
		return output{}, wire.Refusef(outputExists, "--out is there")
	}
	unavailable := func(why any) (output, error) {
		return output{}, wire.Refusef(outputUnavailable, "--out: %v", why)
	}
	// Not filepath.Dir, which would take "link/.." away without following the
	// link.
	dir, name := filepath.Split(trimmed)
	if name == "." || name == ".." {
		return unavailable("not the name of a new directory")
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return unavailable(err)
	}
	if dir == "" {
		dir = "."
	}
	parent, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return unavailable(err)
	}
	// --export cannot lie in --out, which is not there.
	inside, err := within(parent, export)
	if err != nil {
		return unavailable(err)
	}
	if inside {
		return unavailable("it lies in --export")
	}
	return output{parent: parent, name: name}, nil
}

// within says whether the directory at inner is the one at outer or lies below
// it. It goes up from inner by "..", which the system resolves from where a
// path leads, until a directory is its own parent. Something that is no
// directory at inner is an error.
func within(inner, outer string) (bool, error) {
	target, err := os.Stat(outer)
	if err != nil {
		return false, err
	}
	here, err := os.Stat(inner + "/.")
	if err != nil {
		return false, err
	}
	for path := inner; ; {
		if os.SameFile(here, target) {
			return true, nil
		}
		path += "/.."
		up, err := os.Stat(path)
		if err != nil {
			return false, err
		}
		if os.SameFile(up, here) {
			return false, nil
		}
		here = up
	}
}

// write makes --out with the content and the authorization, whole, by one
// rename. A fault removes what was made; a kill may leave it under its
// temporary name, with plaintext in it.
func (o output) write(opened retrieval.Opened) (err error) {
	temp, err := os.MkdirTemp(o.parent, temporaryName+"*")
	if err != nil {
		return err
	}
	// After the rename there is nothing under this name.
	defer func() { err = errors.Join(err, os.RemoveAll(temp)) }()
	if err := os.Chmod(temp, 0o700); err != nil { //nolint:gosec // A directory of the owner alone.
		return err
	}
	for _, f := range []struct {
		name string
		data []byte
	}{{contentName, opened.Content}, {authorizationName, opened.Authorization}} {
		if err := writeSynced(filepath.Join(temp, f.name), f.data); err != nil {
			return err
		}
	}
	if err := syncDir(temp); err != nil {
		return err
	}
	if err := os.Rename(temp, filepath.Join(o.parent, o.name)); err != nil {
		return err
	}
	return syncDir(o.parent)
}

// writeSynced makes a new file of mode 0600, whatever the umask, and syncs it.
func writeSynced(path string, data []byte) (err error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // A fixed name.
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	if err := f.Chmod(0o600); err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		return err
	}
	return f.Sync()
}

func syncDir(path string) (err error) {
	f, err := os.Open(path) //nolint:gosec // A directory this run writes in.
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	return f.Sync()
}
