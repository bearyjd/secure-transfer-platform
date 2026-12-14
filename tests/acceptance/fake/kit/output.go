package kit

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// This is what the fake export and opener share: the one new directory of
// docs/ACCEPTANCE.md sections 12.2 and 13.2.

// File is one file of an output directory.
type File struct {
	Name    string
	Content []byte
}

// NamesSomething reports whether there is an entry at path, a link included.
func NamesSomething(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

// Within reports whether path, which need not be there but whose directory
// is, is inside dir, links followed.
func Within(path, dir string) (bool, error) {
	parent, err := filepath.EvalSymlinks(filepath.Dir(path))
	if err != nil {
		return false, err
	}
	resolved, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return false, err
	}
	rel, err := filepath.Rel(resolved, filepath.Join(parent, filepath.Base(path)))
	if err != nil {
		return false, err
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)), nil
}

// Place makes the directory out with these files, complete by one rename from a
// name beside it that starts with a dot, unless the program is faulty.
func Place(out string, files []File) error {
	tmp := filepath.Join(filepath.Dir(out), "."+filepath.Base(out)+".new")
	if Faulty("writes-in-place") {
		tmp = out
	}
	dirMode, fileMode := fs.FileMode(0o700), fs.FileMode(0o600)
	if Faulty("world-readable") {
		dirMode, fileMode = 0o755, 0o644
	}
	if err := os.Mkdir(tmp, dirMode); err != nil {
		return err
	}
	if Faulty("extra-file") {
		files = append(files, File{"notes", []byte("synthetic")})
	}
	for _, f := range files {
		path := filepath.Join(tmp, f.Name)
		mode := fileMode
		if Faulty("executable-content") && f.Name == "content" && strings.HasPrefix(string(f.Content), "#!") {
			mode = 0o700
		}
		if err := os.WriteFile(path, f.Content, mode); err != nil {
			return err
		}
		// Whatever the umask is.
		if err := os.Chmod(path, mode); err != nil {
			return err
		}
	}
	if err := os.Chmod(tmp, dirMode); err != nil {
		return err
	}
	if Faulty("leaves-temporary") {
		if err := os.WriteFile(filepath.Join(filepath.Dir(out), ".left"), nil, 0o600); err != nil {
			return err
		}
	}
	if tmp == out {
		return nil
	}
	err := os.Rename(tmp, out)
	if err != nil && (Faulty("accepts-empty-directory") || Faulty("replaces-output")) {
		if rmErr := os.RemoveAll(out); rmErr != nil {
			return errors.Join(err, rmErr)
		}
		err = os.Rename(tmp, out)
	}
	return err
}

// SmallOrder reports whether an Ed25519 public key is the identity point, the
// one point of small order the tests configure.
func SmallOrder(public []byte) bool {
	if len(public) != 32 || public[0] != 1 {
		return false
	}
	for _, b := range public[1:] {
		if b != 0 {
			return false
		}
	}
	return true
}
