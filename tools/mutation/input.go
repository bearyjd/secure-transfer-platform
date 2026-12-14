package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"go/build"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
)

const (
	// maxRequest is the largest request read.
	maxRequest = 8 << 20
	// maxSource is the largest source file read.
	maxSource = 8 << 20
)

// request is what scripts/quality-input.py writes. The check works out which
// functions changed from the two trees, so it does not read the changed lines.
type request struct {
	Base        string          `json:"base"`
	Fork        string          `json:"fork"`
	Head        string          `json:"head"`
	Uncommitted int             `json:"uncommitted"`
	Changed     json.RawMessage `json:"changed"`
}

var commitID = regexp.MustCompile(`^([0-9a-f]{40}|[0-9a-f]{64})$`)

// parseRequest reads a request. Anything unexpected fails.
func parseRequest(data []byte) (request, error) {
	var r request
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err := d.Decode(&r); err != nil {
		return request{}, fmt.Errorf("decode: %w", err)
	}
	if _, err := d.Token(); !errors.Is(err, io.EOF) {
		return request{}, errors.New("data follows the request")
	}
	if r.Base == "" || !commitID.MatchString(r.Fork) || !commitID.MatchString(r.Head) ||
		r.Uncommitted < 0 || len(r.Changed) == 0 || r.Changed[0] != '{' {
		return request{}, errors.New("a request needs a base, a fork commit, a head commit, " +
			"a count of uncommitted changes and the changed lines")
	}
	return r, nil
}

// readCapped reads a regular file of at most limit bytes. A link could stand
// for anything, so it is refused.
func readCapped(name string, limit int64) (data []byte, err error) {
	info, err := os.Lstat(name)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", name, err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", name)
	}
	f, err := os.Open(name) //nolint:gosec // G304: a file of the input directory
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", name, err)
	}
	defer func() {
		if cerr := f.Close(); cerr != nil && err == nil {
			err = fmt.Errorf("close %s: %w", name, cerr)
		}
	}()
	data, err = io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", name, err)
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%s is over the size limit of %d bytes", name, limit)
	}
	return data, nil
}

// tree is the Go files of one copy of the repository.
type tree struct {
	root string
	// files holds every .go file, by its slash-separated path from the root.
	files map[string]goFile
}

// goFile is one Go file of a tree.
type goFile struct {
	src []byte
	// unbuilt is why no test run here builds the file as part of the module,
	// or "".
	unbuilt string
}

// hasTests reports whether the package in dir has a test file that is built.
func (t tree) hasTests(dir string) bool {
	for name, f := range t.files {
		if path.Dir(name) == dir && f.unbuilt == "" && strings.HasSuffix(name, "_test.go") {
			return true
		}
	}
	return false
}

// readTree reads every Go file under root. An entry that is neither a
// directory nor a regular file fails, as does a tree with no go.mod.
func readTree(root string) (tree, error) {
	t := tree{root: root, files: map[string]goFile{}}
	info, err := os.Lstat(root)
	if err != nil {
		return t, fmt.Errorf("read %s: %w", root, err)
	}
	if !info.IsDir() {
		return t, fmt.Errorf("%s is not a directory", root)
	}
	var names []string
	modules := map[string]bool{}
	err = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return fmt.Errorf("read %s: %w", p, err)
		}
		if d.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return fmt.Errorf("relative path of %s: %w", p, err)
		}
		rel = filepath.ToSlash(rel)
		if !d.Type().IsRegular() {
			return fmt.Errorf("%s is not a regular file", rel)
		}
		if path.Base(rel) == "go.mod" {
			modules[path.Dir(rel)] = true
		}
		if strings.HasSuffix(rel, ".go") {
			names = append(names, rel)
		}
		return nil
	})
	if err != nil {
		return t, err
	}
	if !modules["."] {
		return t, fmt.Errorf("%s has no go.mod", root)
	}
	for _, rel := range names {
		src, err := readCapped(filepath.Join(root, filepath.FromSlash(rel)), maxSource)
		if err != nil {
			return t, err
		}
		f := goFile{src: src, unbuilt: outside(rel, modules)}
		if f.unbuilt == "" {
			built, err := build.Default.MatchFile(filepath.Join(root, filepath.FromSlash(path.Dir(rel))), path.Base(rel))
			if err != nil {
				return t, fmt.Errorf("%s: %w", rel, err)
			}
			if !built {
				f.unbuilt = "the tests run here do not build the file"
			}
		}
		t.files[rel] = f
	}
	return t, nil
}

// outside says why the go command leaves the file rel out of the packages of
// the module at the root, or "". modules names the directories with a go.mod.
func outside(rel string, modules map[string]bool) string {
	parts := strings.Split(rel, "/")
	for _, p := range parts[:len(parts)-1] {
		if p == "testdata" || p == "vendor" || strings.HasPrefix(p, "_") || strings.HasPrefix(p, ".") {
			return "the go command does not build the directory " + p + " as part of the module"
		}
	}
	if name := parts[len(parts)-1]; strings.HasPrefix(name, "_") || strings.HasPrefix(name, ".") {
		return "the go command passes over the file's name"
	}
	dir := path.Dir(rel)
	if strings.Contains(dir, "...") {
		return "the go command reads the directory's name as a pattern"
	}
	for ; dir != "."; dir = path.Dir(dir) {
		if modules[dir] {
			return "the file belongs to another module, in " + dir
		}
	}
	return ""
}
