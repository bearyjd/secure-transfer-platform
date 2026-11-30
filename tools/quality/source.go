package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"go/build"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	// maxRequest is the largest request read, and the largest line number in
	// it.
	maxRequest = 8 << 20
	// maxSource is the largest source file read.
	maxSource = 8 << 20
	// maxOutput is the most one go command may print, and the largest
	// coverage profile read.
	maxOutput = 32 << 20
)

// request is what scripts/quality-input.py writes.
type request struct {
	// Base is the ref the change was compared with, Fork the commit where it
	// left it and Head the commit judged. Uncommitted counts the paths the
	// working tree has that the commit does not.
	Base        string `json:"base"`
	Fork        string `json:"fork"`
	Head        string `json:"head"`
	Uncommitted int    `json:"uncommitted"`
	// Changed holds the lines each Go source file of the change's commit has
	// that the fork's did not, as [first, last] ranges.
	Changed map[string][][]int `json:"changed"`
}

var commitID = regexp.MustCompile(`^([0-9a-f]{40}|[0-9a-f]{64})$`)

// parseRequest reads a request. What is used to name a file is checked, and
// anything unexpected fails.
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
		r.Uncommitted < 0 || r.Changed == nil {
		return request{}, errors.New("a request needs a base, a fork commit, a head commit, " +
			"a count of uncommitted changes and the changed lines")
	}
	for name, ranges := range r.Changed {
		if !isSource(name) {
			return request{}, fmt.Errorf("changed file %q is not a Go source file of the tree", name)
		}
		if len(ranges) == 0 {
			return request{}, fmt.Errorf("changed file %q lists no lines", name)
		}
		for _, lines := range ranges {
			if len(lines) != 2 || lines[0] < 1 || lines[1] < lines[0] || lines[1] > maxRequest {
				return request{}, fmt.Errorf("changed file %q: %v is not a range of lines", name, lines)
			}
		}
	}
	return r, nil
}

// isSource reports whether name is the path of a Go file inside a tree that is
// not a test file.
func isSource(name string) bool {
	return fs.ValidPath(name) && name != "." && !strings.ContainsAny(name, "\x00\\") &&
		strings.HasSuffix(name, ".go") && !strings.HasSuffix(name, "_test.go")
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
	// module is the module's path, as the go.mod at the root writes it, or ""
	// if no line of it reads as one.
	module string
	// files holds every .go file, by its slash-separated path from the root.
	files map[string]goFile
}

// goFile is one Go file of a tree.
type goFile struct {
	src []byte
	// outside is why the go command does not read the file as part of the
	// module's packages, or "".
	outside string
	// built is whether this platform builds the file, with the race detector.
	built bool
}

// buildContext is the context go test -race builds in.
func buildContext() build.Context {
	ctx := build.Default
	ctx.BuildTags = append(slices.Clone(ctx.BuildTags), "race")
	return ctx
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
	goModFile, err := readCapped(filepath.Join(root, "go.mod"), maxSource)
	if err != nil {
		return t, err
	}
	t.module = modulePath(goModFile)
	ctx := buildContext()
	for _, rel := range names {
		src, err := readCapped(filepath.Join(root, filepath.FromSlash(rel)), maxSource)
		if err != nil {
			return t, err
		}
		f := goFile{src: src, outside: outside(rel, modules)}
		if f.outside == "" {
			built, err := ctx.MatchFile(filepath.Join(root, filepath.FromSlash(path.Dir(rel))), path.Base(rel))
			if err != nil {
				return t, fmt.Errorf("%s: %w", rel, err)
			}
			f.built = built
		}
		t.files[rel] = f
	}
	return t, nil
}

var moduleLine = regexp.MustCompile(`(?m)^module[ \t]+"?([^"( \t\r\n]+)"?[ \t]*(?://.*)?\r?$`)

// modulePath is the path a go.mod names its module by, or "".
func modulePath(goModFile []byte) string {
	m := moduleLine.FindSubmatch(goModFile)
	if m == nil {
		return ""
	}
	return string(m[1])
}

// packagePath is the import path of the package in dir, or "" if the tree
// does not say.
func (t tree) packagePath(dir string) string {
	if t.module == "" {
		return ""
	}
	return path.Join(t.module, dir)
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
		return "the go command passes over its name"
	}
	for dir := path.Dir(rel); dir != "."; dir = path.Dir(dir) {
		if modules[dir] {
			return "it belongs to another module, in " + dir
		}
	}
	return ""
}

// isTestName is go test's rule: the prefix, then nothing or something that is
// not a lower-case letter.
func isTestName(name, prefix string) bool {
	rest, ok := strings.CutPrefix(name, prefix)
	if !ok {
		return false
	}
	if rest == "" {
		return true
	}
	r, _ := utf8.DecodeRuneInString(rest)
	return !unicode.IsLower(r)
}

// goRunner runs the go command in dir and returns what it printed on standard
// output, then on standard error, and its exit status. An error means there is
// no status to go by.
type goRunner func(ctx context.Context, dir string, args ...string) (stdout, stderr []byte, status int, err error)

// capped keeps the first maxOutput bytes written to it and notes that there
// were more.
type capped struct {
	buf  bytes.Buffer
	over bool
}

func (c *capped) Write(p []byte) (int, error) {
	if room := maxOutput - c.buf.Len(); len(p) > room {
		c.over = true
		c.buf.Write(p[:room])
	} else {
		c.buf.Write(p)
	}
	return len(p), nil
}

// goCommand runs the toolchain's go command.
func goCommand(ctx context.Context, dir string, args ...string) ([]byte, []byte, int, error) {
	cmd := exec.CommandContext(ctx, "go", args...) //nolint:gosec // G204: the program is fixed; the arguments are built here, no shell
	cmd.Dir = dir
	// A process a test leaves behind must not hold the output open for ever.
	cmd.WaitDelay = time.Minute
	var stdout, stderr capped
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	if stdout.over || stderr.over {
		return nil, nil, 0, fmt.Errorf("go %s printed more than %d bytes", strings.Join(args, " "), maxOutput)
	}
	var exit *exec.ExitError
	switch {
	case err == nil:
		return stdout.buf.Bytes(), stderr.buf.Bytes(), 0, nil
	case errors.As(err, &exit) && exit.ExitCode() > 0:
		return stdout.buf.Bytes(), stderr.buf.Bytes(), exit.ExitCode(), nil
	}
	return nil, nil, 0, fmt.Errorf("go %s: %w", strings.Join(args, " "), err)
}
