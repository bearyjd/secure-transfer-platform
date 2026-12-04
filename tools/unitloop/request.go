package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"
)

const (
	// maxRequest is the largest request read.
	maxRequest = 8 << 20
	// maxUnits is D-30's limit on the functions of one task's unit spec
	// (provisional, ADR 0014).
	maxUnits = 20
)

// unit is one function of the task and the tests that say it is done.
type unit struct {
	Package  string   `json:"package"`
	Function string   `json:"function"`
	Tests    []string `json:"tests"`
}

func (u unit) id() string { return u.Package + ":" + u.Function }

// request is what scripts/unit-input.py writes.
type request struct {
	Mode  string `json:"mode"`
	Task  string `json:"task"`
	Units []unit `json:"units"`
	// Check mode: the unit, the commit the change left base at, and the
	// changed lines of each Go source file as [first, last] ranges.
	Unit    string             `json:"unit"`
	Base    string             `json:"base"`
	Changed map[string][][]int `json:"changed"`
	// Next mode: the commit judged, and the number of paths the working tree
	// has that the commit does not.
	Head        string `json:"head"`
	Uncommitted int    `json:"uncommitted"`
}

// index is the position of the unit called id, or -1.
func (r request) index(id string) int {
	return slices.IndexFunc(r.Units, func(u unit) bool { return u.id() == id })
}

var (
	taskID      = regexp.MustCompile(`^T-[0-9]{3}$`)
	commitID    = regexp.MustCompile(`^([0-9a-f]{40}|[0-9a-f]{64})$`)
	packageDir  = regexp.MustCompile(`^(\.|[A-Za-z0-9][A-Za-z0-9_.-]*(/[A-Za-z0-9][A-Za-z0-9_.-]*)*)$`)
	funcName    = regexp.MustCompile(`^([A-Za-z_][A-Za-z0-9_]*\.)?[A-Za-z_][A-Za-z0-9_]*$`)
	testName    = regexp.MustCompile(`^(Test|Fuzz)([A-Z0-9_][A-Za-z0-9_]*)?$`)
	acceptances = regexp.MustCompile(`^Test_AT_[0-9]+$`)
)

// readCapped reads a file of at most limit bytes.
func readCapped(name string, limit int64) (data []byte, err error) {
	f, err := os.Open(name) //nolint:gosec // G304: the file the caller names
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

// parseRequest reads a request for the given mode. The unit spec in it was
// checked on the host; what is used to name a file or a command is checked
// again here, and anything unexpected fails.
func parseRequest(data []byte, mode string) (request, error) {
	var r request
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err := d.Decode(&r); err != nil {
		return request{}, fmt.Errorf("decode: %w", err)
	}
	if _, err := d.Token(); !errors.Is(err, io.EOF) {
		return request{}, errors.New("data follows the request")
	}
	if err := r.validate(mode); err != nil {
		return request{}, err
	}
	return r, nil
}

func (r request) validate(mode string) error {
	if r.Mode != mode {
		return fmt.Errorf("the request is for mode %q, not %q", r.Mode, mode)
	}
	if !taskID.MatchString(r.Task) {
		return fmt.Errorf("%q is not a task id", r.Task)
	}
	if len(r.Units) == 0 || len(r.Units) > maxUnits {
		return fmt.Errorf("%d units; there must be 1 to %d", len(r.Units), maxUnits)
	}
	functions, tests := map[string]bool{}, map[[2]string]bool{}
	for _, u := range r.Units {
		if err := u.validate(); err != nil {
			return err
		}
		if functions[u.id()] {
			return fmt.Errorf("unit %s is listed twice", u.id())
		}
		functions[u.id()] = true
		for _, t := range u.Tests {
			k := [2]string{u.Package, t}
			if tests[k] {
				return fmt.Errorf("unit %s: %s is listed twice in its package", u.id(), t)
			}
			tests[k] = true
		}
	}
	if mode == modeNext {
		if !commitID.MatchString(r.Head) || r.Uncommitted < 0 {
			return errors.New("a next request needs a head commit and a count of uncommitted changes")
		}
		return nil
	}
	if r.index(r.Unit) < 0 {
		return fmt.Errorf("%q is not one of the units", r.Unit)
	}
	if !commitID.MatchString(r.Base) || r.Changed == nil {
		return errors.New("a check request needs a base commit and the changed lines")
	}
	for name, ranges := range r.Changed {
		if path.Clean(name) != name || path.IsAbs(name) || name == ".." || strings.HasPrefix(name, "../") ||
			!strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			return fmt.Errorf("changed file %q is not a Go source file of the tree", name)
		}
		for _, lines := range ranges {
			if len(lines) != 2 || lines[0] < 1 || lines[1] < lines[0] || lines[1] > maxRequest {
				return fmt.Errorf("changed file %q: %v is not a range of lines", name, lines)
			}
		}
	}
	return nil
}

func (u unit) validate() error {
	parts := strings.Split(u.Package, "/")
	// "..." anywhere in a package path makes it a pattern to the go command.
	if !packageDir.MatchString(u.Package) || strings.Contains(u.Package, "...") || parts[0] == "tests" ||
		slices.Contains(parts, "testdata") || slices.Contains(parts, "vendor") {
		return fmt.Errorf("%q is not a package a unit may be in", u.Package)
	}
	last := u.Function[strings.LastIndex(u.Function, ".")+1:]
	if !funcName.MatchString(u.Function) || last == "_" || last == "init" {
		return fmt.Errorf("%q is not a function a unit may be", u.Function)
	}
	if len(u.Tests) == 0 {
		return fmt.Errorf("unit %s lists no test", u.id())
	}
	for _, t := range u.Tests {
		if !testName.MatchString(t) || t == "TestMain" || acceptances.MatchString(t) {
			return fmt.Errorf("unit %s: %q cannot be a unit test", u.id(), t)
		}
	}
	return nil
}
