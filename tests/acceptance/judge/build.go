// Package judge runs a program from outside and decides whether it kept the
// common rules of docs/ACCEPTANCE.md section 2: how it is built and run, what
// counts as an answer, and what it may leave behind. It links none of the code
// under test.
package judge

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// BuildDeadline bounds one build of a program.
const BuildDeadline = 5 * time.Minute

// ModuleRoot returns the directory holding go.mod: the working directory of a
// test, or the first directory above it that holds one.
func ModuleRoot() (string, error) {
	dir, err := os.Getwd()
	if err != nil {
		return "", fmt.Errorf("module root: %w", err)
	}
	for {
		info, err := os.Stat(filepath.Join(dir, "go.mod"))
		if err == nil && info.Mode().IsRegular() {
			return dir, nil
		}
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return "", fmt.Errorf("module root: %w", err)
		}
		up := filepath.Dir(dir)
		if up == dir {
			return "", errors.New("module root: no go.mod above the working directory")
		}
		dir = up
	}
}

// built is the result of one build, made once per test process.
type built struct {
	once sync.Once
	path string
	err  error
}

var (
	builds   sync.Map // package directory to *built
	buildDir = sync.OnceValues(func() (string, error) { return os.MkdirTemp("", "acceptance-build-") })
)

// Build builds the program in the package directory pkg, written relative to
// the module root such as "./cmd/x", as docs/ACCEPTANCE.md section 2.1 says:
// go build -race and nothing else, in the environment of the test process. A
// test process builds each program once. A build that fails fails the test and
// shows the build's output.
//
// A program under test may be built only inside a Test_AT_NN function or a
// helper it calls. A self-test builds only fakes.
func Build(t testing.TB, pkg string) Program {
	t.Helper()
	return cached(t, pkg, "-race")
}

// BuildFake builds a fake program of a self-test, as Build does but without the
// race detector, which makes every start of a program several times slower. It
// is not for a program under test.
func BuildFake(t testing.TB, pkg string) Program {
	t.Helper()
	return cached(t, pkg)
}

// cached builds pkg with the flags once in a test process.
func cached(t testing.TB, pkg string, flags ...string) Program {
	t.Helper()
	v, _ := builds.LoadOrStore(strings.Join(append(flags, pkg), " "), &built{})
	b, ok := v.(*built)
	if !ok {
		t.Fatalf("build %s: unexpected entry in the build cache", pkg)
		return Program{}
	}
	b.once.Do(func() { b.path, b.err = goBuild(t.Context(), pkg, flags) })
	if b.err != nil {
		t.Fatalf("build %s: %v", pkg, b.err)
		return Program{}
	}
	return Program{Path: b.path, Secrets: NewSecrets()}
}

// goBuild builds one package into a new file. The context's values are kept
// but not its end: the result is shared by every later test.
func goBuild(ctx context.Context, pkg string, flags []string) (string, error) {
	root, err := ModuleRoot()
	if err != nil {
		return "", err
	}
	dir, err := buildDir()
	if err != nil {
		return "", fmt.Errorf("build directory: %w", err)
	}
	out, err := os.MkdirTemp(dir, "program-")
	if err != nil {
		return "", fmt.Errorf("build directory: %w", err)
	}
	path := filepath.Join(out, filepath.Base(pkg))
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), BuildDeadline)
	defer cancel()
	args := slices.Concat([]string{"build"}, flags, []string{"-o", path, pkg})
	command := "go " + strings.Join(slices.Concat([]string{"build"}, flags, []string{pkg}), " ")
	cmd := exec.CommandContext(ctx, "go", args...) //nolint:gosec // The arguments are the tests' own package directories and a new temporary file.
	cmd.Dir = root
	if output, err := cmd.CombinedOutput(); err != nil {
		return "", fmt.Errorf("%s failed (%w):\n%s", command, err, output)
	}
	info, err := os.Stat(path)
	if err != nil {
		return "", fmt.Errorf("%s wrote no program: %w", command, err)
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("%s wrote something that is not a file", command)
	}
	return path, nil
}

// Cleanup removes the programs this test process built. A TestMain calls it
// after the tests have run.
func Cleanup() error {
	dir, err := buildDir()
	if err != nil {
		return fmt.Errorf("build directory: %w", err)
	}
	if err := os.RemoveAll(dir); err != nil {
		return fmt.Errorf("remove built programs: %w", err)
	}
	return nil
}
