// The mock is built only under the cdsmock tag, which no test file may carry
// (a test that a build can leave out is a skipped test). These tests build it
// with the tag and run it.
package main_test

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

const (
	first  = "01927f3a-8c11-7abc-9def-000000000001.pkg"
	second = "01927f3a-8c11-7abc-9def-000000000002.pkg"
)

// goCommand runs the go command in this directory.
func goCommand(t *testing.T, args ...string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Minute)
	defer cancel()
	out, err := exec.CommandContext(ctx, "go", args...).CombinedOutput() //nolint:gosec // Fixed arguments and a temporary file.
	if err != nil {
		t.Fatalf("go %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return strings.TrimSpace(string(out))
}

// Without the tag the package has nothing but this test: no build that does not
// ask for the mock gets it.
func TestBuiltOnlyUnderTheTag(t *testing.T) {
	const files = `{{join .GoFiles " "}}|{{join .CgoFiles " "}}`
	if got := goCommand(t, "list", "-f", files, "."); got != "|" {
		t.Errorf("without the tag the package builds %q", got)
	}
	if got := goCommand(t, "list", "-tags", "cdsmock", "-f", files, "."); got != "main.go|" {
		t.Errorf("with the tag the package builds %q", got)
	}
	goCommand(t, "vet", "-tags", "cdsmock", ".")
}

// record returns a record 10 naming the environment, with no keys.
func record(environment string) []byte {
	// Every text here is short enough for its length to fit the first byte.
	text := func(s string) []byte { return append([]byte{0x60 + byte(len(s)&0x1f)}, s...) }
	return slices.Concat(
		[]byte{0xa9, 0x00, 0x0a, 0x01, 0x01, 0x02}, text("source-01"), []byte{0x03}, text("SOURCE"),
		[]byte{0x04}, text(environment),
		[]byte{0x05, 0x1a, 0x04, 0x00, 0x00, 0x00, 0x06, 0x80, 0x07, 0x80, 0x08, 0x00},
	)
}

type bench struct{ binary, root, config, from, to string }

func newBench(t *testing.T, binary string) bench {
	t.Helper()
	root := t.TempDir()
	b := bench{
		binary: binary, root: root, config: filepath.Join(root, "config"),
		from: filepath.Join(root, "from"), to: filepath.Join(root, "to"),
	}
	for _, dir := range []string{b.from, b.to, filepath.Join(b.from, "sent")} {
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	return b
}

func put(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

// run runs the mock and returns its exit status and standard output.
func (b bench) run(t *testing.T, args ...string) (int, string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, b.binary, args...) //nolint:gosec // The program this test built.
	cmd.Dir = b.root
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) {
		t.Fatal(err)
	}
	if strings.Contains(stderr.String(), "WARNING: DATA RACE") {
		t.Fatal(stderr.String())
	}
	return cmd.ProcessState.ExitCode(), stdout.String()
}

func (b bench) copy(t *testing.T) (int, string) {
	t.Helper()
	return b.run(t, "--config", b.config, "--from", b.from, "--to", b.to)
}

func names(t *testing.T, dir string) []string {
	t.Helper()
	list, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	all := []string{}
	for _, entry := range list {
		all = append(all, entry.Name())
	}
	return all
}

func TestMock(t *testing.T) {
	binary := filepath.Join(t.TempDir(), "mock")
	goCommand(t, "build", "-race", "-tags", "cdsmock", "-o", binary, ".")

	for _, environment := range []string{"development", "test"} {
		t.Run("copies under "+environment, func(t *testing.T) {
			b := newBench(t, binary)
			put(t, b.config, record(environment))
			put(t, filepath.Join(b.from, second), []byte("second"))
			put(t, filepath.Join(b.from, first), []byte("first"))
			for _, name := range []string{"." + first, first + ".tmp", "report.pkg"} {
				put(t, filepath.Join(b.from, name), []byte("not a package"))
			}
			status, out := b.copy(t)
			want := `{"copied":["` + first + `","` + second + `"]}` + "\n"
			if status != 0 || out != want {
				t.Fatalf("exit %d with %q, want %q", status, out, want)
			}
			got, err := os.ReadFile(filepath.Join(b.to, first))
			if err != nil || string(got) != "first" {
				t.Errorf("copied %q, %v", got, err)
			}
			if got := names(t, b.to); !slices.Equal(got, []string{first, second}) {
				t.Errorf("the egress spool holds %q", got)
			}
			if got := names(t, b.from); len(got) != 6 {
				t.Errorf("the flow holds %q: a copy takes nothing away", got)
			}
			// What is there is never replaced.
			put(t, filepath.Join(b.from, first), []byte("changed"))
			if status, out := b.copy(t); status != 0 || out != `{"copied":[]}`+"\n" {
				t.Fatalf("again: exit %d with %q", status, out)
			}
			got, err = os.ReadFile(filepath.Join(b.to, first))
			if err != nil || string(got) != "first" {
				t.Errorf("replaced with %q, %v", got, err)
			}
		})
	}

	// refused runs the mock with the configuration made, and requires that it
	// refuses with the code and copies nothing.
	refused := func(name, code string, configure func(t *testing.T, path string)) {
		t.Run(name, func(t *testing.T) {
			b := newBench(t, binary)
			put(t, filepath.Join(b.from, first), []byte("first"))
			configure(t, b.config)
			status, out := b.copy(t)
			if want := `{"code":"` + code + `"}` + "\n"; status != 3 || out != want {
				t.Fatalf("exit %d with %q, want 3 with %q", status, out, want)
			}
			if got := names(t, b.to); len(got) != 0 {
				t.Errorf("it copied %q", got)
			}
			// It refuses before it looks at either directory.
			status, out = b.run(t, "--config", b.config, "--from", b.from+"-gone", "--to", b.to+"-gone")
			if status != 3 || !strings.Contains(out, code) {
				t.Errorf("with no directories: exit %d with %q", status, out)
			}
		})
	}
	content := func(data []byte) func(t *testing.T, path string) {
		return func(t *testing.T, path string) { put(t, path, data) }
	}
	refused("a production configuration", "PRODUCTION_REFUSED", content(record("production")))
	refused("no configuration", "CONFIG_INVALID", func(*testing.T, string) {})
	refused("an empty configuration", "CONFIG_INVALID", content(nil))
	refused("text", "CONFIG_INVALID", content([]byte("environment: test\n")))
	refused("an unknown environment", "CONFIG_INVALID", content(record("staging")))
	refused("production in capitals", "CONFIG_INVALID", content(record("Production")))
	refused("bytes after the record", "CONFIG_INVALID", content(append(record("test"), record("production")...)))
	refused("a record cut short", "CONFIG_INVALID", content(record("test")[:20]))
	refused("too long", "CONFIG_INVALID", content(append(record("test"), make([]byte, 1<<17)...)))
	refused("a directory", "CONFIG_INVALID", func(t *testing.T, path string) {
		if err := os.Mkdir(path, 0o700); err != nil {
			t.Fatal(err)
		}
	})
	refused("a pipe", "CONFIG_INVALID", func(t *testing.T, path string) {
		if err := syscall.Mkfifo(path, 0o600); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("usage", func(t *testing.T) {
		b := newBench(t, binary)
		put(t, b.config, record("test"))
		put(t, filepath.Join(b.from, first), []byte("first"))
		for _, args := range [][]string{
			nil, {"--from", b.from, "--to", b.to}, {"--config", b.config, "--to", b.to},
			{"--config", b.config, "--from", b.from}, {"--config", b.config, "--from", b.from, "--to", b.to, "more"},
			{"--config", b.config, "--from", b.from, "--to", b.to, "--environment", "test"},
		} {
			if status, out := b.run(t, args...); status != 2 || out != "" {
				t.Errorf("%q: exit %d with %q, want a usage error", args, status, out)
			}
		}
		if got := names(t, b.to); len(got) != 0 {
			t.Errorf("a usage error copied %q", got)
		}
	})

	t.Run("faults", func(t *testing.T) {
		b := newBench(t, binary)
		put(t, b.config, record("test"))
		put(t, filepath.Join(b.from, first), []byte("first"))
		for _, args := range [][]string{
			{"--config", b.config, "--from", b.from + "-gone", "--to", b.to},
			{"--config", b.config, "--from", b.from, "--to", b.to + "-gone"},
		} {
			if status, out := b.run(t, args...); status != 1 || out != "" {
				t.Errorf("%q: exit %d with %q, want a fault", args, status, out)
			}
		}
	})
}
