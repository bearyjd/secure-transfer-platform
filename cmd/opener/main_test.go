package main

import (
	"bytes"
	"encoding/json"
	"os"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/bearyjd/secure-transfer-platform/internal/authorization/appliance"
	"github.com/bearyjd/secure-transfer-platform/internal/retrieval"
	"github.com/bearyjd/secure-transfer-platform/internal/retrieval/retrievaltest"
)

// bench is a directory with the files of one run.
type bench struct {
	root    string
	args    []string
	content []byte
}

// newBench lays out a run whose sealed contents are what sealed returns.
func newBench(t *testing.T, sealed func(*testing.T, retrievaltest.Transfer) []byte) bench {
	t.Helper()
	w := retrievaltest.New(t)
	tr := w.Transfer(t, []byte("synthetic content that only an opened package holds"))
	pkg, receipt := w.Export(t, tr, sealed(t, tr))
	b := bench{root: t.TempDir(), content: tr.Content}
	for _, dir := range []string{"export", "to"} {
		if err := os.Mkdir(b.path(dir), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for name, data := range map[string][]byte{
		"drop": w.DropRecord(t, appliance.Test), "control": w.ControlRecord(t, appliance.Test),
		"identity":                        []byte(w.Identity.SecretText()),
		"export/" + retrieval.PackageName: pkg, "export/" + retrieval.ReceiptName: receipt,
	} {
		if err := os.WriteFile(b.path(name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	b.args = []string{"run-once", "--drop-appliance", b.path("drop"), "--control-appliance", b.path("control"),
		"--identity", b.path("identity"), "--export", b.path("export"), "--out", b.path("to/opened")}
	return b
}

func (b bench) path(name string) string { return b.root + "/" + name }

// with returns the arguments with --out as given.
func (b bench) with(out string) []string {
	args := slices.Clone(b.args)
	args[len(args)-1] = out
	return args
}

func names(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	out := []string{}
	for _, e := range entries {
		out = append(out, e.Name())
	}
	return out
}

func asMade(t *testing.T, tr retrievaltest.Transfer) []byte { return tr.Sealed(t) }

func TestOpens(t *testing.T) {
	b := newBench(t, asMade)
	var stdout, stderr bytes.Buffer
	if status := run(b.args, &stdout, &stderr); status != exitDone {
		t.Fatalf("status %d: %s", status, &stderr)
	}
	var line map[string]any
	if err := json.Unmarshal(stdout.Bytes(), &line); err != nil {
		t.Fatal(err)
	}
	if len(line) != 6 || strings.Count(stdout.String(), "\n") != 1 {
		t.Fatalf("the line is %q", &stdout)
	}
	if got := names(t, b.path("to")); !slices.Equal(got, []string{"opened"}) {
		t.Fatalf("beside --out: %q", got)
	}
	if got := names(t, b.path("to/opened")); !slices.Equal(got, []string{authorizationName, contentName}) {
		t.Fatalf("in --out: %q", got)
	}
	got, err := os.ReadFile(b.path("to/opened/content"))
	if err != nil || !bytes.Equal(got, b.content) {
		t.Fatalf("content: %v", err)
	}
	for name, mode := range map[string]os.FileMode{"to/opened": 0o700, "to/opened/content": 0o600,
		"to/opened/authorization.cose": 0o600} {
		info, err := os.Stat(b.path(name))
		if err != nil || info.Mode().Perm() != mode {
			t.Fatalf("%s: %v %v", name, info.Mode(), err)
		}
	}
}

// A refusal writes nothing, whatever refuses it.
func TestRefusedWritesNothing(t *testing.T) {
	for _, c := range []struct {
		name, code string
		sealed     func(*testing.T, retrievaltest.Transfer) []byte
		out        string
	}{
		{"malformed sealed contents", "MALFORMED",
			func(*testing.T, retrievaltest.Transfer) []byte { return []byte{0xff} }, "to/opened"},
		{"a content that is not the digest's", "INCONSISTENT",
			func(t *testing.T, tr retrievaltest.Transfer) []byte {
				return tr.SealedAs(t, [32]byte{}, tr.Content)
			}, "to/opened"},
		{"--out is there", "OUTPUT_EXISTS", asMade, "to"},
		{"--out is a file with a separator", "OUTPUT_EXISTS", asMade, "drop/"},
		{"--out in nothing", "OUTPUT_UNAVAILABLE", asMade, "missing/opened"},
		{"--out in a file", "OUTPUT_UNAVAILABLE", asMade, "drop/opened"},
		{"--out in --export", "OUTPUT_UNAVAILABLE", asMade, "export/opened"},
		{"--out named ..", "OUTPUT_UNAVAILABLE", asMade, "missing/.."},
	} {
		t.Run(c.name, func(t *testing.T) {
			b := newBench(t, c.sealed)
			before := names(t, b.root)
			var stdout, stderr bytes.Buffer
			status := run(b.with(b.path(c.out)), &stdout, &stderr)
			if want := `{"code":"` + c.code + "\"}\n"; status != exitRefused || stdout.String() != want {
				t.Fatalf("status %d, %q: %s", status, &stdout, &stderr)
			}
			if got := names(t, b.root); !slices.Equal(got, before) {
				t.Fatalf("the run left %q", got)
			}
			if got := names(t, b.path("to")); len(got) != 0 {
				t.Fatalf("in to/: %q", got)
			}
			if got := names(t, b.path("export")); len(got) != 2 {
				t.Fatalf("in export/: %q", got)
			}
		})
	}
}

// A directory that can be written in and not read could not be synced after
// --out was made in it, so it is refused before anything is written.
func TestAParentThatCannotBeReadIsRefused(t *testing.T) {
	b := newBench(t, asMade)
	if err := os.Chmod(b.path("to"), 0o300); err != nil { //nolint:gosec // A directory of the owner alone.
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	status := run(b.args, &stdout, &stderr)
	if err := os.Chmod(b.path("to"), 0o700); err != nil { //nolint:gosec // A directory of the owner alone.
		t.Fatal(err)
	}
	if status != exitRefused || stdout.String() != `{"code":"OUTPUT_UNAVAILABLE"}`+"\n" {
		t.Errorf("status %d, %q: %s", status, &stdout, &stderr)
	}
	if got := names(t, b.path("to")); len(got) != 0 {
		t.Errorf("in to/: %q", got)
	}
}

// closed is a standard output that nothing can be written to.
type closed struct{}

func (closed) Write([]byte) (int, error) { return 0, os.ErrClosed }

// A fault after --out was made is a fault, and says that --out is there.
func TestAFaultAfterTheRenameSaysSo(t *testing.T) {
	b := newBench(t, asMade)
	wantInPlace := func(name, said string) {
		t.Helper()
		if !strings.Contains(said, "--out is in place and complete") {
			t.Errorf("%s: the fault says %q", name, said)
		}
		if got := names(t, b.path("to/"+name)); !slices.Equal(got, []string{authorizationName, contentName}) {
			t.Errorf("in %s: %q", name, got)
		}
	}
	// The directory cannot be synced.
	out, err := checkOutput(b.path("to/unsynced"), b.path("export"))
	if err != nil {
		t.Fatal(err)
	}
	if err := out.dir.Close(); err != nil {
		t.Fatal(err)
	}
	err = out.write(retrieval.Opened{Content: b.content, Authorization: []byte("a")})
	if err == nil {
		t.Fatal("a name that is not synced is no fault")
	}
	wantInPlace("unsynced", err.Error())
	// The line cannot be written.
	var stderr bytes.Buffer
	if status := run(b.args, closed{}, &stderr); status != exitFault {
		t.Errorf("status %d", status)
	}
	wantInPlace("opened", stderr.String())
	// A refusal that cannot be written made nothing, and does not say it did.
	stderr.Reset()
	if status := run(b.with(b.path("missing/opened")), closed{}, &stderr); status != exitFault ||
		strings.Contains(stderr.String(), "in place") {
		t.Errorf("a refusal: status %d: %s", status, &stderr)
	}
}

// A pipe nobody writes to does not keep the run waiting.
func TestAFileThatIsNotRegularIsRefused(t *testing.T) {
	b := newBench(t, asMade)
	pipe := b.path("pipe")
	if err := syscall.Mkfifo(pipe, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, flag := range []string{"--drop-appliance", "--control-appliance", "--identity"} {
		for label, path := range map[string]string{"a pipe": pipe, "a directory": b.path("to")} {
			args := slices.Clone(b.args)
			args[slices.Index(args, flag)+1] = path
			var stdout, stderr bytes.Buffer
			status := run(args, &stdout, &stderr)
			if status != exitRefused || stdout.String() != `{"code":"CONFIG_INVALID"}`+"\n" ||
				!strings.Contains(stderr.String(), "not a regular file") {
				t.Errorf("%s is %s: status %d, %q: %s", flag, label, status, &stdout, &stderr)
			}
		}
	}
	if got := names(t, b.path("to")); len(got) != 0 {
		t.Errorf("in to/: %q", got)
	}
}

// "link/.." is the parent of where the link leads, not of the link.
func TestOutputThroughALink(t *testing.T) {
	b := newBench(t, asMade)
	if err := os.Mkdir(b.path("export-side"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(b.path("export"), b.path("to/link")); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	if status := run(b.with(b.path("to/link/../export-side/opened")), &stdout, &stderr); status != exitDone {
		t.Fatalf("status %d: %s", status, &stderr)
	}
	if got := names(t, b.path("export-side")); !slices.Equal(got, []string{"opened"}) {
		t.Fatalf("written to %q", got)
	}
}

func TestUsage(t *testing.T) {
	b := newBench(t, asMade)
	twice := slices.Clone(b.args)
	twice[3] = twice[1]
	empty := b.with("")
	for _, args := range [][]string{nil, {"run-once"}, b.args[:len(b.args)-2], twice, empty,
		append(slices.Clone(b.args), "--now", "1")} {
		var stdout, stderr bytes.Buffer
		if status := run(args, &stdout, &stderr); status != exitUsage || stdout.Len() != 0 {
			t.Fatalf("%q: status %d, %q", args, status, &stdout)
		}
	}
}
