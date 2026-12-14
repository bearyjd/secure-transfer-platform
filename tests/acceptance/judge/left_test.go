package judge_test

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/judge"
)

// wrote fails a run whose TMPDIR holds the probe's file, and keeps the
// directories it was shown.
func wrote(shown *[]string) func(home, tmp string) error {
	return func(home, tmp string) error {
		*shown = append(*shown, home, tmp)
		data, err := os.ReadFile(filepath.Join(tmp, "left-behind")) //nolint:gosec // The probe's own file.
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		return errors.New("TMPDIR holds " + string(data))
	}
}

func TestLeftSeesWhatARunLeft(t *testing.T) {
	t.Parallel()
	var shown []string
	p := probe(t)
	p.Left = wrote(&shown)
	if _, err := p.Invoke(t.Context(), "write", "tmp"); err == nil ||
		!strings.Contains(err.Error(), "what the program left: TMPDIR holds x") {
		t.Fatalf("a run that left a file in TMPDIR: %v", err)
	}
	if _, err := p.Invoke(t.Context(), "answer", "0", "{}\n"); err != nil {
		t.Fatalf("a run that left nothing: %v", err)
	}
	if len(shown) != 4 || shown[0] == shown[1] || shown[1] == shown[3] {
		t.Fatalf("shown %q, want the HOME and TMPDIR of each run", shown)
	}
	for _, dir := range shown {
		if _, err := os.Stat(dir); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("%s is still there after the run: %v", dir, err)
		}
	}
}

func TestLeftSeesWhatAKilledRunLeft(t *testing.T) {
	t.Parallel()
	var shown []string
	p := probe(t)
	p.Left = func(home, tmp string) error {
		shown = append(shown, home, tmp)
		return errors.New("looked at")
	}
	verdict := judge.Record(t, func(r testing.TB) { p.Crashed(r, "at a crash point", "crash", "dies") })
	if !verdict.Failed || !strings.Contains(verdict.Text(), "what the program left: looked at") {
		t.Fatalf("verdict %+v", verdict)
	}
	if len(shown) != 2 {
		t.Fatalf("shown %q, want the HOME and TMPDIR of the run", shown)
	}
}
