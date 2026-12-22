package main

import (
	"os"
	"path/filepath"
	"testing"
)

// TestTell: the probe writes the file's bytes, and only them, to the stream
// named, and then does as the rest of its arguments say.
func TestTell(t *testing.T) {
	dir := t.TempDir()
	text := "synthetic \x00\xff text without an end"
	path := filepath.Join(dir, "text")
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		stream, file   string
		status         int
		stdout, stderr string
	}{
		{"stdout", path, 3, text + "{}\n", ""},
		{"stderr", path, 3, "{}\n", text},
		{"stderr", path + "-missing", 1, "", ""},
		{"neither", path, 1, "", ""},
	} {
		var files [2]*os.File
		for i, name := range []string{"stdout", "stderr"} {
			f, err := os.Create(filepath.Join(dir, name)) //nolint:gosec // The test's own file.
			if err != nil {
				t.Fatal(err)
			}
			files[i] = f
		}
		status := func() int {
			wasOut, wasErr := os.Stdout, os.Stderr
			defer func() { os.Stdout, os.Stderr = wasOut, wasErr }()
			os.Stdout, os.Stderr = files[0], files[1]
			return run([]string{"tell", c.stream, c.file, "answer", "3", "{}\n"})
		}()
		if status != c.status {
			t.Errorf("%s: status %d, want %d", c.stream, status, c.status)
		}
		for i, want := range []string{c.stdout, c.stderr} {
			if err := files[i].Close(); err != nil {
				t.Fatal(err)
			}
			got, err := os.ReadFile(files[i].Name())
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != want {
				t.Errorf("%s: %s holds %q, want %q", c.stream, filepath.Base(files[i].Name()), got, want)
			}
		}
	}
}
