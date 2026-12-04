package main

import (
	"os"
	"path/filepath"
	"testing"
)

// writeTree creates a directory holding the given files.
func writeTree(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for name, content := range files {
		target := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
			t.Fatalf("create the directory of %s: %v", name, err)
		}
		if err := os.WriteFile(target, []byte(content), 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}
	return root
}

func oneUnit(pkg, function string, tests ...string) unit {
	return unit{Package: pkg, Function: function, Tests: tests}
}
