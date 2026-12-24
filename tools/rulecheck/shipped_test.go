package main

import (
	"bytes"
	"strings"
	"testing"
)

// The command is what the gate runs: a pair of files that give the gate's cgo
// build and the images' build different constants must fail it.
func TestLintCommandRefusesAPairThatSplitsTheBuilds(t *testing.T) {
	dir := t.TempDir()
	writeTree(t, dir, map[string]string{
		"go.mod":          goMod,
		"p/p.go":          "package p\n\n// F returns the slack.\nfunc F() int { return slack }\n",
		"p/slack_dev.go":  "//go:build cgo\n\npackage p\n\nconst slack = 0\n",
		"p/slack_ship.go": "//go:build !cgo\n\npackage p\n\nconst slack = 1 << 32\n",
	})
	t.Chdir(dir)
	var stdout, stderr bytes.Buffer
	status := run(t.Context(), []string{"lint"}, &stdout, &stderr)
	if status != 1 {
		t.Fatalf("status %d, want 1\n%s%s", status, stdout.String(), stderr.String())
	}
	for _, file := range []string{"p/slack_dev.go:1: ", "p/slack_ship.go:1: "} {
		if !strings.Contains(stdout.String(), file+shippedRule) {
			t.Fatalf("no finding for %s in\n%s", file, stdout.String())
		}
	}
}

func shippedLines(t *testing.T, files map[string]string) []string {
	t.Helper()
	dir := t.TempDir()
	writeTree(t, dir, files)
	fs, err := shippedFindings(t.Context(), dir)
	if err != nil {
		t.Fatalf("shippedFindings: %v", err)
	}
	sortFindings(fs)
	lines := []string{}
	for _, f := range fs {
		lines = append(lines, f.file+": "+f.msg)
	}
	return lines
}

func TestShippedFindsEachWayToSplitTheBuilds(t *testing.T) {
	const (
		built  = "a build constraint can make the images' code differ from the code the gate judges"
		named  = "the file's name limits what builds it"
		cgo    = `import of "C": the images are built without cgo and leave this file out`
		object = "assembly or object file: what it adds can differ between the gate's build and the images'"
	)
	got := shippedLines(t, map[string]string{
		"go.mod":                       goMod,
		"p/p.go":                       "package p\n\nimport _ \"example.com/fixture/p/testdata/q\"\n",
		"p/plus.go":                    "// +build never\n\npackage p\n",
		"p/n_linux.go":                 "package p\n",
		"p/n_arm64.go":                 "package p\n",
		"p/c.go":                       "package p\n\nimport \"C\"\n",
		"p/s.s":                        "",
		"p/testdata/q/q.go":            "package q\n",
		"p/testdata/q/hidden.go":       "//go:build !cgo\n\npackage q\n",
		"integration/cds/mock/main.go": "//go:build !cgo\n\npackage main\n\nfunc main() {}\n",
	})
	wantLines(t, got, []string{
		"integration/cds/mock/main.go: " + built,
		"p/c.go: " + cgo,
		"p/n_arm64.go: " + named,
		"p/n_linux.go: " + named,
		"p/plus.go: " + built,
		"p/s.s: " + object,
		"p/testdata/q/hidden.go: " + built,
	})
}

// A package in a directory that the go command's patterns pass over is still
// built when code imports it. Importing testing, or lying under tests/, does not
// excuse it: no other rule reads it.
func TestShippedReadsWhatOnlyAnImportReaches(t *testing.T) {
	const pair = "package q\n\nimport _ \"testing\"\n"
	got := shippedLines(t, map[string]string{
		"go.mod": goMod,
		"p/p.go": "package p\n\nimport (\n\t_ \"example.com/fixture/p/testdata/q\"\n" +
			"\t_ \"example.com/fixture/tests/testdata/q\"\n)\n",
		"p/testdata/q/q.go":        pair,
		"p/testdata/q/dev.go":      "//go:build cgo\n\n" + pair,
		"p/testdata/q/ship.go":     "//go:build !cgo\n\n" + pair,
		"p/testdata/q/q_linux.go":  pair,
		"p/testdata/q/s_mips.s":    "",
		"tests/testdata/q/q.go":    "package q\n",
		"tests/testdata/q/ship.go": "//go:build !cgo\n\npackage q\n",
		"tests/help/help_linux.go": "package help\n", // leftOut reports this one
		"tests/help/help.go":       "package help\n",
	})
	const built = "a build constraint can make the images' code differ from the code the gate judges"
	wantLines(t, got, []string{
		"p/testdata/q/dev.go: " + built,
		"p/testdata/q/q_linux.go: the file's name limits what builds it",
		"p/testdata/q/s_mips.s: assembly or object file: what it adds can differ between the gate's build and the images'",
		"p/testdata/q/ship.go: " + built,
		"tests/testdata/q/ship.go: " + built,
	})
}

func TestShippedAllowsWhatNoImageHolds(t *testing.T) {
	wantLines(t, shippedLines(t, map[string]string{
		"go.mod":                       goMod,
		"p/p.go":                       "// Package p.\npackage p\n\n// +build after the package clause is only a comment\n",
		"p/p_linux_test.go":            "//go:build never\n\npackage p\n",
		"integration/cds/mock/main.go": "//go:build cdsmock\n\npackage main\n\nfunc main() {}\n",
		"integration/cds/mock/doc.go":  "package main\n",
	}), []string{})
}

func TestShippedFailsWhenItCannotRead(t *testing.T) {
	for name, body := range map[string]string{
		"unparsable":    "package p\n\nimport (\n",
		"does not load": "package p\n\nimport _ \"example.com/fixture/gone\"\n",
	} {
		dir := t.TempDir()
		writeTree(t, dir, map[string]string{"go.mod": goMod, "p/p.go": body})
		if _, err := shippedFindings(t.Context(), dir); err == nil {
			t.Fatalf("%s: accepted", name)
		}
	}
}
