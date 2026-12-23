package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseRequest(t *testing.T) {
	got, err := parseRequest([]byte(asked + "\n"))
	if err != nil || got.Base != "origin/main" || got.Fork != forkID || got.Head != headID || got.Uncommitted != 0 {
		t.Errorf("%+v, %v", got, err)
	}
	long := strings.Repeat("a", 64)
	if _, err := parseRequest([]byte(strings.Replace(asked, forkID, long, 1))); err != nil {
		t.Errorf("a 64 digit commit: %v", err)
	}
	change := func(old, now string) string { return strings.Replace(asked, old, now, 1) }
	for name, data := range map[string]string{
		"nothing":               "",
		"not JSON":              "x",
		"an unknown field":      change(`{`, `{"floor":1,`),
		"more after it":         asked + "{}",
		"text after it":         asked + "x",
		"no base":               change("origin/main", ""),
		"a short fork":          change(forkID, "1111"),
		"a fork that is a name": change(forkID, "HEAD"),
		"an upper case head":    change(headID, strings.Repeat("A", 40)),
		"41 digits":             change(headID, headID+"2"),
		"a negative count":      change(`"uncommitted":0`, `"uncommitted":-1`),
		"no changed lines":      change(`,"changed":{}`, ``),
		"changed lines as null": change(`"changed":{}`, `"changed":null`),
		"changed lines as list": change(`"changed":{}`, `"changed":[]`),
	} {
		if _, err := parseRequest([]byte(data)); err == nil {
			t.Errorf("%s was read", name)
		}
	}
}

func TestReadCapped(t *testing.T) {
	dir := t.TempDir()
	writeFiles(t, dir, map[string]string{"four": "four"})
	name := filepath.Join(dir, "four")
	if got, err := readCapped(name, 4); err != nil || string(got) != "four" {
		t.Errorf("%q, %v", got, err)
	}
	if err := os.Symlink("four", filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	for why, c := range map[string]struct {
		name  string
		limit int64
	}{
		"over the size limit of 3 bytes": {name, 3},
		"link is not a regular file":     {filepath.Join(dir, "link"), 4},
		"is not a regular file":          {dir, 4},
		"null is not a regular file":     {os.DevNull, 4},
		"no such file":                   {filepath.Join(dir, "gone"), 4},
	} {
		if _, err := readCapped(c.name, c.limit); err == nil || !strings.Contains(err.Error(), why) {
			t.Errorf("%s: %v", why, err)
		}
	}
}
