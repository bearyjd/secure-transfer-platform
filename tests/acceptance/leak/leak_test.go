package leak_test

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/leak"
	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/records"
)

func scanner(t testing.TB, secrets map[string][]byte) *leak.Scanner {
	t.Helper()
	s := leak.New()
	for what, secret := range secrets {
		if err := s.Add(what, secret); err != nil {
			t.Fatal(err)
		}
	}
	return s
}

func TestFind(t *testing.T) {
	t.Parallel()
	long := records.Content("long", 3*leak.Every+100)
	short := records.Content("short", leak.Sample)
	s := scanner(t, map[string][]byte{"the long one": long, "the short one": short})
	around := func(parts ...[]byte) []byte {
		out := []byte("before")
		for _, p := range parts {
			out = append(out, p...)
		}
		return append(out, "after"...)
	}
	for name, c := range map[string]struct {
		data []byte
		want string
	}{
		"the whole":                {around(long), "the long one"},
		"the start":                {around(long[:leak.Sample]), "the long one"},
		"the end":                  {around(long[len(long)-leak.Sample:]), "the long one"},
		"a part from the middle":   {around(long[leak.Every-5 : 2*leak.Every]), "the long one"},
		"the short one":            {short, "the short one"},
		"a byte short of a sample": {around(short[:leak.Sample-1]), ""},
		"a changed byte":           {append(append([]byte{}, short[:5]...), append([]byte{short[5] ^ 1}, short[6:]...)...), ""},
		"between two samples":      {around(long[100:200]), ""},
		"nothing":                  {nil, ""},
		"something else":           {records.Content("other", 1000), ""},
	} {
		what, found := s.Find(c.data)
		if what != c.want || found != (c.want != "") {
			t.Errorf("%s: found %q (%v), want %q", name, what, found, c.want)
		}
	}
}

// TestCheckSeesAChangedFile: what was found clean is searched again once its
// content differs, under the same name, for a secret registered since too.
func TestCheckSeesAChangedFile(t *testing.T) {
	t.Parallel()
	first, second := records.Content("first", 100), records.Content("second", 100)
	s := scanner(t, map[string][]byte{"the first": first})
	path := filepath.Join(t.TempDir(), "file")
	for _, content := range [][]byte{[]byte("nothing to find"), []byte("nothing to find")} {
		if err := os.WriteFile(path, content, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := s.Check(path); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Add("the second", second); err != nil {
		t.Fatal(err)
	}
	for _, secret := range [][]byte{first, second} {
		if err := os.WriteFile(path, secret, 0o600); err != nil {
			t.Fatal(err)
		}
		// A file found to hold a secret is found every time.
		for range 2 {
			if err := s.Check(path); err == nil {
				t.Fatal("a changed file was not searched")
			}
		}
	}
}

func TestAddRefusesAShortSecret(t *testing.T) {
	t.Parallel()
	if err := leak.New().Add("short", make([]byte, leak.Sample-1)); err == nil {
		t.Fatal("a secret shorter than a sample was taken")
	}
}

func TestCheck(t *testing.T) {
	t.Parallel()
	secret := records.Content("secret", 200)
	text := "who-0123456789abcdef0123456789abcdef"
	s := scanner(t, map[string][]byte{"the content": secret, "a provenance text": []byte(text)})
	clean := func(t *testing.T) string {
		t.Helper()
		root := t.TempDir()
		if err := os.MkdirAll(filepath.Join(root, "a", "b"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, "a", "other"), records.Content("other", 500), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := syscall.Mkfifo(filepath.Join(root, "a", "pipe"), 0o600); err != nil {
			t.Fatal(err)
		}
		// A link is not followed: what it points to is not under the root.
		outside := filepath.Join(t.TempDir(), "outside")
		if err := os.WriteFile(outside, secret, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, filepath.Join(root, "a", "link")); err != nil {
			t.Fatal(err)
		}
		return root
	}
	t.Run("clean", func(t *testing.T) {
		t.Parallel()
		if err := s.Check(clean(t), filepath.Join(t.TempDir(), "not there")); err != nil {
			t.Fatal(err)
		}
	})
	for name, c := range map[string]struct {
		spoil func(root string) error
		want  string
	}{
		"a file": {func(root string) error {
			return os.WriteFile(filepath.Join(root, "a", "b", "kept"), secret, 0o600)
		}, "holds the content in clear"},
		"inside a file": {func(root string) error {
			return os.WriteFile(filepath.Join(root, "a", "b", "kept"), []byte(`{"who":"`+text+`"}`), 0o600)
		}, "holds a provenance text in clear"},
		"a hidden file": {func(root string) error {
			return os.WriteFile(filepath.Join(root, ".kept.tmp"), secret, 0o600)
		}, "holds the content in clear"},
		"a name": {func(root string) error {
			return os.Mkdir(filepath.Join(root, "a", text), 0o700)
		}, "the name of"},
		"a link's text": {func(root string) error {
			return os.Symlink("/nowhere/"+text, filepath.Join(root, "to"))
		}, "holds a provenance text in clear"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			root := clean(t)
			if err := c.spoil(root); err != nil {
				t.Fatal(err)
			}
			if err := s.Check(root); err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("%v; want a failure saying %q", err, c.want)
			}
		})
	}
	// The root may itself be the file.
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, secret, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := s.Check(file); err == nil {
		t.Fatal("a root that is the file was not read")
	}
}
