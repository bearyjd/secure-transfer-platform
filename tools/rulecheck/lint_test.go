package main

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// writeTree writes files, keyed by slash-separated path, under dir.
func writeTree(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for name, body := range files {
		path := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}
}

const goMod = "module example.com/fixture\n\ngo 1.27\n"

func lintLines(t *testing.T, files map[string]string) []string {
	t.Helper()
	dir := t.TempDir()
	writeTree(t, dir, files)
	fs, err := lint(t.Context(), dir)
	if err != nil {
		t.Fatalf("lint: %v", err)
	}
	sortFindings(fs)
	lines := []string{}
	for _, f := range fs {
		lines = append(lines, f.String())
	}
	return lines
}

func wantLines(t *testing.T, got, want []string) {
	t.Helper()
	if !slices.Equal(got, want) {
		t.Fatalf("findings:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestLintCleanModule(t *testing.T) {
	got := lintLines(t, map[string]string{
		"go.mod": goMod,
		"a/a.go": "package a\n\nimport \"errors\"\n\nfunc F(n int) (int, error) {\n\tif n < 0 {\n\t\treturn 0, errors.New(\"negative\")\n\t}\n\treturn n * 2, nil\n}\n",
		"a/a_test.go": `package a

import (
	"net"
	"testing"
	"time"
)

func TestF(t *testing.T) {
	for _, n := range []int{1, 2, -1} {
		got, err := F(n)
		if err != nil {
			continue
		}
		if got != 2*n {
			t.Fatalf("F(%d) = %d", n, got)
		}
	}
	for i := 0; i < 3; i++ {
		if _, err := F(i); err != nil {
			break
		}
	}
	if ip := net.ParseIP("192.0.2.1"); ip == nil {
		t.Fatal("no ip")
	}
	clock := func() time.Duration { return time.Second }
	if clock() != time.Second {
		t.Fatal("clock")
	}
}
`,
		"a/x_test.go":               "package a_test\n\nimport (\n\t\"testing\"\n\n\t\"example.com/fixture/a\"\n)\n\nfunc TestX(t *testing.T) {\n\tif _, err := a.F(1); err != nil {\n\t\tt.Fatal(err)\n\t}\n}\n",
		"internal/crypto/c.go":      "package crypto\n\nimport \"crypto/sha256\"\n\n// Sum hashes b.\nfunc Sum(b []byte) [32]byte { return sha256.Sum256(b) }\n",
		"internal/crypto/c_test.go": "package crypto\n\nimport (\n\t\"crypto/sha256\"\n\t\"testing\"\n)\n\nfunc TestSum(t *testing.T) {\n\tif Sum(nil) != sha256.Sum256(nil) {\n\t\tt.Fatal(\"sum\")\n\t}\n}\n",
		"testdata/skip_test.go":     "package skip\n\nimport \"crypto/md5\"\n",
		"_hidden/h.go":              "package h\n\nimport _ \"crypto/md5\"\n",
		".dot/d.go":                 "package d\n\nimport _ \"crypto/md5\"\n",
		"a/notes.txt":               "import \"crypto/md5\"\n",
	})
	wantLines(t, got, []string{})
}

func TestLintFindsEachRule(t *testing.T) {
	got := lintLines(t, map[string]string{
		"go.mod": goMod,
		"p/p.go": "package p\n\nimport (\n\t\"crypto/rand\"\n)\n\n// Read fills b.\nfunc Read(b []byte) error {\n\t_, err := rand.Read(b)\n\treturn err\n}\n",
		"p/p_test.go": `package p

import (
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func helper(tb testing.TB) {
	tb.Skipf("later")
}

func TestP(t *testing.T) {
	t.Skip("flaky")
	time.Sleep(time.Millisecond)
	var d net.Dialer
	_, _ = d.DialContext(t.Context(), "tcp", "192.0.2.1:1")
	_, _ = http.Get("http://192.0.2.1/")
	srv := httptest.NewServer(http.NotFoundHandler())
	srv.Close()
	helper(t)
	for range 3 {
		if err := Read(nil); err == nil {
			break
		}
	}
	for {
		err := Read(nil)
		if err != nil {
			continue
		}
		return
	}
}
`,
		"p/x_test.go": "package p_test\n\nimport (\n\t\"crypto/sha256\"\n\t\"testing\"\n\t\"time\"\n)\n\nvar sleep = time.Sleep\n\nfunc TestX(t *testing.T) {\n\t_ = sha256.Sum256(nil)\n\tt.SkipNow()\n}\n",
	})
	wantLines(t, got, []string{
		"p/p.go:4: crypto-outside-internal-crypto: import of crypto/rand outside internal/crypto; use the wrappers in internal/crypto",
		"p/p_test.go:12: test-skip: tb.Skipf in a test; a test that cannot run must fail, not skip",
		"p/p_test.go:16: test-skip: t.Skip in a test; a test that cannot run must fail, not skip",
		"p/p_test.go:17: test-sleep: time.Sleep in a test; wait for the event, not for the clock",
		"p/p_test.go:19: test-network: (*net.Dialer).DialContext in a test; tests must not use the network",
		"p/p_test.go:20: test-network: net/http.Get in a test; tests must not use the network",
		"p/p_test.go:21: test-network: net/http/httptest.NewServer in a test; tests must not use the network",
		"p/p_test.go:25: test-retry: err == nil ends the loop in a test; a test that passes sometimes is failing, so fix the cause, do not retry",
		"p/p_test.go:31: test-retry: err != nil goes round the loop again in a test; a test that passes sometimes is failing, so fix the cause, do not retry",
		"p/x_test.go:4: crypto-outside-internal-crypto: import of crypto/sha256 outside internal/crypto; use the wrappers in internal/crypto",
		"p/x_test.go:9: test-sleep: time.Sleep in a test; wait for the event, not for the clock",
		"p/x_test.go:13: test-skip: t.SkipNow in a test; a test that cannot run must fail, not skip",
	})
}

// Acceptance tests run the code under test as separate programs, so under
// tests/acceptance/ they may use the network and the standard library's crypto,
// and filippo.io/age to decrypt packages (TestLintAcceptanceMayImportAge). No
// other folder may, and no other library of primitives is allowed there.
func TestLintAcceptanceExceptions(t *testing.T) {
	// A test that dials and hashes, and also skips.
	src := func(pkg string) string {
		return "package " + pkg + `

import (
	"crypto/sha256"
	"net"
	"testing"
)

func TestP(t *testing.T) {
	var d net.Dialer
	_, _ = d.DialContext(t.Context(), "tcp", "127.0.0.1:1")
	_ = sha256.Sum256(nil)
	t.Skip("later")
}
`
	}
	got := lintLines(t, map[string]string{
		"go.mod":                               goMod,
		"tests/acceptance/at_test.go":          src("acceptance"),
		"tests/acceptance/harness/h_test.go":   src("harness"),
		"tests/acceptance-other/other_test.go": src("other"),
		"tests/end-to-end/e_test.go":           src("endtoend"),
		// Left out of every build, so only its imports are read.
		"tests/acceptance/lib/lib.go": "//go:build never\n\npackage lib\n\nimport (\n\t_ \"crypto\"\n\t_ \"crypto/ed25519\"\n" +
			"\t_ \"filippo.io/age\"\n\t_ \"golang.org/x/crypto/sha3\"\n)\n",
	})
	outside := func(file string) []string {
		return []string{
			file + ":4: crypto-outside-internal-crypto: import of crypto/sha256 outside internal/crypto; use the wrappers in internal/crypto",
			file + ":11: test-network: (*net.Dialer).DialContext in a test; tests must not use the network",
			file + ":13: test-skip: t.Skip in a test; a test that cannot run must fail, not skip",
		}
	}
	skip := func(file string) string {
		return file + ":13: test-skip: t.Skip in a test; a test that cannot run must fail, not skip"
	}
	want := []string{skip("tests/acceptance/at_test.go"), skip("tests/acceptance/harness/h_test.go"),
		"tests/acceptance/lib/lib.go:1: test-skip: a build constraint can leave this test file out of a test run; a test that cannot run must fail, not skip",
		"tests/acceptance/lib/lib.go:9: crypto-outside-internal-crypto: import of golang.org/x/crypto/sha3 outside internal/crypto; use the wrappers in internal/crypto"}
	want = append(append(want, outside("tests/acceptance-other/other_test.go")...), outside("tests/end-to-end/e_test.go")...)
	slices.Sort(want)
	slices.Sort(got)
	wantLines(t, got, want)
}

// Under tests/acceptance/ the package filippo.io/age may be imported, to
// decrypt packages with keys a test made. No package below it may, no other
// library of primitives, and no other folder, however close its name.
func TestLintAcceptanceMayImportAge(t *testing.T) {
	// Left out of every build, so only the imports are read.
	src := func(pkg string, imports ...string) string {
		s := "//go:build never\n\npackage " + pkg + "\n\nimport (\n"
		for _, path := range imports {
			s += "\t_ \"" + path + "\"\n"
		}
		return s + ")\n"
	}
	got := lintLines(t, map[string]string{
		"go.mod":                        goMod,
		"p/p.go":                        "package p\n",
		"tests/acceptance/open/open.go": src("open", "filippo.io/age"),
		"tests/acceptance/more/more.go": src("more", "filippo.io/age/agessh", "filippo.io/age/armor",
			"filippo.io/age/plugin", "filippo.io/edwards25519", "filippo.io/hpke",
			"golang.org/x/crypto/chacha20poly1305"),
		"tests/acceptance-other/o.go": src("other", "filippo.io/age"),
		"tests/end-to-end/e.go":       src("endtoend", "filippo.io/age"),
		"cmd/p/tests/acceptance/x.go": src("x", "filippo.io/age"),
		"internal/cryptography/c.go":  src("cryptography", "filippo.io/age"),
	})
	crypto := func(file string, line int, path string) string {
		return fmt.Sprintf("%s:%d: crypto-outside-internal-crypto: import of %s outside internal/crypto; "+
			"use the wrappers in internal/crypto", file, line, path)
	}
	skip := func(file string) string {
		return file + ":1: test-skip: a build constraint can leave this test file out of a test run; " +
			"a test that cannot run must fail, not skip"
	}
	more := "tests/acceptance/more/more.go"
	want := []string{
		skip("tests/acceptance/open/open.go"), skip(more),
		crypto(more, 6, "filippo.io/age/agessh"), crypto(more, 7, "filippo.io/age/armor"),
		crypto(more, 8, "filippo.io/age/plugin"), crypto(more, 9, "filippo.io/edwards25519"),
		crypto(more, 10, "filippo.io/hpke"), crypto(more, 11, "golang.org/x/crypto/chacha20poly1305"),
		skip("tests/acceptance-other/o.go"), crypto("tests/acceptance-other/o.go", 6, "filippo.io/age"),
		skip("tests/end-to-end/e.go"), crypto("tests/end-to-end/e.go", 6, "filippo.io/age"),
		crypto("cmd/p/tests/acceptance/x.go", 6, "filippo.io/age"),
		crypto("internal/cryptography/c.go", 6, "filippo.io/age"),
	}
	slices.Sort(want)
	slices.Sort(got)
	wantLines(t, got, want)
}

func TestLintFailsWhenTheModuleDoesNotBuild(t *testing.T) {
	dir := t.TempDir()
	writeTree(t, dir, map[string]string{
		"go.mod":      goMod,
		"p/p_test.go": "package p\n\nimport \"testing\"\n\nfunc TestP(t *testing.T) { undefined(t) }\n",
	})
	if _, err := lint(t.Context(), dir); err == nil {
		t.Fatal("lint accepted a module that does not build")
	}
}

func TestLintFailsOnAnUnparsableFile(t *testing.T) {
	dir := t.TempDir()
	writeTree(t, dir, map[string]string{
		"go.mod":        goMod,
		"p/p.go":        "package p\n",
		"p/broken_x.go": "//go:build never\n\npackage p\n\nimport (\n",
	})
	if _, err := lint(t.Context(), dir); err == nil {
		t.Fatal("lint accepted a file it could not parse")
	}
}

func TestLintChecksFilesOutsideTheBuild(t *testing.T) {
	got := lintLines(t, map[string]string{
		"go.mod":        goMod,
		"p/p.go":        "package p\n",
		"p/crypto_x.go": "//go:build never\n\npackage p\n\nimport _ \"crypto/md5\"\n",
	})
	wantLines(t, got, []string{
		"p/crypto_x.go:5: crypto-outside-internal-crypto: import of crypto/md5 outside internal/crypto; use the wrappers in internal/crypto",
	})
}
