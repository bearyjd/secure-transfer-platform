package main

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

type callCase struct {
	name string
	body string // the body of func(t *testing.T)
	want string // the findings' rules, one a line, or "" for none
}

// calls are what the skip, sleep and network rules must and must not report.
var calls = []callCase{
	{"skip", `t.Skip("no")`, "test-skip"},
	{"skip through an interface", `
	var s interface{ Skip(...any) } = t
	s.Skip("no")`, "test-skip"},
	{"skipf through an interface", `
	var s interface{ Skipf(string, ...any) } = t
	s.Skipf("no")`, "test-skip"},
	{"skip now through an interface", `
	var s interface{ SkipNow() } = t
	s.SkipNow()`, "test-skip"},
	{"skip as a value", `
	f := t.Skip
	f()`, "test-skip"},
	{"goexit", `runtime.Goexit()`, "test-skip"},
	{"test flag", `_ = flag.Set("test.skip", "TestOther")`, "test-skip"},
	{"another flag", `_ = flag.Set("verbose", "true")`, ""},
	{"an unrelated skip", `
	var d interface{ Skip(int) error }
	if d != nil {
		_ = d.Skip(1)
	}`, ""},
	{"short mode only read", `
	if testing.Short() {
		t.Log("short")
	}`, ""},

	{"sleep", `time.Sleep(time.Second)`, "test-sleep"},
	{"nanosleep", `_ = syscall.Nanosleep(&syscall.Timespec{Sec: 1}, nil)`, "test-sleep"},
	{"after", `<-time.After(time.Second)`, "test-sleep"},
	{"after assigned", `
	now := <-time.After(time.Second)
	t.Log(now)`, "test-sleep"},
	{"timer", `<-time.NewTimer(time.Second).C`, "test-sleep"},
	{"select on a timer alone", `
	select {
	case <-time.After(time.Second):
	}`, "test-sleep"},
	{"range over a ticker", `
	for range time.Tick(time.Second) {
		break
	}`, "test-sleep"},
	{"timeout around an event", `
	done := make(chan struct{})
	close(done)
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("timed out")
	}`, ""},
	{"poll without waiting", `
	select {
	case <-time.After(time.Second):
	default:
	}`, ""},
	{"cancelled context", `
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	cancel()
	<-ctx.Done()`, ""},

	{"dial", `_, _ = net.Dial("tcp", "192.0.2.1:1")`, "test-network"},
	{"dialer", `_, _ = (&net.Dialer{}).DialTCP(t.Context(), "tcp", netip.AddrPort{}, netip.AddrPort{})`, "test-network"},
	{"listen", `_, _ = net.Listen("tcp", "127.0.0.1:0")`, "test-network"},
	{"unix socket", `_, _ = net.Listen("unix", t.TempDir()+"/s")`, "test-network"},
	{"resolve", `_, _ = net.ResolveTCPAddr("tcp", "host.invalid:1")`, "test-network"},
	{"raw socket", `_, _ = syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM, 0)`, "test-network"},
	{"default client", `
	c := http.DefaultClient
	t.Log(c)`, "test-network"},
	{"default transport", `_, _ = http.DefaultTransport.RoundTrip(nil)`, "test-network"},
	{"loopback server", `httptest.NewServer(nil).Close()`, "test-network"},
	{"started test server", `httptest.NewTestServer(t, nil).Start()`, "test-network"},
	{"in-memory server", `
	s := httptest.NewTestServer(t, http.NotFoundHandler())
	t.Log(s)`, ""},
	// The rule cannot tell which network a client uses, so even an in-memory
	// server's client is reported. Its Transport can be called instead.
	{"client of an in-memory server", `
	s := httptest.NewTestServer(t, http.NotFoundHandler())
	_, _ = s.Client().Get("http://example.com/")`, "test-network"},
	{"transport of an in-memory server", `
	s := httptest.NewTestServer(t, http.NotFoundHandler())
	r := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	_, _ = s.Client().Transport.RoundTrip(r)`, ""},
	{"handler and recorder", `
	w := httptest.NewRecorder()
	http.NotFoundHandler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/", nil))`, ""},
	{"pipe", `
	a, b := net.Pipe()
	_ = a.Close()
	_ = b.Close()`, ""},
	{"addresses", `
	t.Log(net.ParseIP("192.0.2.1"), net.JoinHostPort("example.com", "1"))`, ""},
}

func TestCallTable(t *testing.T) {
	var src strings.Builder
	src.WriteString("package c\n\nimport (\n")
	imports := []string{"context", "flag", "net", "net/http", "net/http/httptest", "net/netip", "runtime",
		"syscall", "testing", "time"}
	for _, p := range imports {
		fmt.Fprintf(&src, "\t%q\n", p)
	}
	src.WriteString(")\n\nvar (\n\t_ context.Context\n\t_ = flag.Set\n\t_ = net.Pipe\n\t_ = http.Get\n" +
		"\t_ = httptest.NewRecorder\n\t_ netip.Addr\n\t_ = runtime.Gosched\n\t_ = syscall.Exit\n\t_ = time.Now\n)\n")
	first := make([]int, len(calls)+1)
	for i, c := range calls {
		first[i] = strings.Count(src.String(), "\n") + 1
		fmt.Fprintf(&src, "\nfunc Test%d(t *testing.T) {\n%s\n}\n", i, c.body)
	}
	first[len(calls)] = strings.Count(src.String(), "\n") + 1
	dir := t.TempDir()
	writeTree(t, dir, map[string]string{"go.mod": goMod, "c/c_test.go": src.String()})
	found, err := lint(t.Context(), dir)
	if err != nil {
		t.Fatalf("lint: %v", err)
	}
	sortFindings(found)
	for i, c := range calls {
		var got []string
		for _, f := range found {
			// The imports are judged by the crypto rule, which none here break.
			if f.line >= first[i] && f.line < first[i+1] {
				got = append(got, f.rule)
			}
		}
		var want []string
		if c.want != "" {
			want = strings.Split(c.want, "\n")
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s: findings %q, want %q", c.name, got, want)
		}
	}
}

func TestTestMain(t *testing.T) {
	const head = "package m\n\nimport (\n\t\"os\"\n\t\"testing\"\n)\n\nvar _ = os.Exit\n\n"
	for name, c := range map[string]struct {
		body, want string
	}{
		"runs and exits with the result": {"func TestMain(m *testing.M) {\n\tos.Exit(m.Run())\n}\n", ""},
		"keeps the result": {
			"func TestMain(m *testing.M) {\n\tcode := m.Run()\n\tos.Exit(code)\n}\n", ""},
		"leaves the exit to go": {"func TestMain(m *testing.M) {\n\tm.Run()\n}\n", ""},
		"helper process": {"func TestMain(m *testing.M) {\n\tif os.Getenv(\"CHILD\") != \"\" {\n\t\tos.Exit(0)\n\t}\n" +
			"\tos.Exit(m.Run())\n}\n", ""},
		"handed to a helper": {"func run(m *testing.M) int { return m.Run() }\n\n" +
			"func TestMain(m *testing.M) {\n\tos.Exit(run(m))\n}\n", ""},
		"never runs": {"func TestMain(m *testing.M) {\n\tos.Exit(0)\n}\n",
			"m/m_test.go:10: test-skip: TestMain never runs the tests; a test that cannot run must fail, not skip"},
		"drops the result": {"func TestMain(m *testing.M) {\n\tm.Run()\n\tos.Exit(0)\n}\n",
			"m/m_test.go:11: test-skip: TestMain drops the result of m.Run and exits by itself; a failing test must fail the run"},
		"exits zero afterwards": {"func TestMain(m *testing.M) {\n\tcode := m.Run()\n\tprintln(code)\n\tos.Exit(0)\n}\n",
			"m/m_test.go:13: test-skip: TestMain exits 0 after the tests whatever their result; a failing test must fail the run"},
	} {
		t.Run(name, func(t *testing.T) {
			want := []string{}
			if c.want != "" {
				want = append(want, c.want)
			}
			wantLines(t, lintLines(t, map[string]string{"go.mod": goMod, "m/m_test.go": head + c.body}), want)
		})
	}
}

func TestTestMainUnderAnotherName(t *testing.T) {
	wantLines(t, lintLines(t, map[string]string{
		"go.mod":      goMod,
		"m/m_test.go": "package m\n\nimport tt \"testing\"\n\nfunc TestMain(m *tt.M) {}\n",
	}), []string{
		"m/m_test.go:5: test-skip: TestMain never runs the tests; a test that cannot run must fail, not skip",
	})
}

func TestLintChecksHelpers(t *testing.T) {
	got := lintLines(t, map[string]string{
		"go.mod": goMod,
		// A helper outside a test file is judged as one when it takes a
		// testing value, as is everything under tests/.
		"h/h.go": "package h\n\nimport (\n\t\"testing\"\n\t\"time\"\n)\n\n// Wait waits.\n" +
			"func Wait(tb testing.TB) {\n\ttb.Skip()\n\ttime.Sleep(1)\n}\n",
		"tests/end-to-end/e/e.go": "package e\n\nimport \"time\"\n\n// Wait waits.\nfunc Wait() { time.Sleep(1) }\n",
		// Production code may sleep and listen, even when it asks whether it
		// runs under test.
		"p/p.go": "package p\n\nimport (\n\t\"net\"\n\t\"testing\"\n\t\"time\"\n)\n\n// Serve serves.\n" +
			"func Serve() (net.Listener, error) {\n\tif testing.Testing() {\n\t\treturn nil, nil\n\t}\n" +
			"\ttime.Sleep(1)\n\treturn net.Listen(\"tcp\", \":1\")\n}\n",
	})
	wantLines(t, got, []string{
		"h/h.go:10: test-skip: tb.Skip in a test; a test that cannot run must fail, not skip",
		"h/h.go:11: test-sleep: time.Sleep in a test; wait for the event, not for the clock",
		"tests/end-to-end/e/e.go:6: test-sleep: time.Sleep in a test; wait for the event, not for the clock",
	})
}

func TestLintFindsTestFilesABuildCanLeaveOut(t *testing.T) {
	const test = "package p\n\nimport \"testing\"\n\nfunc TestHidden(t *testing.T) { t.Log() }\n"
	const why = " can leave this test file out of a test run; a test that cannot run must fail, not skip"
	got := lintLines(t, map[string]string{
		"go.mod":              goMod,
		"p/p.go":              "package p\n",
		"p/never_test.go":     "//go:build never\n\n" + test,
		"p/race_test.go":      "// Only without the race detector.\n\n//go:build !race\n\n" + test,
		"p/x_windows_test.go": test,
		"p/_off_test.go":      test,
		"q/q_arm64.go":        "package q\n",
		"q/q_amd64.go":        "package q\n",
	})
	wantLines(t, got, []string{
		"p/_off_test.go:1: test-skip: the file's name" + why,
		"p/never_test.go:1: test-skip: a build constraint" + why,
		"p/race_test.go:3: test-skip: a build constraint" + why,
		"p/x_windows_test.go:1: test-skip: the file's name" + why,
	})
}

func TestLintCryptoLibraries(t *testing.T) {
	got := lintLines(t, map[string]string{
		"go.mod": goMod,
		"p/p.go": "//go:build never\n\npackage p\n\nimport (\n\t_ \"filippo.io/age/armor\"\n" +
			"\t_ \"filippo.io/csrf\"\n\t_ \"github.com/cloudflare/circl/sign\"\n\t_ \"hash/crc32\"\n" +
			"\t_ \"math/rand/v2\"\n\t_ \"golang.org/x/crypto/sha3\"\n)\n",
		"q/q.go":                 "package q\n\nimport _ \"example.com/fixture/q/testdata/hidden\"\n",
		"q/testdata/hidden/h.go": "package hidden\n\nimport _ \"crypto/md5\"\n",
	})
	const why = " outside internal/crypto; use the wrappers in internal/crypto"
	wantLines(t, got, []string{
		"p/p.go:6: crypto-outside-internal-crypto: import of filippo.io/age/armor" + why,
		"p/p.go:8: crypto-outside-internal-crypto: import of github.com/cloudflare/circl/sign" + why,
		"p/p.go:11: crypto-outside-internal-crypto: import of golang.org/x/crypto/sha3" + why,
		"q/testdata/hidden/h.go:3: crypto-outside-internal-crypto: import of crypto/md5" + why,
	})
}
