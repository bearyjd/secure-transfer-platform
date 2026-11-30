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
	{"test flag set through a lookup", `_ = flag.Lookup("test.skip").Value.Set(".")`, "test-skip"},
	{"test flag looked up", `_ = flag.Lookup("test.run")`, "test-skip"},
	{"flag looked up by a variable name", `
	name := "test.skip"
	_ = flag.Lookup(name)`, "test-skip"},
	{"flag set by a variable name", `
	name := "test.skip"
	_ = flag.Set(name, ".")`, "test-skip"},
	{"flag set as a value", `
	set := flag.Set
	_ = set("test.skip", ".")`, "test-skip"},
	{"flag lookup as a value", `
	look := flag.Lookup
	_ = look("test.skip")`, "test-skip"},
	{"command line looked up", `_ = flag.CommandLine.Lookup("test.skip").Value.Set(".")`, "test-skip"},
	{"command line set", `_ = flag.CommandLine.Set("test.skip", ".")`, "test-skip"},
	{"command line parsed again", `_ = flag.CommandLine.Parse([]string{"-test.skip=."})`, "test-skip"},
	{"command line kept", `
	line := flag.CommandLine
	_ = line.Parse(nil)`, "test-skip"},
	{"every flag visited", `flag.VisitAll(func(f *flag.Flag) { _ = f.Value.Set(".") })`, "test-skip"},
	{"set flags visited", `flag.Visit(func(f *flag.Flag) { _ = f.Value.Set(".") })`, "test-skip"},
	{"another flag looked up", `_ = flag.Lookup("update")`, ""},
	{"a flag set of its own", `
	set := flag.NewFlagSet("tool", flag.ContinueOnError)
	_ = set.String("name", "", "")
	_ = set.Parse([]string{"-name=x"})
	_ = set.Set("name", "y")
	_ = set.Lookup("name")
	flag.Parse()`, ""},
	{"arguments appended to", `os.Args = append(os.Args, "-test.run=^$")`, "test-skip"},
	{"arguments replaced", `os.Args = []string{"tool"}`, "test-skip"},
	{"an argument written", `os.Args[len(os.Args)-1] = "-test.skip=."`, "test-skip"},
	{"an argument written through a slice", `(os.Args[1:])[0] = "-test.skip=."`, "test-skip"},
	{"arguments copied over", `copy(os.Args[1:], []string{"-test.skip=."})`, "test-skip"},
	{"arguments appended over", `_ = append(os.Args[:1], "-test.skip=.")`, "test-skip"},
	{"arguments addressed", `_ = &os.Args`, "test-skip"},
	{"an argument addressed", `_ = &os.Args[0]`, "test-skip"},
	{"arguments ranged into", `for _, os.Args[0] = range []string{"x"} {
	}`, "test-skip"},
	{"arguments read", `
	rest := os.Args[1:]
	all := append([]string{"x"}, os.Args...)
	more := append(os.Args[1:], "x")
	copy(all, os.Args)
	t.Log(len(os.Args), os.Args[0], rest, all, more)`, ""},
	{"a helper process sets its arguments", `
	if os.Getenv("STP_HELPER") == "tool" {
		os.Args = []string{"tool"}
		return
	}`, ""},
	{"arguments set outside the helper branch", `
	if os.Getenv("STP_MODE") == "tool" {
		os.Args = []string{"tool"}
	}`, "test-skip"},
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
	{"timer under an alias", `
	type clock = time.Timer
	var c *clock = time.NewTimer(time.Second)
	<-c.C`, "test-sleep"},
	{"timer pointer under an alias", `
	type clock = *time.Timer
	var c clock = time.NewTimer(time.Second)
	<-c.C`, "test-sleep"},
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
	{"default transport", `_, _ = http.DefaultTransport.RoundTrip(nil)`, "test-network\ntest-network"},
	{"real transport through the interface", `
	var rt http.RoundTripper = &http.Transport{}
	_, _ = rt.RoundTrip(httptest.NewRequest(http.MethodGet, "http://192.0.2.1/", nil))`, "test-network"},
	{"plain client", `_, _ = (&http.Client{}).Get("http://192.0.2.1/")`, "test-network"},
	{"default client get", `_, _ = http.DefaultClient.Get("http://192.0.2.1/")`, "test-network\ntest-network"},
	{"after func", `
	done := make(chan struct{})
	time.AfterFunc(time.Second, func() { close(done) })
	<-done`, "test-sleep"},
	{"context after func", `
	stop := context.AfterFunc(t.Context(), func() {})
	stop()`, ""},
	{"loopback server", `httptest.NewServer(nil).Close()`, "test-network"},
	{"started test server", `httptest.NewTestServer(t, nil).Start()`, "test-network"},
	{"in-memory server", `
	s := httptest.NewTestServer(t, http.NotFoundHandler())
	t.Log(s)`, ""},
	// An in-memory server's client dials only that server, as long as it is
	// written as the server's Client() where it is used.
	{"client of an in-memory server", `
	s := httptest.NewTestServer(t, http.NotFoundHandler())
	_, _ = s.Client().Get("http://example.com/")`, ""},
	{"every request method of an in-memory server's client", `
	s := httptest.NewTestServer(t, http.NotFoundHandler())
	r := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	_, _ = (s.Client()).Do(r)
	_, _ = s.Client().Head(s.URL)
	_, _ = s.Client().Post(s.URL, "text/plain", nil)
	_, _ = s.Client().PostForm(s.URL, nil)`, ""},
	{"stored client of an in-memory server", `
	s := httptest.NewTestServer(t, http.NotFoundHandler())
	c := s.Client()
	_, _ = c.Get(s.URL)`, "test-network"},
	{"client method expression", `
	s := httptest.NewTestServer(t, http.NotFoundHandler())
	_, _ = (*http.Client).Get(s.Client(), s.URL)`, "test-network"},
	{"started server's client", `
	s := httptest.NewTestServer(t, http.NotFoundHandler())
	s.StartTLS()
	_, _ = s.Client().Get(s.URL)`, "test-network"},
	{"stored transport of an in-memory server", `
	s := httptest.NewTestServer(t, http.NotFoundHandler())
	tr := s.Client().Transport
	_, _ = tr.RoundTrip(httptest.NewRequest(http.MethodGet, "http://example.com/", nil))`, "test-network"},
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
	imports := []string{"context", "flag", "net", "net/http", "net/http/httptest", "net/netip", "os", "runtime",
		"syscall", "testing", "time"}
	for _, p := range imports {
		fmt.Fprintf(&src, "\t%q\n", p)
	}
	src.WriteString(")\n\nvar (\n\t_ context.Context\n\t_ = flag.Set\n\t_ = net.Pipe\n\t_ = http.Get\n" +
		"\t_ = httptest.NewRecorder\n\t_ netip.Addr\n\t_ = os.Getenv\n\t_ = runtime.Gosched\n\t_ = syscall.Exit\n" +
		"\t_ = time.Now\n)\n")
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
		"helper process": {"func TestMain(m *testing.M) {\n\tif os.Getenv(\"STP_HELPER\") != \"\" {\n\t\tos.Exit(0)\n\t}\n" +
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

// testMainBodies are TestMain functions, and helpers handed its *testing.M,
// that the rule must accept (want "") or report (want a part of the message).
var testMainBodies = []struct{ name, body, want string }{
	{"setup that fails the run", `
func TestMain(m *testing.M) {
	if err := setup(); err != nil {
		println(err.Error())
		os.Exit(1)
	}
	code := m.Run()
	if err := setup(); err != nil && code == 0 {
		code = 1
	}
	os.Exit(code)
}`, ""},
	{"deferred cleanup in a helper", `
func run(m *testing.M) (code int) {
	defer func() {
		if setup() != nil {
			code = 2
		}
	}()
	if setup() != nil {
		return 1
	}
	return m.Run()
}

func TestMain(m *testing.M) { os.Exit(run(m)) }`, ""},
	{"named result", `
func run(m *testing.M) (code int) {
	code = m.Run()
	return
}

func TestMain(m *testing.M) { os.Exit(run(m)) }`, ""},
	{"helper without a result", `
func run(m *testing.M) { m.Run() }

func TestMain(m *testing.M) { run(m) }`, ""},
	{"hands a failure on first", `
func TestMain(m *testing.M) {
	if code := m.Run(); code != 0 {
		os.Exit(code)
	}
	_ = setup()
	os.Exit(0)
}`, ""},
	{"hands a failure on first, kept", `
func TestMain(m *testing.M) {
	code := m.Run()
	if code != 0 {
		_ = setup()
		os.Exit(code)
	}
	os.Exit(0)
}`, ""},
	{"helper process before a plain run", `
func TestMain(m *testing.M) {
	if os.Getenv("STP_HELPER") == "crash" {
		os.Exit(0)
	}
	m.Run()
}`, ""},
	{"helper process named in the if", `
func TestMain(m *testing.M) {
	if mode := os.Getenv("GO_WANT_HELPER_PROCESS"); mode != "" {
		println(mode)
		return
	}
	os.Exit(m.Run())
}`, ""},

	{"helper returns an error", `
func run(m *testing.M) (err error) {
	defer func() {
		if cleanup := setup(); err == nil {
			err = cleanup
		}
	}()
	if err := setup(); err != nil {
		panic(err)
	}
	m.Run()
	return nil
}

func TestMain(m *testing.M) {
	if err := run(m); err != nil {
		println(err.Error())
		os.Exit(1)
	}
}`, ""},
	{"helper process in init", `
func init() {
	if os.Getenv("STP_HELPER") == "child" {
		os.Exit(0)
	}
}`, ""},

	{"helper called in a condition", `
func run(m *testing.M) error {
	if setup() == nil {
		return nil
	}
	m.Run()
	return nil
}

func TestMain(m *testing.M) {
	if run(m) != nil {
		os.Exit(1)
	}
}`, "m.Run is not reached unconditionally"},
	{"helper with an error returns early", `
func run(m *testing.M) error {
	if setup() == nil {
		return nil
	}
	m.Run()
	return nil
}

func TestMain(m *testing.M) {
	err := run(m)
	_ = err
}`, "run can return before the tests run"},
	{"exits zero on a condition", `
func TestMain(m *testing.M) {
	if _, err := os.Stat("/does-not-exist"); err != nil {
		os.Exit(0)
	}
	os.Exit(m.Run())
}`, "TestMain can exit 0 before the tests run"},
	{"returns on a condition", `
func TestMain(m *testing.M) {
	if os.Getenv("STP_BENCH") == "" {
		return
	}
	os.Exit(m.Run())
}`, "TestMain can return before the tests run"},
	{"another variable is not a helper process", `
func TestMain(m *testing.M) {
	if os.Getenv("GOPROXY") == "off" {
		os.Exit(0)
	}
	os.Exit(m.Run())
}`, "TestMain can exit 0 before the tests run"},
	{"an unset helper variable skips", `
func TestMain(m *testing.M) {
	if os.Getenv("STP_HELPER") == "" {
		os.Exit(0)
	}
	os.Exit(m.Run())
}`, "TestMain can exit 0 before the tests run"},
	{"else of a helper process", `
func TestMain(m *testing.M) {
	if os.Getenv("STP_HELPER") == "x" {
		println()
	} else {
		os.Exit(0)
	}
	os.Exit(m.Run())
}`, "TestMain can exit 0 before the tests run"},
	{"exits with another value before", `
func TestMain(m *testing.M) {
	var status int
	if setup() != nil {
		os.Exit(status)
	}
	os.Exit(m.Run())
}`, "TestMain can exit 0 before the tests run"},
	{"exit status that wraps to zero", `
func TestMain(m *testing.M) {
	if setup() != nil {
		os.Exit(256)
	}
	os.Exit(m.Run())
}`, "TestMain can exit 0 before the tests run"},
	{"result through a function", `
func TestMain(m *testing.M) {
	os.Exit(min(m.Run(), 0))
}`, "m.Run is not reached unconditionally"},
	{"run on a condition", `
func TestMain(m *testing.M) {
	if setup() == nil {
		os.Exit(m.Run())
	}
}`, "m.Run is not reached unconditionally"},
	{"run in a closure", `
func TestMain(m *testing.M) {
	run := func() int { return m.Run() }
	_ = run
}`, "m.Run is not reached unconditionally"},
	{"runs twice", `
func TestMain(m *testing.M) {
	code := m.Run()
	code = m.Run()
	os.Exit(code)
}`, "runs the tests more than once"},
	{"result replaced", `
func TestMain(m *testing.M) {
	code := m.Run()
	code = 0
	os.Exit(code)
}`, "changes the result of m.Run"},
	{"result masked", `
func TestMain(m *testing.M) {
	code := m.Run()
	code &= 0
	os.Exit(code)
}`, "changes the result of m.Run"},
	{"result changed through a pointer", `
func TestMain(m *testing.M) {
	code := m.Run()
	p := &code
	*p = 0
	os.Exit(code)
}`, "changes the result of m.Run"},
	{"result changed by a closure", `
func TestMain(m *testing.M) {
	var code int
	reset := func() { code = 0 }
	code = m.Run()
	reset()
	os.Exit(code)
}`, "changes the result of m.Run"},
	{"another exit status", `
func TestMain(m *testing.M) {
	code := m.Run()
	os.Exit(code / 256)
}`, "exits with something other than the result of m.Run"},
	{"zero after an unrelated guard", `
func TestMain(m *testing.M) {
	code := m.Run()
	if code == 2 {
		os.Exit(code)
	}
	os.Exit(0)
}`, "TestMain exits 0 after the tests whatever their result"},
	{"guard that does not always exit", `
func TestMain(m *testing.M) {
	code := m.Run()
	if code != 0 {
		if setup() != nil {
			os.Exit(code)
		}
	}
	os.Exit(0)
}`, "TestMain exits 0 after the tests whatever their result"},
	{"deferred exit", `
func TestMain(m *testing.M) {
	defer os.Exit(0)
	m.Run()
}`, "TestMain defers an exit"},
	{"exit as a value", `
func TestMain(m *testing.M) {
	exit := os.Exit
	if setup() != nil {
		exit(0)
	}
	os.Exit(m.Run())
}`, "os.Exit is used as a value"},
	{"recovered panic", `
func TestMain(m *testing.M) {
	defer func() { _ = recover() }()
	if setup() == nil {
		panic("skip")
	}
	m.Run()
}`, "recovers from a panic"},
	{"jump over the run", `
func TestMain(m *testing.M) {
	if setup() != nil {
		goto end
	}
	m.Run()
end:
}`, "jumps with goto"},
	{"helper swallows the result", `
func run(m *testing.M) int {
	m.Run()
	return 0
}

func TestMain(m *testing.M) { os.Exit(run(m)) }`, "drops the result of m.Run"},
	{"helper returns early", `
func run(m *testing.M) int {
	if setup() != nil {
		return 0
	}
	return m.Run()
}

func TestMain(m *testing.M) { os.Exit(run(m)) }`, "run can return 0 before the tests run"},
	{"helper changes its named result", `
func run(m *testing.M) (status int) {
	defer func() { status = 0 }()
	return m.Run()
}

func TestMain(m *testing.M) { os.Exit(run(m)) }`, "changes the result of m.Run"},
	{"result thrown away without an exit", `
func TestMain(m *testing.M) { _ = m.Run() }`, ""},
	{"helper never runs", `
func run(*testing.M) int { return 0 }

func TestMain(m *testing.M) { os.Exit(run(m)) }`, "run never runs the tests"},
	{"helper result dropped", `
func run(m *testing.M) int { return m.Run() }

func TestMain(m *testing.M) {
	run(m)
	os.Exit(0)
}`, "drops the result of m.Run"},
	{"handed to a function value", `
func TestMain(m *testing.M) {
	run := func(*testing.M) int { return 0 }
	os.Exit(run(m))
}`, "cannot follow"},
	{"handed on as an interface", `
func run(r interface{ Run() int }) int { return 0 }

func TestMain(m *testing.M) { os.Exit(run(m)) }`, "cannot follow"},
	{"kept in a variable", `
func TestMain(m *testing.M) {
	other := m
	os.Exit(other.Run())
}`, "cannot follow"},
	{"exit in init", `
func init() {
	if setup() != nil {
		os.Exit(0)
	}
}`, "ends the test binary before its tests run"},
	{"exit in a package variable", `
var _ = func() int {
	os.Exit(0)
	return 0
}()`, "ends the test binary before its tests run"},
	{"status under an alias", `
type status = int

func run(m *testing.M) status {
	m.Run()
	return 0
}

func TestMain(m *testing.M) { os.Exit(run(m)) }`, "drops the result of m.Run"},
	{"named status under an alias", `
type status = int

func run(m *testing.M) (code status) {
	code = m.Run()
	code = 0
	return
}

func TestMain(m *testing.M) { os.Exit(run(m)) }`, "changes the result of m.Run"},
	{"status of a type parameter", `
func run[S ~int](m *testing.M) S {
	m.Run()
	return 0
}

func TestMain(m *testing.M) { os.Exit(run[int](m)) }`, "drops the result of m.Run"},
	{"testing.M under an alias", `
type M = testing.M

func TestMain(m *M) { os.Exit(0) }`, "never runs the tests"},
	{"arguments filtered in TestMain", `
func TestMain(m *testing.M) {
	os.Args = append(os.Args, "-test.run=^$")
	os.Exit(m.Run())
}`, "os.Args"},
	{"arguments filtered in init", `
func init() { os.Args = append(os.Args, "-test.skip=.") }`, "os.Args"},
	{"arguments filtered in a package variable", `
var _ = func() bool {
	os.Args = append(os.Args, "-test.skip=.")
	return true
}()`, "os.Args"},
	{"failing exit in init", `
func init() {
	if setup() != nil {
		os.Exit(1)
	}
}`, ""},
}

func TestTestMainShapes(t *testing.T) {
	const head = "package m\n\nimport (\n\t\"os\"\n\t\"testing\"\n)\n\nvar (\n\t_ = os.Exit\n\t_ testing.TB\n)\n\n" +
		"func setup() error { return nil }\n"
	files := map[string]string{"go.mod": goMod}
	for i, c := range testMainBodies {
		files[fmt.Sprintf("m%d/m_test.go", i)] = head + c.body + "\n"
	}
	got := lintLines(t, files)
	for i, c := range testMainBodies {
		var mine []string
		for _, line := range got {
			if strings.HasPrefix(line, fmt.Sprintf("m%d/", i)) {
				mine = append(mine, line)
			}
		}
		switch {
		case c.want == "" && len(mine) > 0:
			t.Errorf("%s: findings %q, want none", c.name, mine)
		case c.want != "" && !slices.ContainsFunc(mine, func(l string) bool {
			return strings.Contains(l, ": test-skip: ") && strings.Contains(l, c.want)
		}):
			t.Errorf("%s: findings %q, want one that says %q", c.name, mine, c.want)
		}
	}
}

// A test's own RoundTripper may hand a request to the one it wraps; whoever
// calls it is judged. A request to an in-memory server's client names the way
// to write it when it is reported.
func TestNetworkThroughClients(t *testing.T) {
	got := lintLines(t, map[string]string{
		"go.mod": goMod,
		"p/p_test.go": `package p

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

type faulty struct{ next http.RoundTripper }

func (f faulty) RoundTrip(r *http.Request) (*http.Response, error) { return f.next.RoundTrip(r) }

func TestP(t *testing.T) {
	s := httptest.NewTestServer(t, http.NotFoundHandler())
	r := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	_, _ = faulty{s.Client().Transport}.RoundTrip(r)
	c := s.Client()
	_, _ = c.Get(s.URL)
}
`,
	})
	wantLines(t, got, []string{
		"p/p_test.go:18: test-network: (*net/http.Client).Get in a test; tests must not use the network " +
			"(for a server in memory, write <server>.Client().Get where it is used)",
	})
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
