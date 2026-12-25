package main

import (
	"bytes"
	"errors"
	"io"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/bearyjd/secure-transfer-platform/internal/authorization/appliance"
	"github.com/bearyjd/secure-transfer-platform/internal/authorization/wire"
	"github.com/bearyjd/secure-transfer-platform/internal/crypto"
)

// TestMain also lets the test binary run as the program, so that a test can
// start it and see it end by a signal.
func TestMain(m *testing.M) {
	if os.Getenv("SOURCE_TEST_HELPER") == "1" {
		os.Exit(run(os.Args[1:], os.Stdout, os.Stderr, theSystem()))
	}
	os.Exit(m.Run())
}

// start runs the program as its own process.
func start(t testing.TB, args []string) (*os.ProcessState, string, string) {
	t.Helper()
	self, err := os.Executable()
	check(t, err)
	var stdout, stderr bytes.Buffer
	cmd := exec.CommandContext(t.Context(), self, args...) //nolint:gosec // The test binary itself.
	cmd.Env = []string{"SOURCE_TEST_HELPER=1", "GORACE=halt_on_error=1 exitcode=66 atexit_sleep_ms=0"}
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err = cmd.Run()
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) {
		t.Fatalf("run the program: %v", err)
	}
	return cmd.ProcessState, stdout.String(), stderr.String()
}

// At a crash point the process kills itself, says nothing and does nothing
// more.
func TestCrashPointKillsTheProcess(t *testing.T) {
	b := newBench(t)
	p := b.parcel(highRoute)
	for _, c := range []struct {
		command, point, state string
		written               bool
	}{
		{commandSend, crashRecorded, "UNKNOWN", false},
		{commandRetry, crashWritten, "PENDING", true},
	} {
		ended, stdout, stderr := start(t, b.args(c.command, p, flagCrashAt, c.point))
		status, ok := ended.Sys().(syscall.WaitStatus)
		if !ok || !status.Signaled() || status.Signal() != syscall.SIGKILL || stdout != "" {
			t.Fatalf("%s at %s: %v, output %q: %s", c.command, c.point, ended, stdout, stderr)
		}
		_, err := os.Lstat(b.flow(highRoute, p.name()))
		if (err == nil) != c.written {
			t.Errorf("%s at %s: the package: %v", c.command, c.point, err)
		}
		attempts := 1
		if c.command == commandRetry {
			attempts = 2
		}
		// The killed run holds no lock.
		if got := b.transfers(); !slices.Equal(got, []string{b.listed(p, c.state, attempts)}) {
			t.Errorf("%s at %s: status %q", c.command, c.point, got)
		}
	}
}

func TestExitStatuses(t *testing.T) {
	b := newBench(t)
	p := b.parcel(highRoute)
	for _, c := range []struct {
		args   []string
		status int
		output string
	}{
		{b.args(commandSend, p), exitAccepted, `{"status":"PENDING",`},
		{b.args(commandSend, p), exitRefused, `{"code":"REPLAYED"}` + "\n"},
		{[]string{"deliver"}, exitUsage, ""},
		{with(t, b.args(commandRetry, p), flagAuthorization, "/none"), exitFault, ""},
	} {
		ended, stdout, stderr := start(t, c.args)
		if ended.ExitCode() != c.status || !strings.HasPrefix(stdout, c.output) || (c.output == "" && stdout != "") {
			t.Errorf("%s: %v %q %q; want %d %q", c.args[0], ended, stdout, stderr, c.status, c.output)
		}
		for _, secret := range p.secrets() {
			if strings.Contains(stdout+stderr, string(secret)) {
				t.Errorf("%s: the output holds %q", c.args[0], secret)
			}
		}
	}
}

// A line that cannot be written is a fault.
type failing struct{}

func (failing) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

func TestUnwritableOutput(t *testing.T) {
	t.Parallel()
	b := newBench(t)
	p := b.parcel(highRoute)
	var other bytes.Buffer
	if got := run(b.args(commandSend, p), failing{}, &other, b.sys); got != exitFault {
		t.Errorf("an unwritable line: %d", got)
	}
	if got := run(b.args(commandSend, p), &other, failing{}, b.sys); got != exitFault {
		t.Errorf("an unwritable reason: %d", got)
	}
	if got := run([]string{"deliver"}, &other, failing{}, b.sys); got != exitFault {
		t.Errorf("an unwritable usage: %d", got)
	}
}

// A name that makes a run fault, be refused or be misused is shown without a
// byte that a terminal acts on, and cannot begin a line of its own.
func TestMessagesEscapeNames(t *testing.T) {
	t.Parallel()
	b := newBench(t)
	p := b.parcel(highRoute)
	const hostile = "a\x1b[2J\nsource: ok"
	// The entry is there and cannot be opened.
	check(t, os.WriteFile(filepath.Join(b.ingest, hostile), []byte("x"), 0))
	unknown := append(b.args(commandSend, p), hostile, "x")
	for label, c := range map[string]struct {
		args          []string
		status, lines int
	}{
		"an entry that cannot be opened": {with(t, b.args(commandSend, p), flagItem, hostile), exitFault, 1},
		"a directory that is not there":  {with(t, b.args(commandSend, p), flagState, hostile), exitRefused, 1},
		"a flag that is not known":       {unknown, exitUsage, 1 + strings.Count(usage, "\n") + 1},
	} {
		o := b.run(c.args)
		if o.status != c.status || strings.Contains(o.stderr, "\x1b") || strings.Count(o.stderr, "\n") != c.lines ||
			!strings.HasSuffix(o.stderr, "\n") {
			t.Errorf("%s: status %d, stderr %q", label, o.status, o.stderr)
		}
		if c.status != exitUsage && !strings.Contains(o.stderr, `a\x1b[2J\x0asource: ok`) {
			t.Errorf("%s: the name is not in %q", label, o.stderr)
		}
	}
}

// The checks on the whole run, in their order: with every fault present the
// first gives the code, and taking it away shows the next.
func TestChecksRunInOrder(t *testing.T) {
	t.Parallel()
	b := newBench(t)
	p := b.parcel(highRoute)
	b.environment = appliance.Production
	good := b.args(commandSend, p, flagCrashAt, crashRecorded)
	b.environment = appliance.Test
	test := b.args(commandSend, p)
	// The bench writes its files under one name each, so the production record
	// gets its own.
	productionRecord := func() string {
		b.environment = appliance.Production
		defer func() { b.environment = appliance.Test }()
		record, err := wire.Encode(b.applianceMap())
		check(t, err)
		return b.write("appliance-production", record)
	}()
	none := filepath.Join(b.root, "none")
	badPolicy := b.write("bad-policy", []byte("{}"))
	value := func(args []string, flag string) string { return args[slices.Index(args, flag)+1] }

	args := with(t, good, flagAppliance, none)
	args = with(t, args, flagPolicy, badPolicy)
	args = with(t, args, flagState, none)
	args = with(t, args, flagSpool, none)
	args = with(t, args, flagIngest, none)
	for _, step := range []struct {
		code       string
		flag, with string
	}{
		{"CONFIG_INVALID", flagAppliance, productionRecord},
		{"TEST_CLOCK_REFUSED", flagNow, "-"},
		{"TEST_HOOK_REFUSED", flagCrashAt, "-"},
		{"POLICY_INVALID", flagPolicy, value(test, flagPolicy)},
		{"TEST_POLICY_REFUSED", flagAppliance, value(test, flagAppliance)},
		{"STATE_UNAVAILABLE", flagState, b.state},
		{"SPOOL_UNAVAILABLE", flagSpool, b.spool},
		{"INGEST_UNAVAILABLE", flagIngest, b.ingest},
	} {
		b.refused(args, step.code)
		args = with(t, args, step.flag, step.with)
	}
	// A test appliance takes the clock the test chooses.
	b.accepted(with(t, args, flagNow, strconv.Itoa(testNow)))
	if _, err := os.Stat(none); !os.IsNotExist(err) {
		t.Errorf("a missing directory was made: %v", err)
	}
}

func TestDevelopmentApplianceIsAccepted(t *testing.T) {
	t.Parallel()
	b := newBench(t)
	b.environment = appliance.Development
	b.accepted(b.args(commandSend, b.parcel(lowRoute)))
}

func TestUnusableConfiguration(t *testing.T) {
	t.Parallel()
	smallOrder := make([]byte, 32)
	smallOrder[0] = 1
	zero := make([]byte, 32)
	b := newBench(t)
	p := b.parcel(highRoute)
	b.accepted(b.args(commandSend, p))
	// trusting writes a record 10 with one more trusted entry.
	trusting := func(name, purpose, alg string, public []byte) string {
		m := b.applianceMap()
		for i := range m {
			if m[i].Key == any(uint64(7)) {
				list, ok := m[i].Value.([]any)
				if !ok {
					t.Fatal("preparing the test: no trusted list")
				}
				m[i].Value = append(list, b.trust(name, purpose, alg, public))
			}
		}
		record, err := wire.Encode(m)
		check(t, err)
		return b.write("changed-appliance", record)
	}
	role := func() string {
		m := b.applianceMap()
		for i := range m {
			switch m[i].Key {
			case any(uint64(3)):
				m[i].Value = appliance.LowGateway
			case any(uint64(6)):
				m[i].Value = []any{}
			case any(uint64(7)):
				m[i].Value = []any{}
			}
		}
		record, err := wire.Encode(m)
		check(t, err)
		return b.write("gateway-appliance", record)
	}
	for label, path := range map[string]func() string{
		"nothing":        func() string { return b.write("empty-appliance", nil) },
		"a directory":    func() string { return b.inputs },
		"no path":        func() string { return "" },
		"over the limit": func() string { return b.write("long-appliance", make([]byte, appliance.Limit+1)) },
		"another role":   role,
		"a small order key": func() string {
			return trusting("control-02", appliance.AuthorizationSigning, crypto.AlgEd25519, smallOrder)
		},
		"a zero HIGH recipient": func() string {
			return trusting("high-09", appliance.RecipientHigh, crypto.AlgX25519, zero)
		},
		"a zero LOW recipient": func() string {
			return trusting("low-09", appliance.RecipientLow, crypto.AlgX25519, zero)
		},
		"one key at both levels": func() string {
			return trusting("low-09", appliance.RecipientLow, crypto.AlgX25519, b.high[0].PublicKey())
		},
	} {
		changed := path()
		for _, command := range []string{commandSend, commandRetry, commandStatus} {
			o := b.run(with(t, b.args(command, p), flagAppliance, changed))
			if o.status != exitRefused || o.code() != "CONFIG_INVALID" {
				t.Errorf("%s: %s: %d %v %s", label, command, o.status, o.line, o.stderr)
			}
		}
	}
	for label, key := range map[string][]byte{
		"empty": {}, "31 bytes": b.signer.Seed()[:31], "33 bytes": append(b.signer.Seed(), 0),
		"another seed": b.signingKey().Seed(), "the control key": b.control.Seed(),
	} {
		o := b.run(with(t, b.args(commandSend, p), flagSigningKey, b.write("bad-key", key)))
		if o.status != exitRefused || o.code() != "CONFIG_INVALID" {
			t.Errorf("a signing key that is %s: %d %v", label, o.status, o.line)
		}
		for _, seed := range [][]byte{b.signer.Seed(), b.control.Seed()} {
			if strings.Contains(o.stderr, string(seed)) {
				t.Errorf("%s: the reason holds a seed", label)
			}
		}
	}
}

// A pipe given as a file is not waited for.
func TestPipesAreNotWaitedFor(t *testing.T) {
	t.Parallel()
	b := newBench(t)
	p := b.parcel(highRoute)
	pipe := filepath.Join(b.root, "pipe")
	check(t, syscall.Mkfifo(pipe, 0o600))
	b.refused(with(t, b.args(commandSend, p), flagAppliance, pipe), "CONFIG_INVALID")
	b.refused(with(t, b.args(commandSend, p), flagSigningKey, pipe), "CONFIG_INVALID")
	b.refused(with(t, b.args(commandSend, p), flagPolicy, pipe), "POLICY_INVALID")
	b.faults(with(t, b.args(commandSend, p), flagAuthorization, pipe))
}

// valid is a command line of the command with every flag it requires.
func valid(command string) []string {
	args := []string{command}
	required, _, err := flagsOf(command)
	if err != nil {
		return args
	}
	for _, flag := range required {
		args = append(args, flag, "/x"+flag)
	}
	return args
}

func TestParseArguments(t *testing.T) {
	t.Parallel()
	for _, command := range []string{commandSend, commandRetry, commandStatus} {
		a, err := parseArguments(valid(command))
		if err != nil || a.command != command || a.now != nil || a.crashAt != "" {
			t.Errorf("%s: %+v, %v", command, a, err)
		}
		required, _, err := flagsOf(command)
		check(t, err)
		for _, flag := range required {
			if _, err := parseArguments(with(t, valid(command), flag, "-")); err == nil {
				t.Errorf("%s without %s", command, flag)
			}
		}
	}
	send := valid(commandSend)
	a, err := parseArguments(with(t, with(t, send, flagNow, "0"), flagCrashAt, crashWritten))
	if err != nil || a.now == nil || !a.now.Equal(time.Unix(0, 0)) || a.crashAt != crashWritten {
		t.Errorf("now and a crash point: %+v, %v", a, err)
	}
	if a, err := parseArguments(with(t, send, flagItem, "--now")); err != nil || a.item != "--now" || a.now != nil {
		t.Errorf("a value that looks like a flag: %+v, %v", a, err)
	}
	if a, err := parseArguments(with(t, send, flagItem, "")); err != nil || a.item != "" {
		t.Errorf("an empty value: %+v, %v", a, err)
	}
	if a, err := parseArguments(with(t, send, flagNow, strconv.Itoa(wire.MaxTime))); err != nil || a.now == nil {
		t.Errorf("the last time: %v", err)
	}
	refuse := map[string][]string{
		"nothing":                     nil,
		"another command":             {"resend"},
		"a command in capitals":       {"Send"},
		"a flag first":                append([]string{flagSpool, "/s"}, send...),
		"a flag without a value":      append(slices.Clone(send), flagNow),
		"a flag twice":                append(slices.Clone(send), flagSpool, "/s"),
		"a route":                     append(slices.Clone(send), "--route", "HIGH"),
		"a flag with =":               append(slices.Clone(send), "--now=1", "x"),
		"a single dash":               append(slices.Clone(send), "-now", "1"),
		"a crash point not known":     with(t, send, flagCrashAt, "queued"),
		"an empty crash point":        with(t, send, flagCrashAt, ""),
		"status with now":             with(t, valid(commandStatus), flagNow, "1"),
		"status with a crash point":   with(t, valid(commandStatus), flagCrashAt, crashRecorded),
		"status with a policy":        with(t, valid(commandStatus), flagPolicy, "/p"),
		"retry with a signing key":    with(t, valid(commandRetry), flagSigningKey, "/k"),
		"retry with an item":          with(t, valid(commandRetry), flagItem, "x"),
		"retry with an ingest folder": with(t, valid(commandRetry), flagIngest, "/i"),
	}
	for _, now := range []string{"", "-1", "+1", "01", " 1", "1 ", "1.0", "1e3", "0x1", "1_000", "x",
		strconv.Itoa(wire.MaxTime + 1), "99999999999999999999"} {
		refuse["--now "+strconv.Quote(now)] = with(t, send, flagNow, now)
	}
	for label, args := range refuse {
		if a, err := parseArguments(args); err == nil {
			t.Errorf("%s: accepted %+v", label, a)
		}
	}
}

func FuzzParseArguments(f *testing.F) {
	f.Add(strings.Join(valid(commandSend), "\x01"))
	f.Add("status\x01--state\x01x")
	f.Add("retry\x01--now\x0101")
	f.Add("")
	f.Fuzz(func(t *testing.T, line string) {
		args := strings.Split(line, "\x01")
		a, err := parseArguments(args)
		if err != nil {
			return
		}
		required, _, err := flagsOf(a.command)
		if err != nil || len(args)%2 != 1 {
			t.Fatalf("accepted %q", args)
		}
		for _, flag := range required {
			if !slices.Contains(args, flag) {
				t.Fatalf("accepted %q without %s", args, flag)
			}
		}
		if a.crashAt != "" && a.crashAt != crashRecorded && a.crashAt != crashWritten {
			t.Fatalf("accepted the crash point %q", a.crashAt)
		}
		if a.now != nil && (a.now.Unix() < 0 || a.now.Unix() > wire.MaxTime) {
			t.Fatalf("accepted the time %v", a.now)
		}
	})
}

// The state directory is apart from the spool, from each flow and its sent/ and
// rejected/, and for send from the ingest directory, however any of them is
// reached: SOURCE puts nothing of a transfer into the spool but through the
// adapter (docs/ACCEPTANCE.md section 10.7). Nothing is created or changed.
// It does not run in parallel, since one case changes the working directory.
func TestStateIsApart(t *testing.T) {
	// mkdir makes the directory and its parents.
	mkdir := func(b *bench, path string) string {
		check(b.t, os.MkdirAll(path, 0o700))
		return path
	}
	link := func(b *bench, target, path string) string {
		check(b.t, os.Symlink(target, path))
		return path
	}
	// moved replaces the name in the spool with a link to the directory.
	moved := func(b *bench, target, path string) {
		check(b.t, os.RemoveAll(path))
		link(b, target, path)
	}
	// chdir makes the directory the working directory until the test ends.
	chdir := func(b *bench, path string) {
		old, err := os.Getwd()
		check(b.t, err)
		check(b.t, os.Chdir(path))
		b.t.Cleanup(func() { check(b.t, os.Chdir(old)) })
	}
	for _, c := range []struct {
		label string
		// sendOnly says that only send is given the directory in question.
		sendOnly bool
		// place arranges the directories and returns the --state of the runs.
		place func(b *bench) string
	}{
		{label: "the spool", place: func(b *bench) string { return b.spool }},
		{label: "the LOW flow", place: func(b *bench) string { return b.flow(lowRoute) }},
		{label: "the HIGH flow", place: func(b *bench) string { return b.flow(highRoute) }},
		{label: "the LOW sent/", place: func(b *bench) string { return b.flow(lowRoute, "sent") }},
		{label: "the HIGH rejected/", place: func(b *bench) string { return b.flow(highRoute, "rejected") }},
		{label: "under a flow", place: func(b *bench) string {
			return mkdir(b, b.flow(lowRoute, "sent", "a", "state"))
		}},
		{label: "in the spool, in no flow", place: func(b *bench) string {
			return mkdir(b, filepath.Join(b.spool, "state"))
		}},
		{label: "a link to a flow", place: func(b *bench) string {
			return link(b, b.flow(lowRoute), filepath.Join(b.root, "linked"))
		}},
		{label: "a link into a flow", place: func(b *bench) string {
			inner := mkdir(b, b.flow(lowRoute, "inner"))
			return link(b, inner, filepath.Join(b.root, "linked"))
		}},
		// The system takes ".." from where the link leads: this is the flow.
		{label: "through a link and ..", place: func(b *bench) string {
			return link(b, b.flow(lowRoute, "sent"), filepath.Join(b.root, "linked")) + "/.."
		}},
		{label: "a relative path in a flow", place: func(b *bench) string {
			chdir(b, b.flow(lowRoute, "sent"))
			return "."
		}},
		{label: "where a flow's link leads", place: func(b *bench) string {
			elsewhere := mkdir(b, filepath.Join(b.root, "elsewhere"))
			moved(b, elsewhere, b.flow(lowRoute))
			return elsewhere
		}},
		{label: "under where a sent/ link leads", place: func(b *bench) string {
			elsewhere := mkdir(b, filepath.Join(b.root, "elsewhere"))
			moved(b, elsewhere, b.flow(lowRoute, "sent"))
			return mkdir(b, filepath.Join(elsewhere, "state"))
		}},
		{label: "holding the spool", place: func(b *bench) string { return b.root }},
		{label: "holding where a flow's link leads", place: func(b *bench) string {
			moved(b, mkdir(b, filepath.Join(b.state, "inner")), b.flow(lowRoute))
			return b.state
		}},
		{label: "holding where a rejected/ link leads", place: func(b *bench) string {
			moved(b, mkdir(b, filepath.Join(b.state, "inner")), b.flow(highRoute, "rejected"))
			return b.state
		}},
		{label: "the ingest directory", sendOnly: true, place: func(b *bench) string { return b.ingest }},
		{label: "under the ingest directory", sendOnly: true, place: func(b *bench) string {
			return mkdir(b, filepath.Join(b.ingest, "state"))
		}},
		{label: "holding the ingest directory", sendOnly: true, place: func(b *bench) string {
			b.ingest = mkdir(b, filepath.Join(b.state, "ingest"))
			return b.state
		}},
	} {
		t.Run(c.label, func(t *testing.T) {
			b := newBench(t)
			b.state = c.place(b)
			high, low := b.parcel(highRoute), b.parcel(lowRoute)
			runs := [][]string{b.args(commandSend, high), b.args(commandSend, low)}
			if !c.sendOnly {
				runs = append(runs, b.args(commandRetry, high), b.args(commandStatus, shipment{}))
			}
			before := b.tree(b.root)
			for _, args := range runs {
				b.refused(args, "STATE_UNAVAILABLE")
				if after := b.tree(b.root); !maps.Equal(before, after) {
					t.Fatalf("%s changed something: %d entries, then %d", args[0], len(before), len(after))
				}
			}
		})
	}
}

// What cannot be told apart from the state directory, because it cannot be
// looked at, is a fault, and nothing is created.
func TestStateApartThatCannotBeToldIsAFault(t *testing.T) {
	t.Parallel()
	b := newBench(t)
	p := b.parcel(highRoute)
	sent := b.flow(lowRoute, "sent")
	check(t, os.Remove(sent))
	check(t, os.Symlink(strings.Repeat("n", 300), sent))
	runs := [][]string{b.args(commandSend, p), b.args(commandRetry, p), b.args(commandStatus, shipment{})}
	before := b.tree(b.root)
	for _, args := range runs {
		b.faults(args)
		if !maps.Equal(before, b.tree(b.root)) {
			t.Fatalf("%s changed something", args[0])
		}
	}
}

// A name in the spool that leads to nothing holds no state directory: what the
// run is then refused for is the flow check's to say.
func TestStateApartFromWhatLeadsNowhere(t *testing.T) {
	t.Parallel()
	b := newBench(t)
	p := b.parcel(highRoute)
	sent := b.flow(lowRoute, "sent")
	check(t, os.Remove(sent))
	check(t, os.Symlink("nowhere", sent))
	rejected := b.flow(lowRoute, "rejected")
	check(t, os.Remove(rejected))
	check(t, os.WriteFile(rejected, nil, 0o600))
	b.refused(b.args(commandSend, p), "FLOW_UNAVAILABLE")
	check(t, os.Remove(sent))
	b.accepted(b.args(commandSend, p))
	// So do a loop of links and a link that goes through a file. The status of a
	// HIGH transfer looks into neither of these two.
	check(t, os.Symlink("sent", sent))
	check(t, os.Remove(rejected))
	check(t, os.Symlink(b.write("file", nil)+"/below", rejected))
	if got := b.transfers(); !slices.Equal(got, []string{b.listed(p, "PENDING", 1)}) {
		t.Errorf("status: %q", got)
	}
}

// The ingest directory is apart from the spool and from every directory of a
// flow, however it is reached: what the spool holds is never taken for a file to
// send, so no HIGH package becomes the content of a LOW transfer. Nothing is
// created or changed.
func TestIngestIsApartFromTheSpool(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		label string
		// place arranges the directories and returns the --ingest of the run.
		// The spool holds the package of a HIGH transfer under the name.
		place func(b *bench, name string) string
	}{
		{"the HIGH flow", func(b *bench, _ string) string { return b.flow(highRoute) }},
		{"the HIGH sent/", func(b *bench, name string) string {
			check(b.t, os.Rename(b.flow(highRoute, name), b.flow(highRoute, "sent", name)))
			return b.flow(highRoute, "sent")
		}},
		{"the spool", func(b *bench, name string) string {
			check(b.t, os.Rename(b.flow(highRoute, name), filepath.Join(b.spool, name)))
			return b.spool
		}},
		{"a link to the HIGH flow", func(b *bench, _ string) string {
			linked := filepath.Join(b.root, "linked")
			check(b.t, os.Symlink(b.flow(highRoute), linked))
			return linked
		}},
		{"where the link of the HIGH rejected/ leads", func(b *bench, name string) string {
			elsewhere := filepath.Join(b.root, "elsewhere")
			check(b.t, os.Mkdir(elsewhere, 0o700))
			check(b.t, os.Rename(b.flow(highRoute, name), filepath.Join(elsewhere, name)))
			check(b.t, os.Remove(b.flow(highRoute, "rejected")))
			check(b.t, os.Symlink(elsewhere, b.flow(highRoute, "rejected")))
			return elsewhere
		}},
		{"a directory that holds the spool", func(b *bench, name string) string {
			// It does not hold the state directory, so that only this is wrong.
			holds := filepath.Join(b.root, "holds")
			check(b.t, os.Mkdir(holds, 0o700))
			check(b.t, os.Rename(b.flow(highRoute, name), filepath.Join(holds, name)))
			check(b.t, os.Rename(b.spool, filepath.Join(holds, "spool")))
			b.spool = filepath.Join(holds, "spool")
			return holds
		}},
	} {
		t.Run(c.label, func(t *testing.T) {
			b := newBench(t)
			high, low := b.parcel(highRoute), b.parcel(lowRoute)
			b.accepted(b.args(commandSend, high))
			ingest := c.place(b, high.name())
			args := with(t, b.args(commandSend, low), flagIngest, ingest)
			args = with(t, args, flagItem, high.name())
			before := b.tree(b.root)
			b.refused(args, "INGEST_UNAVAILABLE")
			if !maps.Equal(before, b.tree(b.root)) {
				t.Error("the run changed something")
			}
		})
	}
}
