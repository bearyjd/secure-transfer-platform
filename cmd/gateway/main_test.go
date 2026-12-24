package main

// Keys are made at test time, and the receiver is a stand-in: nothing here
// opens a connection.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/bearyjd/secure-transfer-platform/internal/authorization"
	"github.com/bearyjd/secure-transfer-platform/internal/authorization/appliance"
	"github.com/bearyjd/secure-transfer-platform/internal/authorization/wire"
	"github.com/bearyjd/secure-transfer-platform/internal/crypto"
	"github.com/bearyjd/secure-transfer-platform/internal/crypto/mtls"
	"github.com/bearyjd/secure-transfer-platform/internal/queue"
)

const transferID = "01000000-0001-7000-8000-000000000000"

// fixture is a gateway's files and a stand-in for what it reaches.
type fixture struct {
	t                       *testing.T
	dir                     string
	key                     crypto.SigningKey
	role, environment       string
	appliance, spool, state string
	credentials             map[string]string
	connected               []mtls.DropName
	urls                    []string
	given                   mtls.ClientFiles
	connectErr, sendErr     error
	uploads                 int
	killedAt                int
	stdout, stderr          bytes.Buffer
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	key, err := crypto.GenerateSigningKey(crypto.Random())
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{
		t: t, dir: t.TempDir(), key: key, role: appliance.HighGateway, environment: appliance.Test,
		credentials: map[string]string{},
	}
	f.spool, f.state = filepath.Join(f.dir, "spool"), filepath.Join(f.dir, "state")
	f.must(os.Mkdir(f.spool, 0o700))
	f.must(os.Mkdir(f.state, 0o700))
	for _, flag := range []string{"--server-ca", "--server-cert", "--client-cert", "--client-key"} {
		f.credentials[flag] = f.file(strings.TrimPrefix(flag, "--"), []byte("stand-in for "+flag))
	}
	f.configure()
	return f
}

func (f *fixture) must(err error) {
	f.t.Helper()
	if err != nil {
		f.t.Fatal(err)
	}
}

func (f *fixture) file(name string, content []byte) string {
	f.t.Helper()
	path := filepath.Join(f.dir, name)
	f.must(os.WriteFile(path, content, 0o600))
	return path
}

func trusted(t *testing.T, id, purpose, alg string, public []byte) wire.Map {
	t.Helper()
	kid, err := crypto.KeyIDOf(public)
	if err != nil {
		t.Fatal(err)
	}
	return wire.Map{
		{Key: uint64(1), Value: id}, {Key: uint64(2), Value: purpose}, {Key: uint64(3), Value: alg},
		{Key: uint64(4), Value: kid[:]}, {Key: uint64(5), Value: public},
	}
}

func record(t *testing.T, role, environment string, entries ...any) []byte {
	t.Helper()
	data, err := wire.Encode(wire.Map{
		{Key: uint64(0), Value: uint64(10)}, {Key: uint64(1), Value: uint64(1)},
		{Key: uint64(2), Value: "gateway-01"}, {Key: uint64(3), Value: role},
		{Key: uint64(4), Value: environment}, {Key: uint64(5), Value: uint64(4096)},
		{Key: uint64(6), Value: []any{}}, {Key: uint64(7), Value: append([]any{}, entries...)},
		{Key: uint64(8), Value: uint64(1700000000)},
	})
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// configure writes the appliance file of the fixture's role and environment.
func (f *fixture) configure() {
	f.t.Helper()
	entry := trusted(f.t, "source-01", "manifest-signing", "ed25519", f.key.VerifyKey().Bytes())
	f.appliance = f.file("appliance", record(f.t, f.role, f.environment, entry))
}

// pack puts a signed package of the route in the spool.
func (f *fixture) pack(route string) {
	f.t.Helper()
	id := authorization.TransferID{0: 1, 5: 1, 6: 0x70, 8: 0x80}
	body := []byte("synthetic ciphertext")
	sum, err := crypto.Sum(body)
	f.must(err)
	payload, err := wire.Encode(wire.Map{
		{Key: uint64(0), Value: uint64(3)}, {Key: uint64(1), Value: uint64(1)},
		{Key: uint64(2), Value: id[:]}, {Key: uint64(3), Value: "source-01"},
		{Key: uint64(4), Value: route}, {Key: uint64(5), Value: make([]byte, 32)},
		{Key: uint64(6), Value: uint64(1700000000)}, {Key: uint64(7), Value: sum[:]},
		{Key: uint64(8), Value: uint64(len(body))}, {Key: uint64(9), Value: []any{route}},
	})
	f.must(err)
	envelope, err := wire.Sign(payload, f.key, 1024)
	f.must(err)
	manifest, err := wire.Decode(envelope, 1024)
	f.must(err)
	data, err := wire.Encode(wire.Map{
		{Key: uint64(0), Value: uint64(4)}, {Key: uint64(1), Value: uint64(1)},
		{Key: uint64(2), Value: manifest}, {Key: uint64(3), Value: body},
	})
	f.must(err)
	f.must(os.WriteFile(filepath.Join(f.spool, id.String()+".pkg"), data, 0o600))
}

func (*fixture) URL() string { return "https://127.0.0.1:8443" }

func (f *fixture) Do(*http.Request) (*http.Response, error) {
	f.uploads++
	if f.sendErr != nil {
		return nil, f.sendErr
	}
	return nil, errors.New("connection refused")
}

type killed struct{}

func (f *fixture) surroundings() surroundings {
	return surroundings{
		connect: func(url string, drop mtls.DropName, files mtls.ClientFiles) (queue.Sender, error) {
			f.urls, f.connected, f.given = append(f.urls, url), append(f.connected, drop), files
			return f, f.connectErr
		},
		kill: func() {
			f.killedAt++
			panic(killed{})
		},
	}
}

func (f *fixture) runArgs(extra ...string) []string {
	args := []string{
		"run-once", "--appliance", f.appliance, "--spool", f.spool, "--state", f.state,
		"--receiver", "https://127.0.0.1:8443",
	}
	for _, flag := range []string{"--server-ca", "--server-cert", "--client-cert", "--client-key"} {
		args = append(args, flag, f.credentials[flag])
	}
	return append(args, extra...)
}

func (f *fixture) statusArgs() []string {
	return []string{"status", "--appliance", f.appliance, "--state", f.state}
}

// invoke runs the program and returns its exit status and its line.
func (f *fixture) invoke(args []string) (int, string) {
	f.t.Helper()
	f.stdout.Reset()
	f.stderr.Reset()
	exit := run(context.Background(), args, &f.stdout, &f.stderr, f.surroundings())
	return exit, f.stdout.String()
}

func (f *fixture) expect(label string, args []string, exit int, line string) {
	f.t.Helper()
	got, out := f.invoke(args)
	if line != "" {
		line += "\n"
	}
	if got != exit || out != line {
		f.t.Fatalf("%s: exit %d, line %q; want %d, %q\n%s", label, got, out, exit, line, f.stderr.String())
	}
}

func refusedLine(code string) string { return `{"code":"` + code + `"}` }

const nothingDone = `{"received":[],"duplicates":[],"quarantined":[],"acknowledged":[],"held":[],"pending":[]}`

func TestARunAndItsStatus(t *testing.T) {
	f := newFixture(t)
	f.expect("nothing to do", f.runArgs(), 0, nothingDone)
	f.expect("an empty status", f.statusArgs(), 0,
		`{"queued":[],"acknowledged":[],"held":[],"quarantined":[]}`)
	f.pack("HIGH")
	f.must(os.WriteFile(filepath.Join(f.spool, "junk"), []byte("x"), 0o600))
	exit, line := f.invoke(f.runArgs("--now", "0"))
	if exit != 3 {
		t.Fatalf("exit %d: %s", exit, f.stderr.String())
	}
	var report map[string][]map[string]string
	f.must(json.Unmarshal([]byte(line), &report))
	if len(report) != 6 || len(report["received"]) != 1 || report["received"][0]["transfer_id"] != transferID ||
		len(report["received"][0]["package_digest"]) != 64 || len(report["pending"]) != 1 ||
		report["pending"][0]["code"] != "SERVER_UNAVAILABLE" || len(report["quarantined"]) != 1 ||
		report["quarantined"][0]["name"] != "junk" || report["quarantined"][0]["code"] != "BAD_NAME" {
		t.Fatalf("report %s", line)
	}
	// Pending alone is not a refusal.
	if exit, _ := f.invoke(f.runArgs()); exit != 0 {
		t.Fatalf("a run with a pending package: exit %d", exit)
	}
	f.sendErr = mtls.ErrPeerUntrusted
	if exit, line := f.invoke(f.runArgs()); exit != 0 || !strings.Contains(line, "SERVER_UNTRUSTED") {
		t.Fatalf("exit %d: %s", exit, line)
	}
	exit, line = f.invoke(f.statusArgs())
	if exit != 0 || !strings.Contains(line, transferID) || !strings.Contains(line, "junk") {
		t.Fatalf("status: exit %d, %s", exit, line)
	}
}

// TestTheRoleChoosesTheRouteAndTheDrop shows that the name the receiver's
// certificate must carry comes from the appliance's role and nothing else.
func TestTheRoleChoosesTheRouteAndTheDrop(t *testing.T) {
	for _, c := range []struct {
		role  string
		drop  mtls.DropName
		other string
	}{
		{appliance.HighGateway, mtls.HighDropName, "LOW"},
		{appliance.LowGateway, mtls.LowDropName, "HIGH"},
	} {
		f := newFixture(t)
		f.role = c.role
		f.configure()
		f.pack(c.other)
		exit, line := f.invoke(append(f.runArgs()[:7], append([]string{
			"--receiver", "https://high-drop.synthetic.invalid:1",
		}, f.runArgs()[9:]...)...))
		if exit != 3 || !strings.Contains(line, "WRONG_ROUTE") || f.uploads != 0 {
			t.Errorf("%s: exit %d, %d uploads, %s", c.role, exit, f.uploads, line)
		}
		if !slices.Equal(f.connected, []mtls.DropName{c.drop}) ||
			!slices.Equal(f.urls, []string{"https://high-drop.synthetic.invalid:1"}) {
			t.Errorf("%s: connected to %q as %q", c.role, f.urls, f.connected)
		}
		if string(f.given.ServerCA) != "stand-in for --server-ca" ||
			string(f.given.ServerCert) != "stand-in for --server-cert" ||
			string(f.given.ClientCert) != "stand-in for --client-cert" ||
			string(f.given.ClientKey) != "stand-in for --client-key" {
			t.Errorf("%s: the files went elsewhere: %q", c.role, f.given)
		}
	}
}

func TestChecksOnTheWholeRunComeInOrder(t *testing.T) {
	f := newFixture(t)
	f.environment = appliance.Production
	f.configure()
	f.pack("HIGH")
	spool := f.spool
	// Everything is wrong at once; each step is then put right in turn.
	f.connectErr = mtls.ErrConfig
	f.spool, f.state = spool+"-missing", f.state+"-missing"
	args := func() []string { return f.runArgs("--now", "1", "--crash-at", "taken") }
	f.expect("step 1", args(), 3, refusedLine("CONFIG_INVALID"))
	f.connectErr = nil
	f.expect("step 2", args(), 3, refusedLine("TEST_CLOCK_REFUSED"))
	f.expect("step 3", f.runArgs("--crash-at", "taken"), 3, refusedLine("TEST_HOOK_REFUSED"))
	f.expect("step 4", f.runArgs(), 3, refusedLine("SPOOL_UNAVAILABLE"))
	f.spool = spool
	f.expect("step 5", f.runArgs(), 3, refusedLine("STATE_UNAVAILABLE"))
	f.expect("status without a state", f.statusArgs(), 3, refusedLine("STATE_UNAVAILABLE"))
	if f.uploads != 0 || f.killedAt != 0 {
		t.Error("a refused run did something")
	}
	if entries, err := os.ReadDir(spool); err != nil || len(entries) != 1 {
		t.Errorf("the spool changed: %v %v", entries, err)
	}
	// A production appliance without the two flags runs.
	f.state = strings.TrimSuffix(f.state, "-missing")
	if exit, line := f.invoke(f.runArgs()); exit != 0 || f.uploads != 1 {
		t.Errorf("production: exit %d, %s", exit, line)
	}
}

func TestConfigurationThatIsRefused(t *testing.T) {
	smallOrder := make([]byte, crypto.PublicKeySize)
	for label, change := range map[string]func(f *fixture){
		"no appliance file": func(f *fixture) { f.appliance += "-missing" },
		"a directory":       func(f *fixture) { f.appliance = f.dir },
		"no record":         func(f *fixture) { f.appliance = f.file("a", []byte("junk")) },
		"a long file":       func(f *fixture) { f.appliance = f.file("a", make([]byte, appliance.Limit+1)) },
		"a source's record": func(f *fixture) { f.appliance = f.file("a", record(f.t, appliance.Source, appliance.Test)) },
		"a drop's record":   func(f *fixture) { f.appliance = f.file("a", record(f.t, appliance.HighDrop, appliance.Test)) },
		"a key of small order": func(f *fixture) {
			f.appliance = f.file("a", record(f.t, appliance.HighGateway, appliance.Test,
				trusted(f.t, "source-01", "manifest-signing", "ed25519", smallOrder)))
		},
		"a purpose a gateway has not": func(f *fixture) {
			f.appliance = f.file("a", record(f.t, appliance.HighGateway, appliance.Test,
				trusted(f.t, "control-01", "authorization-signing", "ed25519", f.key.VerifyKey().Bytes())))
		},
		"no server authority":   func(f *fixture) { f.credentials["--server-ca"] += "-missing" },
		"no server certificate": func(f *fixture) { f.credentials["--server-cert"] = f.dir },
		"no client certificate": func(f *fixture) { f.credentials["--client-cert"] += "-missing" },
		"a long key file": func(f *fixture) {
			f.credentials["--client-key"] = f.file("k", make([]byte, maxCredentialFile+1))
		},
		"a client that cannot be made": func(f *fixture) { f.connectErr = mtls.ErrConfig },
	} {
		f := newFixture(t)
		f.pack("HIGH")
		change(f)
		f.expect(label, f.runArgs(), 3, refusedLine("CONFIG_INVALID"))
		if entries, err := os.ReadDir(f.state); err != nil || len(entries) != 0 || f.uploads != 0 {
			t.Errorf("%s: something was done", label)
		}
	}
}

// TestTheRealClientRefusesWhatIsNotItsForm uses the program's own surroundings.
func TestTheRealClientRefusesWhatIsNotItsForm(t *testing.T) {
	f := newFixture(t)
	var stdout, stderr bytes.Buffer
	exit := run(context.Background(), f.runArgs(), &stdout, &stderr, system())
	if exit != 3 || stdout.String() != refusedLine("CONFIG_INVALID")+"\n" {
		t.Errorf("exit %d, %q, %s", exit, stdout.String(), stderr.String())
	}
	if strings.Contains(stderr.String(), "stand-in") {
		t.Error("standard error holds a credential file's content")
	}
}

func TestStatusNeedsTheApplianceFileAlone(t *testing.T) {
	f := newFixture(t)
	f.appliance = f.file("a", []byte("junk"))
	f.expect("a bad appliance", f.statusArgs(), 3, refusedLine("CONFIG_INVALID"))
	f.configure()
	f.state += "-missing"
	f.expect("no state", f.statusArgs(), 3, refusedLine("STATE_UNAVAILABLE"))
	if len(f.connected) != 0 {
		t.Error("status made a client")
	}
}

// A setting that can change TLS stops run-once, and not status, which reaches
// nothing.
func TestAGODEBUGSettingOfTLSIsRefused(t *testing.T) {
	f := newFixture(t)
	f.pack("HIGH")
	t.Setenv("GODEBUG", "tlsmlkem=0")
	f.expect("run-once", f.runArgs(), 3, refusedLine("CONFIG_INVALID"))
	if !strings.Contains(f.stderr.String(), "tlsmlkem") || len(f.connected) != 0 || f.uploads != 0 {
		t.Errorf("%d clients, %d uploads: %s", len(f.connected), f.uploads, f.stderr.String())
	}
	f.expect("status", f.statusArgs(), 0, `{"queued":[],"acknowledged":[],"held":[],"quarantined":[]}`)
}

func TestTheCrashPoint(t *testing.T) {
	for _, point := range []string{"taken", "queued", "quarantined", "upload-answered", "ack-recorded"} {
		f := newFixture(t)
		f.pack("HIGH")
		stopped := func() (stopped bool) {
			defer func() {
				if r := recover(); r != nil {
					_, stopped = r.(killed)
				}
			}()
			f.invoke(f.runArgs("--crash-at", point))
			return false
		}()
		// Only the first two lie on the way of a package that no receiver answers.
		want := point == "taken" || point == "queued"
		if stopped != want || (f.killedAt == 1) != want || f.stdout.Len() != 0 && want {
			t.Errorf("%s: stopped %v, killed %d times, %q", point, stopped, f.killedAt, f.stdout.String())
		}
	}
}

func TestAFaultPrintsNothing(t *testing.T) {
	f := newFixture(t)
	f.pack("HIGH")
	f.sendErr = mtls.ErrRequest
	f.expect("a fault", f.runArgs(), 1, "")
	if f.stderr.Len() == 0 {
		t.Error("nothing said")
	}
}

type broken struct{}

func (broken) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

func TestOutputThatCannotBeWritten(t *testing.T) {
	f := newFixture(t)
	if exit := run(context.Background(), f.runArgs(), broken{}, io.Discard, f.surroundings()); exit != 1 {
		t.Errorf("standard output: exit %d", exit)
	}
	if exit := run(context.Background(), nil, io.Discard, broken{}, f.surroundings()); exit != 1 {
		t.Errorf("standard error: exit %d", exit)
	}
	f.state += "-missing"
	if exit := run(context.Background(), f.runArgs(), io.Discard, broken{}, f.surroundings()); exit != 1 {
		t.Errorf("a refusal: exit %d", exit)
	}
}

func TestUsage(t *testing.T) {
	f := newFixture(t)
	good := f.runArgs()
	without := func(flag string) []string {
		i := slices.Index(good, flag)
		return slices.Delete(slices.Clone(good), i, i+2)
	}
	cases := map[string][]string{
		"nothing":                    nil,
		"another subcommand":         append([]string{"run"}, good[1:]...),
		"a flag without a value":     append(slices.Clone(good), "--now"),
		"an unknown flag":            append(slices.Clone(good), "--insecure", "true"),
		"a flag with an equals sign": append(slices.Clone(good), "--now=1", "x"),
		"a flag twice":               append(slices.Clone(good), "--state", f.state),
		"an empty value":             append(without("--state"), "--state", ""),
		"a crash point there is not": append(slices.Clone(good), "--crash-at", "later"),
		"status with a spool":        append(f.statusArgs(), "--spool", f.spool),
		"status without a state":     f.statusArgs()[:3],
		"status with a crash point":  append(f.statusArgs(), "--crash-at", "taken"),
	}
	for _, flag := range []string{
		"--appliance", "--spool", "--state", "--receiver",
		"--server-ca", "--server-cert", "--client-cert", "--client-key",
	} {
		cases["without "+flag] = without(flag)
	}
	for _, now := range []string{"-1", "+1", "01", " 1", "1.0", "0x1", "253402300800", "one", "18446744073709551616"} {
		cases["--now "+now] = append(slices.Clone(good), "--now", now)
	}
	for label, args := range cases {
		f.expect(label, args, 2, "")
	}
	if len(f.connected) != 0 {
		t.Error("a client was made")
	}
	f.expect("the largest time", append(slices.Clone(good), "--now", "253402300799"), 0, nothingDone)
}

// TestTheExamplesNameTheFlags holds the example files to the program's flags.
func TestTheExamplesNameTheFlags(t *testing.T) {
	for _, route := range []string{"high", "low"} {
		data, err := os.ReadFile("../../config/gateway-" + route + ".example.yaml") //nolint:gosec // The repository's own file.
		if err != nil {
			t.Fatal(err)
		}
		_, list, ok := strings.Cut(string(data), "\ncommand: run-once\nflags:\n")
		if !ok {
			t.Fatalf("%s: no command and flags", route)
		}
		args := []string{"run-once"}
		for _, line := range strings.Split(strings.TrimSuffix(list, "\n"), "\n") {
			name, value, ok := strings.Cut(strings.TrimPrefix(line, "  "), ": ")
			if !ok {
				t.Fatalf("%s: %q", route, line)
			}
			args = append(args, "--"+name, value)
		}
		if _, err := parseArguments(args); err != nil {
			t.Errorf("%s: %v", route, err)
		}
		for _, other := range []string{"high", "low"} {
			named := strings.Contains(string(data), other+"-drop.synthetic.invalid")
			if named != (other == route) {
				t.Errorf("%s: names the %s drop: %v", route, other, named)
			}
		}
	}
}

func FuzzParseArguments(f *testing.F) {
	f.Add("status", "--appliance", "a", "--state", "b")
	f.Add("run-once", "--now", "1", "--crash-at", "taken")
	f.Fuzz(func(t *testing.T, a, b, c, d, e string) {
		got, err := parseArguments([]string{a, b, c, d, e})
		if err == nil && (got.command != status || got.flags["--appliance"] == "" || got.flags["--state"] == "") {
			t.Errorf("%+v", got)
		}
	})
}
