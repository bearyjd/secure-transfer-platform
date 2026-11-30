package main

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"os"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/bearyjd/secure-transfer-platform/internal/authorization"
	"github.com/bearyjd/secure-transfer-platform/internal/authorization/wire"
)

func number(t testing.TB, object map[string]any, member string) uint64 {
	t.Helper()
	n, ok := object[member].(json.Number)
	if !ok {
		t.Fatalf("%s is %v", member, object[member])
	}
	u, err := strconv.ParseUint(n.String(), 10, 64)
	if err != nil {
		t.Fatalf("%s: %v", member, err)
	}
	return u
}

// An accepted issue makes a record that a SOURCE trusting this CONTROL accepts,
// says what was asked, is recorded, and is what the line says it is.
func TestIssue(t *testing.T) {
	t.Parallel()
	for _, route := range []string{"HIGH", "LOW"} {
		b := newBench(t)
		out := b.path("label.authorization")
		args := b.issueArguments(flags{"--route": value(route), "--out": value(out), "--operator": value("op.one")})
		r := b.run(args)
		got := line(t, r, exitDone, "transfer_id", "route", "issued_at", "expires_at", "authorization_digest")
		if r.stderr != "" || strings.Contains(r.stdout, "MARK") {
			t.Errorf("output holds more than the line: %q %q", r.stdout, r.stderr)
		}
		envelope, err := os.ReadFile(out) //nolint:gosec // A file under the test's own directory.
		if err != nil {
			t.Fatal(err)
		}
		record, err := b.source(now).Verify(envelope)
		if err != nil {
			t.Fatal(err)
		}
		want := authorization.Authorization{
			TransferID: record.TransferID,
			Issuer:     "control-01",
			IssuedAt:   now,
			ExpiresAt:  now + 3600,
			Route:      authorization.Route(route),
			Operator:   "op.one",
		}
		want.Provenance.Who = "MARK-who Synthetic Person"
		want.Provenance.What = "MARK-what synthetic samples"
		want.Provenance.When = 1_790_000_000
		want.Provenance.Where = "MARK-where test bench"
		want.Provenance.Why = "MARK-why unit test"
		if record.Authorization != want {
			t.Errorf("the record says %+v", record.Authorization)
		}
		if got["transfer_id"] != record.TransferID.String() || got["route"] != route ||
			number(t, got, "issued_at") != now || number(t, got, "expires_at") != now+3600 ||
			got["authorization_digest"] != hex.EncodeToString(record.Digest[:]) {
			t.Errorf("the line says %v", got)
		}
		// A UUIDv7 begins with the time in milliseconds.
		var milliseconds uint64
		for _, c := range record.TransferID[:6] {
			milliseconds = milliseconds<<8 | uint64(c)
		}
		if milliseconds != now*1000 || record.TransferID[6]>>4 != 7 || record.TransferID[8]>>6 != 0b10 {
			t.Errorf("the transfer id %s", record.TransferID)
		}
		kept, err := os.ReadFile(b.state + "/issued/" + record.TransferID.String() + ".authorization")
		if err != nil || !bytes.Equal(kept, envelope) {
			t.Errorf("the record kept differs, %v", err)
		}
		for path, mode := range map[string]os.FileMode{out: 0o600, b.state + "/issued": 0o700 | os.ModeDir,
			b.state + "/issued/" + record.TransferID.String() + ".authorization": 0o600} {
			info, err := os.Stat(path)
			if err != nil || info.Mode()&(os.ModePerm|os.ModeDir)&^mode != 0 {
				t.Errorf("%s: %v, %v", path, info.Mode(), err)
			}
		}
		entries, err := os.ReadDir(b.state + "/issued")
		if err != nil || len(entries) != 1 {
			t.Errorf("the records: %v, %v", entries, err)
		}
	}
}

// Without --now the system clock is used, and with it only the time given.
// Without --operator the record has none.
func TestIssueClock(t *testing.T) {
	t.Parallel()
	b := newBench(t)
	got, envelope := b.issue(flags{"--now": value("1800000000"), "--valid-for": value("1")})
	if number(t, got, "issued_at") != 1_800_000_000 || number(t, got, "expires_at") != 1_800_000_001 {
		t.Errorf("with --now: %v", got)
	}
	record, err := b.source(1_800_000_000).Verify(envelope)
	if err != nil || record.Operator != "" {
		t.Errorf("%+v, %v", record.Authorization, err)
	}
	if _, err := b.source(1_800_000_001).Verify(envelope); err == nil {
		t.Error("valid at its expiry")
	}

	// The system clock is read once, and its fraction of a second is dropped
	// from the times of the record.
	reads := 0
	args := b.issueArguments(nil)
	r := runWith(args, b.random, func() time.Time {
		reads++
		return time.Unix(now+int64(reads)-1, 999_999_999)
	})
	got = line(t, r, exitDone, "transfer_id", "route", "issued_at", "expires_at", "authorization_digest")
	if reads != 1 || number(t, got, "issued_at") != now || number(t, got, "expires_at") != now+3600 {
		t.Errorf("%d reads: %v", reads, got)
	}
}

// A production appliance issues with the system clock and refuses --now.
func TestIssueProduction(t *testing.T) {
	t.Parallel()
	b := newBench(t)
	b.appliance = b.write("production.cbor", b.control("production"))
	b.issue(nil)
	b.refused(b.issueArguments(flags{"--now": value(decimal(now))}), "TEST_CLOCK_REFUSED")
	b.issue(nil)
	for _, environment := range []string{"development", "test"} {
		b.appliance = b.write(environment+".cbor", b.control(environment))
		b.issue(flags{"--now": value(decimal(now))})
	}
}

func TestIssuedIDsDiffer(t *testing.T) {
	t.Parallel()
	b := newBench(t)
	seen := map[any]bool{}
	for range 20 {
		got, _ := b.issue(nil)
		if seen[got["transfer_id"]] {
			t.Fatalf("%v twice", got["transfer_id"])
		}
		seen[got["transfer_id"]] = true
	}
}

// Runs at the same time into one state directory all record what they issue.
func TestIssueAtTheSameTime(t *testing.T) {
	t.Parallel()
	b := newBench(t)
	const runs = 8
	done := make(chan result, runs)
	var commands [][]string
	for range runs {
		commands = append(commands, b.issueArguments(nil))
	}
	for i, args := range commands {
		random := testRandom(t, "parallel "+decimal(i))
		go func() {
			done <- runWith(args, random, func() time.Time { return time.Unix(now, 0) })
		}()
	}
	for range runs {
		line(t, <-done, exitDone, "transfer_id", "route", "issued_at", "expires_at", "authorization_digest")
	}
	entries, err := os.ReadDir(b.state + "/issued")
	if err != nil || len(entries) != runs {
		t.Errorf("%d records, %v", len(entries), err)
	}
}

// refused runs the program and requires the refusal with exactly the code, and
// that nothing under the bench changed.
func (b *bench) refused(args []string, code string) {
	b.t.Helper()
	before := b.tree()
	r := b.run(args)
	if want := `{"code":"` + code + `"}` + "\n"; r.status != exitRefused || r.stdout != want {
		b.t.Errorf("%q: status %d, stdout %q, stderr %q; want %s", args, r.status, r.stdout, r.stderr, code)
	}
	if strings.Contains(r.stderr, "MARK") {
		b.t.Errorf("provenance on standard error: %q", r.stderr)
	}
	if !maps.Equal(before, b.tree()) {
		b.t.Errorf("%s changed a file", code)
	}
}

// faulted runs the program and requires a fault: status 1, nothing on standard
// output and nothing changed under the bench.
func (b *bench) faulted(args []string, random io.Reader, clock int64) string {
	b.t.Helper()
	before := b.tree()
	r := runWith(args, random, func() time.Time { return time.Unix(clock, 0) })
	if r.status != exitFault || r.stdout != "" || r.stderr == "" {
		b.t.Errorf("%q: status %d, stdout %q, stderr %q; want a fault", args, r.status, r.stdout, r.stderr)
	}
	if strings.Contains(r.stderr, "MARK") {
		b.t.Errorf("provenance on standard error: %q", r.stderr)
	}
	if !maps.Equal(before, b.tree()) {
		b.t.Errorf("a faulted run changed a file: %q", r.stderr)
	}
	return r.stderr
}

// smallOrder is the all-zero point, which internal/crypto refuses as a key.
var smallOrder = make([]byte, 32)

func TestIssueRefusesTheConfiguration(t *testing.T) {
	t.Parallel()
	b := newBench(t)
	good := []entry{{purpose: "authorization-signing", public: b.key.VerifyKey().Bytes()}}
	other := testKey(t, "other")
	seed := b.key.Seed()
	fifo := b.path("fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	appliances := map[string][]byte{
		"empty":          {},
		"not CBOR":       []byte("appliance"),
		"cut off":        b.control("test")[:20],
		"a byte more":    append(b.control("test"), 0),
		"over the limit": make([]byte, 65537),
		"a SOURCE": record10(t, "control-01", "SOURCE", "test", nil,
			[]entry{{"control-01", "authorization-signing", b.key.VerifyKey().Bytes()}}),
		"a gateway":  record10(t, "control-01", "HIGH-GATEWAY", "test", nil, nil),
		"no own key": record10(t, "control-01", "CONTROL", "test", nil, nil),
		"another own key": record10(t, "control-01", "CONTROL", "test",
			[]entry{{purpose: "authorization-signing", public: other.VerifyKey().Bytes()}}, nil),
		"an own key of small order": record10(t, "control-01", "CONTROL", "test",
			append([]entry{{purpose: "authorization-signing", public: smallOrder}}, good...), nil),
		"a trusted HIGH receipt key of small order": record10(t, "control-01", "CONTROL", "test", good,
			[]entry{{"high-drop-01", "receipt-signing-high", smallOrder}}),
		"a trusted LOW receipt key of small order": record10(t, "control-01", "CONTROL", "test", good,
			[]entry{{"low-drop-01", "receipt-signing-low", smallOrder}}),
		"a purpose CONTROL may not trust": record10(t, "control-01", "CONTROL", "test", good,
			[]entry{{"source-01", "manifest-signing", other.VerifyKey().Bytes()}}),
	}
	for name, data := range appliances {
		b.refused(b.issueArguments(flags{"--appliance": value(b.write("bad "+name, data))}), "CONFIG_INVALID")
	}
	for _, path := range []string{b.path("missing"), b.state, fifo, "/dev/null"} {
		b.refused(b.issueArguments(flags{"--appliance": value(path)}), "CONFIG_INVALID")
		b.refused(b.issueArguments(flags{"--signing-key": value(path)}), "CONFIG_INVALID")
	}
	for name, data := range map[string][]byte{
		"empty": {}, "short": seed[:31], "long": append(bytes.Clone(seed), 0),
		"a line end": append(bytes.Clone(seed), '\n'), "another key": other.Seed(),
		"hexadecimal": []byte(hex.EncodeToString(seed)),
		// The 64-byte form holds the seed and the public key.
		"expanded": append(bytes.Clone(seed), b.key.VerifyKey().Bytes()...),
	} {
		b.refused(b.issueArguments(flags{"--signing-key": value(b.write("seed "+name, data))}), "CONFIG_INVALID")
	}
	// A key that is the appliance's own signs; no byte of it is repeated.
	r := b.run(b.issueArguments(flags{"--signing-key": value(b.write("wrong.seed", other.Seed()))}))
	for _, form := range []string{string(other.Seed()), hex.EncodeToString(other.Seed()),
		base64.StdEncoding.EncodeToString(other.Seed())} {
		if strings.Contains(r.stderr, form) {
			t.Error("the signing key is on standard error")
		}
	}
	b.issue(nil)
}

func TestIssueRefuses(t *testing.T) {
	t.Parallel()
	b := newBench(t)
	file := b.write("a file", []byte("here already"))
	dangling := b.path("dangling")
	if err := os.Symlink(b.path("nowhere"), dangling); err != nil {
		t.Fatal(err)
	}
	// One second past the largest time the contract writes.
	tooLong := strconv.FormatUint(wire.MaxTime-now+1, 10)
	cases := map[string]map[string][]string{
		"--state":     {"STATE_UNAVAILABLE": {b.path("missing"), file, dangling}},
		"--route":     {"BAD_ROUTE": {"", "high", "Low", "HIGH ", " LOW", "HIGH,LOW", "BOTH", "--now"}},
		"--valid-for": {"BAD_VALIDITY": {"", "0", "00", "01", "-1", "+1", " 1", "1 ", "1.5", "1e3", "0x10", "1h", "١", tooLong, "18446744073709551615", "18446744073709551616"}},
		"--operator":  {"BAD_OPERATOR": {"", "Alice", "a b", "-a", ".a", "a\n", strings.Repeat("a", 33), "é"}},
		"--out":       {"OUTPUT_EXISTS": {file, b.state, dangling, b.appliance, b.signingKey}},
	}
	for flag, codes := range cases {
		for code, values := range codes {
			for _, v := range values {
				b.refused(b.issueArguments(flags{flag: value(v)}), code)
			}
		}
	}
	b.issue(nil)
}

// The limits that are accepted, next to those that are refused.
func TestIssueLimits(t *testing.T) {
	t.Parallel()
	b := newBench(t)
	longest := wire.MaxTime - now
	got, envelope := b.issue(flags{"--valid-for": value(strconv.Itoa(longest))})
	if number(t, got, "expires_at") != wire.MaxTime {
		t.Errorf("%v", got)
	}
	if _, err := b.source(wire.MaxTime - 1).Verify(envelope); err != nil {
		t.Error(err)
	}
	// Longer than a time.Duration can say.
	got, _ = b.issue(flags{"--valid-for": value("100000000000")})
	if number(t, got, "expires_at") != now+100_000_000_000 {
		t.Errorf("%v", got)
	}
	b.issue(flags{"--operator": value("a" + strings.Repeat("-", 31))})
	b.issue(flags{"--operator": value("0._-")})
	// The largest record the fields allow is within the contract's limit.
	long := strings.Repeat("w", 128)
	data := `{"who":"` + long + `","what":"` + long + `","when":253402300799,"where":"` + long + `","why":"` + long + `"}`
	_, envelope = b.issue(flags{
		"--provenance": value(b.write("long.json", []byte(data+strings.Repeat(" ", provenanceLimit-len(data))))),
		"--operator":   value(strings.Repeat("o", 32)),
		"--now":        value(strconv.Itoa(wire.MaxTime - 1)),
		"--valid-for":  value("1"),
	})
	if len(envelope) > authorization.Limit {
		t.Errorf("%d bytes", len(envelope))
	}
	// --now at the very ends of the range.
	b.issue(flags{"--now": value("0")})
	b.refused(b.issueArguments(flags{"--now": value(strconv.Itoa(wire.MaxTime)), "--valid-for": value("1")}), "BAD_VALIDITY")
}

func TestIssueRefusesTheProvenance(t *testing.T) {
	t.Parallel()
	b := newBench(t)
	for i, data := range badProvenanceFiles() {
		path := b.write("bad"+decimal(i)+".json", []byte(data))
		b.refused(b.issueArguments(flags{"--provenance": value(path)}), "BAD_PROVENANCE")
	}
	b.issue(nil)
}

// The checks run in the order of docs/ACCEPTANCE.md section 9.1: of two faults
// the earlier one answers.
func TestIssueCheckOrder(t *testing.T) {
	t.Parallel()
	b := newBench(t)
	production := b.write("production.cbor", b.control("production"))
	badFile := b.write("bad.json", []byte("{}"))
	existing := b.write("existing", nil)
	steps := []struct {
		code    string
		changes flags
	}{
		{"CONFIG_INVALID", flags{"--signing-key": value(b.path("missing"))}},
		{"TEST_CLOCK_REFUSED", flags{"--appliance": value(production), "--now": value("5")}},
		{"STATE_UNAVAILABLE", flags{"--state": value(b.path("missing"))}},
		{"BAD_ROUTE", flags{"--route": value("NONE")}},
		{"BAD_VALIDITY", flags{"--valid-for": value("0")}},
		{"BAD_PROVENANCE", flags{"--provenance": value(badFile)}},
		{"BAD_OPERATOR", flags{"--operator": value("NO")}},
		{"OUTPUT_EXISTS", flags{"--out": value(existing)}},
	}
	for first, earlier := range steps {
		for _, later := range steps[first:] {
			changes := flags{}
			maps.Copy(changes, later.changes)
			maps.Copy(changes, earlier.changes)
			b.refused(b.issueArguments(changes), earlier.code)
		}
	}
	// A provenance file that cannot be read is a fault, reached only after the
	// checks before it.
	unreadable := value(b.path("missing.json"))
	b.refused(b.issueArguments(flags{"--provenance": unreadable, "--route": value("NONE")}), "BAD_ROUTE")
	b.faulted(b.issueArguments(flags{"--provenance": unreadable, "--operator": value("NO")}), b.random, now)
	b.faulted(b.issueArguments(flags{"--provenance": value(b.state)}), b.random, now)
	// A configuration is refused before the clock.
	b.refused(b.issueArguments(flags{"--appliance": value(production), "--now": value("5"),
		"--signing-key": value(b.path("missing"))}), "CONFIG_INVALID")
}

type failing struct{}

func (failing) Read([]byte) (int, error) { return 0, errors.New("the source failed") }

// Without a source of randomness, or with one that fails, nothing is issued,
// recorded or written: the shipped program has none yet.
func TestIssueFailsClosedWithoutRandomness(t *testing.T) {
	t.Parallel()
	b := newBench(t)
	for name, random := range map[string]io.Reader{
		"none":      nil,
		"failing":   failing{},
		"empty":     bytes.NewReader(nil),
		"too short": bytes.NewReader(make([]byte, 9)),
	} {
		stderr := b.faulted(b.issueArguments(nil), random, now)
		if !strings.Contains(stderr, "nothing was issued") {
			t.Errorf("%s: %q", name, stderr)
		}
	}
	// Refusals do not depend on the source.
	r := runWith(b.issueArguments(flags{"--route": value("NONE")}), nil, time.Now)
	line(t, r, exitRefused, "code")
	b.issue(nil)
}

func TestIssueFaults(t *testing.T) {
	t.Parallel()
	b := newBench(t)
	// A clock before 1970.
	b.faulted(b.issueArguments(nil), b.random, -1)
	// A system clock past the contract's range refuses the validity.
	r := runWith(b.issueArguments(nil), b.random, func() time.Time { return time.Unix(wire.MaxTime+1, 0) })
	if r.status != exitRefused || r.stdout != `{"code":"BAD_VALIDITY"}`+"\n" {
		t.Errorf("%+v", r)
	}
	// An output that cannot be created leaves no record.
	file := b.write("a file", nil)
	for _, out := range []string{b.path("missing/out"), file + "/out"} {
		b.faulted(b.issueArguments(flags{"--out": value(out)}), b.random, now)
	}
	// A record that cannot be made leaves no output.
	for name, spoil := range map[string]func(state string) error{
		"records is a file": func(state string) error { return os.WriteFile(state+"/issued", nil, 0o600) },
		"records is a link": func(state string) error { return os.Symlink(b.dir, state+"/issued") },
	} {
		state := b.mkdir(name)
		if err := spoil(state); err != nil {
			t.Fatal(err)
		}
		b.faulted(b.issueArguments(flags{"--state": value(state)}), b.random, now)
	}
	// A record is never replaced: the same bytes of randomness at the same time
	// give the same transfer id.
	same := bytes.Repeat([]byte{7}, 10)
	args := b.issueArguments(nil)
	line(t, runWith(args, bytes.NewReader(same), func() time.Time { return time.Unix(now, 0) }), exitDone,
		"transfer_id", "route", "issued_at", "expires_at", "authorization_digest")
	b.faulted(b.issueArguments(flags{"--route": value("LOW")}), bytes.NewReader(same), now)
	b.issue(nil)
}

type closed struct{}

func (closed) Write([]byte) (int, error) { return 0, errors.New("closed") }

// An answer that cannot be written is a fault, whatever the answer was.
func TestUnwritableOutput(t *testing.T) {
	t.Parallel()
	b := newBench(t)
	clock := func() time.Time { return time.Unix(now, 0) }
	for _, args := range [][]string{b.issueArguments(nil), b.issueArguments(flags{"--route": value("NONE")})} {
		var errs bytes.Buffer
		if status := run(args, environment{stdout: closed{}, stderr: &errs, now: clock, random: b.random}); status != exitFault {
			t.Errorf("standard output closed: status %d", status)
		}
	}
	for _, args := range [][]string{{"nothing"}, b.issueArguments(flags{"--route": value("NONE")})} {
		var out bytes.Buffer
		if status := run(args, environment{stdout: &out, stderr: closed{}, now: clock, random: b.random}); status != exitFault || out.Len() != 0 {
			t.Errorf("standard error closed: status %d, %q", status, out.String())
		}
	}
}

func TestUsage(t *testing.T) {
	t.Parallel()
	b := newBench(t)
	good := b.issueArguments(nil)
	with := func(extra ...string) []string { return append(append([]string{}, good...), extra...) }
	cases := [][]string{
		nil,
		{""},
		{"sync"},
		{"status"},
		{"ISSUE"},
		{"--appliance", b.appliance},
		{"issue"},
		with("--route"),
		with("extra"),
		with("--route", "HIGH"),
		with("--unknown", "x"),
		with("-operator", "x"),
		with("--operator=x", "y"),
		with("--transfer-id", "x"),
		with("--now", ""),
		with("--now", "-1"),
		with("--now", "+1"),
		with("--now", "01"),
		with("--now", "1.0"),
		with("--now", "now"),
		with("--now", strconv.Itoa(wire.MaxTime+1)),
		with("--operator", "a", "--operator", "a"),
	}
	for _, name := range []string{"--appliance", "--signing-key", "--state", "--route", "--valid-for", "--provenance", "--out"} {
		cases = append(cases, b.issueArguments(flags{name: nil}))
	}
	for _, name := range []string{"--appliance", "--signing-key", "--state", "--provenance", "--out"} {
		cases = append(cases, b.issueArguments(flags{name: value("")}))
	}
	before := b.tree()
	for _, args := range cases {
		r := b.run(args)
		if r.status != exitUsage || r.stdout != "" || !strings.Contains(r.stderr, "usage:") {
			t.Errorf("%q: status %d, stdout %q, stderr %q", args, r.status, r.stdout, r.stderr)
		}
		if strings.Contains(r.stderr, "MARK") {
			t.Errorf("%q: %q", args, r.stderr)
		}
	}
	if !maps.Equal(before, b.tree()) {
		t.Error("a usage error changed a file")
	}
	// A value is the next argument, whatever it looks like.
	b.refused(b.issueArguments(flags{"--route": value("--route")}), "BAD_ROUTE")
	b.issue(nil)
}
