package main

import (
	"bytes"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/bearyjd/secure-transfer-platform/internal/authorization/internal/authztest"
	"github.com/bearyjd/secure-transfer-platform/internal/authorization/wire"
	"github.com/bearyjd/secure-transfer-platform/internal/crypto"
)

// files writes an appliance and an authorization and returns their paths.
func files(t *testing.T, appliance, envelope []byte) (string, string) {
	t.Helper()
	dir := t.TempDir()
	a, e := filepath.Join(dir, "appliance.cbor"), filepath.Join(dir, "authorization.cose")
	for path, data := range map[string][]byte{a: appliance, e: envelope} {
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return a, e
}

// systemClock is the clock a run without --now reads.
func systemClock(seconds int64) func() time.Time {
	return func() time.Time { return time.Unix(seconds, 0) }
}

func invoke(system int64, args ...string) (status int, stdout, stderr string) {
	var out, said bytes.Buffer
	status = run(args, &out, &said, systemClock(system))
	return status, out.String(), said.String()
}

func verifyArgs(appliance, envelope string, more ...string) []string {
	return append([]string{"verify", "--appliance", appliance, "--authorization", envelope}, more...)
}

// wantRefusal fails unless the run refused with exactly the line of the code.
func wantRefusal(t *testing.T, label, code string, status int, stdout string) {
	t.Helper()
	if status != exitRefused || stdout != `{"code":"`+code+`"}`+"\n" {
		t.Errorf("%s: status %d, line %q; want a refusal with %s", label, status, stdout, code)
	}
}

func TestAccepted(t *testing.T) {
	t.Parallel()
	key := authztest.Key(t, "control")
	envelope := authztest.Sign(t, authztest.Authorization(100, 200), key)
	digest, err := crypto.Sum(envelope)
	if err != nil {
		t.Fatal(err)
	}
	a, e := files(t, authztest.Source(t, "test", "control-01", key), envelope)
	want := `{"result":"accepted","transfer_id":"01000000-0000-7000-8000-00000000002a","issuer":"control-01",` +
		`"route":"HIGH","issued_at":100,"expires_at":200,"authorization_digest":"` + hex.EncodeToString(digest[:]) +
		`"}` + "\n"
	for label, run := range map[string][]string{
		"with --now":             verifyArgs(a, e, "--now", "150"),
		"flags in another order": {"verify", "--now", "150", "--authorization", e, "--appliance", a},
		"on the system clock":    verifyArgs(a, e),
	} {
		status, stdout, stderr := invoke(199, run...)
		if status != exitAccepted || stdout != want || stderr != "" {
			t.Errorf("%s: status %d, line %q, said %q", label, status, stdout, stderr)
		}
	}
	// A link to a file is followed.
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(e, link); err != nil {
		t.Fatal(err)
	}
	if status, stdout, _ := invoke(150, verifyArgs(a, link)...); status != exitAccepted || stdout != want {
		t.Errorf("through a link: status %d, line %q", status, stdout)
	}
}

// --now is the only time used when it is given, and the system clock when not.
func TestWhichClock(t *testing.T) {
	t.Parallel()
	key := authztest.Key(t, "control")
	a, e := files(t, authztest.Source(t, "development", "control-01", key),
		authztest.Sign(t, authztest.Authorization(100, 200), key))
	status, stdout, _ := invoke(150, verifyArgs(a, e, "--now", "200")...)
	wantRefusal(t, "--now past the window, the system clock inside", "EXPIRED", status, stdout)
	status, stdout, _ = invoke(150, verifyArgs(a, e, "--now", "0")...)
	wantRefusal(t, "--now zero", "NOT_YET_VALID", status, stdout)
	status, stdout, _ = invoke(150, verifyArgs(a, e, "--now", strconv.FormatInt(wire.MaxTime, 10))...)
	wantRefusal(t, "--now at the last time", "EXPIRED", status, stdout)
	if status, _, _ := invoke(0, verifyArgs(a, e, "--now", "150")...); status != exitAccepted {
		t.Errorf("--now inside, the system clock outside: status %d", status)
	}
	status, stdout, _ = invoke(200, verifyArgs(a, e)...)
	wantRefusal(t, "the system clock past the window", "EXPIRED", status, stdout)
	status, stdout, _ = invoke(-1, verifyArgs(a, e)...)
	wantRefusal(t, "the system clock before 1970", "NOT_YET_VALID", status, stdout)
}

func TestRefusalsAndFaults(t *testing.T) {
	t.Parallel()
	key := authztest.Key(t, "control")
	a := authztest.Authorization(100, 200)
	a.Provenance.Who = "SENSITIVE-MARKER"
	envelope := authztest.Sign(t, a, key)
	appliance, authorizationFile := files(t, authztest.Source(t, "test", "control-01", key), envelope)
	production, _ := files(t, authztest.Source(t, "production", "control-01", key), envelope)
	broken, _ := files(t, []byte{0xff}, envelope)
	_, tooLong := files(t, nil, make([]byte, 1<<20))
	_, damaged := files(t, nil, envelope[:len(envelope)-1])
	dir := t.TempDir()
	missing := filepath.Join(dir, "missing")
	pipe := filepath.Join(dir, "pipe")
	if err := syscall.Mkfifo(pipe, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		label string
		args  []string
		code  string
	}{
		{"no appliance file", verifyArgs(missing, authorizationFile), "CONFIG_INVALID"},
		{"an appliance directory", verifyArgs(dir, authorizationFile), "CONFIG_INVALID"},
		{"an appliance pipe", verifyArgs(pipe, authorizationFile), "CONFIG_INVALID"},
		{"an appliance device", verifyArgs("/dev/zero", authorizationFile), "CONFIG_INVALID"},
		{"a broken appliance", verifyArgs(broken, authorizationFile, "--now", "150"), "CONFIG_INVALID"},
		{"a broken appliance, no authorization", verifyArgs(broken, missing), "CONFIG_INVALID"},
		{"production with --now", verifyArgs(production, authorizationFile, "--now", "150"), "TEST_CLOCK_REFUSED"},
		{"production with --now, no authorization", verifyArgs(production, missing, "--now", "1"), "TEST_CLOCK_REFUSED"},
		{"too long", verifyArgs(appliance, tooLong, "--now", "150"), "TOO_LARGE"},
		{"damaged", verifyArgs(appliance, damaged, "--now", "150"), "MALFORMED"},
		{"expired", verifyArgs(appliance, authorizationFile, "--now", "200"), "EXPIRED"},
	} {
		status, stdout, stderr := invoke(150, c.args...)
		wantRefusal(t, c.label, c.code, status, stdout)
		if strings.Contains(stderr, "SENSITIVE-MARKER") {
			t.Errorf("%s: standard error carries provenance: %q", c.label, stderr)
		}
	}
	// An authorization file that cannot be read is a fault, not a refusal.
	for label, path := range map[string]string{
		"no file": missing, "a directory": dir, "a pipe": pipe, "a device": "/dev/zero",
	} {
		status, stdout, stderr := invoke(150, verifyArgs(appliance, path)...)
		if status != exitFault || stdout != "" || stderr == "" {
			t.Errorf("%s: status %d, line %q, said %q", label, status, stdout, stderr)
		}
	}
}

func TestReadFile(t *testing.T) {
	t.Parallel()
	_, path := files(t, nil, []byte("0123456789"))
	for limit, want := range map[int]string{20: "0123456789", 10: "0123456789", 9: "0123456789", 4: "01234", 0: "0"} {
		got, err := readFile(path, limit)
		if err != nil || string(got) != want {
			t.Errorf("limit %d: %q, %v; want %q", limit, got, err, want)
		}
	}
}

func TestUsage(t *testing.T) {
	t.Parallel()
	key := authztest.Key(t, "control")
	a, e := files(t, authztest.Source(t, "test", "control-01", key),
		authztest.Sign(t, authztest.Authorization(0, wire.MaxTime), key))
	now := func(value string) []string { return verifyArgs(a, e, "--now", value) }
	for label, args := range map[string][]string{
		"nothing":                {},
		"another subcommand":     {"check", "--appliance", a, "--authorization", e},
		"verify alone":           {"verify"},
		"no authorization":       {"verify", "--appliance", a},
		"no appliance":           {"verify", "--authorization", e},
		"a flag without a value": {"verify", "--appliance", a, "--authorization"},
		"an empty path":          verifyArgs("", e),
		"a flag twice":           verifyArgs(a, e, "--appliance", a),
		"--now twice":            verifyArgs(a, e, "--now", "1", "--now", "1"),
		"an unknown flag":        verifyArgs(a, e, "--later", "1"),
		"one dash":               {"verify", "-appliance", a, "--authorization", e},
		"joined with =":          verifyArgs(a, e, "--now=1", "x"),
		"--now empty":            now(""),
		"--now negative":         now("-1"),
		"--now minus zero":       now("-0"),
		"--now with a sign":      now("+1"),
		"--now with a zero":      now("01"),
		"--now with a space":     now("1 "),
		"--now in hexadecimal":   now("0x10"),
		"--now with a separator": now("1_000"),
		"--now with a fraction":  now("1.0"),
		"--now past the end":     now(strconv.FormatInt(wire.MaxTime+1, 10)),
		"--now far past the end": now("99999999999999999999"),
	} {
		status, stdout, stderr := invoke(1, args...)
		if status != exitUsage || stdout != "" || !strings.Contains(stderr, "usage") {
			t.Errorf("%s: status %d, line %q, said %q", label, status, stdout, stderr)
		}
	}
}

type brokenWriter struct{}

func (brokenWriter) Write([]byte) (int, error) { return 0, errors.New("broken") }

// An answer that cannot be given is a fault: never status 0 or 3.
func TestOutputThatFails(t *testing.T) {
	t.Parallel()
	key := authztest.Key(t, "control")
	a, e := files(t, authztest.Source(t, "test", "control-01", key),
		authztest.Sign(t, authztest.Authorization(100, 200), key))
	for label, now := range map[string]string{"accepted": "150", "refused": "300"} {
		var said bytes.Buffer
		if status := run(verifyArgs(a, e, "--now", now), brokenWriter{}, &said, time.Now); status != exitFault {
			t.Errorf("%s, no standard output: status %d", label, status)
		}
	}
	var out bytes.Buffer
	if status := run(verifyArgs(a, e, "--now", "300"), &out, brokenWriter{}, time.Now); status != exitFault ||
		out.Len() != 0 {
		t.Errorf("refused, no standard error: status %d, line %q", status, out.String())
	}
}

// FuzzParseArguments: whatever is accepted names both files, and a time in the
// contract's range written in the one plain way.
func FuzzParseArguments(f *testing.F) {
	f.Add("verify", "--appliance", "/a", "--authorization", "/b", "--now", "1")
	f.Add("verify", "--now", "01", "--appliance", "/a", "--authorization", "/b")
	f.Fuzz(func(t *testing.T, a, b, c, d, e, g, h string) {
		args := []string{a, b, c, d, e, g, h}
		got, err := parseArguments(args)
		if err != nil {
			return
		}
		if a != "verify" || got.appliance == "" || got.authorization == "" || got.now == nil {
			t.Fatalf("accepted %q", args)
		}
		if seconds := got.now.Unix(); seconds < 0 || seconds > wire.MaxTime {
			t.Fatalf("accepted the time %d from %q", seconds, args)
		}
	})
}
