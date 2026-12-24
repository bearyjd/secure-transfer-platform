package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/bearyjd/secure-transfer-platform/internal/authorization/appliance"
	"github.com/bearyjd/secure-transfer-platform/internal/authorization/wire"
	"github.com/bearyjd/secure-transfer-platform/internal/crypto"
	"github.com/bearyjd/secure-transfer-platform/internal/crypto/mtls"
	"github.com/bearyjd/secure-transfer-platform/internal/receipts"
	"github.com/bearyjd/secure-transfer-platform/internal/receipts/receiptstest"
	"github.com/bearyjd/secure-transfer-platform/internal/storage"
)

// record returns a record 10 of the role with the key as its own of the purpose
// and the trusted entries given.
func record(t *testing.T, role, environment, purpose string, own []byte, trusted ...[2]any) []byte {
	t.Helper()
	entry := func(prefix wire.Map, first uint64, purpose string, public []byte) wire.Map {
		kid, err := crypto.KeyIDOf(public)
		if err != nil {
			t.Fatal(err)
		}
		return append(prefix, wire.Pair{Key: first, Value: purpose},
			wire.Pair{Key: first + 1, Value: crypto.AlgEd25519}, wire.Pair{Key: first + 2, Value: kid[:]},
			wire.Pair{Key: first + 3, Value: public})
	}
	others := []any{}
	for _, e := range trusted {
		name, _ := e[0].(string)
		public, _ := e[1].([]byte)
		others = append(others, entry(wire.Map{{Key: uint64(1), Value: "source-01"}}, 2, name, public))
	}
	out, err := wire.Encode(wire.Map{
		{Key: uint64(0), Value: uint64(10)}, {Key: uint64(1), Value: uint64(1)},
		{Key: uint64(2), Value: "drop-01"}, {Key: uint64(3), Value: role},
		{Key: uint64(4), Value: environment}, {Key: uint64(5), Value: uint64(4096)},
		{Key: uint64(6), Value: []any{entry(nil, 1, purpose, own)}},
		{Key: uint64(7), Value: others}, {Key: uint64(8), Value: receiptstest.Now},
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

type files struct {
	dir   string
	flags map[string]string
	key   crypto.SigningKey
}

func (f files) write(t *testing.T, name string, content []byte) string {
	t.Helper()
	path := filepath.Join(f.dir, name)
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// lowFiles are the flags of a LOW-DROP whose TLS files are not certificates:
// no test outside internal/crypto can make one. The acceptance tests start the
// program with real ones.
func lowFiles(t *testing.T) files {
	t.Helper()
	f := files{dir: t.TempDir(), key: receiptstest.Key(t)}
	pem := f.write(t, "not.pem", []byte("not a certificate"))
	state, outbox := t.TempDir(), t.TempDir()
	f.flags = map[string]string{
		"--appliance": f.write(t, "appliance", record(t, appliance.LowDrop, appliance.Test,
			appliance.ReceiptSigningLow, f.key.VerifyKey().Bytes())),
		"--signing-key": f.write(t, "key", f.key.Seed()), "--state": state, "--listen": "127.0.0.1:0",
		"--tls-cert": pem, "--tls-key": pem, "--client-ca": pem, "--gateway-cert": pem,
		"--management-cert": pem, "--promotion-outbox": outbox,
	}
	return f
}

// highFiles are lowFiles made into those of a HIGH-DROP.
func highFiles(t *testing.T) files {
	t.Helper()
	f := lowFiles(t)
	trusted := func(purpose string) [2]any { return [2]any{purpose, receiptstest.Key(t).VerifyKey().Bytes()} }
	f.flags["--appliance"] = f.write(t, "high", record(t, appliance.HighDrop, appliance.Test,
		appliance.ReceiptSigningHigh, f.key.VerifyKey().Bytes(), trusted(appliance.ManifestSigning),
		trusted(appliance.PromotionSigning), trusted(appliance.ReceiptSigningLow)))
	delete(f.flags, "--promotion-outbox")
	f.flags["--promotion-cert"] = f.flags["--tls-cert"]
	return f
}

// unreadTLS stands for mtls.NewServer where a test reads no certificate.
func unreadTLS(mtls.DropName, mtls.ServerFiles) (*mtls.Server, error) { return nil, nil }

func (f files) arguments() []string {
	args := []string{"serve"}
	for name, value := range f.flags {
		args = append(args, name, value)
	}
	return args
}

func testEnvironment(t *testing.T, stdout, stderr *bytes.Buffer) environment {
	t.Helper()
	return environment{
		stdout: stdout, stderr: stderr, random: crypto.Random(),
		clock: func() time.Time { return time.Unix(int64(receiptstest.Now), 0) },
		listen: func(context.Context, string) (net.Listener, error) {
			t.Error("a refused start listened")
			return nil, errors.New("no network in this test")
		},
	}
}

func refusedWith(t *testing.T, f files, code string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	status := run(context.Background(), f.arguments(), testEnvironment(t, &stdout, &stderr))
	if status != exitRefused || stdout.String() != `{"code":"`+code+`"}`+"\n" {
		t.Errorf("status %d, output %q, error %q; want %s", status, &stdout, &stderr, code)
	}
}

func TestConfigurationIsRefused(t *testing.T) {
	// The case all others change gets as far as the certificate files.
	base := lowFiles(t)
	if _, err := configure(options{flags: base.flags}); err == nil || !strings.Contains(err.Error(), "server identity") {
		t.Fatalf("the base case stops at: %v", err)
	}
	refusedWith(t, base, configInvalid)
	stranger := receiptstest.Key(t).VerifyKey().Bytes()
	for name, c := range map[string]struct {
		change func(t *testing.T, f files)
		why    string
	}{
		"no appliance":     {func(_ *testing.T, f files) { delete(f.flags, "--appliance") }, "missing"},
		"no outbox":        {func(_ *testing.T, f files) { delete(f.flags, "--promotion-outbox") }, "missing"},
		"a promotion cert": {func(_ *testing.T, f files) { f.flags["--promotion-cert"] = "x" }, "does not take"},
		"a name":           {func(_ *testing.T, f files) { f.flags["--listen"] = "localhost:0" }, "--listen"},
		"every address":    {func(_ *testing.T, f files) { f.flags["--listen"] = ":8443" }, "--listen"},
		"another role": {func(t *testing.T, f files) {
			f.flags["--appliance"] = f.write(t, "gateway", record(t, appliance.LowGateway, appliance.Test,
				appliance.ReceiptSigningLow, f.key.VerifyKey().Bytes()))
		}, "appliance"},
		"a long record": {func(t *testing.T, f files) {
			f.flags["--appliance"] = f.write(t, "long", make([]byte, appliance.Limit+1))
		}, "longer"},
		"a long key": {func(t *testing.T, f files) {
			f.flags["--signing-key"] = f.write(t, "long.key", append(f.key.Seed(), 0))
		}, "--signing-key"},
		"another key": {func(t *testing.T, f files) {
			f.flags["--signing-key"] = f.write(t, "other.key", receiptstest.Key(t).Seed())
		}, "not an own"},
		"a key of small order": {func(t *testing.T, f files) {
			f.flags["--appliance"] = f.write(t, "weak", record(t, appliance.LowDrop, appliance.Test,
				appliance.ReceiptSigningLow, f.key.VerifyKey().Bytes(),
				[2]any{appliance.ManifestSigning, make([]byte, 32)}))
		}, "trusted"},
		"a trusted purpose it may not have": {func(t *testing.T, f files) {
			f.flags["--appliance"] = f.write(t, "wrong", record(t, appliance.LowDrop, appliance.Test,
				appliance.ReceiptSigningLow, f.key.VerifyKey().Bytes(),
				[2]any{appliance.PromotionSigning, stranger}))
		}, "purpose"},
	} {
		f := lowFiles(t)
		c.change(t, f)
		if _, err := configure(options{flags: f.flags}); err == nil || !strings.Contains(err.Error(), c.why) {
			t.Errorf("%s: %v", name, err)
		}
		refusedWith(t, f, configInvalid)
	}
}

// A pipe nobody writes to does not keep the start waiting.
func TestAFileThatIsNotRegularIsRefused(t *testing.T) {
	for _, flag := range []string{
		"--appliance", "--signing-key", "--tls-cert", "--tls-key", "--client-ca", "--gateway-cert", "--management-cert",
	} {
		f := lowFiles(t)
		pipe := filepath.Join(f.dir, "pipe")
		if err := syscall.Mkfifo(pipe, 0o600); err != nil {
			t.Fatal(err)
		}
		for label, path := range map[string]string{"a pipe": pipe, "a directory": f.dir} {
			f.flags[flag] = path
			_, err := configure(options{flags: f.flags})
			if err == nil || !strings.Contains(err.Error(), "not a regular file") {
				t.Errorf("%s is %s: %v", flag, label, err)
			}
			refusedWith(t, f, configInvalid)
		}
	}
}

// A setting that can change TLS stops serve, and not export, which is offline.
func TestAGODEBUGSettingOfTLSIsRefused(t *testing.T) {
	f := lowFiles(t)
	t.Setenv("GODEBUG", "tlsmlkem=0")
	export := []string{"export", "--appliance", f.flags["--appliance"], "--state", f.flags["--state"],
		"--transfer", "0190b5a0-1111-7000-8000-000000000001", "--out", filepath.Join(f.dir, "out")}
	for _, c := range []struct {
		args    []string
		code    string
		blocked bool
	}{{f.arguments(), configInvalid, true}, {export, notCollected, false}} {
		var stdout, stderr bytes.Buffer
		status := run(context.Background(), c.args, testEnvironment(t, &stdout, &stderr))
		if status != exitRefused || stdout.String() != `{"code":"`+c.code+`"}`+"\n" ||
			strings.Contains(stderr.String(), "tlsmlkem") != c.blocked {
			t.Errorf("%s: status %d, %q, %q; want %s", c.args[0], status, &stdout, &stderr, c.code)
		}
	}
}

// The TLS server is made for the drop that the appliance record's role names
// (docs/ACCEPTANCE.md section 5.1). The two drops here are given the same TLS
// files, which are no certificates: nothing in them can say it.
func TestDropNameIsTheApplianceRole(t *testing.T) {
	for name, c := range map[string]struct {
		files func(t *testing.T) files
		want  mtls.DropName
	}{
		"HIGH-DROP": {highFiles, mtls.HighDropName},
		"LOW-DROP":  {lowFiles, mtls.LowDropName},
	} {
		f := c.files(t)
		var asked []mtls.DropName
		_, err := configureWith(options{flags: f.flags},
			func(drop mtls.DropName, _ mtls.ServerFiles) (*mtls.Server, error) {
				asked = append(asked, drop)
				return nil, nil
			})
		if err != nil || !slices.Equal(asked, []mtls.DropName{c.want}) {
			t.Errorf("%s: the server was made for %q, error %v; want once, for %q", name, asked, err, c.want)
		}
		// The real constructor takes that name and gets as far as the files.
		if _, err := configure(options{flags: f.flags}); err == nil || !strings.Contains(err.Error(), "server identity") {
			t.Errorf("%s: with the real constructor: %v", name, err)
		}
	}
}

// LOW-DROP starts only with an outbox that is seen to be apart from its state:
// a start removes what lies in the state's tmp/, entries still to be promoted
// among it if the outbox is there.
func TestOutboxApartFromState(t *testing.T) {
	listened := errors.New("the start reached listening")
	for name, c := range map[string]struct {
		// lay returns the --state and the --promotion-outbox under root.
		lay   func(t *testing.T, root string) (state, outbox string)
		apart bool
	}{
		"beside it": {func(t *testing.T, root string) (string, string) {
			return makeDir(t, root, "state"), makeDir(t, root, "outbox")
		}, true},
		"beside it, with a name that begins alike": {func(t *testing.T, root string) (string, string) {
			return makeDir(t, root, "state"), makeDir(t, root, "state-outbox")
		}, true},
		"the state itself": {func(t *testing.T, root string) (string, string) {
			state := makeDir(t, root, "state")
			return state, state
		}, false},
		"the state under another spelling": {func(t *testing.T, root string) (string, string) {
			state := makeDir(t, root, "state")
			return state, state + "/."
		}, false},
		"the state's tmp": {func(t *testing.T, root string) (string, string) {
			return makeDir(t, root, "state"), makeDir(t, root, "state/tmp")
		}, false},
		"deep in the state": {func(t *testing.T, root string) (string, string) {
			return makeDir(t, root, "state"), makeDir(t, root, "state/a/b")
		}, false},
		"in the state, reached through a link": {func(t *testing.T, root string) (string, string) {
			state := makeDir(t, root, "state")
			makeDir(t, root, "state/tmp")
			link(t, state, filepath.Join(root, "way"))
			return state, filepath.Join(root, "way", "tmp")
		}, false},
		"around the state": {func(t *testing.T, root string) (string, string) {
			return makeDir(t, root, "outbox/state"), filepath.Join(root, "outbox")
		}, false},
		"around the state, which is reached through a link": {func(t *testing.T, root string) (string, string) {
			makeDir(t, root, "outbox/state")
			link(t, filepath.Join(root, "outbox"), filepath.Join(root, "way"))
			return filepath.Join(root, "way", "state"), filepath.Join(root, "outbox")
		}, false},
	} {
		t.Run(name, func(t *testing.T) {
			f := lowFiles(t)
			f.flags["--state"], f.flags["--promotion-outbox"] = c.lay(t, t.TempDir())
			s, err := configureWith(options{flags: f.flags}, unreadTLS)
			if err != nil {
				t.Fatal(err)
			}
			var stdout, stderr bytes.Buffer
			env := testEnvironment(t, &stdout, &stderr)
			env.listen = func(context.Context, string) (net.Listener, error) { return nil, listened }
			err = s.start(context.Background(), options{flags: f.flags}, env)
			var refused *refusal
			switch {
			case c.apart:
				if !errors.Is(err, listened) {
					t.Errorf("%v, want a start that listens", err)
				}
			case !errors.As(err, &refused) || refused.code != outboxUnavailable:
				t.Errorf("%v, want %s", err, outboxUnavailable)
			default:
				if _, err := os.Lstat(filepath.Join(f.flags["--state"], "lock")); err == nil {
					t.Error("a refused start opened the state")
				}
			}
		})
	}
}

func makeDir(t *testing.T, root, name string) string {
	t.Helper()
	path := filepath.Join(root, name)
	if err := os.MkdirAll(path, 0o700); err != nil {
		t.Fatal(err)
	}
	return path
}

func link(t *testing.T, target, name string) {
	t.Helper()
	if err := os.Symlink(target, name); err != nil {
		t.Fatal(err)
	}
}

func TestChecksAfterTheConfiguration(t *testing.T) {
	start := func(t *testing.T, environmentName string, change func(f files, o *options)) error {
		t.Helper()
		f := lowFiles(t)
		s := setup{appliance: appliance.Config{ApplianceID: "drop-01", Role: appliance.LowDrop,
			Environment: environmentName, MaxPackageSize: 1}}
		if err := s.keys(options{flags: f.flags}, "LOW", appliance.ReceiptSigningLow); err == nil {
			s.appliance.Keys = nil
			t.Fatal("a signing key was taken that the record does not list")
		}
		o := options{flags: f.flags}
		change(f, &o)
		var stdout, stderr bytes.Buffer
		return s.start(context.Background(), o, testEnvironment(t, &stdout, &stderr))
	}
	now := receiptstest.Now
	absent := filepath.Join(t.TempDir(), "absent")
	for name, c := range map[string]struct {
		environment string
		change      func(f files, o *options)
		code        string
	}{
		"a test clock in production": {appliance.Production,
			func(f files, o *options) { o.now, f.flags["--state"] = &now, absent }, testClockRefused},
		"no state": {appliance.Production,
			func(f files, _ *options) { f.flags["--state"], f.flags["--promotion-outbox"] = absent, absent },
			stateUnavailable},
		"a state that is a file": {appliance.Test,
			func(f files, _ *options) { f.flags["--state"] = f.flags["--signing-key"] }, stateUnavailable},
		"no outbox": {appliance.Test,
			func(f files, _ *options) { f.flags["--promotion-outbox"] = absent }, outboxUnavailable},
	} {
		var refused *refusal
		if err := start(t, c.environment, c.change); !errors.As(err, &refused) || refused.code != c.code {
			t.Errorf("%s: %v, want %s", name, err, c.code)
		}
	}
}

func TestUsage(t *testing.T) {
	for _, args := range [][]string{
		nil, {"run"}, {"serve", "--state"}, {"serve", "--unknown", "x"}, {"serve", "--state", "a", "--state", "b"},
		{"serve", "--now", "01"}, {"serve", "--now", "-1"}, {"serve", "--now", "253402300800"},
		{"serve", "--now", ""}, {"serve", "state"},
	} {
		var stdout, stderr bytes.Buffer
		status := run(context.Background(), args, testEnvironment(t, &stdout, &stderr))
		if status != exitUsage || stdout.Len() != 0 {
			t.Errorf("%q: status %d, output %q", args, status, &stdout)
		}
	}
	o, err := parseArguments([]string{"serve", "--now", "0"})
	if err != nil || o.now == nil || *o.now != 0 {
		t.Errorf("--now 0: %v, %v", o, err)
	}
}

func TestStopped(t *testing.T) {
	running := context.Background()
	told, cancel := context.WithCancel(running)
	cancel()
	late := fmt.Errorf("shut down: %w", context.DeadlineExceeded)
	broken := errors.New("the listener failed")
	if err := stopped(told, late); err != nil {
		t.Errorf("told to stop with a request outliving the grace period: %v", err)
	}
	if stopped(told, nil) != nil || stopped(told, broken) == nil || stopped(running, late) == nil {
		t.Error("only the end of the grace period after a stop is not a fault")
	}
}

func TestListenAddress(t *testing.T) {
	for _, good := range []string{"127.0.0.1:0", "127.0.0.1:8443", "[::1]:1"} {
		if err := checkAddress(good); err != nil {
			t.Errorf("%q: %v", good, err)
		}
	}
	for _, bad := range []string{"", "127.0.0.1", "127.0.0.1:65536", "localhost:1", ":1", "[::1%lo]:1", "127.0.0.1:http"} {
		if err := checkAddress(bad); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
}

// What the store counts for its limits is read back from the receipts: whose
// upload each is of, and what it says.
func TestInspectReceipts(t *testing.T) {
	key := receiptstest.Key(t)
	keys, err := ownReceiptKeys(receipts.High, receiptstest.Trust(receiptstest.HighDrop, key))
	if err != nil {
		t.Fatal(err)
	}
	inspect := inspectReceipts(keys)
	id := receiptstest.ID(1)
	for _, promoted := range []bool{false, true} {
		for _, c := range []struct {
			outcome, reason string
			want            storage.Outcome
		}{
			{receipts.Collected, "", storage.Collected},
			{receipts.Duplicate, "", storage.Duplicate},
			{receipts.Quarantined, "CONFLICT", storage.Conflict},
			{receipts.Quarantined, "INCONSISTENT", storage.Mismatch},
			{receipts.Quarantined, "WRONG_ROUTE", 0},
		} {
			r := receipts.Receipt{
				TransferID: id, Receiver: receiptstest.HighDrop, Collection: receipts.High, Ingest: receipts.Direct,
				OriginalRoute: receipts.High, ManifestDigest: crypto.Digest{0xab}, ReceivedAt: receiptstest.Now,
				Outcome: c.outcome, Reason: c.reason,
			}
			want := storage.Receipt{
				TransferID: id.String(), Collected: c.outcome == receipts.Collected,
				Manifest: "ab" + strings.Repeat("0", 62), Outcome: c.want,
			}
			if promoted {
				r.Ingest, r.OriginalRoute, r.PromotionDigest = receipts.Promoted, receipts.Low, &crypto.Digest{1}
				want.Role = storage.Promoted
			}
			envelope, err := receipts.SignReceipt(r, key)
			if err != nil {
				t.Fatal(err)
			}
			if got, err := inspect(envelope); err != nil || got != want {
				t.Errorf("%s %s: %+v, %v; want %+v", c.outcome, c.reason, got, err, want)
			}
		}
	}
	if _, err := inspect([]byte("no receipt")); err == nil {
		t.Error("what is no receipt was read")
	}
}
