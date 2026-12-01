package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bearyjd/secure-transfer-platform/internal/authorization/appliance"
	"github.com/bearyjd/secure-transfer-platform/internal/authorization/wire"
	"github.com/bearyjd/secure-transfer-platform/internal/crypto"
	"github.com/bearyjd/secure-transfer-platform/internal/receipts/receiptstest"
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
