package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/bearyjd/secure-transfer-platform/internal/authorization"
	"github.com/bearyjd/secure-transfer-platform/internal/authorization/appliance"
	"github.com/bearyjd/secure-transfer-platform/internal/authorization/wire"
	"github.com/bearyjd/secure-transfer-platform/internal/crypto"
	"github.com/bearyjd/secure-transfer-platform/internal/printer"
	"github.com/bearyjd/secure-transfer-platform/internal/provenance"
)

const at = 1_800_000_000

// bench is a synthetic CONTROL with a new key, and one authorization it signed.
type bench struct {
	dir, appliance, authorization, picture string
	envelope                               []byte
}

// record is a development appliance record of the role, with one
// authorization-signing key: its own for CONTROL, and a trusted one otherwise.
func record(t *testing.T, role string, key crypto.VerifyKey) []byte {
	t.Helper()
	kid, err := key.KeyID()
	if err != nil {
		t.Fatalf("key id: %v", err)
	}
	own, trusted := []any{}, []any{}
	if role == appliance.Control {
		own = append(own, wire.Map{
			{Key: uint64(1), Value: appliance.AuthorizationSigning}, {Key: uint64(2), Value: crypto.AlgEd25519},
			{Key: uint64(3), Value: kid[:]}, {Key: uint64(4), Value: key.Bytes()},
		})
	} else {
		trusted = append(trusted, wire.Map{
			{Key: uint64(1), Value: "control-01"}, {Key: uint64(2), Value: appliance.AuthorizationSigning},
			{Key: uint64(3), Value: crypto.AlgEd25519}, {Key: uint64(4), Value: kid[:]},
			{Key: uint64(5), Value: key.Bytes()},
		})
	}
	data, err := wire.Encode(wire.Map{
		{Key: uint64(0), Value: uint64(appliance.RecordType)}, {Key: uint64(1), Value: uint64(wire.SchemaVersion)},
		{Key: uint64(2), Value: "control-01"}, {Key: uint64(3), Value: role},
		{Key: uint64(4), Value: appliance.Development}, {Key: uint64(5), Value: uint64(4096)},
		{Key: uint64(6), Value: own}, {Key: uint64(7), Value: trusted}, {Key: uint64(8), Value: uint64(at)},
	})
	if err != nil {
		t.Fatalf("encode the record: %v", err)
	}
	return data
}

func write(t *testing.T, path string, data []byte) string {
	t.Helper()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	return path
}

var fiveWs = provenance.Provenance{
	Who: "synthetic collector", What: "synthetic sample", When: 1750000000,
	Where: "development bench", Why: "demotool test",
}

func newBench(t *testing.T) bench {
	t.Helper()
	key, err := crypto.GenerateSigningKey(crypto.Random())
	if err != nil {
		t.Fatalf("key: %v", err)
	}
	made, err := authorization.New(authorization.Request{
		Issuer: "control-01", Route: authorization.High, Provenance: fiveWs, Lifetime: time.Hour,
	}, time.Unix(at, 0), crypto.Random())
	if err != nil {
		t.Fatalf("authorization: %v", err)
	}
	envelope, err := authorization.Sign(made, key)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	b := bench{dir: t.TempDir(), envelope: envelope}
	b.appliance = write(t, filepath.Join(b.dir, "appliance"), record(t, appliance.Control, key.VerifyKey()))
	b.authorization = write(t, filepath.Join(b.dir, "authorization"), envelope)
	keys, err := issuers(b.appliance)
	if err != nil {
		t.Fatalf("issuers: %v", err)
	}
	label, err := printer.Render(envelope, keys)
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	picture, err := label.PNG()
	if err != nil {
		t.Fatalf("png: %v", err)
	}
	b.picture = write(t, filepath.Join(b.dir, "label.png"), picture)
	return b
}

func invoke(args ...string) (int, string, string) {
	var stdout, stderr bytes.Buffer
	status := run(context.Background(), args, &stdout, &stderr)
	return status, stdout.String(), stderr.String()
}

func (b bench) provenanceArgs() []string {
	return []string{"provenance", "--appliance", b.appliance, "--authorization", b.authorization}
}

func (b bench) labelArgs(out string) []string {
	return []string{
		"read-label", "--appliance", b.appliance, "--authorization", b.authorization,
		"--picture", b.picture, "--out", out,
	}
}

// refusedWith requires a fault with nothing on standard output.
func refusedWith(t *testing.T, args []string, status int, reason string) {
	t.Helper()
	got, stdout, stderr := invoke(args...)
	if got != status || stdout != "" || !strings.Contains(stderr, reason) {
		t.Errorf("%q: status %d, output %q, error %q; want status %d naming %q",
			args[0], got, stdout, stderr, status, reason)
	}
}

func TestProvenanceShowsTheSignedFiveWs(t *testing.T) {
	b := newBench(t)
	status, stdout, stderr := invoke(b.provenanceArgs()...)
	if status != 0 {
		t.Fatalf("status %d: %s", status, stderr)
	}
	var got shownProvenance
	if err := json.Unmarshal([]byte(stdout), &got); err != nil {
		t.Fatalf("answer %q: %v", stdout, err)
	}
	want := shownProvenance{
		Who: fiveWs.Who, What: fiveWs.What, When: fiveWs.When, Where: fiveWs.Where, Why: fiveWs.Why,
	}
	if got != want {
		t.Errorf("got %+v, want %+v", got, want)
	}
}

func TestReadLabelWritesTheSignedBytes(t *testing.T) {
	b := newBench(t)
	out := filepath.Join(b.dir, "scanned")
	status, stdout, stderr := invoke(b.labelArgs(out)...)
	if want := `{"bytes":` + strconv.Itoa(len(b.envelope)) + "}\n"; status != 0 || stdout != want {
		t.Fatalf("status %d, output %q, error %q", status, stdout, stderr)
	}
	got, err := os.ReadFile(out) //nolint:gosec // A file of the test.
	if err != nil || !bytes.Equal(got, b.envelope) {
		t.Fatalf("the scanned bytes differ from the authorization (%v)", err)
	}
	// Nothing is overwritten.
	refusedWith(t, b.labelArgs(out), 1, "--out")
}

func TestAnAlteredOrStrangeAuthorizationIsRefused(t *testing.T) {
	b, other := newBench(t), newBench(t)
	altered := bytes.Clone(b.envelope)
	altered[len(altered)-1] ^= 1
	for name, change := range map[string]func(*bench){
		"altered":       func(c *bench) { c.authorization = write(t, filepath.Join(c.dir, "altered"), altered) },
		"another's key": func(c *bench) { c.appliance = other.appliance },
		"not CONTROL": func(c *bench) {
			key, err := crypto.GenerateSigningKey(crypto.Random())
			if err != nil {
				t.Fatalf("key: %v", err)
			}
			c.appliance = write(t, filepath.Join(c.dir, "source"), record(t, appliance.Source, key.VerifyKey()))
		},
	} {
		t.Run(name, func(t *testing.T) {
			c := b
			change(&c)
			out := filepath.Join(c.dir, "out-"+name)
			for _, args := range [][]string{c.provenanceArgs(), c.labelArgs(out)} {
				refusedWith(t, args, 1, "demotool:")
			}
			if _, err := os.Lstat(out); !os.IsNotExist(err) {
				t.Errorf("an output was written (%v)", err)
			}
		})
	}
}

func TestAnotherAuthorizationsLabelIsRefused(t *testing.T) {
	b, other := newBench(t), newBench(t)
	b.picture = other.picture
	out := filepath.Join(b.dir, "out")
	refusedWith(t, b.labelArgs(out), 1, "demotool:")
	if _, err := os.Lstat(out); !os.IsNotExist(err) {
		t.Errorf("an output was written (%v)", err)
	}
	b.picture = write(t, filepath.Join(b.dir, "not-a-picture"), []byte("synthetic"))
	refusedWith(t, b.labelArgs(out), 1, "picture")
}

func TestUsage(t *testing.T) {
	for _, args := range [][]string{
		{},
		{"serve"},
		{"provenance"},
		{"provenance", "--appliance", "a"},
		{"provenance", "--appliance", "a", "--authorization"},
		{"provenance", "--appliance", "a", "--appliance", "b"},
		{"provenance", "--appliance", "a", "--authorization", ""},
		{"provenance", "--appliance", "a", "--other", "b"},
		{"reach", "--address", "high-drop.synthetic.invalid:8443"},
		{"reach", "--address", "10.0.0.1"},
		{
			"receipts", "--drop", "BOTH", "--url", "u", "--server-ca", "a", "--server-cert", "b",
			"--client-cert", "c", "--client-key", "d",
		},
	} {
		status, stdout, _ := invoke(args...)
		if status != 2 || stdout != "" {
			t.Errorf("%q: status %d, output %q; want a usage error", args, status, stdout)
		}
	}
}

func TestAMissingOrOversizedFileIsAFault(t *testing.T) {
	b := newBench(t)
	b.authorization = filepath.Join(b.dir, "absent")
	refusedWith(t, b.provenanceArgs(), 1, "absent")
	b.authorization = write(t, filepath.Join(b.dir, "long"), make([]byte, maxInput+1))
	refusedWith(t, b.provenanceArgs(), 1, "too long")
	b.authorization = b.dir
	refusedWith(t, b.provenanceArgs(), 1, "regular")
}

// A setting that can change TLS stops receipts before its files are read, and
// not a command that is offline.
func TestAGODEBUGSettingOfTLSStopsReceipts(t *testing.T) {
	b := newBench(t)
	t.Setenv("GODEBUG", "tlsmlkem=0")
	none := filepath.Join(t.TempDir(), "none")
	refusedWith(t, []string{"receipts", "--drop", "HIGH", "--url", "https://127.0.0.1:8443", "--server-ca", none,
		"--server-cert", none, "--client-cert", none, "--client-key", none}, 1, "tlsmlkem")
	if status, _, stderr := invoke(b.provenanceArgs()...); status != 0 {
		t.Errorf("provenance: status %d: %s", status, stderr)
	}
}

func TestParseReceipts(t *testing.T) {
	list, err := parseReceipts([]byte(`{"receipts":["c3ludGhldGlj"]}`))
	if err != nil || len(list.Receipts) != 1 {
		t.Fatalf("%v, %v", list, err)
	}
	for _, body := range []string{``, `{}`, `{"receipts":null}`, `{"receipts":["***"]}`, `{"receipts":[1]}`} {
		if _, err := parseReceipts([]byte(body)); err == nil {
			t.Errorf("%q was accepted", body)
		}
	}
}

func FuzzParseReceipts(f *testing.F) {
	f.Add([]byte(`{"receipts":["c3ludGhldGlj"]}`))
	f.Add([]byte(`{"receipts":[]}`))
	f.Fuzz(func(t *testing.T, body []byte) {
		if list, err := parseReceipts(body); err == nil && list.Receipts == nil {
			t.Errorf("%q was accepted without a list", body)
		}
	})
}
