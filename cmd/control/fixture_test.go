package main

import (
	"bytes"
	"encoding/json"
	"io"
	"io/fs"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/bearyjd/secure-transfer-platform/internal/authorization"
	"github.com/bearyjd/secure-transfer-platform/internal/authorization/wire"
	"github.com/bearyjd/secure-transfer-platform/internal/crypto"
)

// now is the clock of the tests: 2026-09-21T14:15:00Z.
const now = 1_790_000_100

// provenanceFile is a good provenance file. Its texts are marked, so that a
// test can see that none of them is written where it must not be.
const provenanceFile = `{"who":"MARK-who Synthetic Person","what":"MARK-what synthetic samples",` +
	`"when":1790000000,"where":"MARK-where test bench","why":"MARK-why unit test"}`

// testRandom returns bytes that depend only on the label. It stands in for the
// system's random source where a test wants the same bytes every time
// (main_test.go runs the program with the real one). The keys made from it are
// development keys that anyone can compute.
func testRandom(t testing.TB, label string) *rand.ChaCha8 {
	t.Helper()
	seed, err := crypto.Sum([]byte("control test: " + label))
	if err != nil {
		t.Fatalf("seed: %v", err)
	}
	return rand.NewChaCha8(seed)
}

func testKey(t testing.TB, label string) crypto.SigningKey {
	t.Helper()
	key, err := crypto.GenerateSigningKey(testRandom(t, "key "+label))
	if err != nil {
		t.Fatalf("make a key: %v", err)
	}
	return key
}

// entry is a key entry of record 10, or with an appliance a trust entry.
type entry struct {
	appliance, purpose string
	public             []byte
}

func (e entry) value(t testing.TB) wire.Map {
	t.Helper()
	kid, err := crypto.KeyIDOf(e.public)
	if err != nil {
		t.Fatalf("key identifier: %v", err)
	}
	m := wire.Map{}
	first := uint64(1)
	if e.appliance != "" {
		m = append(m, wire.Pair{Key: uint64(1), Value: e.appliance})
		first = 2
	}
	return append(m,
		wire.Pair{Key: first, Value: e.purpose},
		wire.Pair{Key: first + 1, Value: crypto.AlgEd25519},
		wire.Pair{Key: first + 2, Value: kid[:]},
		wire.Pair{Key: first + 3, Value: e.public},
	)
}

// record10 encodes an appliance record.
func record10(t testing.TB, id, role, environment string, keys, trusted []entry) []byte {
	t.Helper()
	list := func(entries []entry) []any {
		out := []any{}
		for _, e := range entries {
			out = append(out, e.value(t))
		}
		return out
	}
	data, err := wire.Encode(wire.Map{
		{Key: uint64(0), Value: uint64(10)},
		{Key: uint64(1), Value: uint64(1)},
		{Key: uint64(2), Value: id},
		{Key: uint64(3), Value: role},
		{Key: uint64(4), Value: environment},
		{Key: uint64(5), Value: uint64(wire.ParserCeiling)},
		{Key: uint64(6), Value: list(keys)},
		{Key: uint64(7), Value: list(trusted)},
		{Key: uint64(8), Value: uint64(0)},
	})
	if err != nil {
		t.Fatalf("encode record 10: %v", err)
	}
	return data
}

// bench is a CONTROL appliance in a directory of its own.
type bench struct {
	t   testing.TB
	dir string
	// The files of the appliance.
	appliance, signingKey, state, provenance string
	key                                      crypto.SigningKey
	random                                   io.Reader
	outputs                                  int
}

func (b *bench) path(name string) string { return filepath.Join(b.dir, name) }

func (b *bench) write(name string, data []byte) string {
	b.t.Helper()
	path := b.path(name)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		b.t.Fatal(err)
	}
	return path
}

func (b *bench) mkdir(name string) string {
	b.t.Helper()
	path := b.path(name)
	if err := os.Mkdir(path, 0o700); err != nil {
		b.t.Fatal(err)
	}
	return path
}

// control is the appliance record of the bench in an environment.
func (b *bench) control(environment string) []byte {
	b.t.Helper()
	return record10(b.t, "control-01", "CONTROL", environment,
		[]entry{{purpose: "authorization-signing", public: b.key.VerifyKey().Bytes()}},
		[]entry{
			{"high-drop-01", "receipt-signing-high", testKey(b.t, "high").VerifyKey().Bytes()},
			{"low-drop-01", "receipt-signing-low", testKey(b.t, "low").VerifyKey().Bytes()},
		})
}

func newBench(t testing.TB) *bench {
	t.Helper()
	b := &bench{t: t, dir: t.TempDir(), key: testKey(t, "control"), random: testRandom(t, t.Name())}
	b.appliance = b.write("appliance.cbor", b.control("test"))
	b.signingKey = b.write("signing.seed", b.key.Seed())
	b.state = b.mkdir("state")
	b.provenance = b.write("provenance.json", []byte(provenanceFile))
	return b
}

// flags are the flags of one run, by name. A nil value leaves the flag out.
type flags map[string]*string

func value(s string) *string { return &s }

// arguments is the command line of the subcommand with the defaults, changed as
// changes says.
func arguments(subcommand string, defaults map[string]string, changes flags) []string {
	all := flags{}
	for name, v := range defaults {
		all[name] = value(v)
	}
	for name, v := range changes {
		all[name] = v
	}
	names := make([]string, 0, len(all))
	for name := range all {
		names = append(names, name)
	}
	slices.Sort(names)
	args := []string{subcommand}
	for _, name := range names {
		if v := all[name]; v != nil {
			args = append(args, name, *v)
		}
	}
	return args
}

// issueArguments are the flags of a good issue to a new output file.
func (b *bench) issueArguments(changes flags) []string {
	b.outputs++
	return arguments("issue", map[string]string{
		"--appliance":   b.appliance,
		"--signing-key": b.signingKey,
		"--state":       b.state,
		"--route":       "HIGH",
		"--valid-for":   "3600",
		"--provenance":  b.provenance,
		"--out":         b.path("authorization-" + string(rune('a'+b.outputs%26)) + "-" + decimal(b.outputs)),
	}, changes)
}

func decimal(n int) string {
	data, err := json.Marshal(n)
	if err != nil {
		panic(err)
	}
	return string(data)
}

// result is what a run showed.
type result struct {
	status         int
	stdout, stderr string
}

// run runs the program with the bench's random source and the tests' clock as
// the system clock.
func (b *bench) run(args []string) result {
	b.t.Helper()
	return runWith(args, b.random, func() time.Time { return time.Unix(now, 0) })
}

func runWith(args []string, random io.Reader, clock func() time.Time) result {
	var stdout, stderr bytes.Buffer
	status := run(args, environment{stdout: &stdout, stderr: &stderr, now: clock, random: random})
	return result{status, stdout.String(), stderr.String()}
}

// line reads the one line of an answer, which must have exactly the members.
func line(t testing.TB, r result, status int, members ...string) map[string]any {
	t.Helper()
	if r.status != status {
		t.Fatalf("status %d, want %d; stdout %q, stderr %q", r.status, status, r.stdout, r.stderr)
	}
	if len(r.stdout) == 0 || bytes.IndexByte([]byte(r.stdout), '\n') != len(r.stdout)-1 {
		t.Fatalf("not one line: %q", r.stdout)
	}
	decoder := json.NewDecoder(bytes.NewReader([]byte(r.stdout)))
	decoder.UseNumber()
	var object map[string]any
	if err := decoder.Decode(&object); err != nil {
		t.Fatalf("%q: %v", r.stdout, err)
	}
	if len(object) != len(members) {
		t.Fatalf("members of %q, want %v", r.stdout, members)
	}
	for _, member := range members {
		if _, ok := object[member]; !ok {
			t.Fatalf("no member %s in %q", member, r.stdout)
		}
	}
	return object
}

// issue runs a good issue and returns its line and the bytes it wrote.
func (b *bench) issue(changes flags) (map[string]any, []byte) {
	b.t.Helper()
	args := b.issueArguments(changes)
	got := line(b.t, b.run(args), exitDone,
		"transfer_id", "route", "issued_at", "expires_at", "authorization_digest")
	envelope, err := os.ReadFile(args[slices.Index(args, "--out")+1])
	if err != nil {
		b.t.Fatal(err)
	}
	return got, envelope
}

// source is a SOURCE appliance's verifier that trusts the bench's CONTROL.
func (b *bench) source(at int64) *authorization.Verifier {
	b.t.Helper()
	record := record10(b.t, "source-01", "SOURCE", "test", nil,
		[]entry{{"control-01", "authorization-signing", b.key.VerifyKey().Bytes()}})
	verifier, err := authorization.NewVerifier(record,
		authorization.Clock{Now: func() time.Time { return time.Unix(at, 0) }, Test: true})
	if err != nil {
		b.t.Fatal(err)
	}
	return verifier
}

// tree is every name under the bench with what it holds, to compare before and
// after a run.
func (b *bench) tree() map[string]string {
	b.t.Helper()
	found := map[string]string{}
	err := filepath.WalkDir(b.dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		holds := info.Mode().String()
		switch {
		case info.Mode().IsRegular():
			data, err := os.ReadFile(path) //nolint:gosec // A file under the test's own directory.
			if err != nil {
				return err
			}
			holds += " " + string(data)
		case info.Mode()&fs.ModeSymlink != 0:
			to, err := os.Readlink(path)
			if err != nil {
				return err
			}
			holds += " " + to
		}
		found[path] = holds
		return nil
	})
	if err != nil {
		b.t.Fatal(err)
	}
	return found
}
