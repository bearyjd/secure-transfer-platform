package main

// The bench of this package's tests: one SOURCE appliance with development keys
// made for the test, its files and its directories. All data is synthetic.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io/fs"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/bearyjd/secure-transfer-platform/internal/authorization"
	"github.com/bearyjd/secure-transfer-platform/internal/authorization/appliance"
	"github.com/bearyjd/secure-transfer-platform/internal/authorization/wire"
	"github.com/bearyjd/secure-transfer-platform/internal/crypto"
	"github.com/bearyjd/secure-transfer-platform/internal/manifest"
	"github.com/bearyjd/secure-transfer-platform/internal/provenance"
)

const (
	sourceName  = "source-01"
	controlName = "control-01"
	// testNow is the --now of a run unless a test says otherwise.
	testNow = 1_000_000_000
	window  = 600

	highRoute = authorization.High
	lowRoute  = authorization.Low
)

func check(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("preparing the test: %v", err)
	}
}

// bench is one appliance under test.
type bench struct {
	t               testing.TB
	root            string
	state, spool    string
	ingest, inputs  string
	control, signer crypto.SigningKey
	high, low       []crypto.Identity
	environment     string
	limit           uint64
	rules           map[string]any
	random          *rand.ChaCha8
	made            int
	sys             system
}

func newBench(t testing.TB) *bench {
	t.Helper()
	root := t.TempDir()
	seed, err := crypto.Sum([]byte("cmd/source test: " + t.Name()))
	check(t, err)
	b := &bench{
		t: t, root: root,
		state: filepath.Join(root, "state"), spool: filepath.Join(root, "spool"),
		ingest: filepath.Join(root, "ingest"), inputs: filepath.Join(root, "inputs"),
		environment: appliance.Test, limit: 1 << 20, random: rand.NewChaCha8(seed), sys: theSystem(),
	}
	for _, dir := range []string{b.state, b.spool, b.ingest, b.inputs} {
		check(t, os.Mkdir(dir, 0o700))
	}
	for _, route := range []string{"route-high", "route-low"} {
		for _, sub := range []string{"sent", "rejected"} {
			check(t, os.MkdirAll(filepath.Join(b.spool, route, sub), 0o700))
		}
	}
	b.control, b.signer = b.signingKey(), b.signingKey()
	b.high = []crypto.Identity{b.identity()}
	b.low = []crypto.Identity{b.identity(), b.identity()}
	b.rules = ordinaryRules()
	// A run must be told the time; the system clock is for the tests that say so.
	b.sys.die = func() error { return fmt.Errorf("a test that crashes sets die") }
	return b
}

func (b *bench) signingKey() crypto.SigningKey {
	b.t.Helper()
	key, err := crypto.GenerateSigningKey(b.random)
	check(b.t, err)
	return key
}

func (b *bench) identity() crypto.Identity {
	b.t.Helper()
	id, err := crypto.GenerateIdentity()
	check(b.t, err)
	return id
}

func ordinaryRule() map[string]any {
	return map[string]any{"issuers": []string{controlName}, "max_validity_seconds": 86400, "max_attempts": 3}
}

func ordinaryRules() map[string]any {
	low := ordinaryRule()
	low["promotable"] = true
	return map[string]any{"HIGH": ordinaryRule(), "LOW": low}
}

// rule changes one member of a route's entry of the policy.
func (b *bench) rule(route authorization.Route, name string, value any) {
	b.t.Helper()
	entry, ok := b.rules[string(route)].(map[string]any)
	if !ok {
		b.t.Fatalf("preparing the test: no rule for %s", route)
	}
	entry[name] = value
}

func (b *bench) policyBytes() []byte {
	b.t.Helper()
	data, err := json.Marshal(map[string]any{"policy_version": 1, "purpose": "synthetic-test", "routes": b.rules})
	check(b.t, err)
	return data
}

// entry is a key as record 10 writes it, with the members from first on.
func (b *bench) entry(first uint64, purpose, alg string, public []byte) wire.Map {
	b.t.Helper()
	kid, err := crypto.KeyIDOf(public)
	check(b.t, err)
	return wire.Map{
		{Key: first, Value: purpose}, {Key: first + 1, Value: alg},
		{Key: first + 2, Value: kid[:]}, {Key: first + 3, Value: public},
	}
}

func (b *bench) trust(name, purpose, alg string, public []byte) wire.Map {
	b.t.Helper()
	return append(wire.Map{{Key: uint64(1), Value: name}}, b.entry(2, purpose, alg, public)...)
}

// applianceMap is the appliance's record 10, to be changed by a test.
func (b *bench) applianceMap() wire.Map {
	b.t.Helper()
	trusted := []any{
		b.trust(controlName, appliance.AuthorizationSigning, crypto.AlgEd25519, b.control.VerifyKey().Bytes()),
	}
	for i, id := range b.high {
		trusted = append(trusted, b.trust("recipient-high-"+strconv.Itoa(i), appliance.RecipientHigh,
			crypto.AlgX25519, id.PublicKey()))
	}
	for i, id := range b.low {
		trusted = append(trusted, b.trust("recipient-low-"+strconv.Itoa(i), appliance.RecipientLow,
			crypto.AlgX25519, id.PublicKey()))
	}
	return wire.Map{
		{Key: uint64(0), Value: uint64(appliance.RecordType)},
		{Key: uint64(1), Value: uint64(1)},
		{Key: uint64(2), Value: sourceName},
		{Key: uint64(3), Value: appliance.Source},
		{Key: uint64(4), Value: b.environment},
		{Key: uint64(5), Value: b.limit},
		{Key: uint64(6), Value: []any{
			b.entry(1, appliance.ManifestSigning, crypto.AlgEd25519, b.signer.VerifyKey().Bytes()),
		}},
		{Key: uint64(7), Value: trusted},
		{Key: uint64(8), Value: uint64(1)},
	}
}

func (b *bench) write(name string, content []byte) string {
	b.t.Helper()
	path := filepath.Join(b.inputs, name)
	check(b.t, os.WriteFile(path, content, 0o600))
	return path
}

// shipment is one thing to send.
type shipment struct {
	a        authorization.Authorization
	envelope []byte
	item     string
	content  []byte
}

func (p shipment) id() string   { return p.a.TransferID.String() }
func (p shipment) name() string { return p.id() + ".pkg" }

// secrets are the texts of a transfer that no file may hold in clear.
func (p shipment) secrets() [][]byte {
	pr := p.a.Provenance
	return [][]byte{p.content, []byte(pr.Who), []byte(pr.What), []byte(pr.Where), []byte(pr.Why)}
}

// parcel makes a new authorization of the route, valid at testNow, and a file to
// go with it.
func (b *bench) parcel(route authorization.Route) shipment {
	b.t.Helper()
	b.made++
	text := func(what string) string {
		return fmt.Sprintf("%s-%d-%016x", what, b.made, b.random.Uint64())
	}
	a, err := authorization.New(authorization.Request{
		Issuer: controlName, Route: route, Operator: "op-1",
		Provenance: provenance.Provenance{Who: text("who"), What: text("what"), When: testNow, Where: text("where"),
			Why: text("why")},
		Lifetime: 2 * window * time.Second,
	}, time.Unix(testNow-window, 0), b.random)
	check(b.t, err)
	envelope, err := authorization.Sign(a, b.control)
	check(b.t, err)
	content := []byte(text("content") + strings.Repeat(text(" synthetic"), 8))
	item := "item-" + strconv.Itoa(b.made) + ".bin"
	check(b.t, os.WriteFile(filepath.Join(b.ingest, item), content, 0o600))
	return shipment{a: a, envelope: envelope, item: item, content: content}
}

// args are the arguments of a command for a parcel, with the files written as
// the bench now stands.
func (b *bench) args(command string, p shipment, extra ...string) []string {
	b.t.Helper()
	record, err := wire.Encode(b.applianceMap())
	check(b.t, err)
	args := []string{command, "--appliance", b.write("appliance", record), "--state", b.state, "--spool", b.spool}
	if command != commandStatus {
		args = append(args, "--policy", b.write("policy", b.policyBytes()),
			"--authorization", b.write("authorization-"+p.id(), p.envelope), "--now", strconv.Itoa(testNow))
	}
	if command == commandSend {
		args = append(args, "--signing-key", b.write("signing-key", b.signer.Seed()),
			"--ingest", b.ingest, "--item", p.item)
	}
	return append(args, extra...)
}

// with returns the arguments with the flag's value replaced, or, where value is
// the one word "-", the flag left out.
func with(t testing.TB, args []string, flag, value string) []string {
	t.Helper()
	out := slices.Clone(args)
	i := slices.Index(out, flag)
	switch {
	case i < 0:
		return append(out, flag, value)
	case value == "-":
		return slices.Delete(out, i, i+2)
	default:
		out[i+1] = value
		return out
	}
}

// outcome is what a run answered.
type outcome struct {
	status int
	line   map[string]any
	stderr string
}

func (o outcome) code() string {
	code, _ := o.line["code"].(string)
	return code
}

// run runs the program and holds its answer to the common rules: a line exactly
// where it is accepted or refused.
func (b *bench) run(args []string) outcome {
	b.t.Helper()
	var stdout, stderr bytes.Buffer
	status := run(args, &stdout, &stderr, b.sys)
	o := outcome{status: status, stderr: stderr.String()}
	switch status {
	case exitAccepted, exitRefused:
		text := stdout.String()
		if strings.Count(text, "\n") != 1 || !strings.HasSuffix(text, "\n") {
			b.t.Fatalf("exit %d with the output %q", status, text)
		}
		check(b.t, json.Unmarshal(stdout.Bytes(), &o.line))
		if status == exitRefused && (len(o.line) != 1 || o.code() == "") {
			b.t.Fatalf("a refusal with the line %q", text)
		}
	default:
		if stdout.Len() != 0 {
			b.t.Fatalf("exit %d with the output %q", status, stdout.String())
		}
	}
	return o
}

func (b *bench) accepted(args []string) map[string]any {
	b.t.Helper()
	o := b.run(args)
	if o.status != exitAccepted {
		b.t.Fatalf("%s: exit %d %v: %s", args[0], o.status, o.line, o.stderr)
	}
	return o.line
}

func (b *bench) refused(args []string, want string) {
	b.t.Helper()
	o := b.run(args)
	if o.status != exitRefused || o.code() != want {
		b.t.Fatalf("%s: exit %d %v: %s; want %s", args[0], o.status, o.line, o.stderr, want)
	}
}

func (b *bench) faults(args []string) outcome {
	b.t.Helper()
	o := b.run(args)
	if o.status != exitFault {
		b.t.Fatalf("%s: exit %d %v: %s; want a fault", args[0], o.status, o.line, o.stderr)
	}
	return o
}

// flow is a path in the flow directory of a route.
func (b *bench) flow(route authorization.Route, elements ...string) string {
	name := "route-low"
	if route == highRoute {
		name = "route-high"
	}
	return filepath.Join(append([]string{b.spool, name}, elements...)...)
}

// tree is every entry under the directories with what it is: its type and, for a
// file, its content, and for a link, its text. Links are not followed.
func (b *bench) tree(dirs ...string) map[string]string {
	b.t.Helper()
	all := map[string]string{}
	for _, dir := range dirs {
		check(b.t, filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			what := d.Type().String()
			switch {
			case d.Type().IsRegular():
				data, err := os.ReadFile(path) //nolint:gosec // The test's own directories.
				if err != nil {
					return err
				}
				what += string(data)
			case d.Type()&fs.ModeSymlink != 0:
				text, err := os.Readlink(path)
				if err != nil {
					return err
				}
				what += text
			}
			all[path] = what
			return nil
		}))
	}
	return all
}

// transfers is what status lists, as "<id> <route> <state> <attempts>".
func (b *bench) transfers() []string {
	b.t.Helper()
	line := b.accepted(b.args(commandStatus, shipment{}))
	list, ok := line["transfers"].([]any)
	if !ok || len(line) != 1 {
		b.t.Fatalf("status answered %v", line)
	}
	var all []string
	for _, item := range list {
		m, ok := item.(map[string]any)
		if !ok || len(m) != 4 {
			b.t.Fatalf("status lists %v", item)
		}
		all = append(all, fmt.Sprintf("%v %v %v %v", m["transfer_id"], m["route"], m["state"], m["attempts"]))
	}
	return all
}

func (b *bench) listed(p shipment, state string, attempts int) string {
	return fmt.Sprintf("%s %s %s %d", p.id(), p.a.Route, state, attempts)
}

// opened reads the package at path as a receiver would, and returns it.
func (b *bench) opened(path string) (manifest.Package, []byte) {
	b.t.Helper()
	data, err := os.ReadFile(path) //nolint:gosec // The test's own spool.
	check(b.t, err)
	sources, err := wire.NewKeySet([]wire.TrustedKey{{ApplianceID: sourceName, Key: b.signer.VerifyKey()}})
	check(b.t, err)
	pkg, err := manifest.Open(data, sources)
	if err != nil {
		b.t.Fatalf("the package at %s: %v", path, err)
	}
	return pkg, data
}

// nothingInClear fails if a file under the directories holds a secret of the
// parcel.
func (b *bench) nothingInClear(p shipment, dirs ...string) {
	b.t.Helper()
	for path, what := range b.tree(dirs...) {
		for _, secret := range p.secrets() {
			if bytes.Contains([]byte(what), secret) || strings.Contains(path, string(secret)) {
				b.t.Errorf("%s holds in clear %q", path, secret)
			}
		}
	}
}

// watcher notes every entry that is created, moved to or written in some
// directories, from the moment it is made. It misses nothing that happens and is
// gone again.
type watcher struct {
	t    testing.TB
	fd   int
	dirs map[int32]string
}

func watch(t testing.TB, dirs ...string) *watcher {
	t.Helper()
	fd, err := syscall.InotifyInit1(syscall.IN_CLOEXEC | syscall.IN_NONBLOCK)
	check(t, err)
	w := &watcher{t: t, fd: fd, dirs: map[int32]string{}}
	t.Cleanup(func() {
		if err := syscall.Close(fd); err != nil {
			t.Errorf("close the watch: %v", err)
		}
	})
	for _, dir := range dirs {
		wd, err := syscall.InotifyAddWatch(fd, dir,
			syscall.IN_CREATE|syscall.IN_MOVED_TO|syscall.IN_MODIFY|syscall.IN_MOVED_FROM|syscall.IN_DELETE)
		check(t, err)
		w.dirs[int32(wd)] = dir //nolint:gosec // A watch descriptor.
	}
	return w
}

// events are what happened since the last call.
func (w *watcher) events() []string {
	w.t.Helper()
	var all []string
	buffer := make([]byte, 64<<10)
	for {
		n, err := syscall.Read(w.fd, buffer)
		if err != nil {
			// Nothing more has happened.
			if err != syscall.EAGAIN {
				w.t.Fatalf("read the watch: %v", err)
			}
			return all
		}
		for at := 0; at+syscall.SizeofInotifyEvent <= n; {
			event := (*syscall.InotifyEvent)(unsafe.Pointer(&buffer[at])) //nolint:gosec // The kernel's layout.
			name := buffer[at+syscall.SizeofInotifyEvent : at+syscall.SizeofInotifyEvent+int(event.Len)]
			all = append(all, fmt.Sprintf("%s/%s %#x", w.dirs[event.Wd], bytes.TrimRight(name, "\x00"), event.Mask))
			at += syscall.SizeofInotifyEvent + int(event.Len)
		}
	}
}
