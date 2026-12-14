package main

// Keys are made at test time, and HIGH-DROP is a stand-in: nothing here opens a
// connection.

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/bearyjd/secure-transfer-platform/internal/authorization/appliance"
	"github.com/bearyjd/secure-transfer-platform/internal/authorization/wire"
	"github.com/bearyjd/secure-transfer-platform/internal/crypto"
	"github.com/bearyjd/secure-transfer-platform/internal/crypto/mtls"
	"github.com/bearyjd/secure-transfer-platform/internal/receipts"
	"github.com/bearyjd/secure-transfer-platform/internal/receipts/receiptstest"
)

const (
	// limit is the stand-in LOW-DROP's max_package_size.
	limit = uint64(4096)
	// startOfTests is the --now of the first run.
	startOfTests = receiptstest.Now
)

// fixture is LOW-DROP's files and a stand-in for HIGH-DROP.
type fixture struct {
	t                              *testing.T
	dir                            string
	manifest, lowReceipt, promoter crypto.SigningKey
	// flags are the flags of the next run, but for --now.
	flags map[string]string
	// now is the --now of the last run; a zero clock leaves --now out.
	now   uint64
	clock time.Time

	// high answers each request.
	high func(request, []byte) (*http.Response, error)
	// requests are the uploads the stand-in got, and drops the names of the
	// clients made.
	requests []request
	drops    []mtls.DropName
	urls     []string
	given    []mtls.ClientFiles
	connect  error

	stdout, stderr bytes.Buffer
}

// request is one upload as the stand-in saw it.
type request struct {
	method, url, contentType string
	length                   int64
	body                     []byte
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{
		t: t, dir: t.TempDir(), now: startOfTests,
		manifest: receiptstest.Key(t), lowReceipt: receiptstest.Key(t), promoter: receiptstest.Key(t),
		clock: time.Unix(int64(startOfTests)+500, 0),
	}
	f.flags = map[string]string{
		"--destination": receiptstest.HighDrop, "--mode": receipts.Automatic,
		"--high-drop": "https://127.0.0.1:8443",
	}
	f.flags["--outbox"], f.flags["--state"] = f.directory("outbox"), f.directory("state")
	for _, name := range []string{"--server-ca", "--server-cert", "--client-cert", "--client-key"} {
		f.flags[name] = f.file(strings.TrimPrefix(name, "--"), []byte("stand-in for "+name))
	}
	f.flags["--signing-key"] = f.file("promotion.key", f.promoter.Seed())
	f.configure(f.record())
	f.high = f.takes
	return f
}

func (f *fixture) must(err error) {
	f.t.Helper()
	if err != nil {
		f.t.Fatal(err)
	}
}

func (f *fixture) directory(name string) string {
	f.t.Helper()
	path := filepath.Join(f.dir, name)
	f.must(os.Mkdir(path, 0o700))
	return path
}

func (f *fixture) file(name string, content []byte) string {
	f.t.Helper()
	path := filepath.Join(f.dir, name)
	f.must(os.WriteFile(path, content, 0o600))
	return path
}

// recordOf is what an appliance record of the tests says.
type recordOf struct {
	id, role, environment string
	limit                 uint64
	own, trusted          []any
}

func (f *fixture) record() recordOf {
	f.t.Helper()
	return recordOf{
		id: receiptstest.LowDrop, role: appliance.LowDrop, environment: appliance.Test, limit: limit,
		own: []any{
			f.own(appliance.ReceiptSigningLow, f.lowReceipt),
			f.own(appliance.PromotionSigning, f.promoter),
		},
		trusted: []any{f.trusts(receiptstest.Source, appliance.ManifestSigning, f.manifest)},
	}
}

func (f *fixture) own(purpose string, key crypto.SigningKey) wire.Map {
	f.t.Helper()
	public := key.VerifyKey().Bytes()
	kid, err := crypto.KeyIDOf(public)
	f.must(err)
	return wire.Map{
		{Key: uint64(1), Value: purpose}, {Key: uint64(2), Value: crypto.AlgEd25519},
		{Key: uint64(3), Value: kid[:]}, {Key: uint64(4), Value: public},
	}
}

func (f *fixture) trusts(id, purpose string, key crypto.SigningKey) wire.Map {
	f.t.Helper()
	public := key.VerifyKey().Bytes()
	kid, err := crypto.KeyIDOf(public)
	f.must(err)
	return wire.Map{
		{Key: uint64(1), Value: id}, {Key: uint64(2), Value: purpose}, {Key: uint64(3), Value: crypto.AlgEd25519},
		{Key: uint64(4), Value: kid[:]}, {Key: uint64(5), Value: public},
	}
}

// configure writes the appliance file.
func (f *fixture) configure(r recordOf) {
	f.t.Helper()
	data, err := wire.Encode(wire.Map{
		{Key: uint64(0), Value: uint64(10)}, {Key: uint64(1), Value: uint64(1)},
		{Key: uint64(2), Value: r.id}, {Key: uint64(3), Value: r.role},
		{Key: uint64(4), Value: r.environment}, {Key: uint64(5), Value: r.limit},
		{Key: uint64(6), Value: append([]any{}, r.own...)}, {Key: uint64(7), Value: append([]any{}, r.trusted...)},
		{Key: uint64(8), Value: uint64(1700000000)},
	})
	f.must(err)
	f.flags["--appliance"] = f.file("appliance", data)
}

// collected is one outbox entry as LOW-DROP makes it.
type collected struct {
	id           receipts.ID
	name         string
	pkg, receipt []byte
}

// shape says how an entry differs from a good one.
type shape struct {
	route      string
	recipients []string
	ciphertext string
	// receipt changes the receipt before it is signed.
	receipt func(*receipts.Receipt)
	// signer signs the receipt instead of the LOW receipt key.
	signer *crypto.SigningKey
}

// entry makes an entry that is not written yet.
func (f *fixture) entry(n byte, s shape) collected {
	f.t.Helper()
	id := receiptstest.ID(n)
	if s.route == "" {
		s.route = receipts.Low
	}
	if s.recipients == nil {
		s.recipients = []string{receipts.High, receipts.Low}
		if s.route == receipts.High {
			s.recipients = []string{receipts.High}
		}
	}
	if s.ciphertext == "" {
		s.ciphertext = "synthetic ciphertext " + id.String()
	}
	pkg := receiptstest.Package(f.t, f.manifest, id, s.route, s.recipients, []byte(s.ciphertext))
	opened, err := receipts.OpenPackage(pkg, receiptstest.KeySet(f.t, receiptstest.Source, f.manifest))
	f.must(err)
	m := opened.Manifest
	r := receipts.Receipt{
		TransferID: id, Receiver: receiptstest.LowDrop, Collection: receipts.Low, Ingest: receipts.Direct,
		OriginalRoute: receipts.Low, AuthorizationDigest: m.AuthorizationDigest, ManifestDigest: m.Digest,
		CiphertextDigest: m.CiphertextDigest, ReceivedAt: startOfTests - 30, Outcome: receipts.Collected,
	}
	if s.receipt != nil {
		s.receipt(&r)
	}
	key := f.lowReceipt
	if s.signer != nil {
		key = *s.signer
	}
	signed, err := receipts.SignReceipt(r, key)
	f.must(err)
	return collected{id: id, name: id.String() + ".promote", pkg: pkg, receipt: signed}
}

// put writes an entry to the outbox under its name.
func (f *fixture) put(e collected) collected {
	f.t.Helper()
	path := filepath.Join(f.flags["--outbox"], e.name)
	f.must(os.Mkdir(path, 0o700))
	f.must(os.WriteFile(filepath.Join(path, "package.pkg"), e.pkg, 0o600))
	f.must(os.WriteFile(filepath.Join(path, "receipt.cose"), e.receipt, 0o600))
	return e
}

func (f *fixture) remove(name string) {
	f.t.Helper()
	f.must(os.RemoveAll(filepath.Join(f.flags["--outbox"], name)))
}

// response is an answer of the stand-in.
func response(status int, contentType, body string) *http.Response {
	header := http.Header{}
	if contentType != "" {
		header.Set("Content-Type", contentType)
	}
	return &http.Response{StatusCode: status, Header: header, Body: io.NopCloser(strings.NewReader(body))}
}

func receivedBody(id, digest string) string {
	return `{"result":"RECEIVED","transfer_id":"` + id + `","package_digest":"` + digest + `"}`
}

// takes answers as HIGH-DROP does a bundle it takes.
func (f *fixture) takes(_ request, body []byte) (*http.Response, error) {
	bundle, err := receipts.ParseBundle(body)
	if err != nil {
		return nil, err
	}
	p, err := receipts.OpenPromotion(bundle.Promotion, receiptstest.KeySet(f.t, receiptstest.LowDrop, f.promoter))
	if err != nil {
		return nil, err
	}
	return response(200, "application/json", receivedBody(p.TransferID.String(), hexSum(bundle.Package))), nil
}

// down answers as a HIGH-DROP that cannot be reached.
func down(request, []byte) (*http.Response, error) { return nil, errors.New("connection refused") }

func hexSum(data []byte) string {
	sum, err := crypto.Sum(data)
	if err != nil {
		return ""
	}
	return hex.EncodeToString(sum[:])
}

func (f *fixture) URL() string { return "https://127.0.0.1:8443" }

func (f *fixture) Do(r *http.Request) (*http.Response, error) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		return nil, err
	}
	seen := request{
		method: r.Method, url: r.URL.String(), contentType: r.Header.Get("Content-Type"),
		length: r.ContentLength, body: body,
	}
	f.requests = append(f.requests, seen)
	return f.high(seen, body)
}

func (f *fixture) environment() environment {
	return environment{
		stdout: &f.stdout, stderr: &f.stderr, clock: func() time.Time { return f.clock },
		connect: func(url string, drop mtls.DropName, files mtls.ClientFiles) (sender, error) {
			f.urls, f.drops, f.given = append(f.urls, url), append(f.drops, drop), append(f.given, files)
			return f, f.connect
		},
	}
}

func (f *fixture) args() []string {
	args := []string{"run-once"}
	names := make([]string, 0, len(f.flags))
	for name := range f.flags {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		args = append(args, name, f.flags[name])
	}
	if f.now != 0 {
		args = append(args, "--now", strconv.FormatUint(f.now, 10))
	}
	return args
}

// invoke runs the program once, with a later --now than the run before, and
// returns its exit status and its line.
func (f *fixture) invoke() (int, string) {
	f.t.Helper()
	if f.now != 0 {
		f.now += 10
	}
	f.stdout.Reset()
	f.stderr.Reset()
	f.requests = nil
	status := run(context.Background(), f.args(), f.environment())
	return status, f.stdout.String()
}

// lines are the arrays of an expected line.
type lines struct {
	acknowledged, pending, ineligible, refused []string
}

func (l lines) text() string {
	array := func(elements []string) string { return "[" + strings.Join(elements, ",") + "]" }
	return `{"acknowledged":` + array(l.acknowledged) + `,"pending":` + array(l.pending) +
		`,"ineligible":` + array(l.ineligible) + `,"refused":` + array(l.refused) + "}\n"
}

func ack(e collected) string {
	return `{"transfer_id":"` + e.id.String() + `","package_digest":"` + hexSum(e.pkg) + `"}`
}

func waits(e collected, code string) string {
	return `{"transfer_id":"` + e.id.String() + `","package_digest":"` + hexSum(e.pkg) + `","code":"` + code + `"}`
}

func named(name, code string) string { return `{"name":"` + name + `","code":"` + code + `"}` }

// expect runs the program, which must answer as said after sending exactly the
// bundles of these entries, in this order.
func (f *fixture) expect(label string, want lines, sends ...collected) {
	f.t.Helper()
	status, line := f.invoke()
	exit := exitDone
	if len(want.refused) > 0 {
		exit = exitRefused
	}
	if status != exit || line != want.text() {
		f.t.Fatalf("%s: exit %d, line %s; want %d, %s\n%s", label, status, line, exit, want.text(), f.stderr.String())
	}
	f.sent(label, sends...)
}

func (f *fixture) sent(label string, entries ...collected) {
	f.t.Helper()
	if len(f.requests) != len(entries) {
		f.t.Fatalf("%s: %d request(s), want %d", label, len(f.requests), len(entries))
	}
	for i, e := range entries {
		bundle, err := receipts.ParseBundle(f.requests[i].body)
		f.must(err)
		if !bytes.Equal(bundle.Package, e.pkg) || !bytes.Equal(bundle.Receipt, e.receipt) {
			f.t.Fatalf("%s: request %d does not hold the originals of %s", label, i, e.id)
		}
	}
}

// refusedRun runs the program, which must refuse the whole run with the code,
// having opened no connection.
func (f *fixture) refusedRun(label, code string) {
	f.t.Helper()
	status, line := f.invoke()
	if want := `{"code":"` + code + `"}` + "\n"; status != exitRefused || line != want {
		f.t.Fatalf("%s: exit %d, line %q; want %d, %q\n%s", label, status, line, exitRefused, want, f.stderr.String())
	}
	f.sent(label)
}

// faults runs the program, which must end with a fault and print nothing.
func (f *fixture) faults(label string) {
	f.t.Helper()
	if status, line := f.invoke(); status != exitFault || line != "" || f.stderr.Len() == 0 {
		f.t.Fatalf("%s: exit %d, line %q, want a fault with no line\n%s", label, status, line, f.stderr.String())
	}
}

// snapshot describes a tree: every name, mode, time of change and content.
func (f *fixture) snapshot(root string) string {
	f.t.Helper()
	var b strings.Builder
	f.must(filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		b.WriteString(path + " " + info.Mode().String() + " " + info.ModTime().Format(time.RFC3339Nano))
		if info.Mode().IsRegular() {
			content, err := os.ReadFile(path) //nolint:gosec // The test's own tree.
			if err != nil {
				return err
			}
			b.WriteString(" " + hex.EncodeToString(content))
		}
		b.WriteString("\n")
		return nil
	}))
	return b.String()
}
