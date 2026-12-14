package queue

// Keys are made at test time, packages are synthetic, and the receiver is a
// stand-in: nothing here opens a connection.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/bearyjd/secure-transfer-platform/internal/authorization"
	"github.com/bearyjd/secure-transfer-platform/internal/authorization/wire"
	"github.com/bearyjd/secure-transfer-platform/internal/crypto"
)

const (
	testURL   = "https://receiver.invalid:8443"
	testLimit = uint64(4096)
)

// pack is a package made for a test.
type pack struct {
	id    string
	bytes []byte
}

func (p pack) name() string { return p.id + ".pkg" }

func (p pack) digest(t testing.TB) string {
	t.Helper()
	sum, err := crypto.Sum(p.bytes)
	if err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf("%x", sum[:])
}

func (p pack) summary(t testing.TB) Package { return Package{TransferID: p.id, Digest: p.digest(t)} }

// spec says what a package is made of.
type spec struct {
	number     byte
	route      authorization.Route
	recipients []any
	body       string
}

// bench is a gateway with a spool, a state directory and a stand-in receiver.
type bench struct {
	t       *testing.T
	key     crypto.SigningKey
	config  Config
	drop    *receiver
	reached []Point
}

func newBench(t *testing.T) *bench {
	t.Helper()
	key, err := crypto.GenerateSigningKey(crypto.Random())
	if err != nil {
		t.Fatal(err)
	}
	signers, err := wire.NewKeySet([]wire.TrustedKey{{ApplianceID: "source-01", Key: key.VerifyKey()}})
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	b := &bench{t: t, key: key, drop: &receiver{t: t}}
	b.config = Config{
		Spool: filepath.Join(root, "spool"), State: filepath.Join(root, "state"),
		Route: authorization.High, Signers: signers, MaxPackageSize: testLimit, Sender: b.drop,
		Reach: func(p Point) { b.reached = append(b.reached, p) },
	}
	b.must(os.Mkdir(b.config.Spool, 0o700))
	b.must(os.Mkdir(b.config.State, 0o700))
	return b
}

func (b *bench) must(err error) {
	b.t.Helper()
	if err != nil {
		b.t.Fatal(err)
	}
}

func (b *bench) make(s spec) pack {
	b.t.Helper()
	if s.route == "" {
		s.route = b.config.Route
	}
	if s.recipients == nil {
		s.recipients = []any{string(s.route)}
	}
	id := authorization.TransferID{0: 1, 5: s.number, 6: 0x70, 8: 0x80}
	body := []byte(fmt.Sprintf("synthetic ciphertext %d %s", s.number, s.body))
	sum, err := crypto.Sum(body)
	b.must(err)
	payload, err := wire.Encode(wire.Map{
		{Key: uint64(0), Value: uint64(3)}, {Key: uint64(1), Value: uint64(1)},
		{Key: uint64(2), Value: id[:]}, {Key: uint64(3), Value: "source-01"},
		{Key: uint64(4), Value: string(s.route)}, {Key: uint64(5), Value: make([]byte, 32)},
		{Key: uint64(6), Value: uint64(1700000000)}, {Key: uint64(7), Value: sum[:]},
		{Key: uint64(8), Value: uint64(len(body))}, {Key: uint64(9), Value: s.recipients},
	})
	b.must(err)
	envelope, err := wire.Sign(payload, b.key, 1024)
	b.must(err)
	manifest, err := wire.Decode(envelope, 1024)
	b.must(err)
	data, err := wire.Encode(wire.Map{
		{Key: uint64(0), Value: uint64(4)}, {Key: uint64(1), Value: uint64(1)},
		{Key: uint64(2), Value: manifest}, {Key: uint64(3), Value: body},
	})
	b.must(err)
	return pack{id: id.String(), bytes: data}
}

// good is a package of the gateway's route.
func (b *bench) good(number byte) pack { return b.make(spec{number: number}) }

func (b *bench) place(name string, content []byte) {
	b.t.Helper()
	b.must(os.WriteFile(filepath.Join(b.config.Spool, name), content, 0o600))
}

func (b *bench) send(packs ...pack) {
	b.t.Helper()
	for _, p := range packs {
		b.place(p.name(), p.bytes)
	}
}

func (b *bench) state(parts ...string) string {
	return filepath.Join(append([]string{b.config.State}, parts...)...)
}

func (b *bench) run() Report {
	b.t.Helper()
	report, err := Run(context.Background(), b.config)
	b.must(err)
	return report
}

// expect compares a report, taking a list that is nil for an empty one.
func (b *bench) expect(label string, got, want Report) {
	b.t.Helper()
	line := func(r Report) string {
		full := newReport()
		full.Received = append(full.Received, r.Received...)
		full.Duplicates = append(full.Duplicates, r.Duplicates...)
		full.Quarantined = append(full.Quarantined, r.Quarantined...)
		full.Acknowledged = append(full.Acknowledged, r.Acknowledged...)
		full.Held = append(full.Held, r.Held...)
		full.Pending = append(full.Pending, r.Pending...)
		data, err := json.Marshal(full)
		b.must(err)
		return string(data)
	}
	if line(got) != line(want) {
		b.t.Fatalf("%s:\n got %s\nwant %s", label, line(got), line(want))
	}
}

func (b *bench) listing() Listing {
	b.t.Helper()
	l, err := Status(b.config.State)
	b.must(err)
	return l
}

func (b *bench) expectListing(label string, want Listing) {
	b.t.Helper()
	got := b.listing()
	empty := Listing{Queued: []Package{}, Acknowledged: []Package{}, Held: []Coded{}, Quarantined: []Quarantined{}}
	empty.Queued = append(empty.Queued, want.Queued...)
	empty.Acknowledged = append(empty.Acknowledged, want.Acknowledged...)
	empty.Held = append(empty.Held, want.Held...)
	empty.Quarantined = append(empty.Quarantined, want.Quarantined...)
	if !reflect.DeepEqual(got, empty) {
		b.t.Fatalf("%s: status:\n got %+v\nwant %+v", label, got, empty)
	}
}

// names lists a directory, nothing if it is not there.
func (b *bench) names(dir string) []string {
	b.t.Helper()
	entries, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	b.must(err)
	var out []string
	for _, e := range entries {
		out = append(out, e.Name())
	}
	return out
}

func (b *bench) emptySpool(label string) {
	b.t.Helper()
	if left := b.names(b.config.Spool); len(left) != 0 {
		b.t.Fatalf("%s: the spool holds %q", label, left)
	}
}

// tree describes every file below a directory, to show that nothing changed.
func (b *bench) tree(dir string) string {
	b.t.Helper()
	var out strings.Builder
	b.must(filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		fmt.Fprintf(&out, "%s %s", path, d.Type())
		if d.Type().IsRegular() {
			data, err := os.ReadFile(path) //nolint:gosec // The test's own directory.
			if err != nil {
				return err
			}
			fmt.Fprintf(&out, " %x", data)
		}
		out.WriteByte('\n')
		return nil
	}))
	return out.String()
}

// keptContent fails unless exactly one quarantined file has the bytes.
func (b *bench) keptContent(content []byte) {
	b.t.Helper()
	found := 0
	for _, name := range b.names(b.state(refusedDir)) {
		data, err := os.ReadFile(b.state(refusedDir, name))
		if err == nil && bytes.Equal(data, content) {
			found++
		}
	}
	if found == 0 {
		b.t.Fatal("the content is not kept in the quarantine")
	}
}

// receiver stands in for the one receiver. It records each request, and answers
// as it is told; otherwise it collects what it gets.
type receiver struct {
	t      *testing.T
	answer func(id, digest string) (*http.Response, error)
	sent   [][]byte
	stored map[string]bool
	// take, where set, is told the id of each upload as it arrives.
	take func(id string)
}

func (*receiver) URL() string { return testURL }

func (r *receiver) Do(request *http.Request) (*http.Response, error) {
	body, err := io.ReadAll(request.Body)
	if err != nil {
		return nil, err
	}
	switch {
	case request.Method != http.MethodPost || request.URL.String() != testURL+"/v1/ingest/direct":
		r.t.Errorf("request %s %s", request.Method, request.URL)
	case !slices.Equal(request.Header.Values("Content-Type"), []string{"application/octet-stream"}):
		r.t.Errorf("content type %q", request.Header.Values("Content-Type"))
	case request.ContentLength != int64(len(body)):
		r.t.Errorf("content length %d for %d bytes", request.ContentLength, len(body))
	}
	if _, bounded := request.Context().Deadline(); !bounded {
		r.t.Error("an attempt without a time limit")
	}
	r.sent = append(r.sent, body)
	// The id is read from the manifest as a receiver would.
	id := transferID(r.t, body)
	sum, err := crypto.Sum(body)
	if err != nil {
		return nil, err
	}
	digest := fmt.Sprintf("%x", sum[:])
	if r.take != nil {
		r.take(id)
	}
	if r.answer != nil {
		return r.answer(id, digest)
	}
	result := "COLLECTED"
	if r.stored[digest] {
		result = "DUPLICATE"
	}
	if r.stored == nil {
		r.stored = map[string]bool{}
	}
	r.stored[digest] = true
	return reply(200, acknowledgement(result, id, digest)), nil
}

func transferID(t *testing.T, data []byte) string {
	t.Helper()
	item, err := wire.Decode(data, len(data))
	if err != nil {
		t.Fatalf("an upload that is no package: %v", err)
	}
	record, _ := item.(wire.Map)
	manifest, _ := record.Get(2)
	envelope, _ := manifest.(wire.Tag)
	parts, _ := envelope.Content.([]any)
	if len(parts) != 4 {
		t.Fatal("an upload without a signed manifest")
	}
	payload, _ := parts[2].([]byte)
	inner, err := wire.Decode(payload, len(payload))
	if err != nil {
		t.Fatalf("manifest payload: %v", err)
	}
	fields, _ := inner.(wire.Map)
	value, _ := fields.Get(2)
	var id authorization.TransferID
	copy(id[:], value.([]byte))
	return id.String()
}

func acknowledgement(result, id, digest string) string {
	return fmt.Sprintf(`{"result":%q,"transfer_id":%q,"package_digest":%q}`, result, id, digest)
}

func quarantineAnswer(code, id, digest string) string {
	return fmt.Sprintf(`{"result":"QUARANTINED","transfer_id":%q,"package_digest":%q,"code":%q}`, id, digest, code)
}

func reply(status int, body string) *http.Response {
	return &http.Response{
		StatusCode: status,
		Header:     http.Header{"Content-Type": {"application/json"}},
		Body:       io.NopCloser(strings.NewReader(body)),
	}
}

// away makes every attempt fail for lack of a connection.
func away(string, string) (*http.Response, error) {
	return nil, errors.New("connection refused")
}

// takes the sent bodies since the last call.
func (r *receiver) took() [][]byte {
	out := r.sent
	r.sent = nil
	return out
}

// expectSent fails unless exactly these packages were sent, in this order.
func (b *bench) expectSent(label string, packs ...pack) {
	b.t.Helper()
	sent := b.drop.took()
	if len(sent) != len(packs) {
		b.t.Fatalf("%s: %d uploads, want %d", label, len(sent), len(packs))
	}
	for i, p := range packs {
		if !bytes.Equal(sent[i], p.bytes) {
			b.t.Fatalf("%s: upload %d is not package %s byte for byte", label, i, p.id)
		}
	}
}

func (b *bench) acknowledged(result string, packs ...pack) []Acknowledged {
	var out []Acknowledged
	for _, p := range packs {
		out = append(out, Acknowledged{Package: p.summary(b.t), Result: result})
	}
	return out
}

func (b *bench) summaries(packs ...pack) []Package {
	var out []Package
	for _, p := range packs {
		out = append(out, p.summary(b.t))
	}
	return out
}

func (b *bench) coded(code string, packs ...pack) []Coded {
	var out []Coded
	for _, p := range packs {
		out = append(out, Coded{Package: p.summary(b.t), Code: code})
	}
	return out
}

func quarantined(name, code string) []Quarantined { return []Quarantined{{Name: name, Code: code}} }
