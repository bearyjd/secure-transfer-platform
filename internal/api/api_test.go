package api

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bearyjd/secure-transfer-platform/internal/crypto"
	"github.com/bearyjd/secure-transfer-platform/internal/receipts"
	"github.com/bearyjd/secure-transfer-platform/internal/receipts/receiptstest"
	"github.com/bearyjd/secure-transfer-platform/internal/storage"
)

// roleHeader stands for the certificate: mtls.Role is not used here.
const roleHeader = "Test-Role"

const limit = 4096

type bench struct {
	t                                testing.TB
	handler                          http.Handler
	manifestKey, lowKey, promoterKey crypto.SigningKey
	state, outbox                    string
	faults                           []error
}

func newBench(t testing.TB, collection string) *bench {
	t.Helper()
	b := &bench{
		t: t, manifestKey: receiptstest.Key(t), lowKey: receiptstest.Key(t), promoterKey: receiptstest.Key(t),
		state: t.TempDir(),
	}
	own := receiptstest.Key(t)
	store, err := storage.Open(b.state, func([]byte) (storage.Receipt, error) { return storage.Receipt{}, nil })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	c := Config{
		ApplianceID: receiptstest.LowDrop, Collection: collection, MaxPackageSize: limit, SigningKey: own,
		Manifest: receiptstest.KeySet(t, receiptstest.Source, b.manifestKey), Store: store,
		Role: func(r *http.Request) (string, bool) {
			role := r.Header.Get(roleHeader)
			return role, role != ""
		},
		Now:    func() (uint64, error) { return receiptstest.Now, nil },
		Clock:  func() time.Time { return time.Unix(int64(receiptstest.Now), 0) },
		Random: crypto.Random(),
		Report: func(err error) { b.faults = append(b.faults, err) },
	}
	if collection == receipts.High {
		c.ApplianceID = receiptstest.HighDrop
		low, err := receipts.NewReceiptKeys(nil, receiptstest.Trust(receiptstest.LowDrop, b.lowKey))
		if err != nil {
			t.Fatal(err)
		}
		c.Bundle = &receipts.BundleTrust{
			Destination: receiptstest.HighDrop, Manifest: c.Manifest, Receipt: low,
			Promotion: receiptstest.KeySet(t, receiptstest.LowDrop, b.promoterKey),
		}
	} else {
		b.outbox = t.TempDir()
		if c.Outbox, err = storage.OpenOutbox(b.outbox); err != nil {
			t.Fatal(err)
		}
	}
	if b.handler, err = New(c); err != nil {
		t.Fatal(err)
	}
	return b
}

func (b *bench) pack(n byte, route string, recipients []string, size int) []byte {
	b.t.Helper()
	return receiptstest.Package(b.t, b.manifestKey, receiptstest.ID(n), route, recipients, bytes.Repeat([]byte{n}, size))
}

func request(role, method, target string, body []byte) *http.Request {
	r := httptest.NewRequestWithContext(context.Background(), method, "/", bytes.NewReader(body))
	r.RequestURI = target
	r.Header.Set(roleHeader, role)
	if method == http.MethodPost {
		r.Header.Set("Content-Length", "set")
		kind := "application/octet-stream"
		if target == promotionPath {
			kind = "application/cbor"
		}
		r.Header.Set("Content-Type", kind)
	}
	return r
}

// do sends a request and returns the status and the members of the answer.
func (b *bench) do(r *http.Request) (int, map[string]any) {
	b.t.Helper()
	w := httptest.NewRecorder()
	b.handler.ServeHTTP(w, r)
	if w.Header().Get("Content-Type") != "application/json" || w.Header().Get("Location") != "" {
		b.t.Fatalf("the answer's header is %v", w.Header())
	}
	var body map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		b.t.Fatalf("the answer %q: %v", w.Body, err)
	}
	return w.Code, body
}

// expect sends a request and compares the status and one member.
func (b *bench) expect(r *http.Request, status int, member, value string) {
	b.t.Helper()
	got, body := b.do(r)
	if got != status || body[member] != value {
		b.t.Fatalf("%s %s: %d %v, want %d with %s %s", r.Method, r.RequestURI, got, body, status, member, value)
	}
}

func (b *bench) direct(pkg []byte, status int, member, value string) {
	b.t.Helper()
	b.expect(request(Gateway, http.MethodPost, directPath, pkg), status, member, value)
}

func (b *bench) receipts(want int) {
	b.t.Helper()
	status, body := b.do(request(Management, http.MethodGet, receiptsPath, nil))
	list, ok := body["receipts"].([]any)
	if status != 200 || !ok || len(list) != want {
		b.t.Fatalf("%d %v, want %d receipts", status, body, want)
	}
}

func (b *bench) files(dir string) int {
	b.t.Helper()
	entries, err := os.ReadDir(filepath.Join(b.state, dir))
	if err != nil {
		b.t.Fatal(err)
	}
	return len(entries)
}

func TestWhoMayAskWhat(t *testing.T) {
	high, low := newBench(t, receipts.High), newBench(t, receipts.Low)
	id := receiptstest.ID(1).String()
	allowed := map[[3]string]bool{
		{Gateway, "POST", directPath}:                true,
		{Promotion, "POST", promotionPath}:           true,
		{Management, "GET", receiptsPath}:            true,
		{Management, "GET", receiptsPath + "/" + id}: true,
	}
	targets := []string{
		directPath, promotionPath, receiptsPath, receiptsPath + "/" + id, receiptsPath + "/", receiptsPath + "?",
		receiptsPath + "/" + strings.ToUpper(id), receiptsPath + "/" + id + "/", "//v1/receipts",
		"/v1/./receipts", "/v1/x/../receipts", "/v1/%72eceipts", "https://127.0.0.1/v1/receipts",
		directPath + "?a=1", directPath + "/", "/", "/v1", "/v1/ingest", "/v1/packages", "/v1/packages/" + id,
		"/v1/health", "*",
	}
	for _, role := range []string{"", Gateway, Promotion, Management, "other"} {
		for _, method := range []string{"GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS"} {
			for _, target := range targets {
				for _, b := range []*bench{high, low} {
					may := allowed[[3]string{role, method, target}] && (b == high || role != Promotion)
					status, body := b.do(request(role, method, target, nil))
					if refused := status == 403 && body["code"] == forbidden; refused == may {
						t.Errorf("%q %s %s: %d %v, allowed %t", role, method, target, status, body, may)
					}
				}
			}
		}
	}
}

// unread fails the test if a body is read.
type unread struct{ t *testing.T }

func (u unread) Read([]byte) (int, error) {
	u.t.Error("the body of a request that is refused by its head was read")
	return 0, io.EOF
}

func TestChecksOfTheHead(t *testing.T) {
	b := newBench(t, receipts.High)
	for name, c := range map[string]struct {
		change func(r *http.Request)
		status int
		code   string
	}{
		"no length":   {func(r *http.Request) { r.Header.Del("Content-Length") }, 411, lengthRequired},
		"chunked":     {func(r *http.Request) { r.TransferEncoding, r.ContentLength = []string{"chunked"}, -1 }, 411, lengthRequired},
		"other type":  {func(r *http.Request) { r.Header.Set("Content-Type", "application/cbor") }, 415, unsupportedMedia},
		"two types":   {func(r *http.Request) { r.Header.Add("Content-Type", "application/octet-stream") }, 415, unsupportedMedia},
		"encoded":     {func(r *http.Request) { r.Header.Set("Content-Encoding", "identity") }, 415, unsupportedMedia},
		"over length": {func(r *http.Request) { r.ContentLength = 67108865 }, 413, tooLarge},
	} {
		r := request(Gateway, "POST", directPath, nil)
		r.Body, r.ContentLength = io.NopCloser(unread{t}), 10
		c.change(r)
		t.Log(name)
		b.expect(r, c.status, "code", c.code)
	}
	short := request(Gateway, "POST", directPath, []byte("short"))
	short.ContentLength = 6
	b.expect(short, 400, "code", incomplete)
	b.receipts(0)
}

func TestBusy(t *testing.T) {
	b := newBench(t, receipts.High)
	s, ok := b.handler.(*receiver)
	if !ok {
		t.Fatal("not a receiver")
	}
	for range ingestSlots {
		s.slots <- struct{}{}
	}
	pkg := b.pack(1, receipts.High, []string{receipts.High}, 10)
	b.direct(pkg, 503, "code", busy)
	b.receipts(0)
	<-s.slots
	b.direct(pkg, 200, "result", receipts.Collected)
}

func TestDirectUploads(t *testing.T) {
	b := newBench(t, receipts.Low)
	both := []string{receipts.High, receipts.Low}
	good := b.pack(1, receipts.Low, both, 100)
	changed := bytes.Clone(good)
	changed[len(changed)-1] ^= 1

	b.direct([]byte("nonsense"), 422, "code", "MALFORMED")
	b.direct(b.pack(1, receipts.High, []string{receipts.High}, 10), 422, "code", wrongRoute)
	b.direct(b.pack(1, receipts.Low, both, limit), 413, "code", overLimit)
	over := b.pack(1, receipts.Low, both, limit)
	over[len(over)-1] ^= 1
	b.direct(over, 422, "code", "INCONSISTENT")
	b.receipts(0)
	if got := b.files("audit"); got != 4 {
		t.Errorf("%d audit records, want 4", got)
	}
	b.direct(changed, 409, "result", receipts.Quarantined)
	b.direct(good, 200, "result", receipts.Collected)
	b.direct(good, 200, "result", receipts.Duplicate)
	b.direct(b.pack(1, receipts.Low, both, 101), 409, "code", conflict)
	b.receipts(4)
	if entries, err := os.ReadDir(b.outbox); err != nil || len(entries) != 1 {
		t.Errorf("the outbox holds %v, %v", entries, err)
	}
	if len(b.faults) != 0 {
		t.Errorf("faults: %v", b.faults)
	}
}

// A fault of the receiver's own claims nothing, and a repeated upload repairs
// an outbox entry that could not be made.
func TestOutboxFault(t *testing.T) {
	b := newBench(t, receipts.Low)
	good := b.pack(1, receipts.Low, []string{receipts.Low}, 100)
	if err := os.Remove(b.outbox); err != nil {
		t.Fatal(err)
	}
	b.direct(good, 500, "code", fault)
	if len(b.faults) != 1 {
		t.Fatalf("faults: %v", b.faults)
	}
	if err := os.Mkdir(b.outbox, 0o700); err != nil {
		t.Fatal(err)
	}
	b.direct(good, 200, "result", receipts.Duplicate)
	if entries, err := os.ReadDir(b.outbox); err != nil || len(entries) != 1 {
		t.Errorf("the outbox holds %v, %v", entries, err)
	}
}

func TestBundles(t *testing.T) {
	b := newBench(t, receipts.High)
	send := func(bundle receipts.Bundle, status int, member, value string) {
		t.Helper()
		frame, err := bundle.Encode()
		if err != nil {
			t.Fatal(err)
		}
		b.expect(request(Promotion, "POST", promotionPath, frame), status, member, value)
	}
	bundle := func(n byte, recipients []string, size int) receipts.Bundle {
		return receiptstest.Bundle(t, b.manifestKey, b.lowKey, b.promoterKey,
			b.pack(n, receipts.Low, recipients, size))
	}
	both := []string{receipts.High, receipts.Low}
	b.expect(request(Promotion, "POST", promotionPath, []byte("no bundle")), 422, "code", "BAD_BUNDLE")
	send(bundle(1, []string{receipts.Low}, 10), 422, "code", "NOT_ELIGIBLE")
	send(bundle(1, both, limit), 413, "code", overLimit)
	tampered := bundle(1, both, 10)
	tampered.Package = bytes.Clone(tampered.Package)
	tampered.Package[len(tampered.Package)-1] ^= 1
	send(tampered, 422, "code", "INCONSISTENT")
	b.receipts(0)
	if got := b.files("held"); got != 0 {
		t.Errorf("%d refused bundles were kept", got)
	}
	// Collected, duplicate and conflict are answered alike.
	good := bundle(1, both, 10)
	send(good, 200, "result", "RECEIVED")
	send(good, 200, "result", "RECEIVED")
	send(bundle(1, both, 11), 200, "result", "RECEIVED")
	b.receipts(3)
	if b.files("packages") != 1 || b.files("held") != 1 {
		t.Error("want one collected package and one held")
	}
}

func TestNewRefusesAMixedConfiguration(t *testing.T) {
	if _, err := New(Config{}); err == nil {
		t.Fatal("an empty configuration was taken")
	}
	b := newBench(t, receipts.High)
	s, ok := b.handler.(*receiver)
	if !ok {
		t.Fatal("not a receiver")
	}
	for name, change := range map[string]func(*Config){
		"HIGH without bundle trust":    func(c *Config) { c.Bundle = nil },
		"HIGH with another's bundles":  func(c *Config) { c.ApplianceID = "high-drop-02" },
		"LOW with bundle trust":        func(c *Config) { c.Collection = receipts.Low },
		"no collection":                func(c *Config) { c.Collection = "" },
		"no limit":                     func(c *Config) { c.MaxPackageSize = 0 },
		"no way to tell who is asking": func(c *Config) { c.Role = nil },
	} {
		c := s.Config
		change(&c)
		if _, err := New(c); err == nil {
			t.Errorf("%s was taken", name)
		}
	}
}

func FuzzServeHTTP(f *testing.F) {
	high := newBench(f, receipts.High)
	pkg := high.pack(1, receipts.High, []string{receipts.High}, 10)
	low := receiptstest.Bundle(f, high.manifestKey, high.lowKey, high.promoterKey,
		high.pack(2, receipts.Low, []string{receipts.High, receipts.Low}, 10))
	frame, err := low.Encode()
	if err != nil {
		f.Fatal(err)
	}
	f.Add(Gateway, "POST", directPath, pkg)
	f.Add(Promotion, "POST", promotionPath, frame)
	f.Add(Management, "GET", receiptsPath+"/"+receiptstest.ID(1).String(), []byte{})
	f.Add(Gateway, "GET", "/v1/../v1/receipts", []byte{})
	f.Fuzz(func(t *testing.T, role, method, target string, body []byte) {
		r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/", bytes.NewReader(body))
		r.Method, r.RequestURI = method, target
		r.Header.Set(roleHeader, role)
		r.Header.Set("Content-Length", "set")
		r.Header.Set("Content-Type", "application/octet-stream")
		if target == promotionPath {
			r.Header.Set("Content-Type", "application/cbor")
		}
		w := httptest.NewRecorder()
		high.handler.ServeHTTP(w, r)
		if w.Code >= 500 || (w.Code != 200 && w.Code != 403 && w.Code != 409 && w.Code != 413 && w.Code != 422) {
			t.Fatalf("%q %q %q: %d %s", role, method, target, w.Code, w.Body)
		}
	})
}
