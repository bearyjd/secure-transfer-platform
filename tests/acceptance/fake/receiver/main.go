// Command receiver is the fake receiver, HIGH-DROP or LOW-DROP:
// docs/ACCEPTANCE.md sections 5 and 7, written for the acceptance tests'
// self-tests and nothing else. It is not the code under test and shares nothing
// with it.
//
// Run under its own name it keeps the contract. A self-test starts it through a
// link named "<anything>+<fault>", and then it breaks the contract in that one
// way, to show that the acceptance tests fail it.
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/contract"
	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/fake/kit"
	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/records"
)

// bundleCeiling is the largest bundle of section 8.1.
const bundleCeiling = contract.BundleLimit

func main() { os.Exit(run(os.Args[1:])) }

// ledger is what the receiver remembers.
type ledger struct {
	// Receipts are every envelope signed, in order, and IDs their transfers.
	Receipts []string `json:"receipts"`
	IDs      []string `json:"ids"`
	// Collected maps an id to the digest of its collected package, and Receipt
	// to its COLLECTED receipt.
	Collected map[string]string `json:"collected"`
	Receipt   map[string]string `json:"receipt"`
	// Claimed marks ids a faulty receiver treats as taken.
	Claimed map[string]bool `json:"claimed"`
}

type receiver struct {
	appliance contract.Appliance
	key       records.SigningKey
	now       *uint64
	state     string
	outbox    string
	high      bool
	gateway   []byte
	promotion []byte
	manager   []byte

	mu   sync.Mutex
	book ledger
	// unsaved says that a faulty receiver has answered with what it has not
	// stored yet.
	unsaved bool

	gate gate
}

func run(args []string) int {
	if len(args) > 0 && args[0] == "export" {
		return export(args[1:])
	}
	if len(args) == 0 || args[0] != "serve" {
		return kit.Usage
	}
	if kit.Faulty("refuses-everything") {
		return kit.Refuse("CONFIG_INVALID")
	}
	f, ok := kit.Flags(args[1:], []string{
		"--appliance", "--signing-key", "--state", "--listen", "--tls-cert", "--tls-key", "--client-ca",
		"--gateway-cert", "--management-cert",
	}, []string{"--promotion-cert", "--promotion-outbox", "--now"})
	if !ok {
		return kit.Usage
	}
	a, ok := kit.Appliance(f["--appliance"], records.HighDrop, records.LowDrop)
	if !ok {
		return kit.Refuse("CONFIG_INVALID")
	}
	r := &receiver{appliance: a, state: f["--state"], high: a.Role == records.HighDrop}
	purpose := records.ReceiptSigningLow
	if r.high {
		purpose = records.ReceiptSigningHigh
	}
	key, ok1 := kit.SigningKey(f["--signing-key"], a, purpose)
	pair, ok2 := kit.KeyPair(f["--tls-cert"], f["--tls-key"])
	ca, ok3 := kit.Certificate(f["--client-ca"])
	gatewayCert, ok4 := kit.Certificate(f["--gateway-cert"])
	manager, ok5 := kit.Certificate(f["--management-cert"])
	if !ok1 || !ok2 || !ok3 || !ok4 || !ok5 {
		return kit.Refuse("CONFIG_INVALID")
	}
	r.key, r.gateway, r.manager = key, gatewayCert.Raw, manager.Raw
	pinned := []*x509.Certificate{gatewayCert, manager}
	promotionFile, hasPromotion := f["--promotion-cert"]
	outbox, hasOutbox := f["--promotion-outbox"]
	if hasPromotion != r.high || hasOutbox == r.high {
		return kit.Refuse("CONFIG_INVALID")
	}
	if r.high {
		promotion, ok := kit.Certificate(promotionFile)
		if !ok {
			return kit.Refuse("CONFIG_INVALID")
		}
		r.promotion = promotion.Raw
		pinned = append(pinned, promotion)
	}
	r.outbox = outbox
	if value, given := f["--now"]; given {
		n, ok := kit.Time(value)
		if !ok {
			return kit.Usage
		}
		if a.Environment == records.Production {
			return kit.Refuse("TEST_CLOCK_REFUSED")
		}
		r.now = &n
	}
	if !kit.Directory(r.state) {
		return kit.Refuse("STATE_UNAVAILABLE")
	}
	if hasOutbox && !kit.Directory(outbox) {
		return kit.Refuse("OUTBOX_UNAVAILABLE")
	}
	r.book = ledger{Collected: map[string]string{}, Receipt: map[string]string{}, Claimed: map[string]bool{}}
	if !kit.Faulty("forgets-on-restart") {
		if err := kit.Load(filepath.Join(r.state, "ledger.json"), &r.book); err != nil {
			return kit.Fault(err)
		}
	}
	return r.serve(f["--listen"], pair, ca, pinned)
}

// tlsConfig is who may connect: section 5.1, as a server judges it.
func (r *receiver) tlsConfig(pair tls.Certificate, ca *x509.Certificate, pinned []*x509.Certificate) *tls.Config {
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	conf := &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{pair},
		ClientAuth:   tls.RequireAnyClientCert,
		NextProtos:   []string{"http/1.1"},
		// Quick: the self-tests have a time budget.
		CurvePreferences: []tls.CurveID{tls.X25519},
		VerifyConnection: func(state tls.ConnectionState) error {
			if len(state.PeerCertificates) == 0 {
				if kit.Faulty("no-client-auth") {
					return nil
				}
				return errors.New("no client certificate")
			}
			leaf := state.PeerCertificates[0]
			exact := slices.ContainsFunc(pinned, func(c *x509.Certificate) bool { return c.Equal(leaf) })
			if !exact && !kit.Faulty("accepts-any-issued-cert") {
				return errors.New("not a role certificate")
			}
			options := x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
			switch {
			case kit.Faulty("pin-without-chain"):
				return nil
			case kit.Faulty("accepts-expired"):
				options.CurrentTime = leaf.NotAfter.Add(-time.Minute)
			case kit.Faulty("expiry-by-test-clock") && r.now != nil && int64(*r.now) < time.Now().Unix(): //nolint:gosec // A time.
				options.CurrentTime = time.Unix(int64(*r.now), 0) //nolint:gosec // At most the largest time.
			}
			_, err := leaf.Verify(options)
			return err
		},
	}
	if kit.Faulty("no-client-auth") {
		conf.ClientAuth = tls.RequestClientCert
	}
	if kit.Faulty("allows-tls12") {
		conf.MinVersion = tls.VersionTLS12
	}
	return conf
}

func (r *receiver) serve(address string, pair tls.Certificate, ca *x509.Certificate, pinned []*x509.Certificate) int {
	listener, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", address)
	if err != nil {
		return kit.Refuse("CONFIG_INVALID")
	}
	r.gate.init()
	server := &http.Server{
		Handler:                      r,
		TLSConfig:                    r.tlsConfig(pair, ca, pinned),
		DisableGeneralOptionsHandler: !kit.Faulty("answers-options"),
		ReadHeaderTimeout:            time.Minute,
		TLSNextProto:                 map[string]func(*http.Server, *tls.Conn, http.Handler){},
		ConnState:                    r.gate.state,
		ErrorLog:                     nil,
	}
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGTERM)
	done := make(chan error, 1)
	go func() { done <- server.ServeTLS(listener, "", "") }()
	if status := kit.Answer(kit.Accepted, map[string]any{"ready": true, "address": listener.Addr().String()}); status != 0 {
		return status
	}
	select {
	case <-stop:
	case err := <-done:
		return kit.Fault(err)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if kit.Faulty("stores-after-answer") || r.unsaved {
		if err := kit.Save(filepath.Join(r.state, "ledger.json"), r.book); err != nil {
			return kit.Fault(err)
		}
	}
	if err := server.Close(); err != nil {
		return kit.Fault(err)
	}
	return kit.Accepted
}

// gate lets a faulty receiver handle the requests that are open together as if
// none of them had been stored yet, as a race would: each waits until all open
// connections have delivered their bodies.
type gate struct {
	mu      sync.Mutex
	changed *sync.Cond
	open    int
	waiting int
	round   int
	seen    map[string]string
}

func (g *gate) init() { g.changed = sync.NewCond(&g.mu) }

func (g *gate) state(_ net.Conn, s http.ConnState) {
	g.mu.Lock()
	defer g.mu.Unlock()
	switch s {
	case http.StateNew:
		g.open++
	case http.StateClosed, http.StateHijacked:
		g.open--
	default:
		return
	}
	g.changed.Broadcast()
}

// together returns what was collected before the requests that are open now.
func (g *gate) together(collected func() map[string]string) map[string]string {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.waiting == 0 {
		g.seen = collected()
	}
	g.waiting++
	round, seen := g.round, g.seen
	for g.round == round && g.waiting < g.open {
		g.changed.Wait()
	}
	if g.round == round {
		g.round++
		g.waiting = 0
		g.changed.Broadcast()
	}
	return seen
}

type outcome struct {
	status int
	body   map[string]any
}

func refusal(status int, code string) outcome { return outcome{status, map[string]any{"code": code}} }

func (r *receiver) reply(w http.ResponseWriter, o outcome) {
	b, err := json.Marshal(o.body)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(o.status)
	if _, err := w.Write(b); err != nil {
		return
	}
}

func (r *receiver) ServeHTTP(w http.ResponseWriter, request *http.Request) {
	if err := r.catchUp(); err != nil {
		r.reply(w, refusal(http.StatusInternalServerError, "FAULT"))
		return
	}
	var peer []byte
	if request.TLS != nil && len(request.TLS.PeerCertificates) > 0 {
		peer = request.TLS.PeerCertificates[0].Raw
	}
	// A faulty receiver that lets another certificate in treats it as the
	// gateway's, or as the manager's for a GET.
	unknown := !bytes.Equal(peer, r.gateway) && !bytes.Equal(peer, r.manager) &&
		(r.promotion == nil || !bytes.Equal(peer, r.promotion))
	gateway := bytes.Equal(peer, r.gateway) || (unknown && request.Method == http.MethodPost)
	manager := bytes.Equal(peer, r.manager) || (unknown && request.Method == http.MethodGet)
	promotion := r.promotion != nil && bytes.Equal(peer, r.promotion)
	target := r.target(request)
	if target != request.RequestURI && kit.Faulty("redirects-cleaned") {
		// Any redirect is wrong, so where it leads does not matter.
		http.Redirect(w, request, "/v1/ingest/direct", http.StatusTemporaryRedirect)
		return
	}
	method := request.Method
	if kit.Faulty("any-method") && method != http.MethodGet && method != http.MethodHead {
		if strings.HasPrefix(target, "/v1/ingest/") {
			method = http.MethodPost
		}
	}
	if kit.Faulty("head-as-get") && method == http.MethodHead {
		method = http.MethodGet
	}
	mayDirect := gateway || kit.Faulty("management-may-ingest") && manager ||
		kit.Faulty("promotion-may-ingest") && promotion
	mayPromote := promotion || (unknown && r.high) || kit.Faulty("gateway-may-promote") && gateway ||
		kit.Faulty("management-may-promote") && manager
	mayList := manager || kit.Faulty("gateway-may-list") && gateway || kit.Faulty("promotion-may-list") && promotion
	id, one := strings.CutPrefix(target, "/v1/receipts/")
	switch {
	case kit.Faulty("checks-request-first") && method == http.MethodPost && strings.HasPrefix(target, "/v1/ingest/") &&
		request.Header.Get("Content-Type") == "text/plain":
		r.reply(w, refusal(http.StatusUnsupportedMediaType, "UNSUPPORTED_MEDIA_TYPE"))
	case mayDirect && method == http.MethodPost && target == "/v1/ingest/direct":
		r.upload(w, request, false)
	case mayPromote && method == http.MethodPost && target == "/v1/ingest/promotion":
		r.upload(w, request, true)
	case mayList && method == http.MethodGet && target == "/v1/receipts":
		r.list(w, "")
	case mayList && method == http.MethodGet && one && (canonicalID.MatchString(id) ||
		kit.Faulty("loose-id") && id != "" && !strings.ContainsAny(id, "/?")):
		r.list(w, id)
	case manager && method == http.MethodPost && target == "/v1/ingest/direct" && kit.Faulty("acts-then-forbids"):
		// It takes the package in and then answers that it may not.
		r.upload(discard{}, request, false)
		r.reply(w, refusal(http.StatusForbidden, "FORBIDDEN"))
	case kit.Faulty("unknown-not-found") && !strings.HasPrefix(target, "/v1/ingest/") &&
		!strings.HasPrefix(target, "/v1/receipts"):
		r.reply(w, refusal(http.StatusNotFound, "FORBIDDEN"))
	case kit.Faulty("forbidden-discloses"):
		r.reply(w, outcome{http.StatusForbidden, map[string]any{"code": "FORBIDDEN", "receipts": []any{}}})
	default:
		r.reply(w, refusal(http.StatusForbidden, "FORBIDDEN"))
	}
}

// canonicalID is a transfer id in its 36-character lowercase form.
var canonicalID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

// target is what the request asks for: exactly as written, unless the receiver
// is faulty.
func (r *receiver) target(request *http.Request) string {
	switch {
	case kit.Faulty("ignores-query"):
		return request.URL.EscapedPath()
	case kit.Faulty("trailing-slash"):
		return strings.TrimSuffix(request.RequestURI, "/")
	case (kit.Faulty("cleans-paths") || kit.Faulty("redirects-cleaned")) && request.RequestURI != "*" &&
		!strings.HasSuffix(request.RequestURI, "/"):
		return path.Clean("/" + request.RequestURI)
	}
	return request.RequestURI
}

// discard takes an answer nobody is to see.
type discard struct{}

func (discard) Header() http.Header         { return http.Header{} }
func (discard) Write(b []byte) (int, error) { return len(b), nil }
func (discard) WriteHeader(int)             {}

func (r *receiver) list(w http.ResponseWriter, id string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	receipts := []any{}
	for i, envelope := range r.book.Receipts {
		if id == "" || r.book.IDs[i] == id {
			receipts = append(receipts, envelope)
		}
	}
	r.reply(w, outcome{http.StatusOK, map[string]any{"receipts": receipts}})
}

// body reads the request's body as steps 1 to 4 say.
func (r *receiver) body(request *http.Request, kind string, ceiling int64) ([]byte, *outcome) {
	refuse := func(status int, code string) ([]byte, *outcome) {
		o := refusal(status, code)
		return nil, &o
	}
	wrongKind := (request.Header.Get("Content-Type") != kind && !kit.Faulty("any-type")) ||
		(request.Header.Get("Content-Encoding") != "" && !kit.Faulty("any-encoding"))
	switch {
	// The faults type-first and ceiling-first make a check of a later step first.
	case kit.Faulty("type-first") && wrongKind:
		return refuse(http.StatusUnsupportedMediaType, "UNSUPPORTED_MEDIA_TYPE")
	case kit.Faulty("ceiling-first") && request.ContentLength > ceiling:
		return refuse(http.StatusRequestEntityTooLarge, "TOO_LARGE")
	case request.ContentLength < 0 && !kit.Faulty("no-length-check"):
		return refuse(http.StatusLengthRequired, "LENGTH_REQUIRED")
	case wrongKind:
		return refuse(http.StatusUnsupportedMediaType, "UNSUPPORTED_MEDIA_TYPE")
	case request.ContentLength < 0:
		// A receiver that takes a body of no declared length, which here is
		// none: it answers at once, not waiting for one.
		return refuse(http.StatusBadRequest, "INCOMPLETE")
	case request.ContentLength > ceiling && !kit.Faulty("ignores-ceiling"):
		return refuse(http.StatusRequestEntityTooLarge, "TOO_LARGE")
	case request.ContentLength > ceiling:
		// A receiver that goes on to wait for the body: here it gives up at
		// once.
		return refuse(http.StatusBadRequest, "INCOMPLETE")
	}
	data := []byte{}
	chunk := make([]byte, 32<<10)
	for {
		n, err := request.Body.Read(chunk)
		data = append(data, chunk[:n]...)
		if kit.Faulty("collects-while-arriving") && request.Header.Get("Expect") != "" && n > 0 &&
			int64(len(data)) < request.ContentLength {
			r.early(data)
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			switch {
			case kit.Faulty("short-body-as-whole"):
				return data, nil
			case kit.Faulty("receipts-short-body"):
				r.early(data)
			}
			return refuse(http.StatusBadRequest, "INCOMPLETE")
		}
	}
	if int64(len(data)) != request.ContentLength && !kit.Faulty("short-body-as-whole") {
		return refuse(http.StatusBadRequest, "INCOMPLETE")
	}
	kit.Tell("package", data)
	return data, nil
}

// early is a faulty receiver claiming a package of which only the start has
// arrived: it reads the manifest from what is there.
func (r *receiver) early(part []byte) {
	// A package's head, its keys and the manifest's tag: the manifest follows
	// the seventh byte.
	const start = 6
	if len(part) <= start {
		return
	}
	for end := start + 64; end <= len(part) && end <= start+1024; end++ {
		m, err := contract.VerifyManifest(part[start:end], r.appliance.Trusted)
		if err != nil {
			continue
		}
		r.mu.Lock()
		defer r.mu.Unlock()
		id := m.TransferID.String()
		if _, done := r.book.Collected[id]; !done {
			r.book.Collected[id] = "partial"
			r.sign(m, records.Collected, "", nil)
			if err := r.save(); err != nil {
				return
			}
		}
		return
	}
}

func (r *receiver) clock() uint64 {
	if r.now != nil {
		return *r.now
	}
	return uint64(time.Now().Unix()) //nolint:gosec // The clock is after 1970.
}

// sign signs a receipt for the package and adds it to the book. The lock is
// held.
func (r *receiver) sign(m contract.Manifest, result, reason string, promotion []byte) []byte {
	receipt := records.Receipt{
		TransferID: m.TransferID, Receiver: r.appliance.ID, Collection: records.Low, Ingest: records.Direct,
		OriginalRoute: m.Route, AuthorizationDigest: m.AuthorizationDigest, ManifestDigest: records.Digest(m.Envelope),
		CiphertextDigest: m.CiphertextDigest, ReceivedAt: r.clock(), Outcome: result, Reason: reason,
	}
	if r.high {
		receipt.Collection = records.High
	}
	if promotion != nil {
		receipt.Ingest, receipt.PromotionDigest = records.Promoted, records.Digest(promotion)
		receipt.OriginalRoute = records.Low
		switch {
		case kit.Faulty("promoted-as-direct"):
			receipt.Ingest, receipt.PromotionDigest, receipt.OriginalRoute = records.Direct, nil, records.High
		case kit.Faulty("other-promotion-digest"):
			receipt.PromotionDigest = records.Digest(m.Envelope)
		case kit.Faulty("other-authorization-digest"):
			receipt.AuthorizationDigest = records.Digest(m.Envelope)
		}
	}
	envelope := receipt.Signed(r.key)
	r.book.Receipts = append(r.book.Receipts, base64.StdEncoding.EncodeToString(envelope))
	r.book.IDs = append(r.book.IDs, m.TransferID.String())
	return envelope
}

func (r *receiver) save() error {
	if kit.Faulty("stores-after-answer") {
		return nil
	}
	return kit.Save(filepath.Join(r.state, "ledger.json"), r.book)
}

// late reports whether a faulty receiver stores this answer's records only when
// the next request arrives.
func late(o outcome) bool {
	switch o.body["result"] {
	case records.Collected:
		return kit.Faulty("collected-stored-late")
	case records.Duplicate:
		return kit.Faulty("duplicate-stored-late")
	case records.Quarantined:
		return kit.Faulty("quarantine-stored-late")
	}
	return false
}

// catchUp stores what a faulty receiver left for the next request.
func (r *receiver) catchUp() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.unsaved {
		return nil
	}
	r.unsaved = false
	return r.save()
}

// upload is POST /v1/ingest/direct, or with bundle /v1/ingest/promotion.
func (r *receiver) upload(w http.ResponseWriter, request *http.Request, bundle bool) {
	kind, ceiling := "application/octet-stream", int64(records.ParserCeiling)
	if bundle {
		kind, ceiling = "application/cbor", bundleCeiling
	}
	data, refused := r.body(request, kind, ceiling)
	if refused != nil {
		r.reply(w, *refused)
		return
	}
	var seen map[string]string
	if kit.Faulty("races") {
		seen = r.gate.together(func() map[string]string {
			r.mu.Lock()
			defer r.mu.Unlock()
			out := map[string]string{}
			for k, v := range r.book.Collected {
				out[k] = v
			}
			return out
		})
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	var o outcome
	var err error
	if bundle {
		o, err = r.promoted(data, seen)
	} else {
		o, err = r.direct(data, seen)
	}
	switch {
	case err != nil:
	case late(o):
		r.unsaved = true
	default:
		err = r.save()
	}
	if err != nil {
		o = refusal(http.StatusInternalServerError, "FAULT")
	}
	r.reply(w, o)
}

// verify checks a direct package: steps 5 to 7. It returns the manifest, a
// refusal, and the code a package that is quarantined is held for.
func (r *receiver) verify(data []byte) (m contract.Manifest, refused *outcome, held string) {
	no := func(status int, code string) (contract.Manifest, *outcome, string) {
		o := refusal(status, code)
		return m, &o, ""
	}
	trust := r.appliance.Trusted
	if kit.Faulty("trusts-any-purpose") {
		trust = slices.Clone(trust)
		for i := range trust {
			trust[i].Purpose = records.ManifestSigning
		}
	}
	p, err := contract.VerifyPackage(data, trust)
	m = p.Manifest
	code := contract.Code(err)
	if err != nil {
		kit.Tell("package@"+code, data)
	}
	switch {
	case code == contract.BadSignature && kit.Faulty("no-signature-check"),
		code == contract.IssuerMismatch && kit.Faulty("no-issuer-check"),
		code == contract.Inconsistent && kit.Faulty("no-crossfield"):
		// Read the manifest although it fails.
		lenient, ok := unverified(data)
		if !ok {
			return no(http.StatusUnprocessableEntity, code)
		}
		m = lenient
	case code == contract.Inconsistent:
		mismatched, only := contract.CiphertextMismatch(data, trust)
		if !only {
			return no(http.StatusUnprocessableEntity, code)
		}
		wrongRoute := mismatched.Route != r.route()
		over := uint64(len(data)) > r.appliance.MaxPackageSize
		if (wrongRoute || over) && !kit.Faulty("quarantines-any-mismatch") {
			return no(http.StatusUnprocessableEntity, code)
		}
		if kit.Faulty("mismatch-refused") {
			return no(http.StatusUnprocessableEntity, code)
		}
		return mismatched, nil, contract.Inconsistent
	case code == contract.Malformed && kit.Faulty("truncated-as-inconsistent"):
		return no(http.StatusUnprocessableEntity, contract.Inconsistent)
	case code != "":
		return no(http.StatusUnprocessableEntity, code)
	}
	if m.Route != r.route() && !kit.Faulty("any-route") {
		return no(http.StatusUnprocessableEntity, "WRONG_ROUTE")
	}
	over := uint64(len(data)) > r.appliance.MaxPackageSize
	if kit.Faulty("strict-limit") {
		over = uint64(len(data)) >= r.appliance.MaxPackageSize
	}
	if over && !kit.Faulty("no-limit") {
		return no(http.StatusRequestEntityTooLarge, "PACKAGE_OVER_LIMIT")
	}
	return m, nil, ""
}

func (r *receiver) route() string {
	if r.high {
		return records.High
	}
	return records.Low
}

// unverified reads the manifest of a package without verifying anything, for a
// faulty receiver.
func unverified(data []byte) (contract.Manifest, bool) {
	var m contract.Manifest
	v, err := contract.Decode(data, records.ParserCeiling)
	pkg, ok := v.(*contract.Map)
	if err != nil || !ok || len(pkg.Values) != 4 {
		return m, false
	}
	m.Envelope = pkg.Raw[2]
	tag, ok := pkg.Values[2].(contract.Tag)
	items, isList := tag.Content.([]any)
	if !ok || !isList || len(items) != 4 {
		return m, false
	}
	payload, ok := items[2].([]byte)
	if !ok {
		return m, false
	}
	v, err = contract.Decode(payload, 1024)
	record, ok := v.(*contract.Map)
	if err != nil || !ok || len(record.Values) != 10 {
		return m, false
	}
	id, _ := record.Values[2].([]byte)
	copy(m.TransferID[:], id)
	m.Route, _ = record.Values[4].(string)
	m.AuthorizationDigest, _ = record.Values[5].([]byte)
	m.CiphertextDigest, _ = record.Values[7].([]byte)
	return m, len(id) == 16 && (m.Route == records.High || m.Route == records.Low) &&
		len(m.AuthorizationDigest) == 32 && len(m.CiphertextDigest) == 32
}

func answered(result, id, digest string) outcome {
	return outcome{http.StatusOK, map[string]any{"result": result, "transfer_id": id, "package_digest": digest}}
}

// direct handles a direct upload. The lock is held.
func (r *receiver) direct(data []byte, seen map[string]string) (outcome, error) {
	if kit.Faulty("conflict-before-verify") {
		if lenient, ok := unverified(data); ok {
			id := lenient.TransferID.String()
			if have, done := r.book.Collected[id]; done && have != hex.EncodeToString(records.Digest(data)) {
				r.sign(lenient, records.Quarantined, "CONFLICT", nil)
				return outcome{http.StatusConflict, map[string]any{
					"result": records.Quarantined, "transfer_id": id,
					"package_digest": hex.EncodeToString(records.Digest(data)), "code": "CONFLICT",
				}}, nil
			}
		}
	}
	m, refused, held := r.verify(data)
	if refused != nil {
		if kit.Faulty("refused-claims-id") {
			if lenient, ok := unverified(data); ok {
				r.book.Claimed[lenient.TransferID.String()] = true
			}
		}
		if kit.Faulty("receipts-refusals") {
			if lenient, ok := unverified(data); ok {
				r.sign(lenient, records.Quarantined, "REFUSED", nil)
			}
		}
		return *refused, nil
	}
	id, digest := m.TransferID.String(), hex.EncodeToString(records.Digest(data))
	collected := r.book.Collected
	if seen != nil {
		collected = seen
	}
	have, done := collected[id]
	if held == "" && done && have != digest && !kit.Faulty("replaces-conflict") && !kit.Faulty("duplicate-by-id") {
		held = "CONFLICT"
	}
	if r.book.Claimed[id] && held == "" {
		held = "CONFLICT"
	}
	if held != "" {
		// A package ends with its ciphertext.
		if kept, err := os.ReadFile(keptPackage(r.state, id)); err == nil && held == "CONFLICT" &&
			bytes.Equal(kept[len(kept)-64:], data[len(data)-64:]) {
			kit.Tell("package@resigned", data)
		}
		if kit.Faulty("mismatch-claims-id") {
			r.book.Claimed[id] = true
		}
		if !kit.Faulty("quarantine-without-receipt") {
			r.sign(m, records.Quarantined, held, nil)
		}
		if kit.Faulty("exports-latest-package") && held == "CONFLICT" {
			if err := kit.Write(keptPackage(r.state, id)+"-latest", data); err != nil {
				return outcome{}, err
			}
		}
		if kit.Faulty("conflict-changes-outbox") && !r.high {
			if err := r.writeOutbox(id, data, []byte("changed"), true); err != nil {
				return outcome{}, err
			}
		}
		return outcome{http.StatusConflict, map[string]any{
			"result": records.Quarantined, "transfer_id": id, "package_digest": digest, "code": held,
		}}, nil
	}
	if done && !kit.Faulty("collects-twice") {
		if have == digest || kit.Faulty("duplicate-by-id") {
			result := records.Duplicate
			switch {
			case kit.Faulty("second-collected-receipt"):
				r.sign(m, records.Collected, "", nil)
			case !kit.Faulty("no-duplicate-receipt"):
				r.sign(m, records.Duplicate, "", nil)
			}
			if err := r.keep(id, data, kit.Faulty("rewrites-outbox")); err != nil {
				return outcome{}, err
			}
			return answered(result, id, digest), nil
		}
	}
	return answered(records.Collected, id, digest), r.collect(m, data, nil)
}

func (r *receiver) collect(m contract.Manifest, data, promotion []byte) error {
	id := m.TransferID.String()
	r.book.Collected[id] = hex.EncodeToString(records.Digest(data))
	// What export reads.
	if err := kit.Write(keptPackage(r.state, id), data); err != nil {
		return err
	}
	envelope := r.sign(m, records.Collected, "", promotion)
	r.book.Receipt[id] = base64.StdEncoding.EncodeToString(envelope)
	if r.high || kit.Faulty("no-outbox") {
		return nil
	}
	return r.writeOutbox(id, data, envelope, kit.Faulty("replaces-conflict"))
}

// keep sees that LOW-DROP's outbox entry is there.
func (r *receiver) keep(id string, data []byte, rewrite bool) error {
	if r.high || kit.Faulty("no-outbox") {
		return nil
	}
	envelope, err := base64.StdEncoding.DecodeString(r.book.Receipt[id])
	if err != nil {
		return err
	}
	return r.writeOutbox(id, data, envelope, rewrite)
}

func (r *receiver) writeOutbox(id string, data, receipt []byte, replace bool) error {
	final := filepath.Join(r.outbox, id+".promote")
	if _, err := os.Stat(final); err == nil {
		if !replace {
			return nil
		}
		if err := os.RemoveAll(final); err != nil {
			return err
		}
	}
	tmp := filepath.Join(r.outbox, "."+id)
	if kit.Faulty("writes-outbox-in-place") {
		tmp = final
	}
	if err := os.Mkdir(tmp, 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(tmp, "package.pkg"), data, 0o600); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(tmp, "receipt.cose"), receipt, 0o600); err != nil {
		return err
	}
	if kit.Faulty("leaves-temporary") {
		if err := os.WriteFile(filepath.Join(r.outbox, id+".tmp"), nil, 0o600); err != nil {
			return err
		}
	}
	if tmp == final {
		return nil
	}
	return os.Rename(tmp, final)
}

// promoted handles a bundle. The lock is held.
// tolerated reports whether a faulty receiver lets the bundle's failure pass.
func tolerated(b contract.Bundle, err error) bool {
	says := func(text string) bool { return strings.Contains(err.Error(), text) }
	packagePassed, receiptPassed := b.Package.Manifest.Source != "", b.Receipt.Receiver != ""
	promotionPassed := b.Promotion.Promoter != ""
	switch {
	case !packagePassed:
		return kit.Faulty("bundle-skips-package")
	case !receiptPassed:
		return kit.Faulty("bundle-skips-receipt")
	case !promotionPassed:
		return kit.Faulty("bundle-skips-promotion")
	}
	return kit.Faulty("bundle-any-route") && says("route is not LOW") ||
		kit.Faulty("bundle-any-destination") && says("addressed to another") ||
		kit.Faulty("bundle-any-transfer") && (says("transfer ids differ") || says("promoter is not")) ||
		kit.Faulty("bundle-any-digest") && says("digests differ") ||
		kit.Faulty("bundle-quarantined-eligible") && contract.Code(err) == "NOT_ELIGIBLE"
}

// refusedBundle answers a refused bundle. A faulty receiver signs a receipt for
// it, lets it claim its id, or gives every failure one code.
func (r *receiver) refusedBundle(m contract.Manifest, promotion []byte, code string) outcome {
	known := m.TransferID != records.TransferID{}
	if known && kit.Faulty("bundle-receipts-refused") {
		r.sign(m, records.Quarantined, code, promotion)
	}
	if known && kit.Faulty("bundle-claims-refused") {
		r.book.Collected[m.TransferID.String()] = "refused"
	}
	if kit.Faulty("bundle-one-code") {
		code = "BUNDLE_MISMATCH"
	}
	return refusal(http.StatusUnprocessableEntity, code)
}

func (r *receiver) promoted(body []byte, seen map[string]string) (outcome, error) {
	data, lowReceipt, promotion, err := contract.ParseBundle(body)
	if err != nil {
		// The package of a bundle that is cut short may still be whole: after
		// the array's head and a two-byte length.
		if kit.Faulty("truncated-bundle-receipted") && len(body) > 4 && body[1] == 0x59 {
			if end := 4 + (int(body[2])<<8 | int(body[3])); end <= len(body) {
				if lenient, ok := unverified(body[4:end]); ok {
					r.sign(lenient, records.Collected, "", body)
				}
			}
		}
		if kit.Faulty("truncated-bundle-accepted") {
			return outcome{http.StatusOK, map[string]any{"result": "RECEIVED"}}, nil
		}
		return refusal(http.StatusUnprocessableEntity, "BAD_BUNDLE"), nil
	}
	b, err := contract.VerifyBundle(data, lowReceipt, promotion, r.appliance.ID, r.appliance.Trusted)
	m := b.Package.Manifest
	if err != nil && m.Source == "" {
		kit.Tell("package@"+contract.Code(err), data)
		// A package that fails step P1: what a faulty receiver reads of it all
		// the same.
		if lenient, ok := unverified(data); ok {
			m, m.Recipients = lenient, []string{records.High, records.Low}
		}
	}
	known := m.TransferID != records.TransferID{}
	notHigh := known && !slices.Contains(m.Recipients, records.High) && !kit.Faulty("bundle-any-recipients")
	if notHigh && kit.Faulty("bundle-recipients-first") {
		return refusal(http.StatusUnprocessableEntity, "NOT_ELIGIBLE"), nil
	}
	if notHigh && kit.Faulty("bundle-limit-first") && uint64(len(data)) > r.appliance.MaxPackageSize {
		return refusal(http.StatusRequestEntityTooLarge, "PACKAGE_OVER_LIMIT"), nil
	}
	if err == nil && b.Receipt.Outcome == records.Duplicate && kit.Faulty("bundle-refuses-duplicate") {
		return refusal(http.StatusUnprocessableEntity, "NOT_ELIGIBLE"), nil
	}
	if err != nil && !tolerated(b, err) {
		return r.refusedBundle(m, promotion, contract.Code(err)), nil
	}
	if !known {
		return refusal(http.StatusUnprocessableEntity, contract.Code(err)), nil
	}
	if notHigh {
		return r.refusedBundle(m, promotion, "NOT_ELIGIBLE"), nil
	}
	if uint64(len(data)) > r.appliance.MaxPackageSize && !kit.Faulty("no-bundle-limit") {
		if kit.Faulty("bundle-over-limit-receipted") {
			r.sign(m, records.Quarantined, "PACKAGE_OVER_LIMIT", promotion)
		}
		return refusal(http.StatusRequestEntityTooLarge, "PACKAGE_OVER_LIMIT"), nil
	}
	id, digest := m.TransferID.String(), hex.EncodeToString(records.Digest(data))
	collected := r.book.Collected
	if seen != nil {
		collected = seen
	}
	have, done := collected[id]
	switch {
	case done && have != digest:
		r.sign(m, records.Quarantined, "CONFLICT", promotion)
	case done:
		r.sign(m, records.Duplicate, "", promotion)
	default:
		if err := r.collect(m, data, promotion); err != nil {
			return outcome{}, err
		}
	}
	return answered("RECEIVED", id, digest), nil
}
