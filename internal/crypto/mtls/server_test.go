package mtls

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

// roles answers with the role of the request's client, and counts the
// requests.
func roles(count *atomic.Int32) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		count.Add(1)
		name, ok := Role(r)
		if !ok {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		_, _ = io.WriteString(w, name) //nolint:gosec // plain text to the test's own client, not a page
	})
}

// chainOf shows first's certificate followed by second's, with first's key.
func chainOf(first, second tls.Certificate) tls.Certificate {
	return tls.Certificate{
		Certificate: [][]byte{first.Certificate[0], second.Certificate[0]},
		PrivateKey:  first.PrivateKey,
	}
}

// exchange is what a test's own client got from a server.
type exchange struct {
	handshake error
	answer    []byte
	ended     error // what ended the answer, if not the connection's plain end
	resumed   bool
}

func talk(t *testing.T, m *memory, config *tls.Config, request string) exchange {
	t.Helper()
	raw, err := m.dial(t.Context(), "tcp", testAuthority)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer func() { _ = raw.Close() }()
	conn := tls.Client(raw, config)
	var got exchange
	if got.handshake = conn.HandshakeContext(t.Context()); got.handshake != nil {
		return got
	}
	got.resumed = conn.ConnectionState().DidResume
	// With TLS 1.3 these succeed before a refusal arrives, so only the answer
	// says what the server did.
	_, _ = io.WriteString(conn, request)
	got.answer, got.ended = io.ReadAll(conn)
	return got
}

const plainGet = "GET /v1/receipts HTTP/1.1\r\nHost: " + testAuthority + "\r\n\r\n"

// The accepted case: the package's own client and server together.
func TestClientAndServer(t *testing.T) {
	p := newPKI(t)
	var count atomic.Int32
	m := serve(t, p.serverFiles(), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		count.Add(1)
		name, _ := Role(r)
		body, err := io.ReadAll(r.Body)
		if err != nil || r.ContentLength != int64(len(body)) || len(r.TransferEncoding) != 0 ||
			r.ProtoMajor != 1 || r.ProtoMinor != 1 || r.Header.Get("Accept-Encoding") != "" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		_, _ = io.WriteString(w, name+" "+string(body)) //nolint:gosec // plain text to the test's own client, not a page
	}))
	// Requests of one client run at once, each for its own answer.
	var together sync.WaitGroup
	shared, _ := newTestClient(t, testURL, p.clientFiles(), m.dial)
	for i := range 8 {
		together.Go(func() {
			body := strings.Repeat("x", i+1)
			request, err := http.NewRequestWithContext(t.Context(), http.MethodPost, testURL+"/", strings.NewReader(body))
			if err != nil {
				t.Errorf("request: %v", err)
				return
			}
			if got, _, err := send(t, shared, request); err != nil || got != "gateway "+body {
				t.Errorf("request %d: %q, %v", i, got, err)
			}
		})
	}
	together.Wait()
	for name, who := range map[string]identity{
		"gateway": p.gateway, "promotion": p.promotion, "management": p.management,
	} {
		files := p.clientFiles()
		files.ClientCert, files.ClientKey = who.cert, who.key
		c, _ := newTestClient(t, testURL, files, m.dial)
		for _, body := range []string{"first", "second", ""} {
			request, err := http.NewRequestWithContext(t.Context(), http.MethodPost,
				c.URL()+"/v1/ingest/direct", strings.NewReader(body))
			if err != nil {
				t.Fatalf("request: %v", err)
			}
			got, status, err := send(t, c, request)
			if err != nil || status != 200 || got != name+" "+body {
				t.Fatalf("%s: %q, %d, %v", name, got, status, err)
			}
		}
	}
	if n := count.Load(); n != 17 {
		t.Errorf("%d requests reached the handler, want 17", n)
	}
}

func TestServerRefusesOtherClients(t *testing.T) {
	p := newPKI(t)
	other := newCA(t)
	foreign := other.client(t)
	old := p.ca.client(t, expired)
	early := p.ca.client(t, notYetValid)
	forServers := p.ca.client(t, usage(x509.ExtKeyUsageServerAuth))
	// The very certificates of the roles, each of which must be refused.
	files := p.serverFiles()
	files.Roles["foreign"], files.Roles["old"] = foreign.cert, old.cert
	files.Roles["early"], files.Roles["for servers"] = early.cert, forServers.cert

	var count atomic.Int32
	m := serve(t, files, roles(&count))

	// The pinned gateway's key under another certificate of the same authority.
	again := template(t, "test client")
	again.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	sameKey := p.ca.issueFor(t, p.gateway.tls.PrivateKey.(*ecdsa.PrivateKey), again)
	stolen := p.gateway.tls
	stolen.PrivateKey = newKey(t)

	good := p.peer(p.gateway.tls)
	older := p.peer(p.gateway.tls)
	older.MinVersion, older.MaxVersion = tls.VersionTLS12, tls.VersionTLS12
	otherProtocol := p.peer(p.gateway.tls)
	otherProtocol.NextProtos = []string{"h2"}

	cases := map[string]*tls.Config{
		"no certificate": p.peer(),
		"another certificate of the same authority":     p.peer(p.ca.client(t).tls),
		"the gateway's key under another certificate":   p.peer(sameKey.tls),
		"the server's own certificate":                  p.peer(p.server.tls),
		"a role certificate without its key":            p.peer(stolen),
		"a role certificate of another authority":       p.peer(foreign.tls),
		"an expired role certificate":                   p.peer(old.tls),
		"a role certificate that is not yet valid":      p.peer(early.tls),
		"a role certificate for server authentication":  p.peer(forServers.tls),
		"a role certificate with TLS 1.2 at most":       older,
		"a role certificate with another protocol only": otherProtocol,
		"a role certificate shown after another":        p.peer(chainOf(p.ca.client(t).tls, p.gateway.tls)),
	}
	for name, config := range cases {
		got := talk(t, m, config, plainGet)
		if len(got.answer) != 0 {
			t.Errorf("%s: answered %q", name, got.answer)
		}
	}
	if n := count.Load(); n != 0 {
		t.Fatalf("%d refused requests reached the handler", n)
	}
	got := talk(t, m, good, plainGet)
	if got.handshake != nil || !bytes.HasPrefix(got.answer, []byte("HTTP/1.1 200 ")) ||
		!bytes.HasSuffix(got.answer, []byte("gateway")) || count.Load() != 1 {
		t.Fatalf("the gateway after them: %q, %v", got.answer, got.handshake)
	}
	// A client that offers no protocol is served HTTP/1.1.
	silent := p.peer(p.management.tls)
	silent.NextProtos = nil
	if got := talk(t, m, silent, plainGet); !bytes.HasSuffix(got.answer, []byte("management")) {
		t.Errorf("a client without ALPN: %q, %v", got.answer, got.handshake)
	}
}

// A role certificate that is the client authority as well is trusted only where
// it signed itself.
func TestServerTrustsAnAuthorityAloneOnlyIfSelfSigned(t *testing.T) {
	p := newPKI(t)
	for name, tc := range authoritiesAlone(t, func(c *x509.Certificate) {
		usage(x509.ExtKeyUsageClientAuth)(c)
		roleAt(HighDropName)(c)
	}) {
		t.Run(name, func(t *testing.T) {
			files := p.serverFiles()
			files.ClientCA = tc.cert
			files.Roles = map[string][]byte{"gateway": tc.cert}
			var count atomic.Int32
			m := serve(t, files, roles(&count))
			got := talk(t, m, p.peer(tc.tls), plainGet)
			if tc.accepted {
				if !bytes.HasSuffix(got.answer, []byte("gateway")) || count.Load() != 1 {
					t.Fatalf("answered %q, %v", got.answer, got.handshake)
				}
				return
			}
			if len(got.answer) != 0 || count.Load() != 0 {
				t.Errorf("answered %q; %d requests reached the handler", got.answer, count.Load())
			}
		})
	}
}

// A role certificate states the client authentication usage. It is judged at
// the handshake, so a server starts with any.
func TestServerNeedsTheClientUsage(t *testing.T) {
	p := newPKI(t)
	for name, tc := range statedUsages(x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth) {
		t.Run(name, func(t *testing.T) {
			client := p.ca.client(t, tc.change)
			files := p.serverFiles()
			files.Roles["gateway"] = client.cert
			var count atomic.Int32
			m := serve(t, files, roles(&count))
			got := talk(t, m, p.peer(client.tls), plainGet)
			if tc.states {
				if !bytes.HasSuffix(got.answer, []byte("gateway")) || count.Load() != 1 {
					t.Fatalf("answered %q, %v", got.answer, got.handshake)
				}
				return
			}
			if len(got.answer) != 0 || count.Load() != 0 {
				t.Errorf("answered %q; %d requests reached the handler", got.answer, count.Load())
			}
		})
	}
}

func TestServerGivesPlaintextNoAnswer(t *testing.T) {
	p := newPKI(t)
	var count atomic.Int32
	m := serve(t, p.serverFiles(), roles(&count))
	for _, request := range []string{plainGet, "POST / HTTP/1.1\r\n\r\n", "HEAD / HTTP/1.0\r\n\r\n",
		"OPTIONS * HTTP/1.1\r\n\r\n", "synthetic bytes that are neither"} {
		conn, err := m.dial(t.Context(), "tcp", testAuthority)
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		if _, err := io.WriteString(conn, request); err != nil {
			t.Fatalf("write: %v", err)
		}
		answer, err := io.ReadAll(conn)
		if err != nil || len(answer) != 0 {
			t.Errorf("%q: answered %q, %v", request, answer, err)
		}
		_ = conn.Close()
	}
	if count.Load() != 0 {
		t.Errorf("%d plaintext requests reached the handler", count.Load())
	}
}

func TestServerResumesNothing(t *testing.T) {
	p := newPKI(t)
	var count atomic.Int32
	m := serve(t, p.serverFiles(), roles(&count))
	config := p.peer(p.gateway.tls)
	config.ClientSessionCache = tls.NewLRUClientSessionCache(4)
	for i := range 3 {
		got := talk(t, m, config, plainGet)
		if got.resumed || !bytes.HasSuffix(got.answer, []byte("gateway")) {
			t.Fatalf("connection %d: resumed %t, %q, %v", i, got.resumed, got.answer, got.handshake)
		}
	}
}

func TestServerOneRequestAConnection(t *testing.T) {
	p := newPKI(t)
	var count atomic.Int32
	m := serve(t, p.serverFiles(), roles(&count))
	got := talk(t, m, p.peer(p.gateway.tls), plainGet+plainGet)
	if n := bytes.Count(got.answer, []byte("HTTP/1.1 200 ")); n != 1 || count.Load() != 1 {
		t.Fatalf("%d answers, %d requests handled: %q", n, count.Load(), got.answer)
	}
	if !bytes.Contains(got.answer, []byte("\r\nConnection: close\r\n")) {
		t.Errorf("the answer does not say that the connection closes: %q", got.answer)
	}
}

func TestServerOptionsAsteriskReachesTheHandler(t *testing.T) {
	p := newPKI(t)
	m := serve(t, p.serverFiles(), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, r.Method+" "+r.RequestURI) //nolint:gosec // plain text to the test's own client, not a page
	}))
	got := talk(t, m, p.peer(p.gateway.tls), "OPTIONS * HTTP/1.1\r\nHost: "+testAuthority+"\r\n\r\n")
	if !bytes.HasPrefix(got.answer, []byte("HTTP/1.1 403 ")) || !bytes.HasSuffix(got.answer, []byte("OPTIONS *")) {
		t.Fatalf("answered %q, %v", got.answer, got.handshake)
	}
}

// Serve writes nothing to the standard library's default logger, which is global
// and which net/http uses unless a server is given another. Its lines hold what
// a peer sent. The default logger is the process's, so this test runs alone.
func TestServeDoesNotUseTheDefaultLogger(t *testing.T) {
	p := newPKI(t)
	s, err := NewServer(HighDropName, p.serverFiles())
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	var logged bytes.Buffer
	previous := log.Writer()
	log.SetOutput(&logged)
	defer log.SetOutput(previous)

	m := newMemory()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	var count atomic.Int32
	go func() {
		done <- s.Serve(ctx, m, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
			count.Add(1)
			panic("synthetic: the handler failed")
		}))
	}()
	// Three things that net/http logs: bytes that are no TLS, a failed
	// handshake, and a handler that panics.
	plain, err := m.dial(t.Context(), "tcp", testAuthority)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	if _, err := io.WriteString(plain, plainGet); err != nil {
		t.Fatalf("write: %v", err)
	}
	if _, err := io.ReadAll(plain); err != nil {
		t.Fatalf("read: %v", err)
	}
	_ = plain.Close()
	talk(t, m, p.peer(), plainGet)
	talk(t, m, p.peer(p.gateway.tls), plainGet)
	// Serve returns once every connection is done with, its logging included.
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("Serve: %v", err)
	}
	log.SetOutput(previous)
	if count.Load() != 1 {
		t.Errorf("%d requests reached the handler, want 1", count.Load())
	}
	if logged.Len() != 0 {
		t.Errorf("the default logger got:\n%s", logged.String())
	}
}

// otherKey is a context key of a kind that is not this package's.
type otherKey string

func TestRoleOnlyFromAServer(t *testing.T) {
	p := newPKI(t)
	leaf, err := loadCertificate(p.gateway.cert)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	// Fields that look like a verified gateway, on a request no Server saw.
	forged := httptest.NewRequestWithContext(t.Context(), http.MethodGet, testURL+"/", nil)
	forged.TLS = &tls.ConnectionState{
		Version: tls.VersionTLS13, HandshakeComplete: true,
		PeerCertificates: []*x509.Certificate{leaf},
		VerifiedChains:   [][]*x509.Certificate{{leaf, p.ca.parsed}},
	}
	forged = forged.WithContext(context.WithValue(forged.Context(), otherKey("role"), "gateway"))
	for name, r := range map[string]*http.Request{"forged": forged, "nil": nil} {
		if got, ok := Role(r); ok || got != "" {
			t.Errorf("%s: Role = %q, %t", name, got, ok)
		}
	}
}

// A server is made for the drop that its program establishes by itself, and
// starts only with a certificate that names that drop alone. So a LOW receiver
// given a HIGH identity serves nobody.
func TestServerIsItsOwnDrop(t *testing.T) {
	a := newCA(t)
	for _, tc := range []struct{ drop, other DropName }{
		{HighDropName, LowDropName},
		{LowDropName, HighDropName},
	} {
		gateway := a.client(t, roleAt(tc.drop))
		own, other := string(tc.drop), string(tc.other)
		type startCase struct {
			name  string
			names []string // of the server's certificate
			ok    bool
		}
		cases := []startCase{
			{"its drop", []string{own}, true},
			{"its drop among other names", []string{"receiver.test", own}, true},
			{"the other drop", []string{other}, false},
			{"no name", nil, false},
			{"another name", []string{"receiver.test"}, false},
			{"a wildcard", []string{"*.synthetic.invalid"}, false},
			{"both drops", []string{own, other}, false},
			{"both drops, the other in capitals", []string{own, strings.ToUpper(other)}, false},
			{"both drops, the other with a final dot", []string{own, other + "."}, false},
			{"its drop in capitals", []string{strings.ToUpper(own)}, false},
			{"its drop with a final dot", []string{own + "."}, false},
		}
		covering, apart := wildcards(tc.drop, tc.other)
		for _, name := range covering {
			cases = append(cases, startCase{"its drop and " + name, []string{own, name}, false})
		}
		for _, name := range apart {
			cases = append(cases, startCase{"its drop and " + name, []string{name, own}, true})
		}
		for _, c := range cases {
			t.Run(own+"/"+c.name, func(t *testing.T) {
				// The subject's common name is never read as a name.
				server := a.server(t, named(c.names...), func(t *x509.Certificate) { t.Subject.CommonName = own })
				s, err := NewServer(tc.drop, ServerFiles{
					Certificate: server.cert, Key: server.key, ClientCA: a.cert,
					Roles: map[string][]byte{"gateway": gateway.cert},
				})
				if c.ok {
					if s == nil || err != nil {
						t.Fatalf("server %t, error %v", s != nil, err)
					}
					return
				}
				if s != nil || !errors.Is(err, ErrConfig) {
					t.Fatalf("server %t, error %v; want ErrConfig", s != nil, err)
				}
			})
		}
	}
}

// A request whose connection shows no role is dropped, whatever let it in.
func TestServerDropsARequestWithoutARole(t *testing.T) {
	p := newPKI(t)
	s, err := NewServer(HighDropName, p.serverFiles())
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	gateway, err := loadCertificate(p.gateway.cert)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	stranger, err := loadCertificate(p.ca.client(t).cert)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	good := tls.ConnectionState{
		Version: tls.VersionTLS13, HandshakeComplete: true,
		PeerCertificates: []*x509.Certificate{gateway},
		VerifiedChains:   [][]*x509.Certificate{{gateway, p.ca.parsed}},
	}
	handle := func(state *tls.ConnectionState) (name string, dropped any) {
		defer func() { dropped = recover() }()
		r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, testURL+"/", nil)
		r.TLS = state
		s.authenticated(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			name, _ = Role(r)
		})).ServeHTTP(httptest.NewRecorder(), r)
		return name, nil
	}
	if name, dropped := handle(&good); name != "gateway" || dropped != nil {
		t.Fatalf("a verified gateway: %q, %v", name, dropped)
	}
	states := map[string]*tls.ConnectionState{"no TLS": nil}
	for name, change := range map[string]func(*tls.ConnectionState){
		"an unfinished handshake": func(s *tls.ConnectionState) { s.HandshakeComplete = false },
		"resumed":                 func(s *tls.ConnectionState) { s.DidResume = true },
		"TLS 1.2":                 func(s *tls.ConnectionState) { s.Version = tls.VersionTLS12 },
		"no certificate":          func(s *tls.ConnectionState) { s.PeerCertificates = nil },
		"not verified":            func(s *tls.ConnectionState) { s.VerifiedChains = nil },
		"a chain of the certificate alone, not self-signed": func(s *tls.ConnectionState) {
			s.VerifiedChains = [][]*x509.Certificate{{gateway}}
		},
		"a role certificate that states no usage": func(s *tls.ConnectionState) {
			other := *gateway
			other.ExtKeyUsage = nil
			s.PeerCertificates = []*x509.Certificate{&other}
		},
		"no role certificate": func(s *tls.ConnectionState) {
			s.PeerCertificates = []*x509.Certificate{stranger, gateway}
		},
	} {
		state := good
		change(&state)
		states[name] = &state
	}
	for name, state := range states {
		got, dropped := handle(state)
		if err, ok := dropped.(error); !ok || !errors.Is(err, http.ErrAbortHandler) || got != "" {
			t.Errorf("%s: role %q, recovered %v", name, got, dropped)
		}
	}
	// The handshake's own check says the same.
	config := s.config()
	if err := config.VerifyConnection(good); err != nil {
		t.Errorf("a verified gateway: %v", err)
	}
	for name, state := range states {
		if state == nil || name == "an unfinished handshake" { // it runs before the end
			continue
		}
		if err := config.VerifyConnection(*state); !errors.Is(err, ErrPeerUntrusted) {
			t.Errorf("%s: %v, want ErrPeerUntrusted", name, err)
		}
	}
	if config.MinVersion != tls.VersionTLS13 || !config.SessionTicketsDisabled ||
		config.ClientAuth != tls.RequireAndVerifyClientCert || config.InsecureSkipVerify || config.Time != nil {
		t.Errorf("the configuration is looser than section 5.1")
	}
}

func TestServerFinishesRequestsWhenStopped(t *testing.T) {
	p := newPKI(t)
	s, err := NewServer(HighDropName, p.serverFiles())
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	m := newMemory()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	arrived, release := make(chan struct{}), make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- s.Serve(ctx, m, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			close(arrived)
			<-release
			if r.Context().Err() == nil {
				_, _ = io.WriteString(w, "finished")
			}
		}))
	}()
	c, _ := newTestClient(t, testURL, p.clientFiles(), m.dial)
	go func() {
		<-arrived
		cancel()
		<-m.closed // Serve has begun to stop
		close(release)
	}()
	if body, _, err := get(t, c); err != nil || body != "finished" {
		t.Fatalf("got %q, %v", body, err)
	}
	if err := <-done; err != nil {
		t.Fatalf("Serve: %v", err)
	}
	if _, _, err := get(t, c); !errors.Is(err, net.ErrClosed) {
		t.Errorf("after Serve: %v", err)
	}
}

func TestServeStopsAtOnceWithAnEndedContext(t *testing.T) {
	s, err := NewServer(HighDropName, newPKI(t).serverFiles())
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	m := newMemory()
	if err := s.Serve(ctx, m, http.NotFoundHandler()); err != nil {
		t.Fatalf("Serve: %v", err)
	}
	select {
	case <-m.closed:
	default:
		t.Error("the listener is still open")
	}
}

// broken is a listener that fails.
type broken struct {
	*memory
	err error
}

func (b broken) Accept() (net.Conn, error) { return nil, b.err }

func TestServeReportsAFailedListener(t *testing.T) {
	s, err := NewServer(HighDropName, newPKI(t).serverFiles())
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	failed := errors.New("synthetic: accept failed")
	m := newMemory()
	if err := s.Serve(t.Context(), broken{m, failed}, http.NotFoundHandler()); !errors.Is(err, failed) {
		t.Fatalf("Serve = %v, want the listener's error", err)
	}
	select {
	case <-m.closed:
	default:
		t.Error("the listener is still open")
	}
}

func TestServeRefusesItsArguments(t *testing.T) {
	s, err := NewServer(HighDropName, newPKI(t).serverFiles())
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	// A nil handler would serve whatever the default mux holds.
	for name, serve := range map[string]func() error{
		"a nil server":    func() error { return (*Server)(nil).Serve(t.Context(), newMemory(), http.NotFoundHandler()) },
		"the zero server": func() error { return (&Server{}).Serve(t.Context(), newMemory(), http.NotFoundHandler()) },
		"no listener":     func() error { return s.Serve(t.Context(), nil, http.NotFoundHandler()) },
		"no handler":      func() error { return s.Serve(t.Context(), newMemory(), nil) },
	} {
		if err := serve(); !errors.Is(err, ErrConfig) {
			t.Errorf("%s: %v, want ErrConfig", name, err)
		}
	}
}

func TestRecordConnWritesOnlyRecords(t *testing.T) {
	var written bytes.Buffer
	c := recordConn{writerConn{w: &written}}
	for first := range 256 {
		written.Reset()
		n, err := c.Write([]byte{byte(first), 3, 3})
		record := first >= 20 && first <= 23
		if record != (err == nil) || record != (written.Len() == 3) || record != (n == 3) {
			t.Errorf("first byte %d: wrote %d, %v", first, written.Len(), err)
		}
	}
}

type writerConn struct {
	net.Conn
	w *bytes.Buffer
}

func (c writerConn) Write(b []byte) (int, error) { return c.w.Write(b) }

// failsToClose is a listener whose Close reports a failure after it has
// stopped accepting.
type failsToClose struct {
	*memory
	accepting chan struct{}
	once      *sync.Once
}

func (l failsToClose) Accept() (net.Conn, error) {
	l.once.Do(func() { close(l.accepting) })
	return l.memory.Accept()
}

var errCloseFailed = errors.New("synthetic: the listener did not close")

func (l failsToClose) Close() error { return errors.Join(l.memory.Close(), errCloseFailed) }

// A listener that cannot be closed makes Serve report it, once the context ends.
func TestServeReportsAShutdownThatFails(t *testing.T) {
	p := newPKI(t)
	s, err := NewServer(HighDropName, p.serverFiles())
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	l := failsToClose{newMemory(), make(chan struct{}), new(sync.Once)}
	go func() { done <- s.Serve(ctx, l, http.NotFoundHandler()) }()
	<-l.accepting // net/http closes only the listeners it has begun to serve
	cancel()
	if err := <-done; !errors.Is(err, errCloseFailed) {
		t.Fatalf("Serve returned %v, want the listener's failure", err)
	}
}

// A name that is no drop's is named by no certificate.
func TestNoCertificateNamesADropThatIsNoDrop(t *testing.T) {
	p := newPKI(t)
	leaf, err := loadCertificate(p.server.cert)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if DropName("other-drop.synthetic.invalid").namedBy(leaf) || DropName("").namedBy(leaf) {
		t.Error("a certificate names a name that is no drop's")
	}
}
