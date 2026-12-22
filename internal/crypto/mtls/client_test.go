package mtls

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func get(t *testing.T, c *Client) (string, int, error) {
	t.Helper()
	request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, c.URL()+"/v1/receipts", nil)
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	return send(t, c, request)
}

func send(t *testing.T, c *Client, request *http.Request) (string, int, error) {
	t.Helper()
	response, err := c.Do(request)
	if err != nil {
		if response != nil {
			t.Errorf("an answer came with the error %v", err)
		}
		return "", 0, err
	}
	defer func() {
		if err := response.Body.Close(); err != nil {
			t.Errorf("close body: %v", err)
		}
	}()
	body, err := io.ReadAll(response.Body)
	return string(body), response.StatusCode, err
}

// The baseline of every refusal below: the pinned server gets the request and
// the client's certificate, and its answer comes back.
func TestClientReachesThePinnedServer(t *testing.T) {
	p := newPKI(t)
	dial, results := rawServer(rawConfig(p.server.tls), okReply)
	c, _ := newTestClient(t, testURL, p.clientFiles(), dial)

	body, status, err := get(t, c)
	if err != nil || status != 200 || body != "ok" {
		t.Fatalf("got %q, %d, %v", body, status, err)
	}
	got := <-results
	if got.handshake != nil || !bytes.HasPrefix(got.request, []byte("GET /v1/receipts HTTP/1.1\r\n")) {
		t.Fatalf("server saw %q, handshake %v", got.request, got.handshake)
	}
	if len(got.peer) != 1 || !bytes.Equal(got.peer[0], p.gateway.tls.Certificate[0]) {
		t.Fatalf("server saw %d client certificates, want the gateway's", len(got.peer))
	}
	if bytes.Contains(got.request, []byte("Accept-Encoding")) {
		t.Errorf("the client asked for compression: %q", got.request)
	}
}

func TestClientAcceptsOtherForms(t *testing.T) {
	a := newCA(t)
	gateway := a.client(t)
	selfSigned := newCA(t, addresses("127.0.0.1"), named(HighDropName), usage(x509.ExtKeyUsageServerAuth))
	cases := []struct {
		name, url, address string
		authority, server  identity
	}{
		{"a DNS name", "https://Receiver.test:8443", "Receiver.test:8443", a.identity,
			a.server(t, func(c *x509.Certificate) {
				c.IPAddresses, c.DNSNames = nil, []string{"receiver.test", string(HighDropName)}
			})},
		{"an IPv6 address", "https://[::1]:9/", "[::1]:9", a.identity, a.server(t, addresses("::1"))},
		{"a certificate that is its own authority", testURL, testAuthority, selfSigned.identity, selfSigned.identity},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dial, results := rawServer(rawConfig(tc.server.tls), okReply)
			var asked string
			c, _ := newTestClient(t, tc.url, ClientFiles{
				ServerCA: tc.authority.cert, ServerCert: tc.server.cert,
				ClientCert: gateway.cert, ClientKey: gateway.key,
			}, func(ctx context.Context, network, address string) (net.Conn, error) {
				asked = network + " " + address
				return dial(ctx, network, address)
			})
			if body, _, err := get(t, c); err != nil || body != "ok" {
				t.Fatalf("got %q, %v", body, err)
			}
			if asked != "tcp "+tc.address {
				t.Errorf("dialled %q, want tcp %s", asked, tc.address)
			}
			<-results
		})
	}
}

func TestClientRefusesAnUntrustedServer(t *testing.T) {
	p := newPKI(t)
	other := newCA(t)
	oldCA := newCA(t, expired)
	underOldCA := oldCA.server(t)
	elsewhere := p.ca.server(t, addresses("127.0.0.2"))
	old := p.ca.server(t, expired)
	early := p.ca.server(t, notYetValid)
	forClients := p.ca.server(t, usage(x509.ExtKeyUsageClientAuth))

	cases := []struct {
		name              string
		shown             identity // what the server presents
		authority, pinned []byte   // --server-ca and --server-cert
	}{
		{"another certificate of the same authority", p.ca.server(t), p.ca.cert, p.server.cert},
		{"another authority's certificate", other.server(t), p.ca.cert, p.server.cert},
		{"the pinned certificate, another authority configured", p.server, other.cert, p.server.cert},
		{"the pinned certificate, for another address", elsewhere, p.ca.cert, elsewhere.cert},
		{"the pinned certificate, expired", old, p.ca.cert, old.cert},
		{"the pinned certificate, not yet valid", early, p.ca.cert, early.cert},
		{"the pinned certificate, for client authentication only", forClients, p.ca.cert, forClients.cert},
		{"the pinned certificate, its authority expired", underOldCA, oldCA.cert, underOldCA.cert},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dial, results := rawServer(rawConfig(tc.shown.tls), okReply)
			files := p.clientFiles()
			files.ServerCA, files.ServerCert = tc.authority, tc.pinned
			c, dials := newTestClient(t, testURL, files, dial)

			_, _, err := get(t, c)
			if !errors.Is(err, ErrPeerUntrusted) {
				t.Fatalf("error %v, want ErrPeerUntrusted", err)
			}
			got := <-results
			if err := beyondRefusal(got.wire); err != nil || got.handshake == nil {
				t.Errorf("the server received more than a refusal: %v; its handshake: %v", err, got.handshake)
			}
			if n := dials.Load(); n != 1 {
				t.Errorf("%d connections, want 1", n)
			}
		})
	}
}

// The library asks no signature of a certificate that it finds among its roots.
// So an authority that is also the pinned certificate is trusted only where it
// signed itself.
func TestClientTrustsAnAuthorityAloneOnlyIfSelfSigned(t *testing.T) {
	gateway := newCA(t).client(t)
	shape := func(c *x509.Certificate) {
		addresses("127.0.0.1")(c)
		named(HighDropName)(c)
		usage(x509.ExtKeyUsageServerAuth)(c)
	}
	for name, tc := range authoritiesAlone(t, shape) {
		t.Run(name, func(t *testing.T) {
			dial, results := rawServer(rawConfig(tc.tls), okReply)
			c, _ := newTestClient(t, testURL, ClientFiles{
				ServerCA: tc.cert, ServerCert: tc.cert, ClientCert: gateway.cert, ClientKey: gateway.key,
			}, dial)
			body, _, err := get(t, c)
			got := <-results
			if tc.accepted {
				if err != nil || body != "ok" {
					t.Fatalf("got %q, %v", body, err)
				}
				return
			}
			if !errors.Is(err, ErrPeerUntrusted) {
				t.Errorf("error %v, want ErrPeerUntrusted", err)
			}
			if err := beyondRefusal(got.wire); err != nil || got.handshake == nil {
				t.Errorf("the server received more than a refusal: %v; its handshake: %v", err, got.handshake)
			}
		})
	}
}

// An authority that another issued still serves for the certificates that it
// issued itself, whose signatures are checked.
func TestClientTrustsWhatAnIssuedAuthorityIssued(t *testing.T) {
	outer := newCA(t)
	tmpl := template(t, "intermediate")
	tmpl.IsCA, tmpl.BasicConstraintsValid, tmpl.KeyUsage = true, true, x509.KeyUsageCertSign
	key := newKey(t)
	made := outer.issueFor(t, key, tmpl)
	parsed, err := x509.ParseCertificate(made.tls.Certificate[0])
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	inner := ca{identity: made, parsed: parsed}
	inner.tls.PrivateKey = key
	server, gateway := inner.server(t), inner.client(t)
	m := serve(t, ServerFiles{
		Certificate: server.cert, Key: server.key, ClientCA: inner.cert,
		Roles: map[string][]byte{"gateway": gateway.cert},
	}, roles(new(atomic.Int32)))
	c, _ := newTestClient(t, testURL, ClientFiles{
		ServerCA: inner.cert, ServerCert: server.cert, ClientCert: gateway.cert, ClientKey: gateway.key,
	}, m.dial)
	if body, _, err := get(t, c); err != nil || body != "gateway" {
		t.Fatalf("got %q, %v", body, err)
	}
}

// No usage is asked of an authority, but the library applies the usages that an
// authority names to everything it issued: one that names usages, without the
// peer's side or any purpose, issues nothing that is accepted for that side.
func TestAnAuthoritysUsagesBindWhatItIssued(t *testing.T) {
	for _, tc := range []struct {
		name           string
		usages         []x509.ExtKeyUsage // of the authority
		server, client bool               // whether each side's certificate is accepted
	}{
		{"none", nil, true, true},
		{"both sides'", []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}, true, true},
		{"any purpose", []x509.ExtKeyUsage{x509.ExtKeyUsageAny}, true, true},
		{"server authentication", []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, true, false},
		{"client authentication", []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, false, true},
		{"another usage", []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := newCA(t, usage(tc.usages...))
			server, gateway := a.server(t), a.client(t)
			// The client's check of the server.
			dial, results := rawServer(rawConfig(server.tls), okReply)
			c, _ := newTestClient(t, testURL, ClientFiles{
				ServerCA: a.cert, ServerCert: server.cert, ClientCert: gateway.cert, ClientKey: gateway.key,
			}, dial)
			_, _, err := get(t, c)
			<-results
			if tc.server != (err == nil) || !tc.server && !errors.Is(err, ErrPeerUntrusted) {
				t.Errorf("the server's certificate: %v; accepted wanted: %t", err, tc.server)
			}
			// The server's check of the client.
			var count atomic.Int32
			m := serve(t, ServerFiles{
				Certificate: server.cert, Key: server.key, ClientCA: a.cert,
				Roles: map[string][]byte{"gateway": gateway.cert},
			}, roles(&count))
			peer := &tls.Config{
				MinVersion: tls.VersionTLS13, ServerName: "127.0.0.1", RootCAs: pool(a.parsed),
				Certificates: []tls.Certificate{gateway.tls},
				// This client of the test's own judges nothing of the server.
				InsecureSkipVerify: true, //nolint:gosec // The server's check of the client is under test.
			}
			got := talk(t, m, peer, plainGet)
			if tc.client != bytes.HasSuffix(got.answer, []byte("gateway")) || tc.client != (count.Load() == 1) {
				t.Errorf("the client's certificate: answered %q; accepted wanted: %t", got.answer, tc.client)
			}
		})
	}
}

// judgedBySides runs, for each side, one exchange in which that side's peer
// shows chain, its own certificate first, under the configured authority root.
// accepted says whether the exchange must succeed; if not, it must be refused
// on the certificate in the handshake, with no byte of HTTP.
func judgedBySides(t *testing.T, side x509.ExtKeyUsage, root ca, leaf identity, above []identity, accepted bool) {
	t.Helper()
	shown := tls.Certificate{PrivateKey: leaf.tls.PrivateKey, Certificate: [][]byte{leaf.tls.Certificate[0]}}
	for _, authority := range above {
		shown.Certificate = append(shown.Certificate, authority.tls.Certificate[0])
	}
	if side == x509.ExtKeyUsageServerAuth {
		gateway := newCA(t).client(t)
		dial, results := rawServer(rawConfig(shown), okReply)
		c, _ := newTestClient(t, testURL, ClientFiles{
			ServerCA: root.cert, ServerCert: leaf.cert, ClientCert: gateway.cert, ClientKey: gateway.key,
		}, dial)
		body, _, err := get(t, c)
		got := <-results
		if accepted {
			if err != nil || body != "ok" {
				t.Errorf("the server's certificate: got %q, %v; want it accepted", body, err)
			}
			return
		}
		if !errors.Is(err, ErrPeerUntrusted) {
			t.Errorf("the server's certificate: error %v, want ErrPeerUntrusted", err)
		}
		if err := beyondRefusal(got.wire); err != nil || got.handshake == nil {
			t.Errorf("the server received more than a refusal: %v; its handshake: %v", err, got.handshake)
		}
		return
	}
	server := newCA(t).server(t)
	var count atomic.Int32
	m := serve(t, ServerFiles{
		Certificate: server.cert, Key: server.key, ClientCA: root.cert,
		Roles: map[string][]byte{"gateway": leaf.cert},
	}, roles(&count))
	got := talk(t, m, &tls.Config{
		MinVersion: tls.VersionTLS13, ServerName: "127.0.0.1",
		Certificates: []tls.Certificate{shown},
		// This client of the test's own judges nothing of the server.
		InsecureSkipVerify: true, //nolint:gosec // The server's check of the client is under test.
	}, plainGet)
	switch {
	case accepted && (!bytes.HasSuffix(got.answer, []byte("gateway")) || count.Load() != 1):
		t.Errorf("the client's certificate: answered %q, %v; want it accepted", got.answer, got.handshake)
	case !accepted && (len(got.answer) != 0 || count.Load() != 0):
		t.Errorf("the client's certificate: answered %q, %d requests handled; want it refused",
			got.answer, count.Load())
	case !accepted && !badCertificate(errors.Join(got.handshake, got.ended)):
		// Without the alert, the request may have been dropped only after the
		// handshake.
		t.Errorf("the client's certificate: %v, %v; want the server's alert on it", got.handshake, got.ended)
	}
}

// badCertificate reports whether err holds the peer's TLS alert that refuses a
// certificate. The library gives the alert it receives no type of its own.
func badCertificate(err error) bool {
	return err != nil && strings.Contains(err.Error(), "remote error: tls: bad certificate")
}

// sides are the two usages a peer's certificate can be judged for, each with the
// other one and with the certificate that an authority issues for it.
var sides = []struct {
	name        string
	side, other x509.ExtKeyUsage
	issue       func(ca, *testing.T) identity
}{
	{"server", x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth,
		func(a ca, t *testing.T) identity { return a.server(t) }},
	{"client", x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth,
		func(a ca, t *testing.T) identity { return a.client(t) }},
}

// An authority with an extended key usage extension that lists neither the
// peer's usage nor any purpose issues nothing that is accepted, an extension
// that lists nothing included. That holds for the configured authority and for
// one that a peer presents.
func TestAnAuthoritysUsageExtensionMustAllowThePeersSide(t *testing.T) {
	for _, s := range sides {
		for name, tc := range map[string]struct {
			change   func(*x509.Certificate)
			accepted bool
		}{
			"absent":            {usage(), true},
			"present and empty": {emptyUsage, false},
			"the other side's":  {usage(s.other), false},
			"its side's":        {usage(s.side), true},
			"any purpose":       {usage(x509.ExtKeyUsageAny), true},
		} {
			t.Run(s.name+"/configured, the issuer/"+name, func(t *testing.T) {
				root := newCA(t, tc.change)
				judgedBySides(t, s.side, root, s.issue(root, t), nil, tc.accepted)
			})
			t.Run(s.name+"/configured, above a presented one/"+name, func(t *testing.T) {
				root := newCA(t, tc.change)
				mid := root.intermediate(t, newKey(t))
				judgedBySides(t, s.side, root, s.issue(mid, t), []identity{mid.identity}, tc.accepted)
			})
			t.Run(s.name+"/presented/"+name, func(t *testing.T) {
				root := newCA(t)
				mid := root.intermediate(t, newKey(t), tc.change)
				judgedBySides(t, s.side, root, s.issue(mid, t), []identity{mid.identity}, tc.accepted)
			})
		}
	}
}

// One path whose authorities allow the peer's side is enough: a peer that
// presents two certificates of one authority, in either order, is accepted if
// one of the two allows its side.
func TestAnotherPathThatAllowsThePeersSideIsEnough(t *testing.T) {
	for _, s := range sides {
		for name, refused := range map[string]func(*x509.Certificate){
			"present and empty": emptyUsage,
			"the other side's":  usage(s.other),
		} {
			t.Run(s.name+"/"+name, func(t *testing.T) {
				root := newCA(t)
				key := newKey(t)
				bad := root.intermediate(t, key, refused)
				good := root.intermediate(t, key, usage(s.side))
				leaf := s.issue(good, t)
				judgedBySides(t, s.side, root, leaf, []identity{bad.identity, good.identity}, true)
				judgedBySides(t, s.side, root, leaf, []identity{good.identity, bad.identity}, true)
				judgedBySides(t, s.side, root, leaf, []identity{bad.identity}, false)
				// Another that allows nothing makes no allowed path.
				another := root.intermediate(t, key, emptyUsage)
				judgedBySides(t, s.side, root, leaf, []identity{bad.identity, another.identity}, false)
			})
		}
	}
}

// A server's certificate states the server authentication usage. One that names
// no usage, or any purpose alone, does not. The authority names none: the rule
// is for the certificate that a peer shows.
func TestClientNeedsTheServerUsage(t *testing.T) {
	p := newPKI(t)
	for name, tc := range statedUsages(x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth) {
		t.Run(name, func(t *testing.T) {
			server := p.ca.server(t, tc.change)
			dial, results := rawServer(rawConfig(server.tls), okReply)
			files := p.clientFiles()
			files.ServerCert = server.cert
			c, _ := newTestClient(t, testURL, files, dial)
			body, _, err := get(t, c)
			got := <-results
			if tc.states {
				if err != nil || body != "ok" {
					t.Fatalf("got %q, %v", body, err)
				}
				return
			}
			if !errors.Is(err, ErrPeerUntrusted) {
				t.Errorf("error %v, want ErrPeerUntrusted", err)
			}
			if err := beyondRefusal(got.wire); err != nil || got.handshake == nil {
				t.Errorf("the server received more than a refusal: %v; its handshake: %v", err, got.handshake)
			}
		})
	}
}

// Failures that are not about the three certificate checks do not match
// ErrPeerUntrusted, and still send nothing.
func TestClientOtherHandshakeFailures(t *testing.T) {
	p := newPKI(t)
	older := rawConfig(p.server.tls)
	older.MinVersion, older.MaxVersion = tls.VersionTLS12, tls.VersionTLS12
	olderAndUntrusted := rawConfig(newCA(t).server(t).tls)
	olderAndUntrusted.MinVersion, olderAndUntrusted.MaxVersion = tls.VersionTLS12, tls.VersionTLS12
	// The pinned certificate is public: showing it takes no key.
	stolen := p.server.tls
	stolen.PrivateKey = newKey(t)
	otherProtocol := rawConfig(p.server.tls)
	// crypto/tls lets an HTTP/1.1 client pass an HTTP/2-only server, so the
	// protocol here is neither.
	otherProtocol.NextProtos = []string{"synthetic"}

	for name, config := range map[string]*tls.Config{
		"TLS 1.2 at most":                         older,
		"TLS 1.2 at most and another certificate": olderAndUntrusted,
		"the pinned certificate without its key":  rawConfig(stolen),
		"another protocol only":                   otherProtocol,
	} {
		t.Run(name, func(t *testing.T) {
			dial, results := rawServer(config, okReply)
			c, _ := newTestClient(t, testURL, p.clientFiles(), dial)
			_, _, err := get(t, c)
			if err == nil || errors.Is(err, ErrPeerUntrusted) {
				t.Fatalf("error %v, want one that is not ErrPeerUntrusted", err)
			}
			got := <-results
			if err := beyondRefusal(got.wire); err != nil || got.handshake == nil {
				t.Errorf("the server received more than a refusal: %v; its handshake: %v", err, got.handshake)
			}
		})
	}
}

func TestClientSendsNoPlaintext(t *testing.T) {
	p := newPKI(t)
	received := make(chan []byte, 1)
	c, _ := newTestClient(t, testURL, p.clientFiles(), func(context.Context, string, string) (net.Conn, error) {
		client, server := pipe()
		go func() {
			first := make([]byte, 4096)
			n, _ := server.Read(first)
			_, _ = io.WriteString(server, okReply) // a server that speaks no TLS
			_ = server.Close()
			received <- first[:n]
		}()
		return client, nil
	})
	_, _, err := get(t, c)
	if err == nil || errors.Is(err, ErrPeerUntrusted) {
		t.Fatalf("error %v, want one that is not ErrPeerUntrusted", err)
	}
	if got := <-received; len(got) == 0 || got[0] != 22 || bytes.Contains(got, []byte("/v1/receipts")) {
		t.Errorf("the first bytes sent were %q, want a TLS handshake record", got)
	}
}

func TestClientConnectionFailure(t *testing.T) {
	p := newPKI(t)
	down := errors.New("synthetic: connection refused")
	c, _ := newTestClient(t, testURL, p.clientFiles(),
		func(context.Context, string, string) (net.Conn, error) { return nil, down })
	if _, _, err := get(t, c); !errors.Is(err, down) || errors.Is(err, ErrPeerUntrusted) {
		t.Fatalf("error %v, want the dialler's", err)
	}
}

func TestClientEndsWithItsContext(t *testing.T) {
	p := newPKI(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	c, _ := newTestClient(t, testURL, p.clientFiles(), func(context.Context, string, string) (net.Conn, error) {
		client, server := pipe()
		go func() {
			_, _ = server.Read(make([]byte, 1)) // a server that never answers
			cancel()
			_, _ = io.Copy(io.Discard, server)
			_ = server.Close()
		}()
		return client, nil
	})
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, testURL+"/", nil)
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	if _, _, err := send(t, c, request); !errors.Is(err, context.Canceled) || errors.Is(err, ErrPeerUntrusted) {
		t.Fatalf("error %v, want context.Canceled", err)
	}
}

func TestClientFollowsNoRedirect(t *testing.T) {
	p := newPKI(t)
	for _, status := range []string{"301 Moved Permanently", "302 Found", "303 See Other",
		"307 Temporary Redirect", "308 Permanent Redirect"} {
		dial, results := rawServer(rawConfig(p.server.tls), "HTTP/1.1 "+status+
			"\r\nLocation: "+testURL+"/elsewhere\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		c, dials := newTestClient(t, testURL, p.clientFiles(), dial)
		_, got, err := get(t, c)
		if err != nil || got < 300 || got > 399 || dials.Load() != 1 {
			t.Errorf("%s: status %d, error %v, %d connections", status, got, err, dials.Load())
		}
		<-results
	}
}

// A server that takes a request and closes without an answer gets it once,
// also when net/http would consider the request safe to send again.
func TestClientSendsARequestOnce(t *testing.T) {
	p := newPKI(t)
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		dial, results := rawServer(rawConfig(p.server.tls), "")
		c, dials := newTestClient(t, testURL, p.clientFiles(), dial)
		var body io.Reader
		if method == http.MethodPost {
			body = strings.NewReader("synthetic")
		}
		request, err := http.NewRequestWithContext(t.Context(), method, testURL+"/", body)
		if err != nil {
			t.Fatalf("request: %v", err)
		}
		request.Header.Set("Idempotency-Key", "synthetic")
		if _, _, err := send(t, c, request); err == nil || errors.Is(err, ErrPeerUntrusted) {
			t.Fatalf("%s: error %v, want one that is not ErrPeerUntrusted", method, err)
		}
		if got := <-results; !bytes.HasPrefix(got.request, []byte(method+" / ")) {
			t.Errorf("%s: server saw %q", method, got.request)
		}
		if n := dials.Load(); n != 1 {
			t.Errorf("%s: %d connections, want 1", method, n)
		}
	}
}

// Every request has a new connection and a whole handshake, also with a server
// that offers to resume.
func TestClientResumesNothing(t *testing.T) {
	p := newPKI(t)
	config := rawConfig(p.server.tls) // session tickets are on
	dial, results := rawServer(config, strings.Replace(okReply, "Connection: close\r\n", "", 1))
	c, dials := newTestClient(t, testURL, p.clientFiles(), dial)
	for i := range 3 {
		if _, _, err := get(t, c); err != nil {
			t.Fatalf("request %d: %v", i, err)
		}
		if got := <-results; got.resumed || len(got.peer) != 1 {
			t.Errorf("request %d: resumed %t, %d certificates", i, got.resumed, len(got.peer))
		}
	}
	if n := dials.Load(); n != 3 {
		t.Errorf("%d connections for 3 requests", n)
	}
}

func TestPinRefusesWhatWasNotVerified(t *testing.T) {
	p := newPKI(t)
	leaf, err := loadCertificate(p.server.cert)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	good := tls.ConnectionState{
		Version:          tls.VersionTLS13,
		PeerCertificates: []*x509.Certificate{leaf},
		VerifiedChains:   [][]*x509.Certificate{{leaf, p.ca.parsed}},
	}
	check := pinned(leaf.Raw, HighDropName)
	if err := check(good); err != nil {
		t.Fatalf("the pinned certificate: %v", err)
	}
	for name, change := range map[string]func(*tls.ConnectionState){
		"resumed":        func(s *tls.ConnectionState) { s.DidResume = true },
		"TLS 1.2":        func(s *tls.ConnectionState) { s.Version = tls.VersionTLS12 },
		"no certificate": func(s *tls.ConnectionState) { s.PeerCertificates = nil },
		"not verified":   func(s *tls.ConnectionState) { s.VerifiedChains = nil },
		"resumed, and the other drop's": func(s *tls.ConnectionState) {
			other := *leaf
			other.DNSNames = []string{string(LowDropName)}
			s.DidResume, s.PeerCertificates = true, []*x509.Certificate{&other}
		},
		"the pinned bytes, naming the other drop": func(s *tls.ConnectionState) {
			other := *leaf
			other.DNSNames = []string{string(LowDropName)}
			s.PeerCertificates = []*x509.Certificate{&other}
		},
		"a chain of the certificate alone, not self-signed": func(s *tls.ConnectionState) {
			s.VerifiedChains = [][]*x509.Certificate{{leaf}}
		},
		"such a chain beside a whole one": func(s *tls.ConnectionState) {
			s.VerifiedChains = [][]*x509.Certificate{{leaf, p.ca.parsed}, {leaf}}
		},
		"an empty chain": func(s *tls.ConnectionState) { s.VerifiedChains = [][]*x509.Certificate{{}} },
		"the pinned bytes, stating no usage": func(s *tls.ConnectionState) {
			other := *leaf
			other.ExtKeyUsage = nil
			s.PeerCertificates = []*x509.Certificate{&other}
		},
		"another certificate first": func(s *tls.ConnectionState) {
			s.PeerCertificates = []*x509.Certificate{p.ca.parsed, leaf}
		},
	} {
		state := good
		change(&state)
		if err := check(state); !errors.Is(err, ErrPeerUntrusted) {
			t.Errorf("%s: %v, want ErrPeerUntrusted", name, err)
		}
	}
}

// mTLS is both ways: a server that asks for no certificate gets no request, on
// each connection by itself. One that asks gets the configured certificate, also
// when it names another authority.
func TestClientNeedsToBeAskedForItsCertificate(t *testing.T) {
	p := newPKI(t)
	asking := rawConfig(p.server.tls)
	asking.ClientCAs = pool(newCA(t).parsed)
	silent := rawConfig(p.server.tls)
	silent.ClientAuth = tls.NoClientCert
	asks, asked := rawServer(asking, okReply)
	asksNot, notAsked := rawServer(silent, okReply)
	next := asks
	c, _ := newTestClient(t, testURL, p.clientFiles(), func(ctx context.Context, network, address string) (net.Conn, error) {
		return next(ctx, network, address)
	})
	for i, wants := range []bool{false, true, false, true} {
		next = asksNot
		if wants {
			next = asks
		}
		request, err := http.NewRequestWithContext(t.Context(), http.MethodPost,
			c.URL()+"/v1/ingest/direct", strings.NewReader("synthetic package"))
		if err != nil {
			t.Fatalf("request: %v", err)
		}
		body, _, err := send(t, c, request)
		if wants {
			got := <-asked
			if err != nil || got.handshake != nil || body != "ok" || len(got.peer) != 1 ||
				!bytes.Equal(got.peer[0], p.gateway.tls.Certificate[0]) {
				t.Errorf("connection %d: %q, %v; the server saw %d certificates", i, body, err, len(got.peer))
			}
			continue
		}
		if err == nil || errors.Is(err, ErrPeerUntrusted) || errors.Is(err, ErrRequest) {
			t.Errorf("connection %d: error %v, want one that is neither ErrPeerUntrusted nor ErrRequest", i, err)
		}
		// The refusal is of a finished handshake: the server could read the
		// request, had one been sent.
		got := <-notAsked
		if got.handshake != nil {
			t.Errorf("connection %d: the server's handshake did not succeed: %v", i, got.handshake)
		}
		if len(got.request) != 0 {
			t.Errorf("connection %d: a server that asked for no certificate received %q", i, got.request)
		}
	}
}

// A server certificate names its drop (the owner's answer 3). A client whose
// URL and certificate files are all another drop's sends it nothing.
func TestClientReachesItsOwnDropAlone(t *testing.T) {
	a := newCA(t)
	for _, tc := range []struct{ drop, other DropName }{
		{HighDropName, LowDropName},
		{LowDropName, HighDropName},
	} {
		gateway := a.client(t, roleAt(tc.drop))
		own, other := string(tc.drop), string(tc.other)
		cases := []struct {
			name    string
			names   []string // of the pinned certificate the server shows
			trusted bool
		}{
			{"its drop", []string{own}, true},
			{"its drop among other names", []string{"receiver.test", own, "*.test"}, true},
			{"its drop and a wildcard over both drops", []string{own, "*.synthetic.invalid"}, false},
			{"the other drop", []string{other}, false},
			{"no name", nil, false},
			{"another name", []string{"receiver.test"}, false},
			{"a wildcard", []string{"*.synthetic.invalid"}, false},
			{"both drops", []string{own, other}, false},
			{"both drops, the other first", []string{other, own}, false},
			{"both drops, the other in capitals", []string{own, strings.ToUpper(other)}, false},
			{"both drops, the other with a final dot", []string{own, other + "."}, false},
			{"its drop in capitals", []string{strings.ToUpper(own)}, false},
			{"its drop with a final dot", []string{own + "."}, false},
			{"a name under its drop", []string{"x." + own}, false},
			{"a name that begins as its drop", []string{own + ".test"}, false},
		}
		covering, apart := wildcards(tc.drop, tc.other)
		for _, name := range covering {
			cases = append(cases, struct {
				name    string
				names   []string
				trusted bool
			}{"its drop and " + name, []string{own, name}, false})
		}
		for _, name := range apart {
			cases = append(cases, struct {
				name    string
				names   []string
				trusted bool
			}{"its drop and " + name, []string{name, own}, true})
		}
		for _, c := range cases {
			t.Run(own+"/"+c.name, func(t *testing.T) {
				// The subject's common name is never read as a name.
				server := a.server(t, addresses(remoteAddress), named(c.names...),
					func(t *x509.Certificate) { t.Subject.CommonName = own })
				// The server notes the client's certificate as it arrives,
				// whether or not its handshake then succeeds.
				config := rawConfig(server.tls)
				var shown [][]byte
				config.VerifyConnection = func(state tls.ConnectionState) error {
					for _, certificate := range state.PeerCertificates {
						shown = append(shown, certificate.Raw)
					}
					return nil
				}
				dial, results := rawServer(config, okReply)
				client, err := NewClient(remoteURL, tc.drop, ClientFiles{
					ServerCA: a.cert, ServerCert: server.cert,
					ClientCert: gateway.cert, ClientKey: gateway.key,
				})
				if err != nil {
					t.Fatalf("NewClient: %v", err)
				}
				client.dial = dial
				request, err := http.NewRequestWithContext(t.Context(), http.MethodPost,
					client.URL()+"/v1/ingest/direct", strings.NewReader("synthetic package"))
				if err != nil {
					t.Fatalf("request: %v", err)
				}
				body, _, err := send(t, client, request)
				got := <-results // the server is done, so shown is as well
				if c.trusted {
					if err != nil || body != "ok" || len(shown) != 1 ||
						!bytes.HasPrefix(got.request, []byte("POST /v1/ingest/direct ")) {
						t.Fatalf("got %q, %v; server saw %q and %d certificates", body, err, got.request, len(shown))
					}
					// The check of the refusals below sees an exchange.
					if beyondRefusal(got.wire) == nil {
						t.Errorf("a whole exchange passes for a refusal")
					}
					return
				}
				if !errors.Is(err, ErrPeerUntrusted) {
					t.Errorf("error %v, want ErrPeerUntrusted", err)
				}
				// The client ended the handshake itself, with an alert.
				var alert *net.OpError
				if !errors.As(got.handshake, &alert) || alert.Op != "remote error" {
					t.Errorf("the server's handshake ended with %v, want the client's alert", got.handshake)
				}
				if err := beyondRefusal(got.wire); err != nil || len(shown) != 0 {
					t.Errorf("the server received more than a refusal: %v; %d certificates", err, len(shown))
				}
			})
		}
	}
}

func TestWildcardLabel(t *testing.T) {
	for _, tc := range []struct {
		pattern, label string
		matches        bool
	}{
		{"low-drop", "low-drop", true}, {"low-drop", "low-dro", false}, {"", "", true}, {"", "a", false},
		{"*", "low-drop", true}, {"*", "", true}, {"**", "low-drop", true},
		{"l*", "low-drop", true}, {"*p", "low-drop", true}, {"l*p", "low-drop", true}, {"low-drop*", "low-drop", true},
		{"*w*d*", "low-drop", true}, {"l*w*-*p", "low-drop", true},
		{"h*", "low-drop", false}, {"*q", "low-drop", false}, {"low-*-drop", "low-drop", false},
		{"low-d*drop", "low-drop", false}, {"*d*w*", "low-drop", false}, {"*o*o*o*", "low-drop", false},
		{"ab*ba", "aba", false},
	} {
		if got := matchesLabel(tc.pattern, tc.label); got != tc.matches {
			t.Errorf("matchesLabel(%q, %q) = %t", tc.pattern, tc.label, got)
		}
	}
}

// A resumed connection is refused by the library's own state as well, whatever
// the certificate names.
func TestPinRefusesAResumedSession(t *testing.T) {
	p := newPKI(t)
	leaf, err := loadCertificate(p.server.cert)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	config := p.peer(p.gateway.tls)
	config.ClientSessionCache = tls.NewLRUClientSessionCache(1)
	var states []tls.ConnectionState
	config.VerifyConnection = func(state tls.ConnectionState) error {
		states = append(states, state)
		return pinned(leaf.Raw, HighDropName)(state)
	}
	dial, results := rawServer(rawConfig(p.server.tls), okReply) // session tickets are on
	for i, resumed := range []bool{false, true} {
		raw, err := dial(t.Context(), "tcp", testAuthority)
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		conn := tls.Client(raw, config)
		err = conn.HandshakeContext(t.Context())
		if err == nil {
			// Reading the answer takes the session ticket as well.
			if _, err := io.WriteString(conn, "GET / HTTP/1.1\r\n\r\n"); err != nil {
				t.Fatalf("write: %v", err)
			}
			if _, err := io.ReadAll(conn); err != nil {
				t.Fatalf("read: %v", err)
			}
		}
		_ = conn.Close()
		<-results
		if len(states) != i+1 || states[i].DidResume != resumed {
			t.Fatalf("connection %d: %d states", i, len(states))
		}
		if resumed != errors.Is(err, ErrPeerUntrusted) {
			t.Errorf("connection %d, resumed %t: %v", i, resumed, err)
		}
	}
}

// trackedBody records that a refused request's body was closed.
type trackedBody struct {
	io.Reader
	closed bool
}

func (b *trackedBody) Close() error { b.closed = true; return nil }

func TestClientRefusesOtherRequests(t *testing.T) {
	p := newPKI(t)
	c, dials := newTestClient(t, testURL, p.clientFiles(),
		func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("dialled") })

	for name, change := range map[string]func(*http.Request){
		"another scheme":       func(r *http.Request) { r.URL.Scheme = "http" },
		"another host":         func(r *http.Request) { r.URL.Host, r.Host = "127.0.0.2:8443", "" },
		"another port":         func(r *http.Request) { r.URL.Host, r.Host = "127.0.0.1:8444", "" },
		"no port":              func(r *http.Request) { r.URL.Host, r.Host = "127.0.0.1", "" },
		"another Host header":  func(r *http.Request) { r.Host = "127.0.0.2:8443" },
		"user information":     func(r *http.Request) { r.URL.User = url.User("someone") },
		"an opaque URL":        func(r *http.Request) { r.URL.Opaque = "//127.0.0.2:8443/" },
		"a transfer encoding":  func(r *http.Request) { r.TransferEncoding = []string{"chunked"} },
		"a trailer":            func(r *http.Request) { r.Trailer = http.Header{"X-Synthetic": nil} },
		"a body of no length":  func(r *http.Request) { r.ContentLength = 0 },
		"a body of any length": func(r *http.Request) { r.ContentLength = -1 },
		"no URL":               func(r *http.Request) { r.URL = nil },
	} {
		body := &trackedBody{Reader: strings.NewReader("synthetic")}
		request, err := http.NewRequestWithContext(t.Context(), http.MethodPost, testURL+"/", body)
		if err != nil {
			t.Fatalf("request: %v", err)
		}
		request.ContentLength = 9
		change(request)
		if _, _, err := send(t, c, request); !errors.Is(err, ErrRequest) {
			t.Errorf("%s: %v, want ErrRequest", name, err)
		}
		if !body.closed {
			t.Errorf("%s: the body was not closed", name)
		}
	}
	// A client that was not constructed sends nothing, and no request is
	// refused as well.
	whole, err := http.NewRequestWithContext(t.Context(), http.MethodGet, testURL+"/", nil)
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	for name, tc := range map[string]struct {
		client  *Client
		request *http.Request
	}{
		"a nil client":    {nil, whole},
		"the zero client": {&Client{}, whole},
		"no request":      {c, nil},
	} {
		response, err := tc.client.Do(tc.request)
		if response != nil {
			_ = response.Body.Close()
		}
		if !errors.Is(err, ErrRequest) {
			t.Errorf("%s: %v, want ErrRequest", name, err)
		}
	}
	if n := dials.Load(); n != 0 {
		t.Errorf("%d connections for refused requests, want none", n)
	}
	if got := (*Client)(nil).URL(); got != "" {
		t.Errorf("URL of a nil client = %q", got)
	}
}

// sendChanged sends a request, after change, to a server of the test's own. It
// returns the number of connections that the client opened, the bytes that the
// server received of a request, and the error.
func sendChanged(t *testing.T, change func(*http.Request)) (int32, []byte, error) {
	t.Helper()
	p := newPKI(t)
	dial, results := rawServer(rawConfig(p.server.tls), okReply)
	c, dials := newTestClient(t, testURL, p.clientFiles(), dial)
	request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, c.URL()+"/v1/receipts", nil)
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	change(request)
	_, _, err = send(t, c, request)
	if dials.Load() == 0 {
		return 0, nil, err
	}
	return dials.Load(), (<-results).request, err
}

// refusedUnopened requires that a request, after change, is refused with
// ErrRequest and that no connection was opened for it. The count of connections
// says so by itself: a server may receive no byte of a connection that was
// opened.
func refusedUnopened(t *testing.T, name string, change func(*http.Request)) {
	t.Helper()
	dials, received, err := sendChanged(t, change)
	if !errors.Is(err, ErrRequest) {
		t.Errorf("%s: error %v, want ErrRequest", name, err)
	}
	if dials != 0 {
		t.Errorf("%s: %d connections opened, want none; the server received %q", name, dials, received)
	}
}

// The request target on the wire is origin-form (RFC 9112, section 3.2.1): a
// path, with a query if any. In any other form a server may take the host from
// the target and not from the Host field.
func TestClientSendsAnOriginFormTargetAlone(t *testing.T) {
	for name, change := range map[string]func(*http.Request){
		"an absolute URI as the path": func(r *http.Request) { r.URL.Path = "https://127.0.0.2:8443/v1" },
		"an authority as the path":    func(r *http.Request) { r.URL.Path = "127.0.0.2:8443" },
		"a path without a slash":      func(r *http.Request) { r.URL.Path = "v1/receipts" },
		"an asterisk":                 func(r *http.Request) { r.URL.Path = "*" },
		"an encoded first slash":      func(r *http.Request) { r.URL.Path, r.URL.RawPath = "/v1", "%2Fv1" },
		"a space in the query":        func(r *http.Request) { r.URL.RawQuery = "a=b c" },
		"a fragment in the query":     func(r *http.Request) { r.URL.RawQuery = "a=b#c" },
		"a query beyond ASCII":        func(r *http.Request) { r.URL.RawQuery = "a=\u00e9" },
		"a line end in the query":     func(r *http.Request) { r.URL.RawQuery = "a=b\r\nX: y" },
	} {
		refusedUnopened(t, name, change)
	}
	for target, change := range map[string]func(*http.Request){
		"/":                       func(r *http.Request) { r.URL.Path = "" },
		"//v1/receipts":           func(r *http.Request) { r.URL.Path = "//v1/receipts" },
		"/v1/a%20b":               func(r *http.Request) { r.URL.Path = "/v1/a b" },
		"/v1%2Freceipts":          func(r *http.Request) { r.URL.Path, r.URL.RawPath = "/v1/receipts", "/v1%2Freceipts" },
		"/v1/receipts?":           func(r *http.Request) { r.URL.ForceQuery = true },
		"/v1/receipts?a=b%20c&d=": func(r *http.Request) { r.URL.RawQuery = "a=b%20c&d=" },
		"/v1/https://elsewhere":   func(r *http.Request) { r.URL.Path = "/v1/https://elsewhere" },
	} {
		_, wire, err := sendChanged(t, change)
		if err != nil || !bytes.HasPrefix(wire, []byte("GET "+target+" HTTP/1.1\r\n")) {
			t.Errorf("%s: error %v, server received %q", target, err, wire)
		}
	}
}

// A "%" in a request target begins an escape of two hexadecimal digits
// (RFC 3986, section 2.1). The library escapes a path itself, and writes a query
// as it is given one.
func TestClientRefusesAMalformedEscape(t *testing.T) {
	for _, query := range []string{
		"%", "a=%", "a=%2", "a=%zz", "a=%2g", "a=%g2", "a=%%20", "%&a=b", "a=%20&b=%", "a=% 20", "%u0041",
	} {
		refusedUnopened(t, "query "+query, func(r *http.Request) { r.URL.RawQuery = query })
	}
	for target, change := range map[string]func(*http.Request){
		"/v1/receipts?a=%2F%2f%aA&b=%25": func(r *http.Request) { r.URL.RawQuery = "a=%2F%2f%aA&b=%25" },
		"/v1/receipts?%00":               func(r *http.Request) { r.URL.RawQuery = "%00" },
		// The path is escaped by the library, whatever the caller wrote.
		"/v1/100%25": func(r *http.Request) { r.URL.Path = "/v1/100%" },
		"/v1/a%25zz": func(r *http.Request) { r.URL.Path, r.URL.RawPath = "/v1/a%zz", "/v1/a%zz" },
	} {
		_, wire, err := sendChanged(t, change)
		if err != nil || !bytes.HasPrefix(wire, []byte("GET "+target+" HTTP/1.1\r\n")) {
			t.Errorf("%s: error %v, server received %q", target, err, wire)
		}
	}
}

// The transport writes Host and the framing fields itself, and leaves them out
// of a header map only where they are spelled canonically. In any other spelling
// they would go out as well, as a second Host or another framing.
func TestClientRefusesReservedHeaders(t *testing.T) {
	for _, name := range []string{"Host", "Transfer-Encoding", "Content-Length", "Trailer"} {
		alternating := []byte(strings.ToLower(name))
		for i := 1; i < len(alternating); i += 2 {
			alternating[i] = strings.ToUpper(string(alternating[i]))[0]
		}
		for _, spelled := range []string{name, strings.ToLower(name), strings.ToUpper(name), string(alternating)} {
			for _, values := range [][]string{{"synthetic"}, nil} {
				refusedUnopened(t, fmt.Sprintf("%s %q", spelled, values),
					func(r *http.Request) { r.Header[spelled] = values })
			}
		}
	}
	// Names that only resemble them are ordinary fields.
	_, wire, err := sendChanged(t, func(r *http.Request) {
		r.Header["X-Host"] = []string{"synthetic"}
		r.Header["content-type"] = []string{"synthetic"}
		r.Header["Trailers"] = []string{"synthetic"}
	})
	if err != nil || !bytes.Contains(wire, []byte("\r\nX-Host: synthetic\r\n")) {
		t.Errorf("ordinary fields: error %v, server received %q", err, wire)
	}
}

// A connection is used for one request and its answer. A request that asks to
// switch protocols or to open a tunnel is not sent.
func TestClientRefusesUpgradeAndTunnelRequests(t *testing.T) {
	for name, change := range map[string]func(*http.Request){
		"an Upgrade field":        func(r *http.Request) { r.Header.Set("Upgrade", "synthetic") },
		"an upgrade field":        func(r *http.Request) { r.Header["upgrade"] = []string{"synthetic"} },
		"an empty UPGRADE field":  func(r *http.Request) { r.Header["UPGRADE"] = nil },
		"Connection: Upgrade":     func(r *http.Request) { r.Header.Set("Connection", "Upgrade") },
		"upgrade among others":    func(r *http.Request) { r.Header.Set("Connection", "keep-alive,\t UPGRADE ,x") },
		"upgrade in a later line": func(r *http.Request) { r.Header["Connection"] = []string{"close", "upgrade"} },
		"a lowercase connection":  func(r *http.Request) { r.Header["connection"] = []string{"uPgRaDe"} },
		// With no path, the target of CONNECT goes out as a host and a port.
		"CONNECT":              func(r *http.Request) { r.Method, r.URL.Path = http.MethodConnect, "" },
		"CONNECT with a path":  func(r *http.Request) { r.Method = http.MethodConnect },
		"CONNECT in lowercase": func(r *http.Request) { r.Method = "connect" },
	} {
		refusedUnopened(t, name, change)
	}
	_, wire, err := sendChanged(t, func(r *http.Request) { r.Header.Set("Connection", "close, x-upgrade") })
	if err != nil || !bytes.HasPrefix(wire, []byte("GET /v1/receipts ")) {
		t.Errorf("another option: error %v, server received %q", err, wire)
	}
}

// silentAfter is a server of the test's own which answers one request with reply
// and then says no more, leaving the connection open. It reports what arrived
// after the request's header once the client has ended the connection.
func silentAfter(t *testing.T, certificate tls.Certificate, reply string) (
	func(context.Context, string, string) (net.Conn, error), <-chan []byte) {
	t.Helper()
	after := make(chan []byte, 1)
	return func(ctx context.Context, _, _ string) (net.Conn, error) {
		client, server := pipe()
		t.Cleanup(func() { _ = server.Close() })
		ctx = context.WithoutCancel(ctx)
		go func() {
			conn := tls.Server(server, rawConfig(certificate))
			if err := conn.HandshakeContext(ctx); err != nil {
				return
			}
			var request []byte
			chunk := make([]byte, 4096)
			for !bytes.Contains(request, []byte("\r\n\r\n")) {
				n, err := conn.Read(chunk)
				request = append(request, chunk[:n]...)
				if err != nil {
					return
				}
			}
			_, _ = io.WriteString(conn, reply) // the client's side is judged
			rest, _ := io.ReadAll(conn)        // returns when the client ends it
			_, more, _ := bytes.Cut(request, []byte("\r\n\r\n"))
			after <- append(more, rest...)
		}()
		return client, nil
	}, after
}

// The transport hands over the connection itself with a 101 answer that has the
// upgrade fields, also to a request that asked for none, and the request's
// context then bounds no read of it. So no 101 answer is returned.
func TestClientReturnsNoSwitchedConnection(t *testing.T) {
	p := newPKI(t)
	for name, reply := range map[string]string{
		"with the upgrade fields": "HTTP/1.1 101 Switching Protocols\r\nUpgrade: synthetic\r\nConnection: Upgrade\r\n\r\n",
		"without them":            "HTTP/1.1 101 Switching Protocols\r\n\r\n",
	} {
		t.Run(name, func(t *testing.T) {
			dial, after := silentAfter(t, p.server.tls, reply)
			c, _ := newTestClient(t, testURL, p.clientFiles(), dial)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			request, err := http.NewRequestWithContext(ctx, http.MethodGet, c.URL()+"/v1/receipts", nil)
			if err != nil {
				t.Fatalf("request: %v", err)
			}
			response, err := c.Do(request)
			if ctx.Err() != nil {
				t.Fatalf("Do returned only once its context had ended")
			}
			if response != nil {
				// What a caller does next: read the body, here under a context
				// that has just ended.
				defer func() { _ = response.Body.Close() }()
				cancel()
				read := make(chan error, 1)
				go func() {
					_, err := io.ReadAll(response.Body)
					read <- err
				}()
				select {
				case err := <-read:
					t.Fatalf("status %d returned; reading its body ended with %v", response.StatusCode, err)
				case <-time.After(patience):
					t.Fatalf("status %d returned; reading its body outlived the request's context", response.StatusCode)
				}
			}
			if err == nil || errors.Is(err, ErrRequest) || errors.Is(err, ErrPeerUntrusted) {
				t.Errorf("error %v, want one that is neither ErrRequest nor ErrPeerUntrusted", err)
			}
			select {
			case more := <-after:
				if len(more) != 0 {
					t.Errorf("the server received %q after the request", more)
				}
			case <-time.After(patience):
				t.Errorf("the connection was left open")
			}
		})
	}
}

func TestClientTransport(t *testing.T) {
	// A proxy in the environment has no effect. The server's name is not a
	// loopback one, which the library would reach without a proxy anyway.
	for _, name := range []string{"HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"} {
		t.Setenv(name, "http://proxy.test:3128")
	}
	t.Setenv("NO_PROXY", "")
	t.Setenv("no_proxy", "")
	p := newPKI(t)
	server := p.ca.server(t, named("receiver.test", string(HighDropName)))
	files := p.clientFiles()
	files.ServerCert = server.cert
	dial, results := rawServer(rawConfig(server.tls), okReply)
	var asked []string
	c, _ := newTestClient(t, "https://receiver.test:8443", files, func(ctx context.Context, network, address string) (net.Conn, error) {
		asked = append(asked, address)
		return dial(ctx, network, address)
	})
	if _, _, err := get(t, c); err != nil {
		t.Fatalf("request: %v", err)
	}
	<-results
	if len(asked) != 1 || asked[0] != "receiver.test:8443" {
		t.Errorf("dialled %q, want the server alone", asked)
	}

	tr := c.transport
	if tr.Proxy != nil || !tr.DisableKeepAlives || !tr.DisableCompression || tr.TLSClientConfig != nil {
		t.Errorf("transport allows a proxy, reuse, compression or a second configuration")
	}
	if !tr.Protocols.HTTP1() || tr.Protocols.HTTP2() || tr.Protocols.UnencryptedHTTP2() {
		t.Errorf("transport protocols %v, want HTTP/1 only", tr.Protocols)
	}
	// Neither of the transport's diallers reaches anything else.
	for _, d := range []func(context.Context, string, string) (net.Conn, error){tr.DialContext, tr.DialTLSContext} {
		if conn, err := d(t.Context(), "tcp", "127.0.0.2:8443"); conn != nil || !errors.Is(err, ErrRequest) {
			t.Errorf("another address: %v, %v", conn, err)
		}
	}
	if conn, err := tr.DialTLSContext(t.Context(), "udp", "receiver.test:8443"); conn != nil || !errors.Is(err, ErrRequest) {
		t.Errorf("another network: %v, %v", conn, err)
	}
	if len(asked) != 1 {
		t.Errorf("dialled %q", asked)
	}
}
