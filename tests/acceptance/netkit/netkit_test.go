package netkit_test

import (
	"bytes"
	"crypto/x509"
	"errors"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/netkit"
)

// pair is a server that accepts one client certificate, and that client.
type pair struct {
	ca               netkit.Authority
	server, accepted netkit.Identity
}

func newPair(t testing.TB) pair {
	t.Helper()
	ca := netkit.NewAuthority(t, "test CA")
	return pair{ca: ca, server: ca.Server(t), accepted: ca.Client(t, "gateway")}
}

func (p pair) serve(t testing.TB, change func(*netkit.ServerConfig)) *netkit.Server {
	t.Helper()
	config := netkit.ServerConfig{
		Identity: p.server, Clients: p.ca, Pinned: []netkit.Identity{p.accepted},
		Handle: func(x *netkit.Exchange) {
			body, err := x.ReadAll()
			if err != nil {
				return
			}
			// The answer echoes the body.
			if err := x.Reply(netkit.Answer{Status: 200, ContentType: "text/x-echo", Body: body}); err != nil {
				return
			}
		},
	}
	if change != nil {
		change(&config)
	}
	return netkit.Serve(t, config)
}

func (p pair) client(t testing.TB, s *netkit.Server) netkit.Client {
	t.Helper()
	address, err := url.Parse(s.URL)
	if err != nil {
		t.Fatal(err)
	}
	return netkit.Client{Address: address.Host, Roots: p.ca, Server: p.server, Identity: &p.accepted}
}

func TestAPinnedPairTalks(t *testing.T) {
	t.Parallel()
	p := newPair(t)
	s := p.serve(t, nil)
	body := bytes.Repeat([]byte("synthetic "), 100000)
	response, err := p.client(t, s).Do(t, "POST", "/v1/x?y=%20", "application/octet-stream", body)
	if err != nil {
		t.Fatal(err)
	}
	if response.Status != 200 || response.Header.Get("Content-Type") != "text/x-echo" ||
		!bytes.Equal(response.Body, body) {
		t.Fatalf("%v", response.Describe())
	}
	requests := s.Requests(t)
	if len(requests) != 1 {
		t.Fatalf("%d requests", len(requests))
	}
	r := requests[0]
	if r.Method != "POST" || r.Target != "/v1/x?y=%20" || r.Proto != "HTTP/1.1" || !r.Complete || r.Chunked ||
		r.ContentLength != int64(len(body)) || !bytes.Equal(r.Body, body) || !bytes.Equal(r.Client, p.accepted.DER) ||
		r.Header.Get("Content-Type") != "application/octet-stream" {
		t.Fatalf("%s %s %s complete %v chunked %v length %d, %d bytes", r.Method, r.Target, r.Proto, r.Complete,
			r.Chunked, r.ContentLength, len(r.Body))
	}
	get, err := p.client(t, s).Do(t, "GET", "/v1/receipts", "", nil)
	if err != nil || get.Status != 200 || len(get.Body) != 0 {
		t.Fatalf("%v %v", get.Describe(), err)
	}
	if requests = s.Requests(t); len(requests) != 2 || requests[1].ContentLength != -1 {
		t.Fatalf("a request without a body: %+v", requests)
	}
}

func TestWhoIsRefused(t *testing.T) {
	t.Parallel()
	p := newPair(t)
	s := p.serve(t, nil)
	other := netkit.NewAuthority(t, "another CA")
	good := p.client(t, s)
	for name, change := range map[string]func(*netkit.Client){
		"no certificate": func(c *netkit.Client) { c.Identity = nil },
		"the same subject, not pinned": func(c *netkit.Client) {
			i := p.ca.Client(t, "gateway")
			c.Identity = &i
		},
		"another CA": func(c *netkit.Client) {
			i := other.Client(t, "gateway")
			c.Identity = &i
		},
		"at most TLS 1.2":                   func(c *netkit.Client) { c.OldTLS = true },
		"another server certificate pinned": func(c *netkit.Client) { c.Server = p.ca.Server(t) },
		"another root":                      func(c *netkit.Client) { c.Roots = other },
	} {
		c := good
		change(&c)
		response, err := c.Do(t, "POST", "/", "a/b", []byte("body"))
		if !errors.Is(err, netkit.ErrNoAnswer) {
			t.Errorf("%s: %v, %v", name, response.Describe(), err)
		}
	}
	s.Silent(t, "no refused client reaches the handler")
}

func TestWhatAClientRefuses(t *testing.T) {
	t.Parallel()
	p := newPair(t)
	other := netkit.NewAuthority(t, "another CA")
	for name, c := range map[string]struct {
		identity netkit.Identity
		pinned   netkit.Identity
	}{
		"another host": {identity: p.ca.Server(t, netkit.OnlyAddress("127.0.0.2"))},
		"expired":      {identity: p.ca.Server(t, netkit.Expired())},
		"another CA":   {identity: other.Server(t)},
		"not pinned":   {identity: p.ca.Server(t), pinned: p.server},
	} {
		s := p.serve(t, func(config *netkit.ServerConfig) { config.Identity = c.identity })
		client := p.client(t, s)
		client.Server = c.identity
		if c.pinned.DER != nil {
			client.Server = c.pinned
		}
		if _, err := client.Do(t, "GET", "/", "", nil); !errors.Is(err, netkit.ErrNoAnswer) {
			t.Errorf("%s: %v", name, err)
		}
		s.Silent(t, name)
	}
	old := p.serve(t, func(config *netkit.ServerConfig) { config.OldTLS = true })
	if _, err := p.client(t, old).Do(t, "GET", "/", "", nil); !errors.Is(err, netkit.ErrNoAnswer) {
		t.Errorf("a TLS 1.2 server: %v", err)
	}
	old.Silent(t, "a TLS 1.2 server")
	// It does answer a client that offers TLS 1.2, so what refuses it is the
	// version.
	older := p.client(t, old)
	older.OldTLS = true
	if response, err := older.Do(t, "GET", "/", "", nil); err != nil || response.Status != 200 {
		t.Errorf("a TLS 1.2 client at a TLS 1.2 server: %v %v", response.Describe(), err)
	}
}

func TestNamesOfAServerCertificate(t *testing.T) {
	t.Parallel()
	ca := netkit.NewAuthority(t, "a CA")
	for _, names := range [][]string{nil, {netkit.LowDropName}, {netkit.HighDropName, netkit.LowDropName}} {
		c, err := x509.ParseCertificate(ca.Server(t, netkit.Names(names...)).DER)
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(c.DNSNames, names) || len(c.IPAddresses) != 1 || c.IPAddresses[0].String() != netkit.Loopback {
			t.Errorf("%q: the certificate has the names %q and the addresses %v", names, c.DNSNames, c.IPAddresses)
		}
	}
}

func TestHangupRefusedAndUntouched(t *testing.T) {
	t.Parallel()
	p := newPair(t)
	hangup := p.serve(t, func(config *netkit.ServerConfig) { config.Hangup = true })
	if _, err := p.client(t, hangup).Do(t, "GET", "/", "", nil); !errors.Is(err, netkit.ErrNoAnswer) {
		t.Errorf("a server that hangs up: %v", err)
	}
	hangup.Silent(t, "a server that hangs up")
	if verdict := fails(t, func(r testing.TB) { hangup.Untouched(r, "touched") }); !strings.Contains(verdict,
		"no connection may be made") {
		t.Errorf("a server that was connected to: %q", verdict)
	}
	unused := p.serve(t, nil)
	unused.Untouched(t, "unused")
	unused.Untouched(t, "settling does not count as a connection")
	address := netkit.RefusedURL(t)
	if !strings.HasPrefix(address, "https://127.0.0.1:") {
		t.Fatalf("%q", address)
	}
}

func TestSilentFails(t *testing.T) {
	t.Parallel()
	p := newPair(t)
	s := p.serve(t, nil)
	if _, err := p.client(t, s).Do(t, "GET", "/", "", nil); err != nil {
		t.Fatal(err)
	}
	if verdict := fails(t, func(r testing.TB) { s.Silent(r, "heard") }); !strings.Contains(verdict,
		"nothing may be sent") {
		t.Errorf("%q", verdict)
	}
}

func TestPartOfABody(t *testing.T) {
	t.Parallel()
	p := newPair(t)
	read := make(chan struct{})
	s := p.serve(t, func(config *netkit.ServerConfig) {
		config.Handle = func(x *netkit.Exchange) {
			if err := x.Read(5); err != nil {
				return
			}
			close(read)
			x.AwaitClose()
		}
	})
	conn := p.client(t, s).Dial(t)
	if err := conn.Head("POST", "/", "a/b", 100, "Expect: 100-continue"); err != nil {
		t.Fatal(err)
	}
	if err := conn.Continue(); err != nil {
		t.Fatal(err)
	}
	if err := conn.Write([]byte("0123456789")); err != nil {
		t.Fatal(err)
	}
	<-read
	conn.Disconnect()
	requests := s.Requests(t)
	if len(requests) != 1 || requests[0].Complete || string(requests[0].Body) != "01234" {
		t.Fatalf("%+v", requests)
	}
}

func TestABodyThatStops(t *testing.T) {
	t.Parallel()
	p := newPair(t)
	s := p.serve(t, func(config *netkit.ServerConfig) {
		config.Handle = func(x *netkit.Exchange) {
			status := 200
			if _, err := x.ReadAll(); err != nil {
				status = 400
			}
			if err := x.Reply(netkit.Answer{Status: status}); err != nil {
				return
			}
		}
	})
	conn := p.client(t, s).Dial(t)
	if err := conn.Head("POST", "/", "a/b", 100); err != nil {
		t.Fatal(err)
	}
	if err := conn.Write([]byte("short")); err != nil {
		t.Fatal(err)
	}
	if err := conn.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	response, err := conn.Response()
	if err != nil || response.Status != 400 {
		t.Fatalf("%v %v", response.Describe(), err)
	}
}

func TestRedirectAndNoContent(t *testing.T) {
	t.Parallel()
	p := newPair(t)
	s := p.serve(t, func(config *netkit.ServerConfig) {
		config.Handle = func(x *netkit.Exchange) {
			answer := netkit.Answer{Status: 307, Location: "https://127.0.0.1:1/elsewhere"}
			if x.Request().Target == "/none" {
				answer = netkit.Answer{Status: 204, Body: []byte("not sent")}
			}
			if err := x.Reply(answer); err != nil {
				return
			}
		}
	})
	response, err := p.client(t, s).Do(t, "GET", "/", "", nil)
	if err != nil || response.Status != 307 || response.Header.Get("Location") != "https://127.0.0.1:1/elsewhere" {
		t.Fatalf("%v %v", response.Describe(), err)
	}
	response, err = p.client(t, s).Do(t, "GET", "/none", "", nil)
	if err != nil || response.Status != 204 || len(response.Body) != 0 {
		t.Fatalf("%v %v", response.Describe(), err)
	}
}
