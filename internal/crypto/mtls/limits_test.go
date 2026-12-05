package mtls

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"testing"
	"time"
)

// serveServer runs s on a listener in memory until the test ends.
func serveServer(t *testing.T, s *Server, handler http.Handler) *memory {
	t.Helper()
	m := newMemory()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx, m, handler) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("Serve: %v", err)
		}
	})
	return m
}

// untilClosed reads from c until it fails. It fails the test if the connection
// is still open when patience runs out.
func untilClosed(t *testing.T, c net.Conn) {
	t.Helper()
	// The server may have closed the connection already, which is what is
	// waited for here; a pipe closed that way takes no deadline.
	err := c.SetReadDeadline(time.Now().Add(patience))
	if errors.Is(err, io.ErrClosedPipe) {
		return
	}
	if err != nil {
		t.Fatalf("deadline: %v", err)
	}
	if _, err := io.Copy(io.Discard, c); errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("the server kept the connection open for %v", patience)
	}
}

// A connection that does not finish its handshake is closed by the package's
// own deadline, whatever net/http does about its header.
func TestAHandshakeThatStallsIsClosedAtItsDeadline(t *testing.T) {
	for name, sent := range map[string][]byte{
		"nothing sent":                  nil,
		"the start of a record header":  {22, 3, 1, 0},
		"a record that is cut short":    {22, 3, 1, 0, 200, 1, 0, 0},
		"bytes that are no TLS at all":  []byte("GET / HTTP/1.1\r\n"),
		"a header with no ending blank": []byte("GET / HTTP/1.1\r\nHost: x\r\n"),
	} {
		t.Run(name, func(t *testing.T) {
			s, err := NewServer(HighDropName, newPKI(t).serverFiles())
			if err != nil {
				t.Fatalf("NewServer: %v", err)
			}
			s.handshakeTimeout = 50 * time.Millisecond
			m := serveServer(t, s, http.NotFoundHandler())
			c, err := m.dial(t.Context(), "tcp", "")
			if err != nil {
				t.Fatalf("dial: %v", err)
			}
			defer func() { _ = c.Close() }()
			if _, err := c.Write(sent); err != nil {
				t.Fatalf("write: %v", err)
			}
			untilClosed(t, c)
		})
	}
}

// No more than maxHandshakes connections are taken from the listener while
// their handshakes are unfinished; one that ends frees its place.
func TestOnlyAFewHandshakesRunAtOnce(t *testing.T) {
	p := newPKI(t)
	s, err := NewServer(HighDropName, p.serverFiles())
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	s.maxHandshakes = 2
	s.handshakeTimeout = 10 * patience // the deadline is not what frees a place here
	m := serveServer(t, s, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))

	idle := make([]net.Conn, 0, 2)
	for range 2 {
		c, err := m.dial(t.Context(), "tcp", "")
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		idle = append(idle, c)
	}
	defer func() {
		for _, c := range idle {
			_ = c.Close()
		}
	}()

	// A third is not taken while the two stall.
	blocked, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
	defer cancel()
	if c, err := m.dial(blocked, "tcp", ""); err == nil {
		_ = c.Close()
		t.Fatal("a third connection was taken while two handshakes were unfinished")
	} else if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("dial: %v", err)
	}

	// One that ends frees its place, and a client with a role certificate is served.
	if err := idle[0].Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	c, _ := newTestClient(t, testURL, p.clientFiles(), m.dial)
	if body, status, err := get(t, c); err != nil || status != 200 || body != "ok" {
		t.Fatalf("got %q, %d, %v", body, status, err)
	}
}

// A connection whose handshake is done no longer counts: with one place, a
// request that is being answered does not keep another from being served.
func TestAnAuthenticatedConnectionKeepsNoPlace(t *testing.T) {
	p := newPKI(t)
	s, err := NewServer(HighDropName, p.serverFiles())
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	s.maxHandshakes = 1
	inHandler, release := make(chan struct{}), make(chan struct{})
	m := serveServer(t, s, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/slow" {
			close(inHandler)
			<-release
		}
		_, _ = io.WriteString(w, "ok")
	}))

	slow, _ := newTestClient(t, testURL, p.clientFiles(), m.dial)
	answered := make(chan error, 1)
	go func() {
		request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, slow.URL()+"/slow", nil)
		if err != nil {
			answered <- err
			return
		}
		response, err := slow.Do(request)
		if err == nil {
			err = response.Body.Close()
		}
		answered <- err
	}()
	<-inHandler

	fast, _ := newTestClient(t, testURL, p.clientFiles(), m.dial)
	if body, status, err := get(t, fast); err != nil || status != 200 || body != "ok" {
		t.Fatalf("got %q, %d, %v", body, status, err)
	}
	close(release)
	if err := <-answered; err != nil {
		t.Fatalf("the slow request: %v", err)
	}
}

// The limits a server starts with are set, and are not the ones net/http would
// have applied.
func TestAServerStartsWithLimits(t *testing.T) {
	s, err := NewServer(HighDropName, newPKI(t).serverFiles())
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	if s.maxHandshakes <= 0 || s.handshakeTimeout <= 0 {
		t.Fatalf("limits %d and %v", s.maxHandshakes, s.handshakeTimeout)
	}
	if s.handshakeTimeout >= headerTimeout {
		t.Errorf("a handshake may take %v, no less than the header's %v", s.handshakeTimeout, headerTimeout)
	}
}
