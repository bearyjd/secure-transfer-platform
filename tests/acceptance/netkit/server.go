package netkit

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strconv"
	"sync"
	"syscall"
	"testing"
	"time"
)

// Wait is how long the judge waits for one thing on a connection or from a
// server (docs/ACCEPTANCE.md sections 2.2 and 7.1 allow 60 seconds).
const Wait = 60 * time.Second

// bodyCap bounds what the judge reads of a body.
const bodyCap = 128 << 20

// ServerConfig says how the judge's server behaves.
type ServerConfig struct {
	// Identity is the certificate the server presents.
	Identity Identity
	// Clients issues the client certificates it requires, and Pinned are the
	// only certificates it accepts of them, as a receiver does (section 5.1).
	Clients Authority
	Pinned  []Identity
	// OldTLS makes a server that offers at most TLS 1.2.
	OldTLS bool
	// Hangup closes every connection as soon as it is made.
	Hangup bool
	// Handle answers one request. The connection is closed when it returns. It
	// runs on a goroutine of the server's, so it may not call Fatal.
	Handle func(x *Exchange)
}

// Request is what arrived of one request.
type Request struct {
	// Method and Target are those of the request line, the target as it was
	// written.
	Method, Target string
	Proto          string
	Header         http.Header
	// ContentLength is the declared length, -1 if none was declared.
	ContentLength int64
	Chunked       bool
	// Client is the client's certificate.
	Client []byte
	// Body is what the server read of the body, and Complete whether that was
	// all of it.
	Body     []byte
	Complete bool
}

// Server is the judge's server, listening on the loopback address.
type Server struct {
	// URL is the server's address as a client program is given it.
	URL string

	config   ServerConfig
	tls      *tls.Config
	listener net.Listener

	mu          sync.Mutex
	changed     chan struct{} // closed and replaced whenever something changes
	requests    []*Request
	connections int
	active      map[net.Conn]bool
	accepted    map[string]bool // the remote addresses seen
	appBytes    int
	closed      bool
	handlers    sync.WaitGroup
}

// Serve starts a server. It is closed when the test ends.
func Serve(t testing.TB, config ServerConfig) *Server {
	t.Helper()
	listener, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", Loopback+":0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	pinned := make([][]byte, len(config.Pinned))
	for i, p := range config.Pinned {
		pinned[i] = p.DER
	}
	conf := &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{config.Identity.TLS()},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    config.Clients.Pool(),
		NextProtos:   []string{"http/1.1"},
		VerifyConnection: func(state tls.ConnectionState) error {
			if len(state.PeerCertificates) == 0 || !slices.ContainsFunc(pinned, func(der []byte) bool {
				return bytes.Equal(der, state.PeerCertificates[0].Raw)
			}) {
				return errors.New("not a pinned client certificate")
			}
			return nil
		},
	}
	if config.OldTLS {
		conf.MinVersion, conf.MaxVersion = tls.VersionTLS12, tls.VersionTLS12
	}
	s := &Server{
		URL:    "https://" + listener.Addr().String(),
		config: config, tls: conf, listener: listener,
		changed: make(chan struct{}), active: map[net.Conn]bool{}, accepted: map[string]bool{},
	}
	s.handlers.Go(s.acceptAll)
	t.Cleanup(s.Shutdown)
	return s
}

// notify tells whoever waits that something changed. The lock is held.
func (s *Server) notify() {
	close(s.changed)
	s.changed = make(chan struct{})
}

func (s *Server) acceptAll() {
	for {
		conn, err := s.listener.Accept()
		if err != nil {
			return // the listener is closed
		}
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			_ = conn.Close() // nothing is done with a connection that came too late
			return
		}
		s.connections++
		s.active[conn] = true
		s.accepted[conn.RemoteAddr().String()] = true
		s.notify()
		s.mu.Unlock()
		s.handlers.Go(func() { s.serve(conn) })
	}
}

func (s *Server) serve(conn net.Conn) {
	defer func() {
		_ = conn.Close() // the peer may have closed it already
		s.mu.Lock()
		defer s.mu.Unlock()
		delete(s.active, conn)
		s.notify()
	}()
	if s.config.Hangup {
		return
	}
	if err := conn.SetDeadline(time.Now().Add(Wait)); err != nil {
		return
	}
	secured := tls.Server(conn, s.tls)
	ctx, cancel := context.WithTimeout(context.Background(), Wait)
	defer cancel()
	if err := secured.HandshakeContext(ctx); err != nil {
		return // a client that refuses the server, or one the server refuses
	}
	br := bufio.NewReader(&counted{s: s, r: secured})
	request, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	record := &Request{
		Method: request.Method, Target: request.RequestURI, Proto: request.Proto, Header: request.Header.Clone(),
		ContentLength: request.ContentLength, Chunked: len(request.TransferEncoding) > 0,
	}
	if request.Header.Get("Content-Length") == "" && request.ContentLength == 0 {
		record.ContentLength = -1
	}
	if peers := secured.ConnectionState().PeerCertificates; len(peers) > 0 {
		record.Client = bytes.Clone(peers[0].Raw)
	}
	x := &Exchange{s: s, conn: secured, br: br, request: request, record: record}
	s.mu.Lock()
	s.requests = append(s.requests, record)
	s.notify()
	s.mu.Unlock()
	if s.config.Handle != nil {
		s.config.Handle(x)
	}
	// An orderly end: the answer, if any, reaches the client before the
	// connection goes.
	_ = secured.CloseWrite() // the peer may be gone
}

// counted counts the application bytes that arrive from clients.
type counted struct {
	s *Server
	r io.Reader
}

func (c *counted) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	if n > 0 {
		c.s.mu.Lock()
		c.s.appBytes += n
		c.s.mu.Unlock()
	}
	return n, err
}

// Shutdown stops the server and waits for its goroutines.
func (s *Server) Shutdown() {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	_ = s.listener.Close() // closing twice is the only failure
	for conn := range s.active {
		_ = conn.Close() // ending a test ends its connections
	}
	s.mu.Unlock()
	s.handlers.Wait()
}

// until waits until done holds, which it is asked with the lock held.
func (s *Server) until(done func() bool) error {
	ctx, cancel := context.WithTimeout(context.Background(), Wait)
	defer cancel()
	for {
		s.mu.Lock()
		ok, changed := done(), s.changed
		s.mu.Unlock()
		if ok {
			return nil
		}
		select {
		case <-changed:
		case <-ctx.Done():
			return fmt.Errorf("the judge's server still waits after %s", Wait)
		}
	}
}

// Settle waits until every connection made to the server before now has been
// dealt with. A test calls it after a client program has ended, so that what
// that program sent has arrived. It must not be called while a client that is
// still running holds a connection.
//
// Connections are accepted in the order they are made, so once a connection the
// judge makes now has been accepted, every earlier one has been too.
func (s *Server) Settle(t testing.TB) {
	t.Helper()
	if err := s.settle(t.Context()); err != nil {
		t.Fatalf("%v", err)
	}
}

func (s *Server) settle(ctx context.Context) error {
	s.mu.Lock()
	closed := s.closed
	s.mu.Unlock()
	if closed {
		return nil
	}
	conn, err := (&net.Dialer{Timeout: Wait}).DialContext(context.WithoutCancel(ctx), "tcp", s.listener.Addr().String())
	if err != nil {
		return fmt.Errorf("settle the judge's server: %w", err)
	}
	mine := conn.LocalAddr().String()
	err = s.until(func() bool { return s.accepted[mine] })
	if closeErr := conn.Close(); closeErr != nil && err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if err := s.until(func() bool { return len(s.active) == 0 }); err != nil {
		return err
	}
	// The judge's own connection is not one of a client's.
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.accepted, mine)
	s.connections--
	return nil
}

// Requests settles the server and returns every request that has arrived, in
// the order they arrived.
func (s *Server) Requests(t testing.TB) []Request {
	t.Helper()
	s.Settle(t)
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Request, len(s.requests))
	for i, r := range s.requests {
		out[i] = *r
		out[i].Body = bytes.Clone(r.Body)
		out[i].Header = r.Header.Clone()
	}
	return out
}

// Silent settles the server and fails the test unless no byte of any request
// has ever arrived: a client that refuses the server sends none.
func (s *Server) Silent(t testing.TB, label string) {
	t.Helper()
	requests := s.Requests(t)
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(requests) != 0 || s.appBytes != 0 {
		t.Fatalf("%s: nothing may be sent to this server, but %d request(s) and %d byte(s) arrived",
			label, len(requests), s.appBytes)
	}
}

// Untouched settles the server and fails the test unless nothing ever
// connected to it.
func (s *Server) Untouched(t testing.TB, label string) {
	t.Helper()
	s.Silent(t, label)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.connections != 0 {
		t.Fatalf("%s: no connection may be made to this server, but %d were", label, s.connections)
	}
}

// Exchange is one request being answered.
type Exchange struct {
	s       *Server
	conn    *tls.Conn
	br      *bufio.Reader
	request *http.Request
	record  *Request
	started bool
}

// Request is what has arrived so far.
func (x *Exchange) Request() Request {
	x.s.mu.Lock()
	defer x.s.mu.Unlock()
	r := *x.record
	r.Body = bytes.Clone(x.record.Body)
	return r
}

// proceed asks a client that waits for it to send its body.
func (x *Exchange) proceed() error {
	if x.started {
		return nil
	}
	x.started = true
	if x.request.Header.Get("Expect") == "" {
		return nil
	}
	_, err := io.WriteString(x.conn, "HTTP/1.1 100 Continue\r\n\r\n")
	return err
}

// Read reads at most n more bytes of the body, and all of them unless the body
// or the connection ends first.
func (x *Exchange) Read(n int) error {
	if err := x.proceed(); err != nil {
		return err
	}
	chunk := make([]byte, min(n, 32<<10))
	for n > 0 {
		got, err := x.request.Body.Read(chunk[:min(n, len(chunk))])
		n -= got
		x.s.mu.Lock()
		x.record.Body = append(x.record.Body, chunk[:got]...)
		whole := x.request.ContentLength >= 0 && int64(len(x.record.Body)) == x.request.ContentLength
		if whole || errors.Is(err, io.EOF) {
			x.record.Complete = true
		}
		complete := x.record.Complete
		x.s.notify()
		x.s.mu.Unlock()
		if complete {
			return nil
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// ReadAll reads the whole body and returns it.
func (x *Exchange) ReadAll() ([]byte, error) {
	if err := x.Read(bodyCap); err != nil {
		return nil, err
	}
	r := x.Request()
	if !r.Complete {
		return nil, errors.New("the body did not end")
	}
	return r.Body, nil
}

// Answer is a response the judge's server gives.
type Answer struct {
	Status int
	// ContentType is left out when empty.
	ContentType string
	Body        []byte
	// Location is that of a redirect, left out when empty.
	Location string
}

// Reply sends the answer.
func (x *Exchange) Reply(a Answer) error {
	var b bytes.Buffer
	fmt.Fprintf(&b, "HTTP/1.1 %d %s\r\nConnection: close\r\n", a.Status, http.StatusText(a.Status))
	if a.ContentType != "" {
		fmt.Fprintf(&b, "Content-Type: %s\r\n", a.ContentType)
	}
	if a.Location != "" {
		fmt.Fprintf(&b, "Location: %s\r\n", a.Location)
	}
	if a.Status != http.StatusNoContent {
		b.WriteString("Content-Length: " + strconv.Itoa(len(a.Body)) + "\r\n")
	}
	b.WriteString("\r\n")
	if a.Status != http.StatusNoContent {
		b.Write(a.Body)
	}
	_, err := x.conn.Write(b.Bytes())
	return err
}

// AwaitClose reads and drops what still arrives until the client closes the
// connection or is killed. A handler that never answers ends with it.
func (x *Exchange) AwaitClose() {
	// How the connection ends does not matter: it is over either way.
	_, _ = io.Copy(io.Discard, x.br)
}

// RefusedURL is an address where nothing listens until the test ends: a
// connection to it is refused. The port is held, so nothing else can take it.
func RefusedURL(t testing.TB) string {
	t.Helper()
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("a socket: %v", err)
	}
	t.Cleanup(func() {
		if err := syscall.Close(fd); err != nil {
			t.Errorf("close the socket: %v", err)
		}
	})
	if err := syscall.Bind(fd, &syscall.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}}); err != nil {
		t.Fatalf("bind a socket: %v", err)
	}
	address, err := syscall.Getsockname(fd)
	if err != nil {
		t.Fatalf("the socket's address: %v", err)
	}
	v4, ok := address.(*syscall.SockaddrInet4)
	if !ok {
		t.Fatalf("the socket's address is %T", address)
	}
	return "https://" + net.JoinHostPort(Loopback, strconv.Itoa(v4.Port))
}
