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
	"os"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// answerCap bounds what the judge reads of an answer.
const answerCap = 16 << 20

// ErrNoAnswer says that a server gave no HTTP answer: not one byte of one. The
// handshake failed, or the connection was ended first.
var ErrNoAnswer = errors.New("no HTTP answer")

// Client is one identity that calls a receiver.
type Client struct {
	// Address is the receiver's, as "127.0.0.1:<port>".
	Address string
	// Roots issued the receiver's certificate, which must be Server's byte for
	// byte (section 5.1).
	Roots  Authority
	Server Identity
	// Identity is the certificate the client shows; nil shows none.
	Identity *Identity
	// OldTLS makes a client that offers at most TLS 1.2.
	OldTLS bool
}

// Response is an HTTP answer.
type Response struct {
	Status int
	Header http.Header
	Body   []byte
}

// Describe is the answer in words, for a failure message.
func (r Response) Describe() string {
	return fmt.Sprintf("status %d, content type %q, body %.300q", r.Status, r.Header.Get("Content-Type"), r.Body)
}

// Conn is one connection to a receiver.
type Conn struct {
	conn      net.Conn
	secured   *tls.Conn
	br        *bufio.Reader
	heard     int // bytes the server sent over TLS
	handshake error
	method    string
}

type heard struct{ c *Conn }

func (h heard) Read(p []byte) (int, error) {
	n, err := h.c.secured.Read(p)
	h.c.heard += n
	return n, err
}

// Dial connects and performs the handshake. A server that cannot be reached
// fails the test; a handshake that fails is remembered, and the request that
// follows gets no answer.
func (c Client) Dial(t testing.TB) *Conn {
	t.Helper()
	conn, err := c.dial(t.Context())
	if err != nil {
		t.Fatalf("connect to the program at %s: %v", c.Address, err)
		return nil
	}
	t.Cleanup(conn.Disconnect)
	return conn
}

func (c Client) dial(ctx context.Context) (*Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, Wait)
	defer cancel()
	raw, err := (&net.Dialer{}).DialContext(ctx, "tcp", c.Address)
	if err != nil {
		return nil, err
	}
	if err := raw.SetDeadline(time.Now().Add(Wait)); err != nil {
		return nil, errors.Join(err, raw.Close())
	}
	conf := &tls.Config{
		MinVersion: tls.VersionTLS13,
		// X25519, and P-256, which every TLS 1.3 server supports (RFC 8446
		// section 9.1). A post-quantum key share would cost the judge, which the
		// race detector slows, several times as much at every connection.
		CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},
		RootCAs:          c.Roots.Pool(),
		ServerName:       Loopback,
		NextProtos:       []string{"http/1.1"},
		VerifyConnection: func(state tls.ConnectionState) error {
			if len(state.PeerCertificates) == 0 || !bytes.Equal(state.PeerCertificates[0].Raw, c.Server.DER) {
				return errors.New("the server shows another certificate than the one it was given")
			}
			return nil
		},
	}
	if c.OldTLS {
		conf.MinVersion, conf.MaxVersion = tls.VersionTLS12, tls.VersionTLS12
	}
	if c.Identity != nil {
		identity := c.Identity.TLS()
		// The certificate is shown whatever authorities the server names.
		conf.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			return &identity, nil
		}
	}
	conn := &Conn{conn: raw, secured: tls.Client(raw, conf)}
	conn.handshake = conn.secured.HandshakeContext(ctx)
	conn.br = bufio.NewReader(heard{conn})
	return conn, nil
}

// SendWindow limits what the connection may hold that the server has not
// taken, so that sending far more than that shows the server is reading.
func (c *Conn) SendWindow(bytes int) error {
	tcp, ok := c.conn.(*net.TCPConn)
	if !ok {
		return errors.New("not a TCP connection")
	}
	return tcp.SetWriteBuffer(bytes)
}

// Disconnect ends the connection.
func (c *Conn) Disconnect() {
	_ = c.conn.Close() // closing twice is the only failure
}

// Head writes the head of a request. A negative length declares none.
func (c *Conn) Head(method, target, contentType string, length int64, extra ...string) error {
	c.method = method
	if c.handshake != nil {
		return c.handshake
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n", method, target, c.conn.RemoteAddr())
	if contentType != "" {
		b.WriteString("Content-Type: " + contentType + "\r\n")
	}
	if length >= 0 {
		b.WriteString("Content-Length: " + strconv.FormatInt(length, 10) + "\r\n")
	}
	for _, line := range extra {
		b.WriteString(line + "\r\n")
	}
	b.WriteString("\r\n")
	_, err := io.WriteString(c.secured, b.String())
	return err
}

// Write sends bytes of the body.
func (c *Conn) Write(body []byte) error {
	if c.handshake != nil {
		return c.handshake
	}
	_, err := c.secured.Write(body)
	return err
}

// CloseWrite closes the client's side for writing: nothing more of the body
// will come.
func (c *Conn) CloseWrite() error {
	if c.handshake != nil {
		return c.handshake
	}
	return c.secured.CloseWrite()
}

// Continue waits for the server to ask for the body, after a head that said
// "Expect: 100-continue".
func (c *Conn) Continue() error {
	if c.handshake != nil {
		return c.handshake
	}
	line, err := c.br.ReadString('\n')
	if err != nil {
		return err
	}
	if !strings.HasPrefix(line, "HTTP/1.1 100 ") {
		return fmt.Errorf("the server answered %q instead of asking for the body", line)
	}
	for {
		line, err = c.br.ReadString('\n')
		if err != nil {
			return err
		}
		if line == "\r\n" {
			return nil
		}
	}
}

// Response reads the answer. It returns an error that is ErrNoAnswer if the
// server sent nothing before it ended the connection or refused the handshake.
func (c *Conn) Response() (Response, error) {
	if c.handshake != nil {
		var timeout net.Error
		if errors.As(c.handshake, &timeout) && timeout.Timeout() {
			return Response{}, fmt.Errorf("the handshake: %w", c.handshake)
		}
		return Response{}, fmt.Errorf("%w: %w", ErrNoAnswer, c.handshake)
	}
	for {
		response, err := http.ReadResponse(c.br, &http.Request{Method: c.method})
		if err != nil {
			return Response{}, c.unanswered(err)
		}
		if response.StatusCode >= 100 && response.StatusCode < 200 {
			if err := response.Body.Close(); err != nil {
				return Response{}, fmt.Errorf("reading the answer: %w", err)
			}
			continue
		}
		body, err := io.ReadAll(io.LimitReader(response.Body, answerCap+1))
		closeErr := response.Body.Close()
		switch {
		case err != nil:
			return Response{}, fmt.Errorf("reading the answer's body: %w", err)
		case len(body) > answerCap:
			return Response{}, errors.New("the answer's body is longer than the judge reads")
		case closeErr != nil && !errors.Is(closeErr, syscall.ECONNRESET):
			return Response{}, fmt.Errorf("reading the answer's body: %w", closeErr)
		}
		return Response{Status: response.StatusCode, Header: response.Header, Body: body}, nil
	}
}

// unanswered says why no answer could be read: nothing at all came, or what
// came is no answer. Waiting in vain is not a refusal.
func (c *Conn) unanswered(err error) error {
	if c.heard == 0 && !errors.Is(err, os.ErrDeadlineExceeded) {
		return fmt.Errorf("%w: %w", ErrNoAnswer, err)
	}
	return fmt.Errorf("reading the answer: %w", err)
}

// Send writes one whole request while it reads the answer, which a server may
// give before it has read the body, and closes the connection.
func (c *Conn) Send(method, target, contentType string, body []byte) (Response, error) {
	defer c.Disconnect()
	length := int64(len(body))
	if body == nil && (method == http.MethodGet || method == http.MethodHead) {
		length = -1
	}
	written := make(chan error, 1)
	if err := c.Head(method, target, contentType, length); err != nil {
		written <- err
	} else {
		go func() { written <- c.Write(slices.Clip(body)) }()
	}
	response, err := c.Response()
	c.Disconnect()
	// A server may stop reading a body it refuses, so a failed write says
	// nothing by itself; it is added to why no answer came.
	if failed := <-written; failed != nil && err != nil {
		err = errors.Join(err, fmt.Errorf("writing the request: %w", failed))
	}
	return response, err
}

// Exchange connects, sends one request and returns the answer. It fails no
// test, so that a handler of the judge's server may call a receiver with it.
func (c Client) Exchange(ctx context.Context, method, target, contentType string, body []byte) (Response, error) {
	conn, err := c.dial(ctx)
	if err != nil {
		return Response{}, err
	}
	return conn.Send(method, target, contentType, body)
}

// Do connects, sends one request and returns the answer.
func (c Client) Do(t testing.TB, method, target, contentType string, body []byte) (Response, error) {
	t.Helper()
	return c.Dial(t).Send(method, target, contentType, body)
}
