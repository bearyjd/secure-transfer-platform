package mtls

// Certificates are made at test time. Connections are pipes in memory: nothing
// here listens or dials.

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const (
	testAuthority = "127.0.0.1:8443"
	testURL       = "https://" + testAuthority
	// An address of the range that RFC 5737 sets aside for documentation: not a
	// loopback one. Nothing is dialled; connections are pipes in memory.
	remoteAddress = "192.0.2.10"
	remoteURL     = "https://" + remoteAddress + ":8443"
)

// identity is a certificate and its key, as files and as the library takes
// them.
type identity struct {
	cert, key []byte // PEM
	tls       tls.Certificate
}

// ca is a certificate authority made for one test.
type ca struct {
	identity
	parsed *x509.Certificate
}

func newKey(t testing.TB) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	return key
}

func template(t testing.TB, name string) *x509.Certificate {
	t.Helper()
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		t.Fatalf("serial number: %v", err)
	}
	return &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: name},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
}

func pemBlock(kind string, der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der})
}

// certify makes a certificate for key, signed by the parent's key.
func certify(t testing.TB, tmpl, parent *x509.Certificate, key *ecdsa.PrivateKey, signer any) identity {
	t.Helper()
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, key.Public(), signer)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	return identity{
		cert: pemBlock("CERTIFICATE", der),
		key:  pemBlock("PRIVATE KEY", pkcs8),
		tls:  tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key},
	}
}

func newCA(t testing.TB, changes ...func(*x509.Certificate)) ca {
	t.Helper()
	tmpl := template(t, "test authority")
	tmpl.IsCA, tmpl.BasicConstraintsValid = true, true
	tmpl.KeyUsage = x509.KeyUsageCertSign
	for _, change := range changes {
		change(tmpl)
	}
	key := newKey(t)
	made := certify(t, tmpl, tmpl, key, key)
	parsed, err := x509.ParseCertificate(made.tls.Certificate[0])
	if err != nil {
		t.Fatalf("parse authority: %v", err)
	}
	return ca{identity: made, parsed: parsed}
}

func (a ca) issueFor(t testing.TB, key *ecdsa.PrivateKey, tmpl *x509.Certificate) identity {
	t.Helper()
	return certify(t, tmpl, a.parsed, key, a.tls.PrivateKey)
}

// server issues a certificate as ACCEPTANCE.md section 5.2 describes a
// server's, naming HIGH-DROP as well, then applies the changes.
func (a ca) server(t testing.TB, changes ...func(*x509.Certificate)) identity {
	t.Helper()
	tmpl := template(t, "test server")
	tmpl.IPAddresses = []net.IP{net.IPv4(127, 0, 0, 1)}
	tmpl.DNSNames = []string{string(HighDropName)}
	tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	for _, change := range changes {
		change(tmpl)
	}
	return a.issueFor(t, newKey(t), tmpl)
}

// roleAt supplies the synthetic role URI independently of the production reader.
func roleAt(drop DropName) func(*x509.Certificate) {
	return func(c *x509.Certificate) {
		side := map[DropName]string{HighDropName: "high", LowDropName: "low"}[drop]
		c.URIs = []*url.URL{{Scheme: "urn", Opaque: "stp:synthetic:drop:" + side}}
	}
}

// client issues a role certificate for HIGH-DROP unless a change overrides it.
func (a ca) client(t testing.TB, changes ...func(*x509.Certificate)) identity {
	t.Helper()
	tmpl := template(t, "test client")
	roleAt(HighDropName)(tmpl)
	tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	for _, change := range changes {
		change(tmpl)
	}
	return a.issueFor(t, newKey(t), tmpl)
}

func expired(c *x509.Certificate) {
	c.NotBefore, c.NotAfter = time.Now().Add(-2*time.Hour), time.Now().Add(-time.Hour)
}

func notYetValid(c *x509.Certificate) {
	c.NotBefore, c.NotAfter = time.Now().Add(time.Hour), time.Now().Add(2*time.Hour)
}

func usage(u ...x509.ExtKeyUsage) func(*x509.Certificate) {
	return func(c *x509.Certificate) { c.ExtKeyUsage = u }
}

// emptyUsage gives a certificate an extended key usage extension that is
// present and lists nothing, which the library's template cannot say: the value
// is an empty DER sequence.
func emptyUsage(c *x509.Certificate) {
	c.ExtKeyUsage, c.UnknownExtKeyUsage = nil, nil
	c.ExtraExtensions = append(c.ExtraExtensions, pkix.Extension{
		Id: asn1.ObjectIdentifier{2, 5, 29, 37}, Value: []byte{0x30, 0x00},
	})
}

// intermediate issues, under a, the certificate of another authority for key,
// then applies the changes. Two of one key are two certificates of one
// authority.
func (a ca) intermediate(t testing.TB, key *ecdsa.PrivateKey, changes ...func(*x509.Certificate)) ca {
	t.Helper()
	tmpl := template(t, "intermediate")
	tmpl.IsCA, tmpl.BasicConstraintsValid = true, true
	tmpl.KeyUsage = x509.KeyUsageCertSign
	for _, change := range changes {
		change(tmpl)
	}
	made := a.issueFor(t, key, tmpl)
	parsed, err := x509.ParseCertificate(made.tls.Certificate[0])
	if err != nil {
		t.Fatalf("parse intermediate: %v", err)
	}
	return ca{identity: made, parsed: parsed}
}

// keyUsage gives a certificate a key usage extension with exactly this value,
// which the library's template cannot say for a usage of no bits.
func keyUsage(value ...byte) func(*x509.Certificate) {
	return func(c *x509.Certificate) {
		c.KeyUsage = 0
		c.ExtraExtensions = []pkix.Extension{{
			Id: asn1.ObjectIdentifier{2, 5, 29, 15}, Critical: true, Value: value,
		}}
	}
}

// authoritiesAlone returns certificate authorities' certificates of the shape
// that shape gives them, to be configured both as an authority and as the
// certificate a peer shows: one that signed itself, and others that did not.
func authoritiesAlone(t *testing.T, shape func(*x509.Certificate)) map[string]struct {
	identity
	accepted bool
} {
	t.Helper()
	authority := func(name string) *x509.Certificate {
		tmpl := template(t, name)
		tmpl.IsCA, tmpl.BasicConstraintsValid = true, true
		tmpl.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature
		shape(tmpl)
		return tmpl
	}
	someone := &x509.Certificate{Subject: pkix.Name{CommonName: "someone else"}}
	own, signed, other := newKey(t), newKey(t), newKey(t)
	self := authority("signed by itself")
	forged := authority("its own issuer by name")
	return map[string]struct {
		identity
		accepted bool
	}{
		"self-signed":                        {certify(t, self, self, own, own), true},
		"issued by another authority":        {newCA(t).issueFor(t, newKey(t), authority("intermediate")), false},
		"self-issued, signed by another key": {certify(t, forged, forged, signed, other), false},
		"signed by its own key under another issuer's name": {
			certify(t, authority("renamed"), someone, own, own), false},
	}
}

// statedUsages are the extended key usages of the cases below: whether each
// states the usage of side. otherSide is the usage of the other side.
func statedUsages(side, otherSide x509.ExtKeyUsage) map[string]struct {
	change func(*x509.Certificate)
	states bool
} {
	type c = struct {
		change func(*x509.Certificate)
		states bool
	}
	return map[string]c{
		"its side's":              {usage(side), true},
		"both sides'":             {usage(otherSide, side), true},
		"any purpose and its own": {usage(x509.ExtKeyUsageAny, side), true},
		"no usage":                {usage(), false},
		"any purpose alone":       {usage(x509.ExtKeyUsageAny), false},
		"any purpose and another": {usage(x509.ExtKeyUsageAny, otherSide), false},
		"the other side's":        {usage(otherSide), false},
		// An identifier of the range that RFC 5612 sets aside for examples.
		"an unknown usage alone": {func(t *x509.Certificate) {
			t.ExtKeyUsage = nil
			t.UnknownExtKeyUsage = []asn1.ObjectIdentifier{{1, 3, 6, 1, 4, 1, 32473, 1}}
		}, false},
	}
}

// named replaces a certificate's DNS names.
func named[S ~string](names ...S) func(*x509.Certificate) {
	return func(c *x509.Certificate) {
		c.DNSNames = nil
		for _, name := range names {
			c.DNSNames = append(c.DNSNames, string(name))
		}
	}
}

// wildcards returns DNS names with a "*", for a certificate of the drop own
// beside the other drop: those that cover the other drop's name, and those that
// do not.
func wildcards(own, other DropName) (covering, apart []string) {
	label, parent, _ := strings.Cut(string(other), ".")
	ownLabel, _, _ := strings.Cut(string(own), ".")
	covering = []string{
		"*." + parent, "*." + strings.ToUpper(parent), "*." + parent + ".", "*-drop." + parent,
		label[:1] + "*." + parent, "*" + label + "." + parent, label + ".*.invalid", label + ".synthetic.*", "*.*.*",
	}
	apart = []string{
		"*.test", "*.invalid", "*.drop." + parent, "*." + string(own), ownLabel[:3] + "*." + parent, "x*." + parent,
	}
	return covering, apart
}

func addresses(a ...string) func(*x509.Certificate) {
	return func(c *x509.Certificate) {
		c.IPAddresses = nil
		for _, s := range a {
			c.IPAddresses = append(c.IPAddresses, net.IP(netip.MustParseAddr(s).AsSlice()))
		}
	}
}

// pki is one set of identities of one authority.
type pki struct {
	ca                             ca
	server                         identity
	gateway, promotion, management identity
}

func newPKI(t testing.TB) pki {
	t.Helper()
	a := newCA(t)
	return pki{
		ca: a, server: a.server(t),
		gateway: a.client(t), promotion: a.client(t), management: a.client(t),
	}
}

func (p pki) clientFiles() ClientFiles {
	return ClientFiles{
		ServerCA: p.ca.cert, ServerCert: p.server.cert,
		ClientCert: p.gateway.cert, ClientKey: p.gateway.key,
	}
}

func (p pki) serverFiles() ServerFiles {
	return ServerFiles{
		Certificate: p.server.cert, Key: p.server.key, ClientCA: p.ca.cert,
		Roles: map[string][]byte{
			"gateway": p.gateway.cert, "promotion": p.promotion.cert, "management": p.management.cert,
		},
	}
}

// peer is the TLS configuration of a test's own client, with no pin.
func (p pki) peer(client ...tls.Certificate) *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS13,
		RootCAs:    pool(p.ca.parsed),
		ServerName: "127.0.0.1",
		NextProtos: []string{"http/1.1"},
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			if len(client) == 0 {
				return &tls.Certificate{}, nil
			}
			return &client[0], nil
		},
	}
}

// --- connections in memory

// buffered is one end of a pipe whose writes are queued, as a socket buffers
// them, so that two ends that write at once do not wait for each other.
type buffered struct {
	net.Conn
	mu     sync.Mutex
	queue  chan []byte
	closed bool
}

func buffer(c net.Conn) *buffered {
	b := &buffered{Conn: c, queue: make(chan []byte, 1024)}
	go func() {
		var failed bool
		for data := range b.queue {
			if !failed {
				_, err := c.Write(data)
				failed = err != nil
			}
		}
		_ = c.Close()
	}()
	return b
}

func (b *buffered) Write(data []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return 0, net.ErrClosed
	}
	b.queue <- bytes.Clone(data)
	return len(data), nil
}

func (b *buffered) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return nil
	}
	b.closed = true
	// The queue is still delivered, within this limit; reading ends at once.
	_ = b.Conn.SetWriteDeadline(time.Now().Add(30 * time.Second))
	_ = b.SetReadDeadline(time.Unix(1, 0))
	close(b.queue)
	return nil
}

// A queued write does not block, so it has no deadline. The deadline that
// crypto/tls sets as it closes must not drop what is still queued.
func (b *buffered) SetWriteDeadline(time.Time) error { return nil }
func (b *buffered) SetDeadline(t time.Time) error    { return b.SetReadDeadline(t) }

func pipe() (client, server net.Conn) {
	c, s := net.Pipe()
	return buffer(c), buffer(s)
}

// memory is a listener whose connections are pipes.
type memory struct {
	conns  chan net.Conn
	closed chan struct{}
	once   sync.Once
}

func newMemory() *memory {
	return &memory{conns: make(chan net.Conn), closed: make(chan struct{})}
}

func (m *memory) Accept() (net.Conn, error) {
	select {
	case c := <-m.conns:
		return c, nil
	case <-m.closed:
		return nil, net.ErrClosed
	}
}

func (m *memory) Close() error {
	m.once.Do(func() { close(m.closed) })
	return nil
}

func (m *memory) Addr() net.Addr { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 8443} }

func (m *memory) dial(ctx context.Context, _, _ string) (net.Conn, error) {
	client, server := pipe()
	select {
	case m.conns <- server:
		return client, nil
	case <-m.closed:
		return nil, net.ErrClosed
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// serve runs a Server on a listener in memory until the test ends.
func serve(t *testing.T, files ServerFiles, handler http.Handler) *memory {
	t.Helper()
	s, err := NewServer(HighDropName, files)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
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

// newTestClient returns a Client whose connections come from dial, and the
// count of the connections it opened.
func newTestClient(t *testing.T, url string, files ClientFiles,
	dial func(context.Context, string, string) (net.Conn, error)) (*Client, *atomic.Int32) {
	t.Helper()
	c, err := NewClient(url, HighDropName, files)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	dials := new(atomic.Int32)
	c.dial = func(ctx context.Context, network, address string) (net.Conn, error) {
		dials.Add(1)
		return dial(ctx, network, address)
	}
	return c, dials
}

// patience bounds a wait that ends at once unless something is wrong. It is far
// longer than anything here takes, so that it tells a hang from a slow host.
const patience = 20 * time.Second

// tap keeps the bytes that arrive on a connection, as they are on the wire.
type tap struct {
	net.Conn
	heard []byte
}

func (c *tap) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	c.heard = append(c.heard, b[:n]...)
	return n, err
}

// beyondRefusal reports what the bytes that a client sent hold beyond the start
// of a handshake and its refusal, whatever became of the handshake: a
// ClientHello, then at most a change of cipher spec and one alert. An alert is
// two bytes in the clear, and 19 encrypted: with the content type and a tag of
// 16 bytes. A certificate, a Finished or a request takes further records or
// longer ones, and bytes outside TLS are no record at all. No bytes at all are
// an error too, since then nothing was observed.
func beyondRefusal(wire []byte) error {
	const changeCipherSpec, alert, handshake, applicationData = 20, 21, 22, 23
	if len(wire) == 0 {
		return errors.New("nothing arrived")
	}
	alerts := 0
	for i := 0; len(wire) > 0; i++ {
		if len(wire) < 5 || len(wire) < 5+int(binary.BigEndian.Uint16(wire[3:5])) {
			return fmt.Errorf("after %d records, bytes that are no whole record: %q", i, wire)
		}
		kind, length := wire[0], int(binary.BigEndian.Uint16(wire[3:5]))
		switch {
		case i == 0 && kind == handshake:
		case i > 0 && kind == changeCipherSpec && length == 1:
		case i > 0 && alerts == 0 && (kind == alert && length == 2 || kind == applicationData && length == 19):
			alerts++
		default:
			return fmt.Errorf("record %d is of type %d and %d bytes", i, kind, length)
		}
		wire = wire[5+length:]
	}
	return nil
}

// seen is what a test's own server saw of one connection.
type seen struct {
	handshake error
	wire      []byte // every byte it received, as on the wire
	request   []byte // the application data it received, after a handshake
	peer      [][]byte
	resumed   bool
}

// rawServer is a server of the test's own, which accepts what a Server of this
// package would not. It reads one request without a body, answers with reply,
// and closes.
func rawServer(config *tls.Config, reply string) (func(context.Context, string, string) (net.Conn, error), <-chan seen) {
	results := make(chan seen, 16)
	return func(ctx context.Context, _, _ string) (net.Conn, error) {
		client, server := pipe()
		// The connection outlives the client's dialling.
		ctx = context.WithoutCancel(ctx)
		go func() {
			wire := &tap{Conn: server}
			conn := tls.Server(wire, config)
			var result seen
			result.handshake = conn.HandshakeContext(ctx)
			if result.handshake != nil {
				// What the client still sends, until it ends the connection.
				_ = server.SetReadDeadline(time.Now().Add(patience))
				_, _ = io.Copy(io.Discard, wire)
			} else {
				state := conn.ConnectionState()
				result.resumed = state.DidResume
				for _, c := range state.PeerCertificates {
					result.peer = append(result.peer, c.Raw)
				}
				chunk := make([]byte, 4096)
				for !bytes.Contains(result.request, []byte("\r\n\r\n")) {
					n, err := conn.Read(chunk)
					result.request = append(result.request, chunk[:n]...)
					if err != nil {
						break
					}
				}
				_, _ = io.WriteString(conn, reply) // the client's side is judged
			}
			_ = conn.Close()
			_ = server.Close()
			result.wire = wire.heard
			results <- result
		}()
		return client, nil
	}, results
}

func rawConfig(certificate tls.Certificate) *tls.Config {
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{certificate},
		ClientAuth:   tls.RequestClientCert,
	}
}

const okReply = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
