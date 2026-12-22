// Package netkit is the judge's side of the network of docs/ACCEPTANCE.md
// section 5: the certificates a test makes at test time, a server that plays a
// receiver and does what a test tells it to, and a client that plays the
// identities which call a receiver. It uses the standard library's
// cryptography, as AGENTS.md allows under tests/acceptance/, and loopback only.
//
// Its choices of key type, versions and certificate times are the ones of
// sections 5.1 and 5.2, which are provisional and need a person
// (docs/requests/T-005.md, items 1 and 2).
package netkit

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/url"
	"testing"
	"time"
)

// Loopback is the address every server of the tests listens on.
const Loopback = "127.0.0.1"

// The names of the two drops, which a drop's server certificate carries as a DNS
// subject alternative name (section 5.1). They are the judge's own copy, written
// from that file. Provisional, and for synthetic certificates only.
const (
	HighDropName = "high-drop.synthetic.invalid"
	LowDropName  = "low-drop.synthetic.invalid"
)

// Authority is a self-signed CA a test made.
type Authority struct {
	// PEM is the CA's certificate, as a --server-ca or --client-ca file holds it.
	PEM  []byte
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

// Identity is a certificate and its key.
type Identity struct {
	// PEM and KeyPEM are the certificate and its PKCS#8 key as the files of
	// section 5.3 hold them.
	PEM, KeyPEM []byte
	// DER is the certificate, which is what pins it.
	DER []byte
	key *ecdsa.PrivateKey
}

// TLS is the identity as a TLS configuration takes it.
func (i Identity) TLS() tls.Certificate {
	return tls.Certificate{Certificate: [][]byte{i.DER}, PrivateKey: i.key}
}

// Option changes one thing about a certificate that is made (section 5.2).
type Option func(*x509.Certificate)

// ForDrop sets the single synthetic role URI from section 5.1.
func ForDrop(t testing.TB, drop string) Option {
	t.Helper()
	var side string
	switch drop {
	case HighDropName:
		side = "high"
	case LowDropName:
		side = "low"
	default:
		t.Fatalf("unknown role drop %q", drop)
	}
	return func(c *x509.Certificate) {
		c.URIs = []*url.URL{{Scheme: "urn", Opaque: "stp:synthetic:drop:" + side}}
	}
}

// Expired makes a certificate whose validity ended an hour ago, having begun two
// days ago.
func Expired() Option {
	return func(c *x509.Certificate) {
		c.NotBefore = time.Now().Add(-48 * time.Hour)
		c.NotAfter = time.Now().Add(-time.Hour)
	}
}

// Names makes the names the only DNS names among the subject alternative names;
// with none, the certificate has no DNS name.
func Names(names ...string) Option {
	return func(c *x509.Certificate) { c.DNSNames = names }
}

// OnlyAddress makes the address the only IP address among the subject
// alternative names.
func OnlyAddress(address string) Option {
	return func(c *x509.Certificate) { c.IPAddresses = []net.IP{net.ParseIP(address)} }
}

func newKey(t testing.TB) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("make a TLS key: %v", err)
	}
	return key
}

// template is a certificate valid from an hour ago to a day from now, with a
// serial number of its own.
func template(t testing.TB, name string, options []Option) *x509.Certificate {
	t.Helper()
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		t.Fatalf("make a serial number: %v", err)
	}
	c := &x509.Certificate{
		SerialNumber: serial.Add(serial, big.NewInt(1)),
		Subject:      pkix.Name{CommonName: name},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
	for _, option := range options {
		option(c)
	}
	return c
}

func encodeCertificate(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// NewAuthority makes a CA.
func NewAuthority(t testing.TB, name string) Authority {
	t.Helper()
	key := newKey(t)
	c := template(t, name, nil)
	// The CA outlives every certificate it issues, also an expired one.
	c.NotBefore = time.Now().Add(-72 * time.Hour)
	c.IsCA, c.BasicConstraintsValid = true, true
	c.KeyUsage = x509.KeyUsageCertSign
	der, err := x509.CreateCertificate(rand.Reader, c, c, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("make a CA: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("make a CA: %v", err)
	}
	return Authority{PEM: encodeCertificate(der), cert: cert, key: key}
}

// Pool holds the CA's certificate alone.
func (a Authority) Pool() *x509.CertPool {
	pool := x509.NewCertPool()
	pool.AddCert(a.cert)
	return pool
}

func (a Authority) issue(t testing.TB, c *x509.Certificate) Identity {
	t.Helper()
	key := newKey(t)
	c.KeyUsage = x509.KeyUsageDigitalSignature
	der, err := x509.CreateCertificate(rand.Reader, c, a.cert, &key.PublicKey, a.key)
	if err != nil {
		t.Fatalf("make a certificate: %v", err)
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("write a key: %v", err)
	}
	return Identity{
		PEM: encodeCertificate(der), DER: der, key: key,
		KeyPEM: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8}),
	}
}

// Server issues a server certificate for the loopback address. It names no drop
// unless an option does.
func (a Authority) Server(t testing.TB, options ...Option) Identity {
	t.Helper()
	c := template(t, "server", append([]Option{OnlyAddress(Loopback)}, options...))
	c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	return a.issue(t, c)
}

// Client issues a client certificate with the subject.
func (a Authority) Client(t testing.TB, subject string, options ...Option) Identity {
	t.Helper()
	c := template(t, subject, options)
	c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	return a.issue(t, c)
}
