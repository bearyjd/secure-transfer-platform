package mtls

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net/url"
	"slices"
	"strconv"
	"testing"
)

// One fuzz target for each exported function that parses outside input. Each
// checks what must hold of whatever the function accepts, with the standard
// library's own readers.

// oneBlock reports whether a file is one PEM block of the type with only white
// space around it, as far as its first and last bytes show.
func oneBlock(file []byte, kind string) bool {
	text := bytes.Trim(file, " \t\r\n\v\f")
	return bytes.HasPrefix(text, []byte("-----BEGIN "+kind+"-----")) &&
		bytes.HasSuffix(text, []byte("-----END "+kind+"-----")) &&
		bytes.Count(text, []byte("-----BEGIN ")) == 1
}

func FuzzNewClient(f *testing.F) {
	p := newPKI(f)
	good := p.clientFiles()
	addDrop := func(u string, drop DropName, files ClientFiles) {
		f.Add(u, string(drop), files.ServerCA, files.ServerCert, files.ClientCert, files.ClientKey)
	}
	add := func(u string, files ClientFiles) { addDrop(u, HighDropName, files) }
	addDrop(testURL, LowDropName, good)
	addDrop(testURL, "", good)
	addDrop(testURL, "*.synthetic.invalid", good)
	add(testURL, good)
	add("https://[::1]:1/", good)
	add("https://high-drop.test:443", good)
	add("http://user@127.0.0.1:8443/v1?q#f", good)
	add(testURL, ClientFiles{})
	add(testURL, ClientFiles{ServerCA: good.ClientKey, ServerCert: good.ClientKey,
		ClientCert: good.ClientKey, ClientKey: good.ClientCert})

	f.Fuzz(func(t *testing.T, serverURL, drop string, ca, server, cert, key []byte) {
		c, err := NewClient(serverURL, DropName(drop), ClientFiles{ServerCA: ca, ServerCert: server, ClientCert: cert, ClientKey: key})
		if err != nil {
			if c != nil || !errors.Is(err, ErrConfig) {
				t.Fatalf("client %t with error %v", c != nil, err)
			}
			return
		}
		if DropName(drop) != HighDropName && DropName(drop) != LowDropName {
			t.Fatalf("accepted drop name %q", drop)
		}
		u, err := url.Parse(serverURL)
		if err != nil || u.Scheme != "https" || u.User != nil || u.RawQuery != "" || u.Fragment != "" ||
			(u.Path != "" && u.Path != "/") || c.URL() != "https://"+u.Host || u.Hostname() == "" {
			t.Fatalf("accepted URL %q as %q (%v)", serverURL, c.URL(), err)
		}
		if port, err := strconv.Atoi(u.Port()); err != nil || port < 1 || port > 65535 {
			t.Fatalf("accepted port of %q", serverURL)
		}
		for _, certificate := range [][]byte{ca, server, cert} {
			if !oneBlock(certificate, "CERTIFICATE") {
				t.Fatalf("accepted certificate file %q", certificate)
			}
		}
		if _, err := tls.X509KeyPair(cert, key); err != nil || !oneBlock(key, "PRIVATE KEY") {
			t.Fatalf("accepted a key file that is not its certificate's: %v", err)
		}
		mustBeAnAuthority(t, ca)
	})
}

// mustBeAnAuthority fails the test unless an accepted authority file holds a
// certificate that could have signed another.
func mustBeAnAuthority(t *testing.T, file []byte) {
	t.Helper()
	block, _ := pem.Decode(bytes.TrimLeft(file, " \t\r\n\v\f"))
	if block == nil {
		t.Fatalf("accepted authority file %q", file)
	}
	c, err := x509.ParseCertificate(block.Bytes)
	if err != nil || !c.BasicConstraintsValid || !c.IsCA ||
		(c.KeyUsage != 0 && c.KeyUsage&x509.KeyUsageCertSign == 0) {
		t.Fatalf("accepted an authority that is none: %q (%v)", file, err)
	}
}

func FuzzNewServer(f *testing.F) {
	p := newPKI(f)
	add := func(drop DropName, cert, key, ca, first, second []byte) {
		f.Add(string(drop), cert, key, ca, first, second)
	}
	add(HighDropName, p.server.cert, p.server.key, p.ca.cert, p.gateway.cert, p.management.cert)
	add(LowDropName, p.server.cert, p.server.key, p.ca.cert, p.gateway.cert, p.management.cert)
	add(HighDropName, p.server.cert, p.server.key, p.ca.cert, p.gateway.cert, p.gateway.cert)
	add(HighDropName, p.server.cert, p.server.key, p.ca.cert, p.gateway.cert, p.server.cert)
	add("*.synthetic.invalid", p.server.cert, p.server.key, p.ca.cert, p.gateway.cert, p.management.cert)
	both := p.ca.server(f, named(string(HighDropName), "*.synthetic.invalid"))
	add(HighDropName, both.cert, both.key, p.ca.cert, p.gateway.cert, p.management.cert)
	add(HighDropName, p.server.key, p.server.cert, p.ca.key, p.gateway.key, nil)
	add("", nil, nil, nil, nil, nil)

	f.Fuzz(func(t *testing.T, drop string, cert, key, ca, first, second []byte) {
		s, err := NewServer(DropName(drop), ServerFiles{Certificate: cert, Key: key, ClientCA: ca,
			Roles: map[string][]byte{"first": first, "second": second}})
		if err != nil {
			if s != nil || !errors.Is(err, ErrConfig) {
				t.Fatalf("server %t with error %v", s != nil, err)
			}
			return
		}
		if DropName(drop) != HighDropName && DropName(drop) != LowDropName {
			t.Fatalf("accepted drop name %q", drop)
		}
		for _, certificate := range [][]byte{cert, ca, first, second} {
			if !oneBlock(certificate, "CERTIFICATE") {
				t.Fatalf("accepted certificate file %q", certificate)
			}
		}
		if _, err := tls.X509KeyPair(cert, key); err != nil || !oneBlock(key, "PRIVATE KEY") {
			t.Fatalf("accepted a key file that is not its certificate's: %v", err)
		}
		own, err := loadCertificate(cert)
		if err != nil || !slices.Contains(own.DNSNames, drop) {
			t.Fatalf("accepted a certificate that does not name %q (%v)", drop, err)
		}
		// By the library's own reading, wildcards included.
		other := LowDropName
		if DropName(drop) == LowDropName {
			other = HighDropName
		}
		if own.VerifyHostname(string(other)) == nil {
			t.Fatalf("accepted a certificate of %q that is also valid for %q", drop, other)
		}
		a, errA := loadCertificate(first)
		b, errB := loadCertificate(second)
		if errA != nil || errB != nil || bytes.Equal(a.RawSubjectPublicKeyInfo, b.RawSubjectPublicKeyInfo) {
			t.Fatalf("accepted two roles with one key (%v, %v)", errA, errB)
		}
		for _, role := range []*x509.Certificate{a, b} {
			if bytes.Equal(role.RawSubjectPublicKeyInfo, own.RawSubjectPublicKeyInfo) {
				t.Fatalf("accepted a role with the server's key")
			}
		}
		mustBeAnAuthority(t, ca)
	})
}
