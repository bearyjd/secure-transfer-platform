package mtls

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"math/big"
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
	noUsage := good
	noUsage.ServerCA = newCA(f, keyUsage(0x03, 0x01, 0x00)).cert
	add(testURL, noUsage)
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
// certificate that could have signed another. It reads the extensions from the
// encoding itself, not through the certificate parser and its fields, which the
// code under test uses: basic constraints that say CA, and in a key usage
// extension, if there is one, the bit for certificate signing (RFC 5280,
// sections 4.2.1.3 and 4.2.1.9).
func mustBeAnAuthority(t *testing.T, file []byte) {
	t.Helper()
	block, _ := pem.Decode(bytes.TrimLeft(file, " \t\r\n\v\f"))
	if block == nil {
		t.Fatalf("accepted authority file %q", file)
	}
	var certificate struct {
		Signed struct {
			Version                              int `asn1:"optional,explicit,default:0,tag:0"`
			Serial                               *big.Int
			Algorithm, Issuer, Validity, Subject asn1.RawValue
			PublicKey                            asn1.RawValue
			IssuerID                             asn1.BitString   `asn1:"optional,tag:1"`
			SubjectID                            asn1.BitString   `asn1:"optional,tag:2"`
			Extensions                           []pkix.Extension `asn1:"optional,explicit,tag:3"`
		}
		Algorithm asn1.RawValue
		Signature asn1.BitString
	}
	read := func(der []byte, into any) {
		t.Helper()
		if _, err := asn1.Unmarshal(der, into); err != nil {
			t.Fatalf("accepted an authority that cannot be read: %q (%v)", file, err)
		}
	}
	read(block.Bytes, &certificate)
	authority := false
	for _, extension := range certificate.Signed.Extensions {
		switch extension.Id.String() {
		case "2.5.29.19": // basic constraints
			var constraints struct {
				CA         bool `asn1:"optional"`
				PathLength int  `asn1:"optional"`
			}
			read(extension.Value, &constraints)
			authority = constraints.CA
		case "2.5.29.15": // key usage
			var usages asn1.BitString
			read(extension.Value, &usages)
			if usages.At(5) != 1 { // keyCertSign
				t.Fatalf("accepted an authority whose key usage does not sign certificates: %q", file)
			}
		}
	}
	if !authority {
		t.Fatalf("accepted an authority that is none: %q", file)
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
	add(HighDropName, p.server.cert, p.server.key, newCA(f, keyUsage(0x03, 0x01, 0x00)).cert,
		p.gateway.cert, p.management.cert)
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
