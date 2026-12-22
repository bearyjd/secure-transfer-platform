package mtls

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	stpcrypto "github.com/bearyjd/secure-transfer-platform/internal/crypto"
)

func join(parts ...[]byte) []byte { return slices.Concat(parts...) }

func der(t *testing.T, file []byte) []byte {
	t.Helper()
	block, _ := pem.Decode(file)
	if block == nil {
		t.Fatal("test file is not PEM")
	}
	return block.Bytes
}

// badFiles returns forms that no file may have, made from a good file of the
// given PEM type.
func badFiles(t *testing.T, good []byte, kind string) map[string][]byte {
	t.Helper()
	content := der(t, good)
	begin, end := "-----BEGIN "+kind+"-----", "-----END "+kind+"-----"
	return map[string][]byte{
		"nothing":                     nil,
		"white space":                 []byte(" \n\t\r\n"),
		"the DER alone":               content,
		"two blocks":                  join(good, good),
		"text before":                 join([]byte("synthetic\n"), good),
		"text before on the line":     join([]byte("synthetic "), good),
		"text after":                  join(good, []byte("synthetic\n")),
		"a zero byte after":           join(good, []byte{0}),
		"a broken block before":       join([]byte(begin+"\n!!!\n"+end+"\n"), good),
		"an opened block before":      join([]byte(begin+"\n"), good),
		"another block after":         join(good, pemBlock("SYNTHETIC", []byte("x"))),
		"no end line":                 bytes.Replace(good, []byte(end), nil, 1),
		"another type at the end":     bytes.Replace(good, []byte(end), []byte("-----END SYNTHETIC-----"), 1),
		"another type":                pemBlock("SYNTHETIC "+kind, content),
		"headers":                     pem.EncodeToMemory(&pem.Block{Type: kind, Headers: map[string]string{"Proc-Type": "4,ENCRYPTED"}, Bytes: content}),
		"an empty block":              pemBlock(kind, nil),
		"a cut structure":             pemBlock(kind, content[:len(content)-1]),
		"bytes after the structure":   pemBlock(kind, join(content, []byte{0})),
		"a structure after it":        pemBlock(kind, join(content, content)),
		"another white space around":  join([]byte(" "), good),
		"not a structure of the type": pemBlock(kind, []byte("synthetic")),
	}
}

// goodForms returns a file as section 5.3 allows it to be written.
func goodForms(good []byte) map[string][]byte {
	return map[string][]byte{
		"as made":             good,
		"white space around":  join([]byte(" \t\r\n\v\f"), good, []byte(" \t\r\n\v\f")),
		"CRLF line ends":      bytes.ReplaceAll(good, []byte("\n"), []byte("\r\n")),
		"no final line end":   bytes.TrimRight(good, "\n"),
		"blank lines around":  join([]byte("\n\n"), good, []byte("\n\n")),
		"spaces before BEGIN": join([]byte("   "), good),
	}
}

// A file over the parser ceiling is refused before it is read, also when it is
// otherwise in its form.
func TestFileOverTheParserCeiling(t *testing.T) {
	p := newPKI(t)
	over := join(p.ca.cert, bytes.Repeat([]byte{'\n'}, stpcrypto.ParserCeiling))
	files := p.clientFiles()
	files.ServerCA = over
	if _, err := NewClient(testURL, HighDropName, files); !errors.Is(err, ErrConfig) || !errors.Is(err, stpcrypto.ErrTooLarge) {
		t.Errorf("client: %v", err)
	}
	server := p.serverFiles()
	server.ClientCA = over
	if _, err := NewServer(HighDropName, server); !errors.Is(err, ErrConfig) || !errors.Is(err, stpcrypto.ErrTooLarge) {
		t.Errorf("server: %v", err)
	}
}

func TestClientFileForms(t *testing.T) {
	p := newPKI(t)
	fields := map[string]struct {
		kind  string
		field func(*ClientFiles) *[]byte
	}{
		"server CA":          {"CERTIFICATE", func(f *ClientFiles) *[]byte { return &f.ServerCA }},
		"server certificate": {"CERTIFICATE", func(f *ClientFiles) *[]byte { return &f.ServerCert }},
		"client certificate": {"CERTIFICATE", func(f *ClientFiles) *[]byte { return &f.ClientCert }},
		"client key":         {"PRIVATE KEY", func(f *ClientFiles) *[]byte { return &f.ClientKey }},
	}
	for name, tc := range fields {
		t.Run(name, func(t *testing.T) {
			files := p.clientFiles()
			good := *tc.field(&files)
			for form, data := range goodForms(good) {
				*tc.field(&files) = data
				if c, err := NewClient(testURL, HighDropName, files); err != nil || c == nil {
					t.Errorf("%s: %v", form, err)
				}
			}
			for form, data := range badFiles(t, good, tc.kind) {
				*tc.field(&files) = data
				if c, err := NewClient(testURL, HighDropName, files); c != nil || !errors.Is(err, ErrConfig) {
					t.Errorf("%s: client %t, error %v; want ErrConfig", form, c != nil, err)
				}
			}
		})
	}
}

func TestServerFileForms(t *testing.T) {
	p := newPKI(t)
	set := func(field func(*ServerFiles, []byte)) func([]byte) (*Server, error) {
		return func(data []byte) (*Server, error) {
			files := p.serverFiles()
			field(&files, data)
			return NewServer(HighDropName, files)
		}
	}
	fields := map[string]struct {
		kind string
		good []byte
		new  func([]byte) (*Server, error)
	}{
		"certificate": {"CERTIFICATE", p.server.cert, set(func(f *ServerFiles, d []byte) { f.Certificate = d })},
		"key":         {"PRIVATE KEY", p.server.key, set(func(f *ServerFiles, d []byte) { f.Key = d })},
		"client CA":   {"CERTIFICATE", p.ca.cert, set(func(f *ServerFiles, d []byte) { f.ClientCA = d })},
		"a role":      {"CERTIFICATE", p.gateway.cert, set(func(f *ServerFiles, d []byte) { f.Roles["gateway"] = d })},
	}
	for name, tc := range fields {
		t.Run(name, func(t *testing.T) {
			for form, data := range goodForms(tc.good) {
				if s, err := tc.new(data); err != nil || s == nil {
					t.Errorf("%s: %v", form, err)
				}
			}
			for form, data := range badFiles(t, tc.good, tc.kind) {
				if s, err := tc.new(data); s != nil || !errors.Is(err, ErrConfig) {
					t.Errorf("%s: server %t, error %v; want ErrConfig", form, s != nil, err)
				}
			}
		})
	}
}

func keyFile(t *testing.T, key any) []byte {
	t.Helper()
	pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	return pemBlock("PRIVATE KEY", pkcs8)
}

func TestKeyMustBeItsCertificates(t *testing.T) {
	p := newPKI(t)
	exchange, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	_, edwards, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	long, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	sec1, err := x509.MarshalECPrivateKey(p.gateway.tls.PrivateKey.(*ecdsa.PrivateKey))
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	for name, key := range map[string][]byte{
		"another key of the same kind": p.promotion.key,
		"an Ed25519 key":               keyFile(t, edwards),
		"an RSA key":                   keyFile(t, long),
		"a key that cannot sign":       keyFile(t, exchange),
		"the right key as SEC 1":       pemBlock("PRIVATE KEY", sec1),
		"the right key, SEC 1 block":   pemBlock("EC PRIVATE KEY", sec1),
		"the certificate":              p.gateway.cert,
	} {
		files := p.clientFiles()
		files.ClientKey = key
		if _, err := NewClient(testURL, HighDropName, files); !errors.Is(err, ErrConfig) {
			t.Errorf("client, %s: %v, want ErrConfig", name, err)
		}
		server := p.serverFiles()
		server.Key = key
		if _, err := NewServer(HighDropName, server); !errors.Is(err, ErrConfig) {
			t.Errorf("server, %s: %v, want ErrConfig", name, err)
		}
	}
}

// The configured authority is a certificate authority's own certificate. The
// library asks nothing of a certificate that it finds among the roots, so a leaf
// configured as its own authority would be trusted with no issuer at all.
func TestTheAuthorityMustBeOne(t *testing.T) {
	p := newPKI(t)
	for name, tc := range map[string]identity{
		"a server's certificate": p.server,
		"a role certificate":     p.gateway,
		"basic constraints that deny it": newCA(t, func(c *x509.Certificate) {
			c.IsCA = false
		}).identity,
		"no basic constraints": newCA(t, func(c *x509.Certificate) {
			c.IsCA, c.BasicConstraintsValid = false, false
		}).identity,
		"a key usage without certificate signing": newCA(t, func(c *x509.Certificate) {
			c.KeyUsage = x509.KeyUsageDigitalSignature
		}).identity,
	} {
		t.Run(name, func(t *testing.T) {
			files := p.clientFiles()
			files.ServerCA = tc.cert
			if c, err := NewClient(testURL, HighDropName, files); c != nil || !errors.Is(err, ErrConfig) {
				t.Errorf("server authority: client %t, error %v; want ErrConfig", c != nil, err)
			}
			// The same file as the authority and as the pin.
			files.ServerCert = tc.cert
			if c, err := NewClient(testURL, HighDropName, files); c != nil || !errors.Is(err, ErrConfig) {
				t.Errorf("authority and pin: client %t, error %v; want ErrConfig", c != nil, err)
			}
			server := p.serverFiles()
			server.ClientCA = tc.cert
			if s, err := NewServer(HighDropName, server); s != nil || !errors.Is(err, ErrConfig) {
				t.Errorf("client authority: server %t, error %v; want ErrConfig", s != nil, err)
			}
			// The same file as the authority and as a role.
			server.Roles = map[string][]byte{"gateway": tc.cert}
			if s, err := NewServer(HighDropName, server); s != nil || !errors.Is(err, ErrConfig) {
				t.Errorf("authority and role: server %t, error %v; want ErrConfig", s != nil, err)
			}
		})
	}
}

// A key usage extension that is there and does not include certificate signing
// refuses an authority, also one that decodes to no usage at all, which the
// library takes for no extension.
func TestAnAuthorityKeyUsageThatSignsNothing(t *testing.T) {
	for name, value := range map[string][]byte{
		"an empty bit string":          {0x03, 0x01, 0x00},
		"one byte of zeros":            {0x03, 0x02, 0x00, 0x00},
		"two bytes of zeros":           {0x03, 0x03, 0x00, 0x00, 0x00},
		"only a bit that has no usage": {0x03, 0x03, 0x06, 0x00, 0x40},
		"only the digital signature":   {0x03, 0x02, 0x07, 0x80},
		"every usage but cert signing": {0x03, 0x03, 0x07, 0xfb, 0x80},
	} {
		t.Run(name, func(t *testing.T) {
			a := newCA(t, keyUsage(value...))
			server, gateway := a.server(t), a.client(t)
			if c, err := NewClient(testURL, HighDropName, ClientFiles{
				ServerCA: a.cert, ServerCert: server.cert, ClientCert: gateway.cert, ClientKey: gateway.key,
			}); c != nil || !errors.Is(err, ErrConfig) {
				t.Errorf("client %t, error %v; want ErrConfig", c != nil, err)
			}
			if s, err := NewServer(HighDropName, ServerFiles{
				Certificate: server.cert, Key: server.key, ClientCA: a.cert,
				Roles: map[string][]byte{"gateway": gateway.cert},
			}); s != nil || !errors.Is(err, ErrConfig) {
				t.Errorf("server %t, error %v; want ErrConfig", s != nil, err)
			}
		})
	}
	// With certificate signing, alone or among others, it is an authority's.
	p := newPKI(t)
	for name, value := range map[string][]byte{
		"certificate signing":            {0x03, 0x02, 0x02, 0x04},
		"certificate signing and others": {0x03, 0x03, 0x07, 0x86, 0x00},
	} {
		files := p.clientFiles()
		files.ServerCA = newCA(t, keyUsage(value...)).cert
		if _, err := NewClient(testURL, HighDropName, files); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// An authority need not name a key usage.
func TestAnAuthorityWithoutKeyUsage(t *testing.T) {
	a := newCA(t, func(c *x509.Certificate) { c.KeyUsage = 0 })
	server, gateway := a.server(t), a.client(t)
	m := serve(t, ServerFiles{
		Certificate: server.cert, Key: server.key, ClientCA: a.cert,
		Roles: map[string][]byte{"gateway": gateway.cert},
	}, roles(new(atomic.Int32)))
	c, _ := newTestClient(t, testURL, ClientFiles{
		ServerCA: a.cert, ServerCert: server.cert, ClientCert: gateway.cert, ClientKey: gateway.key,
	}, m.dial)
	if body, _, err := get(t, c); err != nil || body != "gateway" {
		t.Fatalf("got %q, %v", body, err)
	}
}

// Neither issuer, host nor validity is judged when a file is read
// (ACCEPTANCE.md section 5.3).
func TestLoadingJudgesTheFormAlone(t *testing.T) {
	p := newPKI(t)
	other := newCA(t, expired)
	stale := other.server(t, roleAt(HighDropName), expired, addresses("127.0.0.2"), usage(x509.ExtKeyUsageClientAuth))
	files := p.clientFiles()
	files.ServerCA, files.ServerCert = other.cert, stale.cert
	files.ClientCert, files.ClientKey = stale.cert, stale.key
	if _, err := NewClient(testURL, HighDropName, files); err != nil {
		t.Errorf("client: %v", err)
	}
	server := p.serverFiles()
	server.Certificate, server.Key, server.ClientCA = stale.cert, stale.key, other.cert
	server.Roles["stale"] = other.client(t, notYetValid).cert
	if _, err := NewServer(HighDropName, server); err != nil {
		t.Errorf("server: %v", err)
	}
}

func TestServerRoles(t *testing.T) {
	p := newPKI(t)
	again := template(t, "another name")
	roleAt(HighDropName)(again)
	sameKey := p.ca.issueFor(t, p.gateway.tls.PrivateKey.(*ecdsa.PrivateKey), again)
	for name, roles := range map[string]map[string][]byte{
		"none":                          nil,
		"an empty set":                  {},
		"a role without a name":         {"": p.gateway.cert},
		"one certificate for two":       {"gateway": p.gateway.cert, "promotion": p.gateway.cert},
		"one key under two":             {"gateway": p.gateway.cert, "management": sameKey.cert},
		"a role without a certificate":  {"gateway": p.gateway.cert, "management": nil},
		"one key among three roles":     {"a": p.promotion.cert, "b": p.gateway.cert, "c": sameKey.cert},
		"a key where a certificate is":  {"gateway": p.gateway.key},
		"a certificate and key in one":  {"gateway": join(p.gateway.cert, p.gateway.key)},
		"two certificates for one role": {"gateway": join(p.gateway.cert, p.promotion.cert)},
	} {
		files := p.serverFiles()
		files.Roles = roles
		if s, err := NewServer(HighDropName, files); s != nil || !errors.Is(err, ErrConfig) {
			t.Errorf("%s: server %t, error %v; want ErrConfig", name, s != nil, err)
		}
	}
}

// No role has the server's own key. Whoever holds that key could show the
// role's certificate, which is public, and be that role.
func TestNoRoleHasTheServersKey(t *testing.T) {
	p := newPKI(t)
	p.server = p.ca.server(t, roleAt(HighDropName))
	own := p.server.tls.PrivateKey.(*ecdsa.PrivateKey)
	tmpl := template(t, "test client")
	roleAt(HighDropName)(tmpl)
	tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	sameKey := p.ca.issueFor(t, own, tmpl)
	otherAuthority := newCA(t).issueFor(t, own, tmpl)
	for name, certificate := range map[string][]byte{
		"another certificate on the key":      sameKey.cert,
		"one of another authority on the key": otherAuthority.cert,
		"the server's certificate itself":     p.server.cert,
	} {
		for role := range p.serverFiles().Roles {
			files := p.serverFiles()
			files.Roles[role] = certificate
			if s, err := NewServer(HighDropName, files); s != nil || !errors.Is(err, ErrConfig) {
				t.Errorf("%s as %s: server %t, error %v; want ErrConfig", name, role, s != nil, err)
			}
		}
		files := p.serverFiles()
		files.Roles = map[string][]byte{"management": certificate}
		if s, err := NewServer(HighDropName, files); s != nil || !errors.Is(err, ErrConfig) {
			t.Errorf("%s as the one role: server %t, error %v; want ErrConfig", name, s != nil, err)
		}
	}
}

func TestServerURL(t *testing.T) {
	files := newPKI(t).clientFiles()
	for url, want := range map[string]string{
		"https://127.0.0.1:8443":      "https://127.0.0.1:8443",
		"https://127.0.0.1:8443/":     "https://127.0.0.1:8443",
		"https://[::1]:1":             "https://[::1]:1",
		"https://[2001:db8::1]:65535": "https://[2001:db8::1]:65535",
		"https://localhost:443":       "https://localhost:443",
		"https://High-Drop.test:443":  "https://High-Drop.test:443",
		"https://a1.b-2.test:10":      "https://a1.b-2.test:10",
	} {
		c, err := NewClient(url, HighDropName, files)
		if err != nil || c.URL() != want {
			t.Errorf("%q: %q, %v", url, c.URL(), err)
		}
	}
	long := strings.Repeat("a", 63)
	for _, url := range []string{
		"", "https://", "127.0.0.1:8443", "http://127.0.0.1:8443", "HTTPS://127.0.0.1:8443",
		" https://127.0.0.1:8443", "https://127.0.0.1:8443 ", "https:127.0.0.1:8443", "https:///127.0.0.1:8443",
		"https://127.0.0.1", "https://127.0.0.1:", "https://:8443", "https://127.0.0.1:0",
		"https://127.0.0.1:65536", "https://127.0.0.1:08443", "https://127.0.0.1:+443", "https://127.0.0.1:-1",
		"https://127.0.0.1:https", "https://127.0.0.1:8443:8443", "https://user@127.0.0.1:8443",
		"https://user:word@127.0.0.1:8443", "https://127.0.0.1:8443/v1", "https://127.0.0.1:8443//",
		"https://127.0.0.1:8443?q", "https://127.0.0.1:8443/?", "https://127.0.0.1:8443#f",
		"https://127.0.0.1:8443/#", "https://127.0.0.1:8443\\", "https://127.0.0.1%41:8443",
		"https://[127.0.0.1]:8443", "https://[localhost]:8443", "https://::1:8443", "https://[::1]",
		"https://[fe80::1%25eth0]:8443", "https://[fe80::1%eth0]:8443", "https://[::1:8443",
		"https://999.1.1.1:8443", "https://127.1:8443", "https://localhost.:8443", "https://.test:8443",
		"https://a..test:8443", "https://-a.test:8443", "https://a-.test:8443", "https://a_b.test:8443",
		"https://a b:8443", "https://café.test:8443", "https://a\x00:8443", "https://" + long + "a:8443",
		"https://" + strings.Repeat(long+".", 4) + "test:8443", "https://127.0.0.1:8443,127.0.0.2:8443",
	} {
		if c, err := NewClient(url, HighDropName, files); c != nil || !errors.Is(err, ErrConfig) {
			t.Errorf("%q: client %t, error %v; want ErrConfig", url, c != nil, err)
		}
	}
}

// A client is made for one of the two drops, and for nothing else.
func TestClientNeedsADropName(t *testing.T) {
	p := newPKI(t)
	files := p.clientFiles()
	for _, drop := range []DropName{HighDropName, LowDropName} {
		p.gateway = p.ca.client(t, roleAt(drop))
		files := p.clientFiles()
		if c, err := NewClient(testURL, drop, files); c == nil || err != nil {
			t.Errorf("%q: client %t, error %v", drop, c != nil, err)
		}
	}
	for _, drop := range []DropName{
		"", "HIGH", "high-drop", "synthetic.invalid", "*.synthetic.invalid", "localhost", "127.0.0.1",
		"HIGH-DROP.synthetic.invalid", HighDropName + ".", " " + HighDropName, HighDropName + "\x00",
		HighDropName + "," + LowDropName, "high-drop.example.invalid",
	} {
		if c, err := NewClient(testURL, drop, files); c != nil || !errors.Is(err, ErrConfig) {
			t.Errorf("%q: client %t, error %v; want ErrConfig", drop, c != nil, err)
		}
	}
}

// A server is made for one of the two drops, and for nothing else, whatever its
// certificate names.
func TestServerNeedsADropName(t *testing.T) {
	p := newPKI(t)
	for _, drop := range []DropName{
		"", "HIGH", "high-drop", "synthetic.invalid", "*.synthetic.invalid", "receiver.test",
		"HIGH-DROP.synthetic.invalid", HighDropName + ".", HighDropName + "," + LowDropName,
	} {
		server := p.ca.server(t, named(drop))
		files := p.serverFiles()
		files.Certificate, files.Key = server.cert, server.key
		if s, err := NewServer(drop, files); s != nil || !errors.Is(err, ErrConfig) {
			t.Errorf("%q: server %t, error %v; want ErrConfig", drop, s != nil, err)
		}
	}
}

// The caller may overwrite its buffers once a constructor has returned.
func TestFilesAreNotKept(t *testing.T) {
	p := newPKI(t)
	files, server := p.clientFiles(), p.serverFiles()
	copied := func(b []byte) []byte { return bytes.Clone(b) }
	files.ServerCA, files.ServerCert = copied(files.ServerCA), copied(files.ServerCert)
	files.ClientCert, files.ClientKey = copied(files.ClientCert), copied(files.ClientKey)
	server.Certificate, server.Key = copied(server.Certificate), copied(server.Key)
	server.ClientCA = copied(server.ClientCA)
	for name, role := range server.Roles {
		server.Roles[name] = copied(role)
	}
	m := serve(t, server, roles(new(atomic.Int32)))
	c, _ := newTestClient(t, testURL, files, m.dial)
	for _, b := range [][]byte{files.ServerCA, files.ServerCert, files.ClientCert, files.ClientKey,
		server.Certificate, server.Key, server.ClientCA, server.Roles["gateway"]} {
		clear(b)
	}
	clear(server.Roles)
	if body, _, err := get(t, c); err != nil || body != "gateway" {
		t.Fatalf("got %q, %v", body, err)
	}
}

// Printing a Client or a Server shows nothing of a private key.
func TestNothingPrintsAKey(t *testing.T) {
	p := newPKI(t)
	c, err := NewClient(testURL, HighDropName, p.clientFiles())
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	s, err := NewServer(HighDropName, p.serverFiles())
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	for _, v := range []any{c, *c, s, *s, []any{c, s}} {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%d", "%x", "%p"} {
			got := fmt.Sprintf(verb, v)
			for _, secret := range []string{"PrivateKey", "ecdsa", "PRIVATE"} {
				if strings.Contains(got, secret) {
					t.Errorf("%s of %T shows %q: %s", verb, v, secret, got)
				}
			}
		}
	}
}
