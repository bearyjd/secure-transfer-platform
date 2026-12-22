package mtls

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

// errNotAsked reports a server that completed a handshake without asking for the
// client's certificate.
var errNotAsked = errors.New("the server asked for no client certificate")

// errSwitched reports a server that answered 101 Switching Protocols.
var errSwitched = errors.New("the server switched protocols")

// connectTimeout bounds opening a connection and its handshake. A request's
// context bounds the whole exchange.
const connectTimeout = 30 * time.Second

// ClientFiles is the content of a client program's four TLS files
// (docs/ACCEPTANCE.md section 5.3), not their names.
type ClientFiles struct {
	ServerCA   []byte // --server-ca: the authority that issued the server's certificate
	ServerCert []byte // --server-cert: the server's very certificate
	ClientCert []byte // --client-cert: this program's certificate
	ClientKey  []byte // --client-key: the key of ClientCert
}

// DropName is the name a drop's server certificate must carry, as a DNS
// subject alternative name. A client requires it on top of the pin, and a server
// requires it of its own certificate. A client's program gives the name of the
// drop its own route leads to, never one read from the URL, a file of the
// server's or an answer; a server's program gives the name of the drop it is. So
// a client whose URL and certificate files are all the other drop's sends it
// nothing, and a drop given the other drop's identity does not start.
//
// The two names are PROVISIONAL (docs/requests/T-011.md) and for synthetic
// certificates only: .invalid names no real host (RFC 2606). How production
// certificates name a drop is D-19, which is open.
type DropName string

// The names of the two drops, one for each route. A Client or a Server is made
// for one of them.
const (
	HighDropName DropName = "high-drop.synthetic.invalid"
	LowDropName  DropName = "low-drop.synthetic.invalid"
)

// other returns the name of the other drop. It reports false for a name that is
// no drop's.
func (d DropName) other() (DropName, bool) {
	switch d {
	case HighDropName:
		return LowDropName, true
	case LowDropName:
		return HighDropName, true
	default:
		return "", false
	}
}

// namedBy reports whether a certificate names this drop and not the other one.
// The drop's own name counts only as written here: no wildcard, other case,
// final dot or common name stands for it. No DNS name of the certificate may
// cover the other drop's name (see covers), since a certificate that stands for
// both drops tells neither apart.
func (d DropName) namedBy(certificate *x509.Certificate) bool {
	other, ok := d.other()
	if !ok {
		return false
	}
	named := false
	for _, name := range certificate.DNSNames {
		if covers(name, other) {
			return false
		}
		named = named || name == string(d)
	}
	return named
}

// covers reports whether a certificate's DNS name stands for a drop's name: in
// any capitals, with or without a final dot, and with each "*" taken for any
// characters within one label. That is wider than the standard library's rule,
// which takes a "*" only for a whole first label.
func covers(name string, drop DropName) bool {
	labels := strings.Split(strings.ToLower(strings.TrimSuffix(name, ".")), ".")
	return slices.EqualFunc(labels, strings.Split(string(drop), "."), matchesLabel)
}

// matchesLabel reports whether pattern, in which each "*" stands for any
// characters, matches the whole of label.
func matchesLabel(pattern, label string) bool {
	parts := strings.Split(pattern, "*")
	first, last := parts[0], parts[len(parts)-1]
	if len(parts) == 1 {
		return pattern == label
	}
	if len(label) < len(first)+len(last) || !strings.HasPrefix(label, first) || !strings.HasSuffix(label, last) {
		return false
	}
	// What lies between two stars is taken where it first occurs.
	rest := label[len(first) : len(label)-len(last)]
	for _, part := range parts[1 : len(parts)-1] {
		var found bool
		if _, rest, found = strings.Cut(rest, part); !found {
			return false
		}
	}
	return true
}

// Client sends requests to one server, over mutual TLS. The zero value sends
// nothing.
//
// A Client may be used by several goroutines at once.
//
// It is not an http.RoundTripper, so that it cannot be put into an http.Client,
// which would follow redirects. A Client uses no proxy, follows no redirect,
// asks for no compression and keeps no connection: each request has a new
// connection with every check, and is sent at most once.
type Client struct {
	url       string // "https://<host>:<port>"
	authority string // "<host>:<port>"
	transport *http.Transport
	// dial opens the connection that TLS runs on. Tests replace it.
	dial func(ctx context.Context, network, address string) (net.Conn, error)
}

// NewClient returns a client of the drop at serverURL, which is
// https://<host>:<port> with at most a "/" after the port. The host is an IP
// address, an IPv6 one in brackets, or an ASCII DNS name. drop is HighDropName
// or LowDropName: the drop the caller's own route leads to. Anything else, or a
// file that is not in its form, is ErrConfig.
//
// ClientCert must carry the exact synthetic role URI for drop as its only URI
// subject alternative name. A mismatch is ErrConfig.
//
// files.ServerCA is the certificate of a certificate authority: its basic
// constraints say so, and a key usage extension, if it has one, includes
// certificate signing.
//
// The files are copied or parsed; the caller may overwrite them afterwards.
// Whether the server's certificate is trusted, and names the drop, is judged at
// each connection, not here.
func NewClient(serverURL string, drop DropName, files ClientFiles) (*Client, error) {
	host, port, authority, err := parseServerURL(serverURL)
	if err != nil {
		return nil, fmt.Errorf("mtls: server URL: %w", err)
	}
	if _, ok := drop.other(); !ok {
		return nil, fmt.Errorf("mtls: drop name: not the name of a drop: %w", ErrConfig)
	}
	authorityCert, err := loadAuthority(files.ServerCA)
	if err != nil {
		return nil, fmt.Errorf("mtls: server authority: %w", err)
	}
	server, err := loadCertificate(files.ServerCert)
	if err != nil {
		return nil, fmt.Errorf("mtls: server certificate: %w", err)
	}
	identity, err := loadIdentity(files.ClientCert, files.ClientKey)
	if err != nil {
		return nil, fmt.Errorf("mtls: client identity: %w", err)
	}
	if !drop.roleNamedBy(identity.Leaf) {
		return nil, fmt.Errorf("mtls: client certificate does not name the drop %s: %w", drop, ErrConfig)
	}
	config := &tls.Config{
		MinVersion: tls.VersionTLS13,
		MaxVersion: tls.VersionTLS13,
		ServerName: host,
		RootCAs:    pool(authorityCert),
		// Always this certificate. Left to choose, the library sends none to a
		// server that does not name its issuer.
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			chosen := identity
			return &chosen, nil
		},
		NextProtos:             []string{"http/1.1"},
		SessionTicketsDisabled: true,
		// The library has verified the chain, the host and the time before it
		// calls this. No ClientSessionCache is set, so nothing is resumed.
		VerifyConnection: pinned(server.Raw, drop),
	}

	c := &Client{
		url:       "https://" + authority,
		authority: authority,
		dial:      (&net.Dialer{}).DialContext,
	}
	// The transport dials an address in this form, whatever form the URL had.
	address := net.JoinHostPort(host, port)
	c.transport = &http.Transport{
		Proxy: nil,
		DialTLSContext: func(ctx context.Context, network, asked string) (net.Conn, error) {
			if network != "tcp" || asked != address {
				return nil, fmt.Errorf("connection to another address: %w", ErrRequest)
			}
			return c.connect(ctx, network, asked, config.Clone())
		},
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			return nil, fmt.Errorf("connection without TLS: %w", ErrRequest)
		},
		// Without connections to reuse, the transport never sends a request a
		// second time.
		DisableKeepAlives:      true,
		DisableCompression:     true,
		MaxResponseHeaderBytes: maxHeaderBytes,
		Protocols:              http1Only(),
	}
	return c, nil
}

// pinned returns the check that a server's certificate is the configured one,
// chains through authorities that allow server authentication, states that usage
// and names the drop, on top of the library's verification of it.
func pinned(certificate []byte, drop DropName) func(tls.ConnectionState) error {
	return func(state tls.ConnectionState) error {
		if !checked(state, x509.ExtKeyUsageServerAuth) {
			return fmt.Errorf("connection was not verified in this handshake for server authentication: %w",
				ErrPeerUntrusted)
		}
		if !bytes.Equal(state.PeerCertificates[0].Raw, certificate) {
			return fmt.Errorf("server certificate is not the pinned one: %w", ErrPeerUntrusted)
		}
		if !states(state.PeerCertificates[0], x509.ExtKeyUsageServerAuth) {
			return fmt.Errorf("server certificate does not state the server authentication usage: %w", ErrPeerUntrusted)
		}
		if !drop.namedBy(state.PeerCertificates[0]) {
			return fmt.Errorf("server certificate does not name the drop %s alone: %w", drop, ErrPeerUntrusted)
		}
		return nil
	}
}

// connect opens a connection and completes its handshake, so that every check
// of the server has passed before a byte of HTTP can be written. config is this
// connection's own. A server that asked for no certificate in the handshake
// would take the request from anyone, so its connection is closed unused.
func (c *Client) connect(ctx context.Context, network, address string, config *tls.Config) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, connectTimeout)
	defer cancel()
	raw, err := c.dial(ctx, network, address)
	if err != nil {
		return nil, fmt.Errorf("connect: %w", err)
	}
	// The library calls this only for a server that asks for a certificate, and
	// within the handshake below.
	asked, show := false, config.GetClientCertificate
	config.GetClientCertificate = func(request *tls.CertificateRequestInfo) (*tls.Certificate, error) {
		asked = true
		return show(request)
	}
	conn := tls.Client(raw, config)
	if err := conn.HandshakeContext(ctx); err != nil {
		_ = raw.Close() // the handshake's error is the one to report
		return nil, handshakeError(err)
	}
	if !asked {
		_ = raw.Close() // the missing request is the error to report
		return nil, fmt.Errorf("handshake: %w", errNotAsked)
	}
	return conn, nil
}

// handshakeError says whether a failed handshake failed on the server's
// certificate: the library's verification of it, the pin, the usage, or the drop
// name.
func handshakeError(err error) error {
	var verification *tls.CertificateVerificationError
	if errors.As(err, &verification) {
		return fmt.Errorf("handshake: %w: %w", ErrPeerUntrusted, err)
	}
	return fmt.Errorf("handshake: %w", err)
}

// URL returns the server's URL without a path, "https://<host>:<port>". A
// request's URL is this followed by its path.
func (c *Client) URL() string {
	if c == nil {
		return ""
	}
	return c.url
}

// Do sends one request and returns the server's answer, whatever its status
// but 101: a redirect is returned, not followed. The caller closes the answer's
// body, and bounds how much of it it reads. The request's context bounds the
// exchange.
//
// A 101 answer (Switching Protocols) is never returned, also to a request that
// asked for no switch: Do closes the connection and returns an error that matches
// neither ErrPeerUntrusted nor ErrRequest, since the request was sent.
//
// The request must be for this client's server, its target on the wire must be
// a path with a query if any (the origin-form of RFC 9112), with no "%" that
// begins no escape, and a body must come with its length (http.NewRequestWithContext sets it for bytes and strings).
// Its header holds no Host, Transfer-Encoding, Content-Length or Trailer field
// in any capitals: the transport writes those from the request's own fields. It
// asks for no other protocol and no tunnel: it has no Upgrade field, no
// "upgrade" in a Connection field, and its method is not CONNECT in any
// capitals. Otherwise the error is ErrRequest and no connection is opened.
//
// The rule on CONNECT is broader than the contract's, which names CONNECT
// alone: methods are case-sensitive (RFC 9110, section 9.1), so "connect" is
// another method. It is refused too, in case a server or an intermediary reads
// it as CONNECT. No program has a use for it.
//
// The request goes only to a server that asked for the client's certificate in
// the handshake.
//
// An error that matches ErrPeerUntrusted means that nothing of the request was
// sent. After any other error, the server may or may not have received it.
func (c *Client) Do(request *http.Request) (*http.Response, error) {
	if err := c.accepts(request); err != nil {
		if request != nil && request.Body != nil {
			_ = request.Body.Close() // refused, as a transport refuses it
		}
		return nil, fmt.Errorf("mtls: %w", err)
	}
	response, err := c.transport.RoundTrip(request)
	if err != nil {
		return nil, fmt.Errorf("mtls: request to %s: %w", c.url, err)
	}
	// With the upgrade fields, the answer's body is the connection itself,
	// which the request's context no longer bounds.
	if response.StatusCode == http.StatusSwitchingProtocols {
		_ = response.Body.Close() // the switch is the error to report
		return nil, fmt.Errorf("mtls: request to %s: %w", c.url, errSwitched)
	}
	return response, nil
}

func (c *Client) accepts(request *http.Request) error {
	switch {
	case c == nil || c.transport == nil:
		return fmt.Errorf("client was not constructed: %w", ErrRequest)
	case request == nil || request.URL == nil:
		return fmt.Errorf("no request: %w", ErrRequest)
	case request.URL.Scheme != "https" || request.URL.Opaque != "" || request.URL.User != nil:
		return fmt.Errorf("URL is not a plain https URL: %w", ErrRequest)
	case request.URL.Host != c.authority:
		return fmt.Errorf("URL is for another server: %w", ErrRequest)
	case request.Host != "" && request.Host != c.authority:
		return fmt.Errorf("the Host field names another server: %w", ErrRequest)
	case len(request.TransferEncoding) != 0 || len(request.Trailer) != 0:
		return fmt.Errorf("transfer encoding or trailer: %w", ErrRequest)
	case strings.EqualFold(request.Method, http.MethodConnect):
		return fmt.Errorf("a request for a tunnel: %w", ErrRequest)
	case !originForm(request.URL.RequestURI()):
		return fmt.Errorf("request target is not a path with an optional query: %w", ErrRequest)
	case request.Body != nil && request.Body != http.NoBody && request.ContentLength <= 0:
		return fmt.Errorf("body of unknown length: %w", ErrRequest)
	}
	for name, values := range request.Header {
		switch {
		case isOneOf(name, "Host", "Transfer-Encoding", "Content-Length", "Trailer"):
			return fmt.Errorf("a header field that the transport writes itself: %w", ErrRequest)
		case isOneOf(name, "Upgrade"), isOneOf(name, "Connection") && slices.ContainsFunc(values, asksUpgrade):
			return fmt.Errorf("a request to switch protocols: %w", ErrRequest)
		}
	}
	return nil
}

// asksUpgrade reports whether a Connection field's value lists the option
// "upgrade", in any capitals.
func asksUpgrade(value string) bool {
	return slices.ContainsFunc(strings.Split(value, ","), func(option string) bool {
		return strings.EqualFold(strings.TrimSpace(option), "upgrade")
	})
}

// originForm reports whether a request target, as it goes on the wire, begins
// with a slash, holds visible ASCII alone, without "#", and has two hexadecimal
// digits after every "%". A server may read any other target as naming a host,
// or as more or less than one target, or not at all.
func originForm(target string) bool {
	// PathUnescape fails on a "%" that begins no escape, and on nothing else.
	_, err := url.PathUnescape(target)
	return err == nil && strings.HasPrefix(target, "/") && !strings.ContainsFunc(target, func(r rune) bool {
		return r <= ' ' || r > '~' || r == '#'
	})
}

// isOneOf reports whether a header field's name is one of names, in any
// capitals.
func isOneOf(name string, names ...string) bool {
	return slices.ContainsFunc(names, func(n string) bool { return strings.EqualFold(name, n) })
}

// parseServerURL accepts exactly https://<host>:<port> with at most a "/"
// after it, and returns the host without brackets, the port, and the two as
// written. It is stricter than url.Parse, so that the host that is checked is
// the host that is dialled.
func parseServerURL(s string) (host, port, authority string, err error) {
	refuse := func(why string) (string, string, string, error) {
		return "", "", "", fmt.Errorf("%s: %w", why, ErrConfig)
	}
	rest, ok := strings.CutPrefix(s, "https://")
	if !ok {
		return refuse("does not begin with https://")
	}
	authority = strings.TrimSuffix(rest, "/")
	if strings.ContainsAny(authority, "/?#@%\\") {
		return refuse("has more than a host and a port")
	}
	host, port, err = net.SplitHostPort(authority)
	if err != nil {
		return refuse("is not a host and a port")
	}
	number, err := strconv.ParseUint(port, 10, 16)
	if err != nil || number == 0 || strconv.FormatUint(number, 10) != port {
		return refuse("port is not a number from 1 to 65535")
	}
	address, err := netip.ParseAddr(host)
	switch bracketed := strings.HasPrefix(authority, "["); {
	case bracketed && (err != nil || !address.Is6()):
		return refuse("brackets hold no IPv6 address")
	case !bracketed && err != nil && !dnsName(host):
		return refuse("host is not an IP address or a DNS name")
	}
	return host, port, authority, nil
}

// dnsName reports whether s is an ASCII DNS name, without a final dot. A name
// whose last label is a number is taken for a mistyped address and is not one.
func dnsName(s string) bool {
	if s == "" || len(s) > 253 {
		return false
	}
	labels := strings.Split(s, ".")
	for _, label := range labels {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			if (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && r != '-' {
				return false
			}
		}
	}
	return strings.Trim(labels[len(labels)-1], "0123456789") != ""
}
