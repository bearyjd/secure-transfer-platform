package kit

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// The codes of an exchange that got no answer (docs/ACCEPTANCE.md section 6.3).
const (
	ServerUntrusted   = "SERVER_UNTRUSTED"
	ServerUnavailable = "SERVER_UNAVAILABLE"
	NotAcknowledged   = "NOT_ACKNOWLEDGED"
)

var errUntrusted = errors.New("the server's certificate is not the one expected")

// The names of the two drops (section 5.1).
const (
	HighDropName = "high-drop.synthetic.invalid"
	LowDropName  = "low-drop.synthetic.invalid"
)

// namesDrop reports whether a certificate names the drop and not the other one
// (section 5.1), or what a faulty fake takes for that.
func namesDrop(c *x509.Certificate, drop string) bool {
	other := HighDropName
	if drop == HighDropName {
		other = LowDropName
	}
	own, others := false, false
	for _, name := range c.DNSNames {
		own = own || name == drop
		others = others || strings.EqualFold(strings.TrimSuffix(name, "."), other)
	}
	switch {
	case Faulty("no-name-check"), Faulty("checks-high-only") && drop != HighDropName:
		return true
	case Faulty("any-drop-name"):
		return own != others
	case Faulty("own-name-only"):
		return own
	case Faulty("refuses-other-only"):
		return !others
	}
	return own && !others
}

// Peer is the server a client program calls.
type Peer struct {
	base   *url.URL
	client *http.Client
	drop   string
}

// NewPeer reads the URL flag and the certificate files of section 5.1. drop is
// the name of the drop the caller's route leads to. now is the --now of the run,
// if it was given, which a faulty fake judges certificates by.
func NewPeer(f map[string]string, urlFlag, drop string, now *uint64) (Peer, bool) {
	base, err := url.Parse(f[urlFlag])
	if err != nil || base.Scheme != "https" || base.User != nil || base.Host == "" || base.Port() == "" ||
		(base.Path != "" && base.Path != "/") || base.RawQuery != "" || base.Fragment != "" ||
		strings.ContainsAny(f[urlFlag], "?#") {
		return Peer{}, false
	}
	ca, ok1 := Certificate(f["--server-ca"])
	pinned, ok2 := Certificate(f["--server-cert"])
	identity, ok3 := KeyPair(f["--client-cert"], f["--client-key"])
	if !ok1 || !ok2 || !ok3 {
		return Peer{}, false
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	verify := func(state tls.ConnectionState) error {
		if len(state.PeerCertificates) == 0 {
			return errUntrusted
		}
		leaf := state.PeerCertificates[0]
		if !bytes.Equal(leaf.Raw, pinned.Raw) && !Faulty("trusts-ca-only") {
			return errUntrusted
		}
		options := x509.VerifyOptions{
			Roots: roots, DNSName: base.Hostname(), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}
		switch {
		case Faulty("no-ca-check"):
			// Whoever issued it, the certificate only has to name the host and
			// be current.
			if leaf.VerifyHostname(base.Hostname()) != nil || time.Now().After(leaf.NotAfter) {
				return errUntrusted
			}
			return nil
		case Faulty("no-host-check"):
			options.DNSName = ""
		case Faulty("no-expiry-check"):
			options.CurrentTime = leaf.NotAfter.Add(-time.Minute)
		case Faulty("expiry-by-test-clock") && now != nil && int64(*now) < time.Now().Unix(): //nolint:gosec // A time.
			options.CurrentTime = time.Unix(int64(*now), 0) //nolint:gosec // At most the largest time.
		}
		if _, err := leaf.Verify(options); err != nil {
			return errors.Join(errUntrusted, err)
		}
		return nil
	}
	// The name is judged in the handshake, so that nothing is sent to a server
	// that fails it.
	named := func(state tls.ConnectionState) error {
		if err := verify(state); err != nil {
			return err
		}
		if !Faulty("checks-name-after-sending") && !namesDrop(state.PeerCertificates[0], drop) {
			return errUntrusted
		}
		return nil
	}
	conf := &tls.Config{
		MinVersion:         tls.VersionTLS13,
		Certificates:       []tls.Certificate{identity},
		InsecureSkipVerify: true, //nolint:gosec // VerifyConnection does all the verification, so that it can say why.
		VerifyConnection:   named,
		CurvePreferences:   []tls.CurveID{tls.X25519}, // quick: the self-tests have a time budget
	}
	if Faulty("allows-tls12") {
		conf.MinVersion = tls.VersionTLS12
	}
	client := &http.Client{
		Transport: &http.Transport{TLSClientConfig: conf, DisableKeepAlives: true},
		Timeout:   30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			if Faulty("follows-redirect") {
				return nil
			}
			return http.ErrUseLastResponse
		},
	}
	return Peer{base: base, client: client, drop: drop}, true
}

// Reply is an answer of a server.
type Reply struct {
	Status      int
	ContentType string
	Body        []byte
}

// JSON reports whether the answer has the content type application/json and at
// most limit bytes.
func (r Reply) JSON(limit int) bool {
	kind, _, err := mime.ParseMediaType(r.ContentType)
	typed := err == nil && kind == "application/json"
	return (typed || Faulty("acks-text-plain")) && len(r.Body) <= limit
}

// Call makes one request. The code is empty if an answer came, and says why none
// did otherwise. limit bounds what is read of the answer, one byte beyond it.
func (p Peer) Call(method, path, contentType string, body []byte, limit int) (Reply, string) {
	target := *p.base
	target.Path = path
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	request, err := http.NewRequestWithContext(context.Background(), method, target.String(), reader)
	if err != nil {
		return Reply{}, ServerUnavailable
	}
	if contentType != "" {
		request.Header.Set("Content-Type", contentType)
	}
	response, err := p.client.Do(request)
	if err != nil {
		if errors.Is(err, errUntrusted) && !Faulty("untrusted-as-unavailable") {
			return Reply{}, ServerUntrusted
		}
		return Reply{}, ServerUnavailable
	}
	answer, err := io.ReadAll(io.LimitReader(response.Body, int64(limit)+1))
	if closeErr := response.Body.Close(); err != nil || closeErr != nil {
		return Reply{}, ServerUnavailable
	}
	// A faulty fake looks at the name only now, with the request sent.
	if Faulty("checks-name-after-sending") && !namesDrop(response.TLS.PeerCertificates[0], p.drop) {
		return Reply{}, ServerUntrusted
	}
	return Reply{Status: response.StatusCode, ContentType: response.Header.Get("Content-Type"), Body: answer}, ""
}
