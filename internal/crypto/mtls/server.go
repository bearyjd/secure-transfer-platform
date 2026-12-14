package mtls

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"net"
	"net/http"
	"slices"
	"time"
)

const (
	// headerTimeout bounds the header of a request, once the handshake of its
	// connection is done (see handshakeTimeout).
	headerTimeout = 30 * time.Second
	// shutdownGrace is how long Serve waits, once told to stop, for the
	// requests it is answering.
	shutdownGrace = 30 * time.Second
	// handshakeTimeout is how long a connection may take to finish its TLS
	// handshake, and maxHandshakes how many may be taking it at once.
	handshakeTimeout = 10 * time.Second
	maxHandshakes    = 128
)

// ServerFiles is the content of a server program's TLS files
// (docs/ACCEPTANCE.md section 5.3), not their names.
type ServerFiles struct {
	Certificate []byte // --tls-cert: this server's certificate
	Key         []byte // --tls-key: the key of Certificate
	ClientCA    []byte // --client-ca: the authority that issued the role certificates
	// Roles holds, under a name of the caller's choosing for each role, the
	// one client certificate that has it. No two may have the same key, and none
	// the server's key.
	Roles map[string][]byte
}

// Server serves HTTP over mutual TLS to the holders of its role certificates.
// The zero value serves nothing.
type Server struct {
	// Functions, because fmt can print only their address, and the
	// configuration holds the private key.
	config func() *tls.Config
	role   func(tls.ConnectionState) (string, bool)
	// The limits on connections that have not authenticated. Fields so that
	// tests can set smaller ones.
	maxHandshakes    int
	handshakeTimeout time.Duration
}

// NewServer returns the server of a drop, with the given identity and roles.
// drop is HighDropName or LowDropName: the drop that the program is, by a role
// it has established on its own, never one read from these files. The server's
// certificate names that drop alone (see DropName), so a program that was given
// the other drop's identity does not start.
//
// Any other drop value, a certificate that does not name the drop alone, a file
// that is not in its form, a client authority that is not a certificate
// authority's certificate, no role at all, a role without a name, a role with
// the server's key, and two roles with one key are ErrConfig. Whether a
// certificate is trusted is judged at each connection, not here.
//
// A key is not under both drops, also across calls: a server's key that an
// earlier call of this process took for a server of the other drop, or for a
// role there, is ErrConfig, and so is a role's key that an earlier call took
// for a server of the other drop. Only a call that returns a server counts.
// This tells nothing of another process or host: there the keys are kept apart
// by provisioning. One key as a role at both drops is still taken, because a
// role certificate says nothing of a route (docs/requests/T-011.md, "One key
// under both drops").
func NewServer(drop DropName, files ServerFiles) (*Server, error) {
	other, ok := drop.other()
	if !ok {
		return nil, fmt.Errorf("mtls: drop name: not the name of a drop: %w", ErrConfig)
	}
	identity, err := loadIdentity(files.Certificate, files.Key)
	if err != nil {
		return nil, fmt.Errorf("mtls: server identity: %w", err)
	}
	if !drop.namedBy(identity.Leaf) {
		return nil, fmt.Errorf("mtls: server certificate does not name the drop %s alone: %w", drop, ErrConfig)
	}
	authority, err := loadAuthority(files.ClientCA)
	if err != nil {
		return nil, fmt.Errorf("mtls: client authority: %w", err)
	}
	if len(files.Roles) == 0 {
		return nil, fmt.Errorf("mtls: no role: %w", ErrConfig)
	}
	roles := make(map[string]string, len(files.Roles)) // certificate to name
	var seen []*x509.Certificate
	for _, name := range slices.Sorted(maps.Keys(files.Roles)) {
		if name == "" {
			return nil, fmt.Errorf("mtls: a role without a name: %w", ErrConfig)
		}
		certificate, err := loadCertificate(files.Roles[name])
		if err != nil {
			return nil, fmt.Errorf("mtls: certificate of role %q: %w", name, err)
		}
		// The holder of the server's key could be this role.
		if sameKey(certificate, identity.Leaf) {
			return nil, fmt.Errorf("mtls: role %q has the server's key: %w", name, ErrConfig)
		}
		for _, other := range seen {
			if sameKey(certificate, other) {
				return nil, fmt.Errorf("mtls: role %q has the key of role %q: %w",
					name, roles[string(other.Raw)], ErrConfig)
			}
		}
		seen = append(seen, certificate)
		roles[string(certificate.Raw)] = name
	}

	if err := configured.claim(drop, other, identity.Leaf, seen); err != nil {
		return nil, err
	}

	// role names the holder of a verified connection, from which certificate it
	// showed and from nothing written in it. The certificate states the client
	// authentication usage, which the authorities of a verified chain allow.
	role := func(state tls.ConnectionState) (string, bool) {
		if !checked(state, x509.ExtKeyUsageClientAuth) ||
			!states(state.PeerCertificates[0], x509.ExtKeyUsageClientAuth) {
			return "", false
		}
		name, ok := roles[string(state.PeerCertificates[0].Raw)]
		return name, ok
	}
	config := &tls.Config{
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{identity},
		// A certificate is required, and the library verifies its chain and its
		// time before the check below.
		ClientAuth:             tls.RequireAndVerifyClientCert,
		ClientCAs:              pool(authority),
		NextProtos:             []string{"http/1.1"},
		SessionTicketsDisabled: true,
		VerifyConnection: func(state tls.ConnectionState) error {
			if _, ok := role(state); !ok {
				return fmt.Errorf("client certificate is no verified role certificate for client authentication: %w",
					ErrPeerUntrusted)
			}
			return nil
		},
	}
	return &Server{
		config: config.Clone, role: role,
		maxHandshakes: maxHandshakes, handshakeTimeout: handshakeTimeout,
	}, nil
}

// Serve answers the connections of inner with handler until ctx ends, and then
// returns nil once the requests being answered are done. It returns an error
// if it stops for any other reason, or if requests were still being answered
// when the grace period ran out and their connections were closed. It closes
// inner before it returns, unless it refuses its arguments.
//
// inner gives plain connections, from net.Listen; TLS is added here. A client
// that does not complete the handshake with a role certificate gets no HTTP
// answer, and handler is not called. In handler, Role names the client's role.
//
// The handshakes are finished here, not by net/http: at most maxHandshakes
// connections are taken from inner while their handshakes are unfinished, and
// each is closed if its handshake takes longer than handshakeTimeout. Further
// connections wait in inner's queue. There is no limit per source address, and
// none on connections that have authenticated.
//
// Each connection carries one request, so that every request has passed every
// check of the certificate. "OPTIONS *" reaches handler like any other
// request. No time limit is set on a request's body or on the answer; handler
// sets one with http.ResponseController where it needs it.
//
// Serve logs nothing. What net/http would report, failed handshakes and a
// handler's panic among them, is dropped: a program that wants to know of a
// panic in its handler recovers it there.
func (s *Server) Serve(ctx context.Context, inner net.Listener, handler http.Handler) error {
	if s == nil || s.config == nil || s.role == nil {
		return fmt.Errorf("mtls: server was not constructed: %w", ErrConfig)
	}
	if ctx == nil || inner == nil || handler == nil {
		return fmt.Errorf("mtls: serve needs a context, a listener and a handler: %w", ErrConfig)
	}
	server := &http.Server{
		Handler:                      s.authenticated(handler),
		ReadHeaderTimeout:            headerTimeout,
		MaxHeaderBytes:               maxHeaderBytes,
		DisableGeneralOptionsHandler: true,
		Protocols:                    http1Only(),
		// Left unset, net/http writes to the global default logger, lines that
		// hold what a peer sent among them.
		ErrorLog: log.New(io.Discard, "", 0),
	}
	server.SetKeepAlivesEnabled(false)

	// The handshake is the gate's, with the limits of the server.
	listener := newGate(inner, s.config(), s.maxHandshakes, s.handshakeTimeout)
	// net/http closes only a listener it has begun to serve, and drops what its
	// close returns; every close of the gate returns the same failure, and this
	// one reports it.
	defer func() { _ = listener.Close() }()
	stopped := make(chan error, 1)
	go func() { stopped <- server.Serve(listener) }()

	select {
	case err := <-stopped:
		_ = server.Close() // the listener's failure is the one to report
		return fmt.Errorf("mtls: serve: %w", err)
	case <-ctx.Done():
	}
	grace, cancel := context.WithTimeout(context.WithoutCancel(ctx), shutdownGrace)
	defer cancel()
	err := server.Shutdown(grace)
	if err != nil {
		err = errors.Join(err, server.Close())
	}
	err = errors.Join(err, listener.Close())
	// The listener may have failed just as ctx ended.
	if serving := <-stopped; !errors.Is(serving, http.ErrServerClosed) {
		err = errors.Join(err, serving)
	}
	if err != nil {
		return fmt.Errorf("mtls: shut down: %w", err)
	}
	return nil
}

// roleKey is the key under which a request's context holds its role.
type roleKey struct{}

// authenticated hands a request to next with the role of its client. A request
// whose connection shows no role, which the handshake does not allow, is
// dropped without an answer.
func (s *Server) authenticated(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || !r.TLS.HandshakeComplete {
			panic(http.ErrAbortHandler)
		}
		name, ok := s.role(*r.TLS)
		if !ok {
			panic(http.ErrAbortHandler)
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), roleKey{}, name)))
	})
}

// Role returns the name of the role whose certificate the request's client
// showed to a Server of this package. It answers false for any other request,
// whatever that request's fields say.
func Role(r *http.Request) (name string, ok bool) {
	if r == nil {
		return "", false
	}
	name, ok = r.Context().Value(roleKey{}).(string)
	return name, ok
}

// recordConn keeps unprotected bytes off a connection. To a client that speaks
// plain HTTP, net/http writes a plain "400 Bad Request" beneath TLS, but a
// client that has not authenticated gets no HTTP answer.
type recordConn struct{ net.Conn }

// The content types a TLS record can begin with (RFC 8446, section 5.1):
// change_cipher_spec, alert, handshake and application_data.
const firstRecordType, lastRecordType = 20, 23

var errPlaintext = errors.New("mtls: refused to write bytes that are no TLS record")

func (c recordConn) Write(b []byte) (int, error) {
	if len(b) > 0 && (b[0] < firstRecordType || b[0] > lastRecordType) {
		return 0, errPlaintext
	}
	return c.Conn.Write(b)
}
