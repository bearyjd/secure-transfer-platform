// Package mtls is the mutual TLS of the network programs
// (docs/ACCEPTANCE.md section 5): a Client that reaches one pinned drop, and
// a Server that answers only pinned client certificates. It calls the Go
// standard library. No primitive is implemented here, and no caller is handed
// a TLS configuration, so none can loosen one.
//
// Both ends hold the same rules:
//
//   - TLS 1.3 only, and HTTP/1.1 only.
//   - The peer's certificate chains to the one configured certificate
//     authority, is current by the system clock, states the extended key usage
//     of its side (server or client authentication; a certificate that names no
//     usage, or any purpose alone, does not), and is byte for byte a configured
//     certificate. A server's certificate is also valid for the host in the URL,
//     and names the drop the client was made for (DropName).
//   - An authority need not state a usage. One that has an extended key usage
//     extension, an empty one included, must list in it the usage of the peer's
//     side or any purpose: a chain through authorities that all do is required.
//   - A certificate may be both the authority and the peer's only where it
//     signed itself.
//   - A client sends a request only to a server that asked for its certificate,
//     and a server answers one only to a client that showed a role certificate.
//   - A server starts only with a certificate that names its own drop alone.
//     No server or role key may be configured by NewServer under both drops
//     in this process.
//   - No session is resumed, and a resumed one is refused, so that every
//     connection passes every check.
//   - Key exchange groups, cipher suites and signature algorithms are the
//     toolchain's defaults, which a GODEBUG setting can change. A program calls
//     CheckProcess at start, and does not run with such a setting.
//
// What this package does not decide:
//
//   - How certificates and keys are made, stored, rotated and revoked is D-19,
//     which is open. There is no revocation here: a certificate stops being
//     accepted when it is no longer configured.
//   - A configured certificate's issuer, host and validity are not judged when
//     it is loaded, only at each connection. Judged when it is loaded are that a
//     configured authority is a certificate authority's certificate, and that a
//     server's own certificate names its drop. Both constructors also require
//     every configured role certificate, including a client's own identity,
//     to carry exactly the synthetic URI of its drop as its only URI name.
//   - What a role may ask, how large a request or an answer may be, and what
//     an answer means belong to the programs. An answer says what an
//     authenticated peer replied; it is no receipt.
//
// With TLS 1.3 a client can finish its handshake and write its request before
// it learns that the server refused its certificate. The server answers no such
// request, but its bytes may already have reached the server's host.
package mtls

import (
	"bytes"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"slices"

	stpcrypto "github.com/bearyjd/secure-transfer-platform/internal/crypto"
)

// The reasons an operation fails. Test for them with errors.Is.
var (
	// ErrConfig reports a server URL, a drop name, a certificate file, a key
	// file or a set of roles that is not in its form.
	ErrConfig = errors.New("invalid TLS configuration")
	// ErrPeerUntrusted reports a server whose certificate is not the pinned
	// one, does not chain to the configured authority through authorities that
	// allow server authentication, is not valid for the URL's host, is not
	// current, does not state the server authentication usage, or does not name
	// the client's drop alone.
	// Nothing of the request was sent. A server that fails in any other way, one
	// that offers only an older TLS or asks for no client certificate among them,
	// does not match it.
	ErrPeerUntrusted = errors.New("peer certificate is not trusted")
	// ErrRequest reports a request that a Client does not send, such as one
	// for another server. No connection was opened for it.
	ErrRequest = errors.New("request refused")
)

// space is the white space that may surround the one PEM block of a file.
const space = " \t\r\n\v\f"

var pemBegin = []byte("-----BEGIN ")

// maxHeaderBytes bounds the header of a request or of an answer.
const maxHeaderBytes = 64 << 10

// onlyBlock returns the content of the one PEM block that data holds, which
// must be of the given type, without headers, and surrounded by nothing but
// white space. Its errors never quote data.
func onlyBlock(data []byte, kind string) ([]byte, error) {
	if len(data) > stpcrypto.ParserCeiling {
		return nil, fmt.Errorf("%w: %w", ErrConfig, stpcrypto.ErrTooLarge)
	}
	text := bytes.TrimLeft(data, space)
	// pem.Decode passes over whatever precedes a block, a broken block
	// included, so the one block must begin the text.
	if !bytes.HasPrefix(text, pemBegin) || bytes.Count(text, pemBegin) != 1 {
		return nil, fmt.Errorf("not exactly one PEM block: %w", ErrConfig)
	}
	block, rest := pem.Decode(text)
	switch {
	case block == nil:
		return nil, fmt.Errorf("not a PEM block: %w", ErrConfig)
	case block.Type != kind:
		return nil, fmt.Errorf("PEM block is not of type %s: %w", kind, ErrConfig)
	case len(block.Headers) != 0:
		return nil, fmt.Errorf("PEM block has headers: %w", ErrConfig)
	case len(bytes.Trim(rest, space)) != 0:
		return nil, fmt.Errorf("text after the PEM block: %w", ErrConfig)
	}
	return block.Bytes, nil
}

// loadCertificate reads a certificate file: one CERTIFICATE block. It judges
// the form alone, not the issuer, the host or the validity.
func loadCertificate(data []byte) (*x509.Certificate, error) {
	der, err := onlyBlock(data, "CERTIFICATE")
	if err != nil {
		return nil, err
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("%w: parse certificate: %w", ErrConfig, err)
	}
	return certificate, nil
}

// The key usage extension (RFC 5280, section 4.2.1.3) and the extended key
// usage extension (section 4.2.1.12).
var (
	keyUsageExtension         = asn1.ObjectIdentifier{2, 5, 29, 15}
	extendedKeyUsageExtension = asn1.ObjectIdentifier{2, 5, 29, 37}
)

// has reports whether a certificate has an extension, whatever it holds.
func has(certificate *x509.Certificate, extension asn1.ObjectIdentifier) bool {
	return slices.ContainsFunc(certificate.Extensions, func(e pkix.Extension) bool {
		return e.Id.Equal(extension)
	})
}

// loadAuthority reads the certificate file of an authority. The certificate
// says by its basic constraints that it is a certificate authority's, and a key
// usage extension, if it has one, includes certificate signing. The library asks
// neither of a certificate that it finds among its roots, so a leaf configured
// as its own authority would be trusted with no issuer at all. A self-signed
// authority may still be the certificate that is pinned (see unsigned).
func loadAuthority(data []byte) (*x509.Certificate, error) {
	certificate, err := loadCertificate(data)
	if err != nil {
		return nil, err
	}
	// The library gives the same usages, none, for an extension that names no
	// usage and for no extension, and restricts neither.
	hasKeyUsage := has(certificate, keyUsageExtension)
	switch {
	case !certificate.BasicConstraintsValid || !certificate.IsCA:
		return nil, fmt.Errorf("not the certificate of a certificate authority: %w", ErrConfig)
	case hasKeyUsage && certificate.KeyUsage&x509.KeyUsageCertSign == 0:
		return nil, fmt.Errorf("the authority's key usage does not sign certificates: %w", ErrConfig)
	}
	return certificate, nil
}

// loadIdentity reads a certificate file and the file of its key: one PRIVATE
// KEY block (PKCS#8) whose public half is the certificate's.
func loadIdentity(certificateFile, keyFile []byte) (tls.Certificate, error) {
	certificate, err := loadCertificate(certificateFile)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("certificate: %w", err)
	}
	der, err := onlyBlock(keyFile, "PRIVATE KEY")
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("private key: %w", err)
	}
	// The key parser ignores what follows the structure it reads.
	var whole asn1.RawValue
	if rest, err := asn1.Unmarshal(der, &whole); err != nil || len(rest) != 0 {
		return tls.Certificate{}, fmt.Errorf("private key: not one DER structure: %w", ErrConfig)
	}
	// The parser's error is left out: nothing about a key goes into a message.
	parsed, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("private key: not a PKCS#8 key: %w", ErrConfig)
	}
	signer, ok := parsed.(crypto.Signer)
	if !ok {
		return tls.Certificate{}, fmt.Errorf("private key: not a signing key: %w", ErrConfig)
	}
	if !samePublicKey(signer.Public(), certificate.PublicKey) {
		return tls.Certificate{}, fmt.Errorf("private key is not the key of its certificate: %w", ErrConfig)
	}
	return tls.Certificate{
		Certificate: [][]byte{certificate.Raw},
		PrivateKey:  signer,
		Leaf:        certificate,
	}, nil
}

// samePublicKey reports whether two public keys are one key. A key of a kind
// that cannot be compared is the same as none.
func samePublicKey(a, b crypto.PublicKey) bool {
	key, ok := a.(interface{ Equal(crypto.PublicKey) bool })
	return ok && key.Equal(b)
}

// sameKey reports whether two certificates are for one public key, as read or as
// encoded.
func sameKey(a, b *x509.Certificate) bool {
	return samePublicKey(a.PublicKey, b.PublicKey) ||
		bytes.Equal(a.RawSubjectPublicKeyInfo, b.RawSubjectPublicKeyInfo)
}

// pool returns a pool of the one given authority. The system's roots are never
// used.
func pool(authority *x509.Certificate) *x509.CertPool {
	roots := x509.NewCertPool()
	roots.AddCert(authority)
	return roots
}

// checked reports whether a connection is one on which this handshake verified
// the peer's certificate for usage, that of the peer's side: TLS 1.3, not
// resumed, and chained to the authority by chains that all show an issuer's
// signature, at least one of them through authorities that all allow the usage.
func checked(state tls.ConnectionState, usage x509.ExtKeyUsage) bool {
	return state.Version == tls.VersionTLS13 && !state.DidResume &&
		len(state.PeerCertificates) > 0 &&
		!slices.ContainsFunc(state.VerifiedChains, unsigned) &&
		slices.ContainsFunc(state.VerifiedChains, func(chain []*x509.Certificate) bool {
			return allows(chain, usage)
		})
}

// allows reports whether every authority of a chain, which is each certificate
// after the first, allows a usage: it has no extended key usage extension, or
// one that lists the usage or any purpose. The library gives the same usages,
// none, for an extension that lists nothing and for no extension, and restricts
// neither. In a chain of one certificate, that certificate is the peer's own,
// which has to state the usage (see states).
func allows(chain []*x509.Certificate, usage x509.ExtKeyUsage) bool {
	return len(chain) > 0 && !slices.ContainsFunc(chain[1:], func(authority *x509.Certificate) bool {
		return has(authority, extendedKeyUsageExtension) &&
			!states(authority, usage) && !states(authority, x509.ExtKeyUsageAny)
	})
}

// unsigned reports whether a chain shows no issuer's signature. For a
// certificate that it finds among its roots, the library gives a chain of that
// certificate alone and checks no signature. Such a chain counts only for a
// certificate that signed itself: its issuer is its subject, byte for byte, and
// its signature verifies under its own key, as a certificate authority's.
func unsigned(chain []*x509.Certificate) bool {
	switch len(chain) {
	case 0:
		return true
	case 1:
		only := chain[0]
		return !bytes.Equal(only.RawIssuer, only.RawSubject) || only.CheckSignatureFrom(only) != nil
	default:
		return false
	}
}

// states reports whether a certificate's extended key usage extension lists a
// usage. It is asked of the certificate that a peer shows as its own, for the
// usage of the peer's side. The library also accepts one that names no usage at
// all, and one for any purpose; of a peer's own certificate neither counts, nor
// does any purpose beside the other side's. A certificate may state further
// usages.
func states(certificate *x509.Certificate, usage x509.ExtKeyUsage) bool {
	return slices.Contains(certificate.ExtKeyUsage, usage)
}

// http1Only returns the protocols of both ends: HTTP/1.1 and no other.
func http1Only() *http.Protocols {
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	return protocols
}
