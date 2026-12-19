package multihost

// The certificates of a deployment (docs/MULTIHOST.md section 5), made by the
// test with the standard library: one authority, a server certificate for each
// drop that carries the drop's address and its DNS name, and a client
// certificate for each role at each drop that carries the drop's URI.

import (
	"crypto/x509"
	"net/url"
	"testing"

	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/netkit"
)

const (
	uriHigh = "urn:stp:synthetic:drop:high"
	uriLow  = "urn:stp:synthetic:drop:low"
)

// withURI makes the one URI subject alternative name of a role certificate.
func withURI(t testing.TB, uri string) netkit.Option {
	t.Helper()
	parsed, err := url.Parse(uri)
	if err != nil {
		t.Fatalf("preparing the test: %v", err)
	}
	return func(c *x509.Certificate) { c.URIs = []*url.URL{parsed} }
}

// roleCertificates are the client certificates of the roles of a deployment.
type roleCertificates struct {
	gatewayHigh, gatewayLow, managementHigh, managementLow, promotion netkit.Identity
}

// issueRoles makes the role certificates under the authority.
func issueRoles(t testing.TB, ca netkit.Authority) roleCertificates {
	t.Helper()
	high, low := withURI(t, uriHigh), withURI(t, uriLow)
	return roleCertificates{
		gatewayHigh:    ca.Client(t, "gateway-high", high),
		gatewayLow:     ca.Client(t, "gateway-low", low),
		managementHigh: ca.Client(t, "management-high", high),
		managementLow:  ca.Client(t, "management-low", low),
		promotion:      ca.Client(t, "promotion", high),
	}
}

// dropCertificate is a drop's server certificate: the peer address it is
// reached at, and its own name.
func dropCertificate(t testing.TB, ca netkit.Authority, address, name string) netkit.Identity {
	t.Helper()
	return ca.Server(t, netkit.OnlyAddress(address), netkit.Names(name))
}
