package netkit_test

import (
	"crypto/x509"
	"strings"
	"testing"

	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/netkit"
)

// Subject text must never choose the drop. Check the issued certificate,
// including when the subject itself names the opposite drop.
func FuzzForDrop(f *testing.F) {
	f.Add(true, netkit.LowDropName)
	f.Add(false, netkit.HighDropName)
	ca := netkit.NewAuthority(f, "role fixture CA")
	f.Fuzz(func(t *testing.T, high bool, subject string) {
		drop, want := netkit.LowDropName, "urn:stp:synthetic:drop:low"
		if high {
			drop, want = netkit.HighDropName, "urn:stp:synthetic:drop:high"
		}
		// Keep the subject short and valid UTF-8.
		name := strings.ToValidUTF8(subject[:min(len(subject), 64)], "x")
		id := ca.Client(t, name, netkit.ForDrop(t, drop))
		cert, err := x509.ParseCertificate(id.DER)
		if err != nil {
			t.Fatal(err)
		}
		if len(cert.URIs) != 1 || cert.URIs[0].String() != want {
			t.Fatalf("role URIs %v, want only %s", cert.URIs, want)
		}
	})
}
