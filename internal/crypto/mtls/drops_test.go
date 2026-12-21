package mtls

import (
	"crypto/ecdsa"
	"crypto/x509"
	"errors"
	"sync"
	"testing"
)

// serverOn issues a server certificate that names drop alone, on a given key.
func (a ca) serverOn(t testing.TB, key *ecdsa.PrivateKey, drop DropName) identity {
	t.Helper()
	tmpl := template(t, "test server")
	tmpl.DNSNames = []string{string(drop)}
	tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	return a.issueFor(t, key, tmpl)
}

// clientOn issues a client certificate on a given key.
func (a ca) clientOn(t testing.TB, key *ecdsa.PrivateKey, drop DropName) identity {
	t.Helper()
	tmpl := template(t, "test client")
	roleAt(drop)(tmpl)
	tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	return a.issueFor(t, key, tmpl)
}

// filesOf is the files of a server with one role.
func (a ca) filesOf(server identity, role identity) ServerFiles {
	return ServerFiles{
		Certificate: server.cert, Key: server.key, ClientCA: a.cert,
		Roles: map[string][]byte{"gateway": role.cert},
	}
}

func mustServe(t *testing.T, drop DropName, files ServerFiles) {
	t.Helper()
	if s, err := NewServer(drop, files); s == nil || err != nil {
		t.Fatalf("%s: server %t, error %v", drop, s != nil, err)
	}
}

func mustRefuse(t *testing.T, drop DropName, files ServerFiles) {
	t.Helper()
	if s, err := NewServer(drop, files); s != nil || !errors.Is(err, ErrConfig) {
		t.Fatalf("%s: server %t, error %v; want ErrConfig", drop, s != nil, err)
	}
}

// One key is not the server's key of both drops, though each certificate on it
// names its own drop alone and the two are given to separate NewServer calls.
// The check is by key, so another authority's certificate changes nothing.
func TestOneKeyDoesNotServeBothDrops(t *testing.T) {
	for _, tc := range []struct{ first, second DropName }{
		{HighDropName, LowDropName},
		{LowDropName, HighDropName},
	} {
		t.Run(string(tc.first)+" first", func(t *testing.T) {
			a, key := newCA(t), newKey(t)
			mustServe(t, tc.first, a.filesOf(a.serverOn(t, key, tc.first), a.client(t, roleAt(tc.first))))

			mustRefuse(t, tc.second, a.filesOf(a.serverOn(t, key, tc.second), a.client(t, roleAt(tc.second))))
			b := newCA(t)
			mustRefuse(t, tc.second, b.filesOf(b.serverOn(t, key, tc.second), b.client(t, roleAt(tc.second))))

			// The first drop keeps its key, with the same or a new certificate.
			mustServe(t, tc.first, a.filesOf(a.serverOn(t, key, tc.first), a.client(t, roleAt(tc.first))))
			// The second drop is served by a key of its own.
			mustServe(t, tc.second, a.filesOf(a.serverOn(t, newKey(t), tc.second), a.client(t, roleAt(tc.second))))
		})
	}
}

// A key that serves one drop is no role at the other, and a role's key at one
// drop does not serve the other: its holder would be both a drop and a client
// of the other drop.
func TestAServersKeyIsNoRoleAtTheOtherDrop(t *testing.T) {
	for _, tc := range []struct{ first, second DropName }{
		{HighDropName, LowDropName},
		{LowDropName, HighDropName},
	} {
		t.Run("served "+string(tc.first)+", then a role", func(t *testing.T) {
			a, key := newCA(t), newKey(t)
			mustServe(t, tc.first, a.filesOf(a.serverOn(t, key, tc.first), a.client(t, roleAt(tc.first))))
			mustRefuse(t, tc.second, a.filesOf(a.serverOn(t, newKey(t), tc.second), a.clientOn(t, key, tc.second)))
		})
		t.Run("a role at "+string(tc.first)+", then serves", func(t *testing.T) {
			a, key := newCA(t), newKey(t)
			mustServe(t, tc.first, a.filesOf(a.serverOn(t, newKey(t), tc.first), a.clientOn(t, key, tc.first)))
			mustRefuse(t, tc.second, a.filesOf(a.serverOn(t, key, tc.second), a.client(t, roleAt(tc.second))))
		})
	}
}

// A call that is refused, for a key of the other drop or for anything else,
// leaves no key of its own behind.
func TestARefusedServerClaimsNoKey(t *testing.T) {
	a := newCA(t)
	high, low, role := newKey(t), newKey(t), newKey(t)
	mustServe(t, HighDropName, a.filesOf(a.serverOn(t, high, HighDropName), a.client(t)))

	// Refused for its role, which has HIGH-DROP's key: the server's key, low,
	// is not thereby LOW-DROP's.
	mustRefuse(t, LowDropName, a.filesOf(a.serverOn(t, low, LowDropName), a.clientOn(t, high, LowDropName)))
	// Refused for its server's key: its role's key is not thereby a role's at
	// LOW-DROP.
	mustRefuse(t, LowDropName, a.filesOf(a.serverOn(t, high, LowDropName), a.clientOn(t, role, LowDropName)))
	// Refused for another reason, no role at all.
	files := a.filesOf(a.serverOn(t, low, LowDropName), a.client(t, roleAt(LowDropName)))
	files.Roles = nil
	mustRefuse(t, LowDropName, files)

	mustServe(t, HighDropName, a.filesOf(a.serverOn(t, low, HighDropName), a.client(t)))
	mustServe(t, HighDropName, a.filesOf(a.serverOn(t, role, HighDropName), a.client(t)))
}

// However the calls fall, one drop alone gets a key.
func TestOneKeyDoesNotServeBothDropsAtOnce(t *testing.T) {
	a, key := newCA(t), newKey(t)
	drops := []DropName{HighDropName, LowDropName}
	files := make([]ServerFiles, len(drops))
	for i, drop := range drops {
		files[i] = a.filesOf(a.serverOn(t, key, drop), a.client(t, roleAt(drop)))
	}
	const each = 8
	var (
		wg     sync.WaitGroup
		mu     sync.Mutex
		served = map[DropName]int{}
		other  []error
	)
	start := make(chan struct{})
	for range each {
		for i, drop := range drops {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				s, err := NewServer(drop, files[i])
				mu.Lock()
				defer mu.Unlock()
				switch {
				case s != nil && err == nil:
					served[drop]++
				case s != nil || !errors.Is(err, ErrConfig):
					other = append(other, err)
				}
			}()
		}
	}
	close(start)
	wg.Wait()
	if len(other) != 0 {
		t.Fatalf("errors other than ErrConfig: %v", other)
	}
	high, low := served[HighDropName], served[LowDropName]
	if (high != each || low != 0) && (high != 0 || low != each) {
		t.Fatalf("served HIGH-DROP %d times and LOW-DROP %d times of %d each; want one drop every time and the other never",
			high, low, each)
	}
}
