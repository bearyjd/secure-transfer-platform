package mtls

import (
	"crypto/x509"
	"fmt"
	"sync"
)

// How a key was configured in a server that NewServer returned: as the
// server's own key or as a role's, at HIGH-DROP or at LOW-DROP.
type keyUse uint8

const (
	servesHigh keyUse = 1 << iota
	servesLow
	roleAtHigh
	roleAtLow
)

// serving and asRole give the uses of a key at a drop.
func serving(drop DropName) keyUse {
	if drop == HighDropName {
		return servesHigh
	}
	return servesLow
}

func asRole(drop DropName) keyUse {
	if drop == HighDropName {
		return roleAtHigh
	}
	return roleAtLow
}

// keyRecord holds the uses of every key of the servers made so far, by the
// key's encodings (see encodings). It holds public keys only, and one entry
// for a key however often it is configured.
type keyRecord struct {
	mu   sync.Mutex
	uses map[string]keyUse
}

// configured is the record of this process. It is the package's one variable
// that changes: NewServer has no argument that could carry a record from one
// call to the next, and a record that a caller could leave out would refuse
// nothing. It lasts as long as the process, also for a server that is no
// longer used.
var configured keyRecord

// encodings returns what a certificate's key is recorded under: its subject
// public key information as the certificate has it and, where the library can
// write the key, as the library writes it. Two certificates that sameKey takes
// for one key share at least one of these for the kinds of key that a server
// can load.
func encodings(certificate *x509.Certificate) []string {
	found := []string{string(certificate.RawSubjectPublicKeyInfo)}
	if der, err := x509.MarshalPKIXPublicKey(certificate.PublicKey); err == nil {
		found = append(found, string(der))
	}
	return found
}

// claim records the server and role keys together. If any key was already
// configured for the other drop in either capacity, it records nothing.
func (r *keyRecord) claim(drop, other DropName, own *x509.Certificate, roles []*x509.Certificate) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, key := range encodings(own) {
		if r.uses[key]&(serving(other)|asRole(other)) != 0 {
			return fmt.Errorf("mtls: the server's key is already configured under the drop %s: %w", other, ErrConfig)
		}
	}
	for _, role := range roles {
		for _, key := range encodings(role) {
			if r.uses[key]&(serving(other)|asRole(other)) != 0 {
				return fmt.Errorf("mtls: a role key is already configured under the drop %s: %w", other, ErrConfig)
			}
		}
	}
	if r.uses == nil {
		r.uses = make(map[string]keyUse)
	}
	for _, key := range encodings(own) {
		r.uses[key] |= serving(drop)
	}
	for _, role := range roles {
		for _, key := range encodings(role) {
			r.uses[key] |= asRole(drop)
		}
	}
	return nil
}
