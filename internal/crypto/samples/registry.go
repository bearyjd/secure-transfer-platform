package samples

import (
	"fmt"
	"io"
)

// Slot is a place kept for a module that does not exist yet. It is not a
// module and nothing can select it.
type Slot struct {
	Kind        string // "cipher" or "signer"
	Foundation  string
	Description string
}

// Registry holds modules by name. A caller asks it for a module by name and
// Policy and never names a concrete module, so adding or replacing one is one
// Add* call, or one entry in Default, and no change to a caller.
type Registry struct {
	ciphers map[string]Cipher
	signers map[string]Signer
}

// NewRegistry returns an empty registry.
func NewRegistry() *Registry {
	return &Registry{ciphers: map[string]Cipher{}, signers: map[string]Signer{}}
}

// Default returns the registry of the sample modules. To plug a module in, add
// one line here. random feeds the signature modules' key generation.
func Default(random io.Reader) *Registry {
	r := NewRegistry()
	for _, c := range []Cipher{NewX25519(), NewHybrid()} {
		_ = r.AddCipher(c)
	}
	for _, s := range []Signer{NewEd25519(random), NewMLDSA65(random)} {
		_ = r.AddSigner(s)
	}
	return r
}

// Slots lists what is kept open. There is no hash-based or other non-lattice
// post-quantum signature package in the standard library of Go 1.27.5 (crypto/
// has mldsa and mlkem, both module-lattice), and none is written here. A
// person who finds one, or chooses a library, fills the slot by adding a
// module and running the conformance suite on it.
func Slots() []Slot {
	return []Slot{{
		Kind:        "signer",
		Foundation:  "hash-based or other non-lattice",
		Description: "no standard-library package in Go 1.27.5; unfilled",
	}}
}

// AddCipher registers c under its name. A second module of one name, or a
// module whose Info does not match its name, is refused.
func (r *Registry) AddCipher(c Cipher) error {
	if c == nil || c.Name() == "" || c.Info().Name != c.Name() {
		return fmt.Errorf("add cipher: name and Info disagree: %w", ErrKey)
	}
	if _, dup := r.ciphers[c.Name()]; dup {
		return fmt.Errorf("add cipher: %q already registered: %w", c.Name(), ErrKey)
	}
	r.ciphers[c.Name()] = c
	return nil
}

// AddSigner registers s under its name, with the same refusals as AddCipher.
func (r *Registry) AddSigner(s Signer) error {
	if s == nil || s.Name() == "" || s.Info().Name != s.Name() {
		return fmt.Errorf("add signer: name and Info disagree: %w", ErrKey)
	}
	if _, dup := r.signers[s.Name()]; dup {
		return fmt.Errorf("add signer: %q already registered: %w", s.Name(), ErrKey)
	}
	r.signers[s.Name()] = s
	return nil
}

// Cipher returns the module registered under name if its Info meets policy.
// An unknown name and a module below the policy are both ErrBelowPolicy:
// nothing falls back to another module.
func (r *Registry) Cipher(name string, policy Policy) (Cipher, error) {
	c, ok := r.ciphers[name]
	if !ok || !policy.Allows(c.Info()) {
		return nil, fmt.Errorf("select cipher %q: %w", name, ErrBelowPolicy)
	}
	return c, nil
}

// Signer returns the module registered under name if its Info meets policy.
func (r *Registry) Signer(name string, policy Policy) (Signer, error) {
	s, ok := r.signers[name]
	if !ok || !policy.Allows(s.Info()) {
		return nil, fmt.Errorf("select signer %q: %w", name, ErrBelowPolicy)
	}
	return s, nil
}

// CipherNames lists the registered cipher names, in no fixed order.
func (r *Registry) CipherNames() []string { return keys(r.ciphers) }

// SignerNames lists the registered signer names, in no fixed order.
func (r *Registry) SignerNames() []string { return keys(r.signers) }

func keys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}
