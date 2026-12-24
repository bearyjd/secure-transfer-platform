package storage

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// Role is which of a receiver's two uploading clients something came from. Each
// has limits of its own, so that one at its limit does not stop the other.
type Role int

// The roles.
const (
	// Direct is the gateway's.
	Direct Role = iota
	// Promoted is that of LOW-DROP's promotion identity.
	Promoted
)

// Limits bound what each role can make a store keep besides the packages it
// collects, which are not limited here. They count what is in the state, also
// from before a restart. Nothing is ever removed to stay within them.
type Limits struct {
	// HeldBytes is the size of all packages held apart.
	HeldBytes uint64
	// HeldPerTransfer is how many packages of one transfer id are held apart.
	HeldPerTransfer int
	// SameReceipts is how many receipts are kept that say the same of the same
	// package at different times. A COLLECTED receipt is always kept.
	SameReceipts int
	// Audits is the number of audit records.
	Audits uint64
}

// DefaultLimits are PROVISIONAL (docs/requests/T-080.md): a day's planned volume
// held apart (D-09), which is 16 packages of the largest size (D-08), and 10000
// audit records. A sender that tries one refused package again each minute uses
// those up in about a week, unless its refusals are not all recorded.
func DefaultLimits() Limits {
	return Limits{HeldBytes: 1 << 30, HeldPerTransfer: 4, SameReceipts: 8, Audits: 10000}
}

// ErrLimit reports that a role's limit is reached. Nothing was stored.
var ErrLimit = errors.New("storage: a limit of the uploading role is reached")

// heldName is the form of a name in heldByDir, which says whose a held package
// is: the role, the transfer id and the package's digest.
var heldName = regexp.MustCompile(`^(direct|promoted)\.([0-9a-f-]{36})\.([0-9a-f]{64})$`)

func (r Role) String() string {
	if r == Promoted {
		return "promoted"
	}
	return "direct"
}

// auditSuffix ends the name of an audit record and says whose it is.
func (r Role) auditSuffix() string {
	if r == Promoted {
		return ".promoted" + auditSuffix
	}
	return auditSuffix
}

type heldKey struct {
	role   Role
	digest string
}

type transferKey struct {
	role       Role
	transferID string
}

// statement is what a receipt says, but for its time.
type statement struct {
	role                 Role
	transferID, manifest string
	outcome              Outcome
}

// usage is what each role has made the store keep.
type usage struct {
	// held is the size of each held package, 0 for one that was announced in
	// heldByDir and not stored.
	held       map[heldKey]uint64
	heldBytes  map[Role]uint64
	perID      map[transferKey]int
	statements map[statement]int
	audits     map[Role]uint64
}

func newUsage() usage {
	return usage{
		held: map[heldKey]uint64{}, heldBytes: map[Role]uint64{}, perID: map[transferKey]int{},
		statements: map[statement]int{}, audits: map[Role]uint64{},
	}
}

// loadHeld counts the packages held apart. One that nothing in heldByDir names
// is from before there were limits, and counts for both roles.
func (s *Store) loadHeld() error {
	sizes := map[string]uint64{}
	files, err := list(filepath.Join(s.dir, heldDir))
	if err != nil {
		return err
	}
	for _, name := range files {
		info, err := os.Lstat(filepath.Join(s.dir, heldDir, name))
		if err != nil {
			return fmt.Errorf("a held package: %w", err)
		}
		sizes[strings.TrimSuffix(name, packageSuffix)] = uint64(max(info.Size(), 0))
	}
	names, err := list(filepath.Join(s.dir, heldByDir))
	if err != nil {
		return err
	}
	named := map[string]bool{}
	for _, name := range names {
		parts := heldName.FindStringSubmatch(name)
		if parts == nil || !transferID.MatchString(parts[2]) {
			return fmt.Errorf("%s: holds what names no held package", heldByDir)
		}
		role := Direct
		if parts[1] == Promoted.String() {
			role = Promoted
		}
		digest := parts[3]
		named[digest] = true
		s.used.held[heldKey{role, digest}] = sizes[digest]
		s.used.heldBytes[role] += sizes[digest]
		s.used.perID[transferKey{role, parts[2]}]++
	}
	for digest, size := range sizes {
		if !named[digest] {
			s.used.heldBytes[Direct] += size
			s.used.heldBytes[Promoted] += size
		}
	}
	return nil
}

// mayHold is ErrLimit if holding the package would pass a limit of its role. A
// package that is held already takes no more. The caller holds the lock.
func (s *Store) mayHold(p Package) error {
	before, known := s.used.held[heldKey{p.Role, p.Digest}]
	size := uint64(len(p.Bytes))
	if !known && s.used.perID[transferKey{p.Role, p.TransferID}] >= s.Limits.HeldPerTransfer {
		return ErrLimit
	}
	if size > before && s.used.heldBytes[p.Role]-before+size > s.Limits.HeldBytes {
		return ErrLimit
	}
	return nil
}

// hold stores a package apart that mayHold let pass. Whose it is is written
// first, so that a kill in between counts too much and never too little. The
// caller holds the lock.
func (s *Store) hold(p Package) error {
	key := heldKey{p.Role, p.Digest}
	before, known := s.used.held[key]
	if !known {
		name := fmt.Sprintf("%s.%s.%s", p.Role, p.TransferID, p.Digest)
		if err := s.write(filepath.Join(s.dir, heldByDir, name), nil, true); err != nil {
			return err
		}
		s.used.held[key] = 0
		s.used.perID[transferKey{p.Role, p.TransferID}]++
	}
	if err := s.write(s.heldPath(p.Digest), p.Bytes, true); err != nil {
		return err
	}
	size := uint64(len(p.Bytes))
	s.used.held[key] = size
	s.used.heldBytes[p.Role] += size - before
	return nil
}

// said reports whether as many receipts as are kept say this already. The
// caller holds the lock.
func (s *Store) said(what statement) bool {
	return what.outcome != Collected && s.used.statements[what] >= s.Limits.SameReceipts
}
