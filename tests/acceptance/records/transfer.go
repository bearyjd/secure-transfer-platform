package records

import "crypto/sha256"

// The record types a package and its way through the platform use, and the
// words their fields take.
const (
	PackageType        = 4
	SubmissionType     = 5
	GatewayReceiptType = 6
	ReceiptType        = 7
	PromotionType      = 8

	Direct   = "DIRECT"
	Promoted = "PROMOTED"

	Collected   = "COLLECTED"
	Duplicate   = "DUPLICATE"
	Quarantined = "QUARANTINED"

	Automatic = "AUTOMATIC"
	Manual    = "MANUAL"
	Selective = "SELECTIVE"
)

// Seed is the key's private seed, the form a program takes in --signing-key
// (docs/ACCEPTANCE.md section 5.3). A test writes it only to a file of its own
// for a program under test.
func (k SigningKey) Seed() []byte { return k.private.Seed() }

// Digest is the SHA-256 of b, as the records and the answers carry digests.
func Digest(b []byte) []byte {
	sum := sha256.Sum256(b)
	return sum[:]
}

// Manifest is record 3.
type Manifest struct {
	TransferID          TransferID
	Source, Route       string
	AuthorizationDigest []byte
	ProcessedAt         uint64
	CiphertextDigest    []byte
	CiphertextSize      uint64
	Recipients          []string
}

// Payload is the record as a map, which a test may change before signing it.
func (m Manifest) Payload() Map {
	recipients := []any{}
	for _, r := range m.Recipients {
		recipients = append(recipients, r)
	}
	return Map{
		{0, ManifestType}, {1, 1}, {2, m.TransferID[:]}, {3, m.Source}, {4, m.Route},
		{5, m.AuthorizationDigest}, {6, m.ProcessedAt}, {7, m.CiphertextDigest}, {8, m.CiphertextSize},
		{9, recipients},
	}
}

// Signed returns the record signed by the key.
func (m Manifest) Signed(k SigningKey) []byte { return k.SignPayload(Encode(m.Payload())) }

// Package is record 4 as it is written: a signed manifest, embedded as it
// stands, and a ciphertext. Nothing makes the two fit.
func Package(manifest, ciphertext []byte) []byte {
	return Encode(Map{{0, PackageType}, {1, 1}, {2, Raw(manifest)}, {3, ciphertext}})
}

// Receipt is record 7. PromotionDigest is left out when nil and Reason when
// empty.
type Receipt struct {
	TransferID                          TransferID
	Receiver, Collection, Ingest        string
	OriginalRoute                       string
	AuthorizationDigest, ManifestDigest []byte
	CiphertextDigest                    []byte
	ReceivedAt                          uint64
	Outcome                             string
	PromotionDigest                     []byte
	Reason                              string
}

// Payload is the record as a map.
func (r Receipt) Payload() Map {
	m := Map{
		{0, ReceiptType}, {1, 1}, {2, r.TransferID[:]}, {3, r.Receiver}, {4, r.Collection}, {5, r.Ingest},
		{6, r.OriginalRoute}, {7, r.AuthorizationDigest}, {8, r.ManifestDigest}, {9, r.CiphertextDigest},
		{10, r.ReceivedAt}, {11, r.Outcome},
	}
	if r.PromotionDigest != nil {
		m = append(m, Pair{12, r.PromotionDigest})
	}
	if r.Reason != "" {
		m = append(m, Pair{13, r.Reason})
	}
	return m
}

// Signed returns the record signed by the key.
func (r Receipt) Signed(k SigningKey) []byte { return k.SignPayload(Encode(r.Payload())) }

// Promotion is record 8. Approver is left out when empty.
type Promotion struct {
	TransferID                          TransferID
	Promoter, Destination, Mode         string
	PromotedAt                          uint64
	AuthorizationDigest, ManifestDigest []byte
	LowReceiptDigest                    []byte
	Approver                            string
}

// Payload is the record as a map.
func (p Promotion) Payload() Map {
	m := Map{
		{0, PromotionType}, {1, 1}, {2, p.TransferID[:]}, {3, p.Promoter}, {4, p.Destination}, {5, p.Mode},
		{6, p.PromotedAt}, {7, p.AuthorizationDigest}, {8, p.ManifestDigest}, {9, p.LowReceiptDigest},
	}
	if p.Approver != "" {
		m = append(m, Pair{10, p.Approver})
	}
	return m
}

// Signed returns the record signed by the key.
func (p Promotion) Signed(k SigningKey) []byte { return k.SignPayload(Encode(p.Payload())) }

// Bundle is a promotion bundle as docs/ACCEPTANCE.md section 8.1 writes it.
func Bundle(pkg, lowReceipt, promotion []byte) []byte {
	return Encode([]any{pkg, lowReceipt, promotion})
}

// Submission is record 5, which is unsigned. Reason is left out when empty.
type Submission struct {
	TransferID    TransferID
	Source, Route string
	Flow          string
	PackageDigest []byte
	PackageSize   uint64
	SubmittedAt   uint64
	Attempt       uint64
	Status        string
	Reason        string
}

// Bytes is the record as SOURCE keeps it.
func (s Submission) Bytes() []byte {
	m := Map{
		{0, SubmissionType}, {1, 1}, {2, s.TransferID[:]}, {3, s.Source}, {4, s.Route}, {5, s.Flow},
		{6, s.PackageDigest}, {7, s.PackageSize}, {8, s.SubmittedAt}, {9, s.Attempt}, {10, s.Status},
	}
	if s.Reason != "" {
		m = append(m, Pair{11, s.Reason})
	}
	return Encode(m)
}

// GatewayReceipt is record 6, which is unsigned. ManifestDigest is left out
// when nil and Reason when empty.
type GatewayReceipt struct {
	TransferID     TransferID
	Gateway, Route string
	PackageDigest  []byte
	PackageSize    uint64
	ReceivedAt     uint64
	Outcome        string
	ManifestDigest []byte
	Reason         string
}

// Bytes is the record as a gateway keeps it.
func (g GatewayReceipt) Bytes() []byte {
	m := Map{
		{0, GatewayReceiptType}, {1, 1}, {2, g.TransferID[:]}, {3, g.Gateway}, {4, g.Route},
		{5, g.PackageDigest}, {6, g.PackageSize}, {7, g.ReceivedAt}, {8, g.Outcome},
	}
	if g.ManifestDigest != nil {
		m = append(m, Pair{9, g.ManifestDigest})
	}
	if g.Reason != "" {
		m = append(m, Pair{10, g.Reason})
	}
	return Encode(m)
}
