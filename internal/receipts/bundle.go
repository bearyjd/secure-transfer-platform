package receipts

import (
	"errors"
	"fmt"

	"github.com/bearyjd/secure-transfer-platform/internal/authorization/wire"
	"github.com/bearyjd/secure-transfer-platform/internal/crypto"
)

// The codes of the bundle and of the checks across its records (PROTOCOL.md
// section 8a; BAD_BUNDLE is docs/ACCEPTANCE.md section 7.7).
const (
	BadBundle      wire.Code = "BAD_BUNDLE"
	BundleMismatch wire.Code = "BUNDLE_MISMATCH"
	NotEligible    wire.Code = "NOT_ELIGIBLE"
)

// BundleLimit is the length of the longest bundle: a package at the parser
// ceiling and both envelopes at their limits (docs/ACCEPTANCE.md section 8.1).
const BundleLimit = 67110924

const bundleParts = 3

// Bundle is the three items LOW-DROP sends to HIGH-DROP. None of them has been
// verified.
type Bundle struct {
	Package, Receipt, Promotion []byte
}

// ParseBundle reads the frame of a bundle: one CBOR array of exactly three byte
// strings in the deterministic encoding. Everything else is BAD_BUNDLE. It
// verifies nothing: CheckBundle does.
func ParseBundle(data []byte) (Bundle, error) {
	bad := func(why error) (Bundle, error) {
		return Bundle{}, wire.Refusef(BadBundle, "bundle: %w", why)
	}
	if len(data) <= BundleLimit {
		if err := wire.BoundItems(data); err != nil {
			return bad(err)
		}
	}
	item, err := wire.Decode(data, BundleLimit)
	if err != nil {
		return bad(err)
	}
	list, ok := item.([]any)
	if !ok || len(list) != bundleParts {
		return bad(errors.New("not an array of three items"))
	}
	var parts [][]byte
	for _, element := range list {
		part, isBytes := element.([]byte)
		if !isBytes {
			return bad(errors.New("not three byte strings"))
		}
		parts = append(parts, part)
	}
	return Bundle{Package: parts[0], Receipt: parts[1], Promotion: parts[2]}, nil
}

// Encode returns the frame that holds the three items. It checks nothing about
// them.
func (b Bundle) Encode() ([]byte, error) {
	out, err := wire.Encode([]any{b.Package, b.Receipt, b.Promotion})
	if err != nil {
		return nil, fmt.Errorf("bundle: %w", err)
	}
	if len(out) > BundleLimit {
		return nil, fmt.Errorf("bundle: %w", wire.Refusef(wire.TooLarge, "%d bytes", len(out)))
	}
	return out, nil
}

// BundleTrust is what HIGH-DROP checks a bundle against. All of it comes from
// its own installed configuration, never from the bundle.
type BundleTrust struct {
	// Destination is HIGH-DROP's own appliance id.
	Destination string
	// Manifest and Promotion are the keys trusted for manifest-signing and
	// promotion-signing, Receipt those trusted to sign receipts.
	Manifest, Promotion wire.KeySet
	Receipt             ReceiptKeys
}

// Checked is a bundle that passed P1 to P9. Passing is necessary and not
// sufficient: the recipients, the transfer limit and local policy are the
// caller's checks.
type Checked struct {
	Manifest  Manifest
	Receipt   Receipt
	Promotion Promotion
	// PromotionDigest is the digest of the signed promotion record.
	PromotionDigest crypto.Digest
}

// CheckBundle runs P1 to P9 of PROTOCOL.md section 8a, in order, and returns
// the code of the first step that fails.
func CheckBundle(b Bundle, trust BundleTrust) (Checked, error) {
	pkg, err := OpenPackage(b.Package, trust.Manifest) // P1
	if err != nil {
		return Checked{}, fmt.Errorf("bundle step P1: %w", err)
	}
	m := pkg.Manifest
	r, err := OpenReceipt(b.Receipt, trust.Receipt) // P2
	if err != nil {
		return Checked{}, fmt.Errorf("bundle step P2: %w", err)
	}
	p, err := OpenPromotion(b.Promotion, trust.Promotion) // P3
	if err != nil {
		return Checked{}, fmt.Errorf("bundle step P3: %w", err)
	}
	receiptDigest, err := crypto.Sum(b.Receipt)
	if err != nil {
		return Checked{}, fmt.Errorf("bundle: %w", err)
	}
	promotionDigest, err := crypto.Sum(b.Promotion)
	if err != nil {
		return Checked{}, fmt.Errorf("bundle: %w", err)
	}
	for _, step := range []struct {
		name   string
		passes bool
		code   wire.Code
	}{
		{"P4", m.Route == Low, BundleMismatch},
		{"P5", r.Collection == Low, BundleMismatch},
		{"P6", trust.Destination != "" && p.Destination == trust.Destination, BundleMismatch},
		{"P7", m.TransferID == r.TransferID && m.TransferID == p.TransferID && p.Promoter == r.Receiver, BundleMismatch},
		{"P8", r.ManifestDigest == m.Digest && p.ManifestDigest == m.Digest &&
			r.AuthorizationDigest == m.AuthorizationDigest && p.AuthorizationDigest == m.AuthorizationDigest &&
			r.CiphertextDigest == m.CiphertextDigest && p.LowReceiptDigest == receiptDigest, BundleMismatch},
		{"P9", r.Outcome != Quarantined, NotEligible},
	} {
		if !step.passes {
			return Checked{}, wire.Refusef(step.code, "bundle step %s", step.name)
		}
	}
	return Checked{Manifest: m, Receipt: r, Promotion: p, PromotionDigest: promotionDigest}, nil
}
