package retrieval

import (
	"github.com/bearyjd/secure-transfer-platform/internal/authorization"
	"github.com/bearyjd/secure-transfer-platform/internal/authorization/wire"
	"github.com/bearyjd/secure-transfer-platform/internal/crypto"
	"github.com/bearyjd/secure-transfer-platform/internal/manifest"
	"github.com/bearyjd/secure-transfer-platform/internal/receipts"
)

// Opened is what a package held, after every check passed.
type Opened struct {
	TransferID authorization.TransferID
	// Route is the manifest's, which is the sealed authorization's.
	Route authorization.Route
	// Content is the sealed content: opaque bytes, never executed,
	// interpreted, unpacked or rendered.
	Content       []byte
	ContentDigest crypto.Digest
	// Authorization is the sealed authorization envelope, byte for byte: the
	// provenance of the content.
	Authorization []byte
}

// PackageOpener opens a package of which there is a verified receipt.
type PackageOpener interface {
	// OpenPackage returns what the package holds, or a refusal and nothing of
	// it. The receipt is one a ReceiptVerifier returned.
	OpenPackage(data []byte, receipt receipts.Receipt) (Opened, error)
}

// sealedPackages verifies a package and decrypts it with one identity.
type sealedPackages struct {
	manifest       wire.KeySet
	maxPackageSize uint64
	identity       crypto.Identity
	issuers        wire.KeySet
}

// OpenPackage runs steps 8 to 13 of docs/ACCEPTANCE.md section 13.1, in that
// order. Nothing is decrypted before the package and the receipt's match have
// passed, and nothing is returned before the last check has. The bytes judged
// are the bytes decrypted.
func (o *sealedPackages) OpenPackage(data []byte, receipt receipts.Receipt) (Opened, error) {
	// Step 8. receipts.OpenPackage bounds the number of items before the
	// decoder allocates for them; manifest.Open gives the ciphertext.
	if _, err := receipts.OpenPackage(data, o.manifest); err != nil {
		return Opened{}, err
	}
	pkg, err := manifest.Open(data, o.manifest)
	if err != nil {
		return Opened{}, err
	}
	if uint64(len(data)) > o.maxPackageSize { // step 9
		return Opened{}, wire.Refusef(PackageOverLimit, "the package is over the limit of %d bytes", o.maxPackageSize)
	}
	m := pkg.Manifest
	if err := matches(receipt, m); err != nil { // step 10
		return Opened{}, err
	}
	plaintext, err := crypto.Decrypt(pkg.Ciphertext, o.identity) // step 11
	if err != nil {
		return Opened{}, wire.Refusef(CannotDecrypt, "%v", err)
	}
	sealed, err := manifest.Unseal(plaintext, o.issuers) // step 12
	if err != nil {
		return Opened{}, err
	}
	a := sealed.Authorization // step 13
	if a.Digest != m.AuthorizationDigest || a.TransferID != m.TransferID || a.Route != m.Route {
		return Opened{}, wire.Refusef(AuthorizationMismatch,
			"the sealed authorization is not the one the manifest names")
	}
	return Opened{
		TransferID: m.TransferID, Route: m.Route, Content: sealed.Content, ContentDigest: sealed.ContentDigest,
		Authorization: sealed.Envelope,
	}, nil
}

// matches is step 11 of section 12.1: the receipt is of the package.
func matches(r receipts.Receipt, m manifest.Signed) error {
	var differs string
	switch {
	case r.TransferID != receipts.ID(m.TransferID):
		differs = "transfer_id"
	case r.OriginalRoute != string(m.Route):
		differs = "original_route"
	case r.AuthorizationDigest != m.AuthorizationDigest:
		differs = "authorization_digest"
	case r.ManifestDigest != m.Digest:
		differs = "manifest_digest"
	case r.CiphertextDigest != m.CiphertextDigest:
		differs = "ciphertext_digest"
	default:
		return nil
	}
	return wire.Refusef(ReceiptMismatch, "the receipt's %s is not the manifest's", differs)
}
