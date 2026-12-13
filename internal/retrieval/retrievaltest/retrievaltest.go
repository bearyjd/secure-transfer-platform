// Package retrievaltest makes synthetic appliance records, packages and
// receipts for the tests of the opener. Every key is generated when a test runs.
package retrievaltest

import (
	"testing"
	"time"

	"github.com/bearyjd/secure-transfer-platform/internal/authorization"
	"github.com/bearyjd/secure-transfer-platform/internal/authorization/appliance"
	"github.com/bearyjd/secure-transfer-platform/internal/authorization/wire"
	"github.com/bearyjd/secure-transfer-platform/internal/crypto"
	"github.com/bearyjd/secure-transfer-platform/internal/manifest"
	"github.com/bearyjd/secure-transfer-platform/internal/provenance"
	"github.com/bearyjd/secure-transfer-platform/internal/receipts"
)

// The synthetic appliances and the time the records are made at.
const (
	Control  = "control-01"
	Source   = "source-01"
	HighDrop = "high-drop-01"
	Now      = 1_800_000_000
)

// World holds the keys of one test.
type World struct {
	ControlKey, SourceKey, ReceiptKey crypto.SigningKey
	Identity                          crypto.Identity
}

// New generates the keys.
func New(t testing.TB) World {
	t.Helper()
	key := func() crypto.SigningKey {
		k, err := crypto.GenerateSigningKey(crypto.Random())
		must(t, err)
		return k
	}
	identity, err := crypto.GenerateIdentity()
	must(t, err)
	return World{ControlKey: key(), SourceKey: key(), ReceiptKey: key(), Identity: identity}
}

func must(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("make a fixture: %v", err)
	}
}

// DropRecord is HIGH-DROP's record 10 in the environment.
func (w World) DropRecord(t testing.TB, environment string) []byte {
	t.Helper()
	return record(t, HighDrop, appliance.HighDrop, environment,
		[]any{entry(t, appliance.ReceiptSigningHigh, w.ReceiptKey)},
		[]any{append(wire.Map{{Key: uint64(1), Value: Source}},
			shifted(entry(t, appliance.ManifestSigning, w.SourceKey))...)})
}

// ControlRecord is CONTROL's record 10 in the environment.
func (w World) ControlRecord(t testing.TB, environment string) []byte {
	t.Helper()
	return record(t, Control, appliance.Control, environment,
		[]any{entry(t, appliance.AuthorizationSigning, w.ControlKey)}, []any{})
}

func record(t testing.TB, id, role, environment string, own, trusted []any) []byte {
	t.Helper()
	data, err := wire.Encode(wire.Map{
		{Key: uint64(0), Value: uint64(appliance.RecordType)},
		{Key: uint64(1), Value: uint64(wire.SchemaVersion)},
		{Key: uint64(2), Value: id},
		{Key: uint64(3), Value: role},
		{Key: uint64(4), Value: environment},
		{Key: uint64(5), Value: uint64(wire.ParserCeiling)},
		{Key: uint64(6), Value: own},
		{Key: uint64(7), Value: trusted},
		{Key: uint64(8), Value: uint64(Now)},
	})
	must(t, err)
	return data
}

func entry(t testing.TB, purpose string, key crypto.SigningKey) wire.Map {
	t.Helper()
	public := key.VerifyKey().Bytes()
	kid, err := crypto.KeyIDOf(public)
	must(t, err)
	return wire.Map{
		{Key: uint64(1), Value: purpose},
		{Key: uint64(2), Value: crypto.AlgEd25519},
		{Key: uint64(3), Value: kid[:]},
		{Key: uint64(4), Value: public},
	}
}

// shifted numbers a key entry's fields as a trust entry has them.
func shifted(m wire.Map) wire.Map {
	out := make(wire.Map, len(m))
	for i, p := range m {
		out[i] = wire.Pair{Key: p.Key.(uint64) + 1, Value: p.Value}
	}
	return out
}

// Transfer is one synthetic HIGH transfer and what was made of it.
type Transfer struct {
	// Authorization is the signed authorization, and ID its transfer id.
	Authorization []byte
	ID            authorization.TransferID
	Content       []byte
}

// Transfer makes an authorization for the content.
func (w World) Transfer(t testing.TB, content []byte) Transfer {
	t.Helper()
	a, err := authorization.New(authorization.Request{
		Issuer: Control, Route: authorization.High, Lifetime: time.Hour,
		Provenance: provenance.Provenance{Who: "w", What: "synthetic", When: Now, Where: "lab", Why: "test"},
	}, time.Unix(Now, 0), crypto.Random())
	must(t, err)
	envelope, err := authorization.Sign(a, w.ControlKey)
	must(t, err)
	return Transfer{Authorization: envelope, ID: a.TransferID, Content: content}
}

// Sealed is the record 11 of the transfer, as SOURCE makes it.
func (tr Transfer) Sealed(t testing.TB) []byte {
	t.Helper()
	data, err := manifest.Seal(tr.Authorization, tr.Content)
	must(t, err)
	return data
}

// SealedAs is a record 11 that holds the authorization, this content_digest and
// this content, whether or not they agree.
func (tr Transfer) SealedAs(t testing.TB, digest crypto.Digest, content []byte) []byte {
	t.Helper()
	embedded, err := wire.Decode(tr.Authorization, authorization.Limit)
	must(t, err)
	data, err := wire.Encode(wire.Map{
		{Key: uint64(0), Value: uint64(manifest.SealedType)},
		{Key: uint64(1), Value: uint64(wire.SchemaVersion)},
		{Key: uint64(2), Value: embedded},
		{Key: uint64(3), Value: digest[:]},
		{Key: uint64(4), Value: content},
	})
	must(t, err)
	return data
}

// Export encrypts the plaintext to the world's identity, and returns the package
// of it and HIGH-DROP's COLLECTED receipt of that package.
func (w World) Export(t testing.TB, tr Transfer, plaintext []byte) (pkg, receipt []byte) {
	t.Helper()
	recipient, err := crypto.NewRecipient(crypto.PurposeRecipientHigh, crypto.AlgX25519, w.Identity.PublicKey())
	must(t, err)
	ciphertext, err := crypto.Encrypt(crypto.LevelHigh, plaintext, []crypto.Recipient{recipient})
	must(t, err)
	authorizationDigest, err := crypto.Sum(tr.Authorization)
	must(t, err)
	pkg, err = manifest.Build(manifest.Manifest{
		TransferID: tr.ID, Source: Source, Route: authorization.High, AuthorizationDigest: authorizationDigest,
		ProcessedAt: Now, Recipients: []authorization.Route{authorization.High},
	}, ciphertext, w.SourceKey)
	must(t, err)
	opened, err := manifest.Open(pkg, w.sources(t))
	must(t, err)
	receipt, err = receipts.SignReceipt(receipts.Receipt{
		TransferID: receipts.ID(tr.ID), Receiver: HighDrop, Collection: receipts.High, Ingest: receipts.Direct,
		OriginalRoute: receipts.High, AuthorizationDigest: authorizationDigest,
		ManifestDigest: opened.Manifest.Digest, CiphertextDigest: opened.Manifest.CiphertextDigest,
		ReceivedAt: Now + 1, Outcome: receipts.Collected,
	}, w.ReceiptKey)
	must(t, err)
	return pkg, receipt
}

func (w World) sources(t testing.TB) wire.KeySet {
	t.Helper()
	set, err := wire.NewKeySet([]wire.TrustedKey{{ApplianceID: Source, Key: w.SourceKey.VerifyKey()}})
	must(t, err)
	return set
}
