package contract

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"fmt"
	"regexp"
	"slices"
	"unicode/utf8"

	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/records"
)

// signedLimit bounds the envelope of a signed record.
const signedLimit = 1024

// BundleLimit is the largest possible length of a promotion bundle
// (docs/ACCEPTANCE.md section 8.1).
const BundleLimit = 67110924

var (
	applianceID = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)
	operatorID  = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,31}$`)
	reasonCode  = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,47}$`)
)

// Trust is one key a verifier accepts, as record 10's trusted entries give it.
type Trust struct {
	Appliance, Purpose string
	KID, Public        []byte
}

// Provenance is record 2.
type Provenance struct {
	Who, What string
	When      uint64
	Where     string
	Why       string
}

// Authorization is record 1, verified.
type Authorization struct {
	TransferID          records.TransferID
	Issuer, Route       string
	IssuedAt, ExpiresAt uint64
	Provenance          Provenance
	Operator            string
}

// Manifest is record 3, verified. Envelope is the whole signed record.
type Manifest struct {
	TransferID          records.TransferID
	Source, Route       string
	AuthorizationDigest []byte
	ProcessedAt         uint64
	CiphertextDigest    []byte
	CiphertextSize      uint64
	Recipients          []string
	Envelope            []byte
}

// Package is record 4, verified.
type Package struct {
	Manifest   Manifest
	Ciphertext []byte
}

// Receipt is record 7, verified. PromotionDigest is nil and Reason empty where
// the record leaves them out.
type Receipt struct {
	TransferID                          records.TransferID
	Receiver, Collection, Ingest        string
	OriginalRoute                       string
	AuthorizationDigest, ManifestDigest []byte
	CiphertextDigest                    []byte
	ReceivedAt                          uint64
	Outcome                             string
	PromotionDigest                     []byte
	Reason                              string
}

// Promotion is record 8, verified. Approver is empty where it is left out.
type Promotion struct {
	TransferID                          records.TransferID
	Promoter, Destination, Mode         string
	PromotedAt                          uint64
	AuthorizationDigest, ManifestDigest []byte
	LowReceiptDigest                    []byte
	Approver                            string
}

// Key is one of an appliance's own keys.
type Key struct {
	Purpose     string
	KID, Public []byte
}

// Appliance is record 10, verified.
type Appliance struct {
	ID, Role, Environment string
	MaxPackageSize        uint64
	Keys                  []Key
	Trusted               []Trust
	IssuedAt              uint64
}

// field is one field of a record: its key, whether it must be there, and the
// check of its value, which unwinds if it fails.
type field struct {
	key      uint64
	required bool
	check    func(value any, raw []byte)
}

func req(key uint64, check func(any, []byte)) field { return field{key, true, check} }
func opt(key uint64, check func(any, []byte)) field { return field{key, false, check} }

// checkFields runs steps 10 to 12 on a map: no unknown key, every required one
// there, each value right, in ascending key order.
func checkFields(m *Map, fields []field) {
	for _, key := range m.Keys {
		n, ok := key.(uint64)
		if !ok || !slices.ContainsFunc(fields, func(f field) bool { return f.key == n }) {
			fail(UnknownField, "a key the schema does not have")
		}
	}
	for _, f := range fields {
		if f.required && m.index(f.key) < 0 {
			fail(MissingField, fmt.Sprintf("key %d", f.key))
		}
	}
	for _, f := range fields {
		if i := m.index(f.key); i >= 0 {
			f.check(m.Values[i], m.Raw[i])
		}
	}
}

// record runs steps 8 to 12 on a decoded item. The fields are given in
// ascending key order.
func record(v any, kind uint64, fields ...field) *Map {
	m, ok := v.(*Map)
	if !ok {
		fail(WrongRecord, "not a map")
	}
	is := func(key, want uint64) bool {
		i := m.index(key)
		return i >= 0 && m.Values[i] == any(want)
	}
	if !is(0, kind) {
		fail(WrongRecord, fmt.Sprintf("not record %d", kind))
	}
	if !is(1, 1) {
		fail(BadVersion, "not schema version 1")
	}
	nothing := func(any, []byte) {}
	checkFields(m, append([]field{req(0, nothing), req(1, nothing)}, fields...))
	return m
}

func bad(why string) { fail(BadValue, why) }

func uintIn(into *uint64, lo, hi uint64) func(any, []byte) {
	return func(v any, _ []byte) {
		n, ok := v.(uint64)
		if !ok || n < lo || n > hi {
			bad("an integer out of range or no integer")
		}
		*into = n
	}
}

func timeValue(into *uint64) func(any, []byte) { return uintIn(into, 0, records.MaxTime) }

func byteString(into *[]byte, length int) func(any, []byte) {
	return func(v any, _ []byte) {
		b, ok := v.([]byte)
		if !ok || len(b) != length {
			bad(fmt.Sprintf("not %d bytes", length))
		}
		*into = b
	}
}

func digest(into *[]byte) func(any, []byte) { return byteString(into, 32) }

func transferID(into *records.TransferID) func(any, []byte) {
	return func(v any, _ []byte) {
		b, ok := v.([]byte)
		if !ok || len(b) != 16 || b[6]>>4 != 7 || b[8]>>6 != 2 {
			bad("not a UUIDv7")
		}
		copy(into[:], b)
	}
}

func matching(into *string, pattern *regexp.Regexp) func(any, []byte) {
	return func(v any, _ []byte) {
		s, ok := v.(string)
		if !ok || !pattern.MatchString(s) {
			bad("not in its form")
		}
		*into = s
	}
}

func oneOf(into *string, values ...string) func(any, []byte) {
	return func(v any, _ []byte) {
		s, ok := v.(string)
		if !ok || !slices.Contains(values, s) {
			bad("not one of the values")
		}
		*into = s
	}
}

func route(into *string) func(any, []byte) { return oneOf(into, records.High, records.Low) }

func text128(into *string) func(any, []byte) {
	return func(v any, _ []byte) {
		s, ok := v.(string)
		if !ok || len(s) < 1 || len(s) > 128 || !utf8.ValidString(s) {
			bad("not a text of 1 to 128 bytes")
		}
		for _, r := range s {
			if r <= 0x1f || (r >= 0x7f && r <= 0x9f) {
				bad("a control character")
			}
		}
		*into = s
	}
}

func provenance(v any) Provenance {
	var p Provenance
	record(v, records.ProvenanceType, req(2, text128(&p.Who)), req(3, text128(&p.What)),
		req(4, timeValue(&p.When)), req(5, text128(&p.Where)), req(6, text128(&p.Why)))
	return p
}

// signed runs steps 1 to 7 on an envelope that has been decoded, and returns the
// payload's item and the trust entry whose key signed it.
func signed(v any, raw []byte, trust []Trust, purposes ...string) (any, Trust) {
	if len(raw) > signedLimit {
		fail(TooLarge, "the envelope is over 1024 bytes")
	}
	tag, ok := v.(Tag)
	if !ok || tag.Number != 18 {
		fail(Envelope, "no tag 18")
	}
	items, ok := tag.Content.([]any)
	if !ok || len(items) != 4 {
		fail(Envelope, "not four items")
	}
	protected, ok1 := items[0].([]byte)
	unprotected, ok2 := items[1].(*Map)
	payload, ok3 := items[2].([]byte)
	signature, ok4 := items[3].([]byte)
	if !ok1 || !ok2 || !ok3 || !ok4 || len(unprotected.Keys) != 0 || len(signature) != ed25519.SignatureSize {
		fail(Envelope, "not the items of a signed record")
	}
	kid := protectedKID(protected)
	var key Trust
	found := false
	for _, t := range trust {
		if bytes.Equal(t.KID, kid) && slices.Contains(purposes, t.Purpose) {
			key, found = t, true
			break
		}
	}
	if !found {
		fail(UntrustedKey, "the kid is not trusted for this record")
	}
	if len(key.Public) != ed25519.PublicKeySize ||
		!ed25519.Verify(key.Public, records.SigStructure(protected, payload), signature) {
		fail(BadSignature, "the signature does not verify")
	}
	return decode(payload, signedLimit), key
}

// protectedKID reads the protected header, which holds exactly {1: -8, 4: kid}.
func protectedKID(protected []byte) (kid []byte) {
	var header any
	var err error
	if header, err = Decode(protected, 64); err != nil {
		fail(Envelope, "the protected header: "+err.Error())
	}
	m, ok := header.(*Map)
	if !ok || len(m.Keys) != 2 || m.index(1) < 0 || m.index(4) < 0 {
		fail(Envelope, "the protected header is not {1: -8, 4: kid}")
	}
	alg, isNegative := m.Values[m.index(1)].(Negative)
	kid, isBytes := m.Values[m.index(4)].([]byte)
	if !isNegative || alg != 7 || !isBytes || len(kid) != 16 {
		fail(Envelope, "the protected header is not {1: -8, 4: kid}")
	}
	return kid
}

func issuer(key Trust, appliance string) {
	if key.Appliance != appliance {
		fail(IssuerMismatch, "the key belongs to "+key.Appliance)
	}
}

func authorization(v any, raw []byte, trust []Trust) Authorization {
	payload, key := signed(v, raw, trust, records.AuthorizationSigning)
	var a Authorization
	record(payload, records.AuthorizationType,
		req(2, transferID(&a.TransferID)), req(3, matching(&a.Issuer, applianceID)),
		req(4, timeValue(&a.IssuedAt)), req(5, timeValue(&a.ExpiresAt)), req(6, route(&a.Route)),
		req(7, func(v any, _ []byte) { a.Provenance = provenance(v) }),
		opt(8, matching(&a.Operator, operatorID)))
	if a.ExpiresAt <= a.IssuedAt {
		fail(Inconsistent, "expires_at is not after issued_at")
	}
	issuer(key, a.Issuer)
	return a
}

func manifest(v any, raw []byte, trust []Trust) Manifest {
	payload, key := signed(v, raw, trust, records.ManifestSigning)
	m := Manifest{Envelope: raw}
	record(payload, records.ManifestType,
		req(2, transferID(&m.TransferID)), req(3, matching(&m.Source, applianceID)), req(4, route(&m.Route)),
		req(5, digest(&m.AuthorizationDigest)), req(6, timeValue(&m.ProcessedAt)),
		req(7, digest(&m.CiphertextDigest)), req(8, uintIn(&m.CiphertextSize, 1, records.ParserCeiling)),
		req(9, func(v any, _ []byte) {
			items, ok := v.([]any)
			if !ok || len(items) < 1 || len(items) > 2 {
				bad("not one or two routes")
			}
			for _, item := range items {
				var r string
				route(&r)(item, nil)
				m.Recipients = append(m.Recipients, r)
			}
			if len(m.Recipients) == 2 && (m.Recipients[0] != records.High || m.Recipients[1] != records.Low) {
				bad("not HIGH then LOW")
			}
		}))
	if !slices.Contains(m.Recipients, m.Route) || (m.Route == records.High && len(m.Recipients) != 1) {
		fail(Inconsistent, "the recipients do not fit the route")
	}
	issuer(key, m.Source)
	return m
}

func receipt(v any, raw []byte, trust []Trust) Receipt {
	payload, key := signed(v, raw, trust, records.ReceiptSigningHigh, records.ReceiptSigningLow)
	var r Receipt
	m := record(payload, records.ReceiptType,
		req(2, transferID(&r.TransferID)), req(3, matching(&r.Receiver, applianceID)), req(4, route(&r.Collection)),
		req(5, oneOf(&r.Ingest, records.Direct, records.Promoted)), req(6, route(&r.OriginalRoute)),
		req(7, digest(&r.AuthorizationDigest)), req(8, digest(&r.ManifestDigest)),
		req(9, digest(&r.CiphertextDigest)), req(10, timeValue(&r.ReceivedAt)),
		req(11, oneOf(&r.Outcome, records.Collected, records.Duplicate, records.Quarantined)),
		opt(12, digest(&r.PromotionDigest)), opt(13, matching(&r.Reason, reasonCode)))
	switch {
	case r.Collection == records.Low && r.Ingest != records.Direct,
		r.Ingest == records.Direct && r.OriginalRoute != r.Collection,
		r.Ingest == records.Promoted && r.OriginalRoute != records.Low,
		(m.index(12) >= 0) != (r.Ingest == records.Promoted),
		m.index(13) >= 0 && r.Outcome != records.Quarantined:
		fail(Inconsistent, "the fields of the receipt do not fit")
	}
	issuer(key, r.Receiver)
	purpose := records.ReceiptSigningLow
	if r.Collection == records.High {
		purpose = records.ReceiptSigningHigh
	}
	if key.Purpose != purpose {
		fail(IssuerMismatch, "a "+key.Purpose+" key cannot sign a "+r.Collection+" receipt")
	}
	return r
}

func promotion(v any, raw []byte, trust []Trust) Promotion {
	payload, key := signed(v, raw, trust, records.PromotionSigning)
	var p Promotion
	m := record(payload, records.PromotionType,
		req(2, transferID(&p.TransferID)), req(3, matching(&p.Promoter, applianceID)),
		req(4, matching(&p.Destination, applianceID)),
		req(5, oneOf(&p.Mode, records.Automatic, records.Manual, records.Selective)),
		req(6, timeValue(&p.PromotedAt)), req(7, digest(&p.AuthorizationDigest)),
		req(8, digest(&p.ManifestDigest)), req(9, digest(&p.LowReceiptDigest)),
		opt(10, matching(&p.Approver, operatorID)))
	switch {
	case p.Promoter == p.Destination,
		p.Mode == records.Manual && m.index(10) < 0,
		p.Mode == records.Automatic && m.index(10) >= 0:
		fail(Inconsistent, "the fields of the promotion do not fit")
	}
	issuer(key, p.Promoter)
	return p
}

// VerifyProvenance verifies record 2 on its own.
func VerifyProvenance(data []byte) (p Provenance, err error) {
	defer catch(&err)
	return provenance(decode(data, signedLimit)), nil
}

// VerifyAuthorization verifies record 1 with the trusted keys.
func VerifyAuthorization(data []byte, trust []Trust) (a Authorization, err error) {
	defer catch(&err)
	return authorization(decode(data, signedLimit), data, trust), nil
}

// VerifyManifest verifies record 3 with the trusted keys.
func VerifyManifest(data []byte, trust []Trust) (m Manifest, err error) {
	defer catch(&err)
	return manifest(decode(data, signedLimit), data, trust), nil
}

func packageRecord(data []byte, trust []Trust) Package {
	var p Package
	record(decode(data, records.ParserCeiling), records.PackageType,
		req(2, func(v any, raw []byte) { p.Manifest = manifest(v, raw, trust) }),
		req(3, func(v any, _ []byte) {
			b, ok := v.([]byte)
			if !ok || len(b) < 1 || len(b) > records.ParserCeiling {
				bad("not a ciphertext")
			}
			p.Ciphertext = b
		}))
	sum := sha256.Sum256(p.Ciphertext)
	if uint64(len(p.Ciphertext)) != p.Manifest.CiphertextSize || !bytes.Equal(sum[:], p.Manifest.CiphertextDigest) {
		fail(Inconsistent, "the ciphertext is not the manifest's")
	}
	return p
}

// VerifyPackage verifies record 4, its manifest included.
func VerifyPackage(data []byte, trust []Trust) (p Package, err error) {
	defer catch(&err)
	return packageRecord(data, trust), nil
}

// CiphertextMismatch returns the manifest of data if data fails record 4's
// verification only because its ciphertext is not the one in a manifest that
// itself passed every step, and false otherwise.
func CiphertextMismatch(data []byte, trust []Trust) (m Manifest, only bool) {
	var found *Manifest
	func() {
		var err error
		defer catch(&err)
		record(decode(data, records.ParserCeiling), records.PackageType,
			req(2, func(v any, raw []byte) {
				checked := manifest(v, raw, trust)
				found = &checked
			}),
			req(3, func(v any, _ []byte) {
				if b, ok := v.([]byte); !ok || len(b) < 1 {
					bad("not a ciphertext")
				}
			}))
	}()
	if _, err := VerifyPackage(data, trust); found == nil || Code(err) != Inconsistent {
		return Manifest{}, false
	}
	// The manifest passed and every field is well typed, so what is left is the
	// package's own rule.
	return *found, true
}

// VerifyReceipt verifies record 7 with the trusted keys.
func VerifyReceipt(data []byte, trust []Trust) (r Receipt, err error) {
	defer catch(&err)
	return receipt(decode(data, signedLimit), data, trust), nil
}

// VerifyPromotion verifies record 8 with the trusted keys.
func VerifyPromotion(data []byte, trust []Trust) (p Promotion, err error) {
	defer catch(&err)
	return promotion(decode(data, signedLimit), data, trust), nil
}

// Bundle is a promotion bundle that passed PROTOCOL.md section 8a.
type Bundle struct {
	Package   Package
	Receipt   Receipt
	Promotion Promotion
}

// VerifyBundle runs steps P1 to P9 of PROTOCOL.md section 8a on the three
// items, at the appliance local.
func VerifyBundle(pkg, lowReceipt, promoted []byte, local string, trust []Trust) (b Bundle, err error) {
	defer catch(&err)
	b.Package = packageRecord(pkg, trust)
	b.Receipt = receipt(decode(lowReceipt, signedLimit), lowReceipt, trust)
	b.Promotion = promotion(decode(promoted, signedLimit), promoted, trust)
	m, r, p := b.Package.Manifest, b.Receipt, b.Promotion
	manifestDigest := sha256.Sum256(m.Envelope)
	receiptDigest := sha256.Sum256(lowReceipt)
	mismatch := func(is bool, why string) {
		if is {
			fail(BundleMismatch, why)
		}
	}
	mismatch(m.Route != records.Low, "the manifest's route is not LOW")
	mismatch(r.Collection != records.Low, "the receipt is not a LOW collection")
	mismatch(p.Destination != local, "the promotion is addressed to another appliance")
	mismatch(m.TransferID != r.TransferID || r.TransferID != p.TransferID, "the transfer ids differ")
	mismatch(p.Promoter != r.Receiver, "the promoter is not the LOW receiver")
	mismatch(!bytes.Equal(r.ManifestDigest, manifestDigest[:]) ||
		!bytes.Equal(p.ManifestDigest, manifestDigest[:]) ||
		!bytes.Equal(r.AuthorizationDigest, m.AuthorizationDigest) ||
		!bytes.Equal(p.AuthorizationDigest, m.AuthorizationDigest) ||
		!bytes.Equal(r.CiphertextDigest, m.CiphertextDigest) ||
		!bytes.Equal(p.LowReceiptDigest, receiptDigest[:]), "the digests differ")
	if r.Outcome == records.Quarantined {
		fail(NotEligible, "the LOW collection was quarantined")
	}
	return b, nil
}

// ParseBundle takes a bundle apart as docs/ACCEPTANCE.md section 8.1 writes it:
// one array of exactly three byte strings in the deterministic encoding. Any
// other body fails with the code of the step of the encoding it fails, or
// BadValue; an HTTP receiver answers all of them BAD_BUNDLE.
func ParseBundle(body []byte) (pkg, lowReceipt, promoted []byte, err error) {
	defer catch(&err)
	items, ok := decode(body, BundleLimit).([]any)
	if !ok || len(items) != 3 {
		bad("not an array of three items")
	}
	part := func(item any) []byte {
		b, ok := item.([]byte)
		if !ok {
			bad("not a byte string")
		}
		return b
	}
	return part(items[0]), part(items[1]), part(items[2]), nil
}

// VerifyAppliance verifies record 10.
func VerifyAppliance(data []byte) (a Appliance, err error) {
	defer catch(&err)
	var (
		keys    []keyEntry
		trusted []keyEntry
	)
	record(decode(data, records.ApplianceLimit), records.ApplianceType,
		req(2, matching(&a.ID, applianceID)),
		req(3, oneOf(&a.Role, records.Control, records.Source, records.HighGateway, records.LowGateway,
			records.HighDrop, records.LowDrop)),
		req(4, oneOf(&a.Environment, records.Development, records.Test, records.Production)),
		req(5, uintIn(&a.MaxPackageSize, 1, records.ParserCeiling)),
		req(6, entries(&keys, 16, false)), req(7, entries(&trusted, 64, true)),
		req(8, timeValue(&a.IssuedAt)))
	own, accepted := purposes(a.Role)
	check := func(list []keyEntry, allowed []string) {
		seen := map[string]bool{}
		for _, e := range list {
			if !slices.Contains(allowed, e.purpose) {
				fail(Inconsistent, "the role does not hold or trust "+e.purpose)
			}
			name := e.purpose + string(e.kid)
			if seen[name] {
				fail(Inconsistent, "a key twice")
			}
			seen[name] = true
		}
	}
	check(keys, own)
	check(trusted, accepted)
	for _, e := range keys {
		a.Keys = append(a.Keys, Key{Purpose: e.purpose, KID: e.kid, Public: e.public})
	}
	for _, e := range trusted {
		a.Trusted = append(a.Trusted, Trust{Appliance: e.appliance, Purpose: e.purpose, KID: e.kid, Public: e.public})
	}
	return a, nil
}

type keyEntry struct {
	appliance, purpose, alg string
	kid, public             []byte
}

// entries checks a list of key entries, or of trust entries.
func entries(into *[]keyEntry, most int, trust bool) func(any, []byte) {
	return func(v any, _ []byte) {
		items, ok := v.([]any)
		if !ok || len(items) > most {
			bad("not a list of entries")
		}
		for _, item := range items {
			m, ok := item.(*Map)
			if !ok {
				bad("an entry that is not a map")
			}
			var e keyEntry
			var fields []field
			first := uint64(1)
			if trust {
				fields = append(fields, req(1, matching(&e.appliance, applianceID)))
				first = 2
			}
			fields = append(fields,
				req(first, oneOf(&e.purpose, records.AuthorizationSigning, records.ManifestSigning,
					records.ReceiptSigningHigh, records.ReceiptSigningLow, records.PromotionSigning,
					records.RecipientHigh, records.RecipientLow)),
				req(first+1, oneOf(&e.alg, records.Ed25519, records.X25519)),
				req(first+2, byteString(&e.kid, 16)), req(first+3, byteString(&e.public, 32)))
			checkFields(m, fields)
			if e.alg != records.Algorithm(e.purpose) || !bytes.Equal(e.kid, records.KID(e.public)) {
				fail(Inconsistent, "the algorithm or the kid does not fit the entry")
			}
			*into = append(*into, e)
		}
	}
}

// purposes lists the purposes of the keys a role holds and trusts.
func purposes(role string) (own, trusted []string) {
	switch role {
	case records.Control:
		return []string{records.AuthorizationSigning},
			[]string{records.ReceiptSigningHigh, records.ReceiptSigningLow}
	case records.Source:
		return []string{records.ManifestSigning},
			[]string{records.AuthorizationSigning, records.RecipientHigh, records.RecipientLow}
	case records.HighGateway, records.LowGateway:
		return nil, []string{records.ManifestSigning}
	case records.HighDrop:
		return []string{records.ReceiptSigningHigh},
			[]string{records.ManifestSigning, records.ReceiptSigningLow, records.PromotionSigning}
	default:
		return []string{records.ReceiptSigningLow, records.PromotionSigning}, []string{records.ManifestSigning}
	}
}
