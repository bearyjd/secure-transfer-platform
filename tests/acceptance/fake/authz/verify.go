package main

// Steps 4 to 14 of PROTOCOL.md for records 1, 2 and 10, as the fake applies
// them. Each place a wrong fake differs asks faulty.

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"math/big"
	"regexp"
	"slices"
	"unicode/utf8"
)

const (
	authorizationLimit = 1024
	applianceLimit     = 65536
	protectedLimit     = 64
	maxTime            = 253402300799
	parserCeiling      = 67108864

	signing = "authorization-signing"
)

var (
	applianceName = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)
	operatorName  = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,31}$`)
	algorithms    = map[string]string{
		"authorization-signing": "ed25519", "manifest-signing": "ed25519", "receipt-signing-high": "ed25519",
		"receipt-signing-low": "ed25519", "promotion-signing": "ed25519", "recipient-high": "x25519",
		"recipient-low": "x25519",
	}
	ownPurposes = map[string][]string{
		"CONTROL": {"authorization-signing"}, "SOURCE": {"manifest-signing"}, "HIGH-GATEWAY": {},
		"LOW-GATEWAY": {}, "HIGH-DROP": {"receipt-signing-high"},
		"LOW-DROP": {"receipt-signing-low", "promotion-signing"},
	}
	trustedPurposes = map[string][]string{
		"CONTROL":      {"receipt-signing-high", "receipt-signing-low"},
		"SOURCE":       {"authorization-signing", "recipient-high", "recipient-low"},
		"HIGH-GATEWAY": {"manifest-signing"}, "LOW-GATEWAY": {"manifest-signing"},
		"HIGH-DROP": {"manifest-signing", "receipt-signing-low", "promotion-signing"},
		"LOW-DROP":  {"manifest-signing"},
	}
)

type entry struct {
	appliance, purpose, alg string
	kid, public             []byte
}

type appliance struct {
	id, role, environment string
	maxPackageSize        uint64
	keys, trusted         []entry
}

type authorization struct {
	transferID            []byte
	issuer, route         string
	issuedAt, expiresAt   uint64
	payload, wholeMessage []byte
}

// field is one key of a record: what it must be, and whether it must be there.
type field struct {
	key      uint64
	required bool
	check    func(v any) string
}

// checkFields runs steps 10 to 12: unknown keys, missing keys, then each value
// in ascending key order. fields is in that order.
func checkFields(m *dict, fields []field) string {
	if !faulty("no-unknown-check") {
		for _, key := range m.keys {
			n, ok := key.(uint64)
			if !ok || !slices.ContainsFunc(fields, func(f field) bool { return f.key == n }) {
				return unknownField
			}
		}
	}
	for _, f := range fields {
		if _, ok := m.get(f.key); f.required && !ok {
			return missingField
		}
	}
	for _, f := range fields {
		if v, ok := m.get(f.key); ok {
			if code := f.check(v); code != "" {
				return code
			}
		}
	}
	return ""
}

// checkRecord runs steps 8 to 12 on a record of one type.
func checkRecord(v any, kind uint64, fields []field) (*dict, string) {
	m, ok := v.(*dict)
	if !ok {
		return nil, wrongRecord
	}
	if got, _ := m.get(0); got != any(kind) && !faulty("no-type-check") {
		return nil, wrongRecord
	}
	if got, _ := m.get(1); got != any(uint64(1)) && !faulty("no-version-check") {
		return nil, badVersion
	}
	anything := func(any) string { return "" }
	all := append([]field{{0, true, anything}, {1, true, anything}}, fields...)
	if faulty("no-type-check") || faulty("no-version-check") {
		all[0].required, all[1].required = false, false
	}
	return m, checkFields(m, all)
}

func uintIn(v any, low, high uint64, into *uint64) string {
	n, ok := v.(uint64)
	if !ok || n < low || n > high {
		return badValue
	}
	if into != nil {
		*into = n
	}
	return ""
}

func sized(v any, n int, into *[]byte) string {
	b, ok := v.([]byte)
	if !ok || len(b) != n {
		return badValue
	}
	if into != nil {
		*into = b
	}
	return ""
}

func matching(v any, pattern *regexp.Regexp, into *string) string {
	s, ok := v.(string)
	if !ok || !pattern.MatchString(s) {
		return badValue
	}
	if into != nil {
		*into = s
	}
	return ""
}

func oneOf(v any, into *string, values ...string) string {
	s, ok := v.(string)
	if !ok || !slices.Contains(values, s) {
		return badValue
	}
	if into != nil {
		*into = s
	}
	return ""
}

// text128 is 1 to 128 bytes of UTF-8 with no control character.
func text128(v any) string {
	s, ok := v.(string)
	if !ok || len(s) < 1 || len(s) > 128 && !faulty("long-text") || !utf8.ValidString(s) {
		return badValue
	}
	for _, r := range s {
		if (r < 0x20 || r >= 0x7f && r <= 0x9f) && !faulty("no-text-check") {
			return badValue
		}
	}
	return ""
}

// provenance checks record 2 in its place.
func provenance(v any) string {
	if faulty("no-provenance-check") {
		return ""
	}
	_, code := checkRecord(v, 2, []field{
		{2, true, text128},
		{3, true, text128},
		{4, true, func(v any) string { return uintIn(v, 0, maxTime, nil) }},
		{5, true, text128},
		{6, true, text128},
	})
	return code
}

// payloadRecord runs steps 7 to 13 on the payload of record 1.
func payloadRecord(payload []byte) (authorization, string) {
	var a authorization
	v, code := decode(payload, authorizationLimit)
	if code != "" {
		return a, code
	}
	timeInto := func(into *uint64) func(any) string {
		return func(v any) string { return uintIn(v, 0, maxTime, into) }
	}
	_, code = checkRecord(v, 1, []field{
		{2, true, func(v any) string {
			if code := sized(v, 16, &a.transferID); code != "" {
				return code
			}
			if (a.transferID[6]>>4 != 7 || a.transferID[8]>>6 != 2) && !faulty("any-uuid") {
				return badValue
			}
			return ""
		}},
		{3, true, func(v any) string { return matching(v, applianceName, &a.issuer) }},
		{4, true, timeInto(&a.issuedAt)},
		{5, true, timeInto(&a.expiresAt)},
		{6, true, func(v any) string {
			if faulty("any-route") {
				a.route, _ = v.(string)
				return ""
			}
			return oneOf(v, &a.route, "HIGH", "LOW")
		}},
		{7, true, provenance},
		{8, false, func(v any) string {
			if faulty("no-operator-check") {
				return ""
			}
			return matching(v, operatorName, nil)
		}},
	})
	if code != "" {
		return a, code
	}
	if a.expiresAt <= a.issuedAt && !faulty("no-cross-rule") {
		return a, inconsistent
	}
	return a, ""
}

// verifyAuthorization runs steps 1 to 14 on a record 1 envelope, with the
// trusted keys of the purpose authorization-signing.
func verifyAuthorization(data []byte, trusted []entry) (authorization, string) {
	var none authorization
	v, code := decode(data, authorizationLimit)
	if code != "" {
		if code == tooLarge && faulty("oversize-as-malformed") {
			return none, malformed
		}
		return none, code
	}
	outer, ok := v.(tagged)
	if !ok && faulty("accepts-untagged") {
		outer, ok = tagged{18, v}, true
	}
	if !ok || outer.number != 18 {
		return none, envelope
	}
	parts, ok := outer.content.([]any)
	if !ok || len(parts) != 4 {
		return none, envelope
	}
	protected, ok1 := parts[0].([]byte)
	unprotected, ok2 := parts[1].(*dict)
	payload, ok3 := parts[2].([]byte)
	signature, ok4 := parts[3].([]byte)
	if !ok1 || !ok3 || !ok4 || len(signature) != ed25519.SignatureSize {
		return none, envelope
	}
	if (!ok2 || len(unprotected.keys) != 0) && !faulty("any-unprotected") {
		return none, envelope
	}
	kid, code := protectedKID(protected)
	if code != "" {
		return none, code
	}
	var candidates []entry
	for _, e := range trusted {
		if string(e.kid) == string(kid) || faulty("any-trusted-key") {
			candidates = append(candidates, e)
		}
	}
	if faulty("first-trusted-only") && len(trusted) > 0 {
		candidates = slices.DeleteFunc(candidates, func(e entry) bool { return string(e.kid) != string(trusted[0].kid) })
	}
	if len(candidates) == 0 {
		if faulty("trusts-unknown-kid") {
			// Whatever the payload says, with no key to hold it against.
			a, code := payloadRecord(payload)
			a.payload, a.wholeMessage = payload, data
			return a, code
		}
		return none, untrustedKey
	}
	var signer *entry
	for i := range candidates {
		if signatureHolds(candidates[i].public, protected, payload, signature) {
			signer = &candidates[i]
			break
		}
	}
	// The "any trusted key" fault must still answer with the appliance the kid
	// names, or the fault would be hidden behind step 14.
	if faulty("any-trusted-key") && signer != nil {
		for i := range trusted {
			if string(trusted[i].kid) == string(kid) {
				signer = &trusted[i]
			}
		}
	}
	if faulty("no-signature-check") || unverified(kid, trusted) {
		signer = &candidates[0]
	}
	if faulty("payload-first") {
		if _, code := payloadRecord(payload); code != "" {
			return none, code
		}
	}
	if signer == nil {
		if faulty("bad-signature-as-malformed") {
			return none, malformed
		}
		return none, badSignature
	}
	a, code := payloadRecord(payload)
	if code != "" {
		return none, code
	}
	a.payload, a.wholeMessage = payload, data
	later := slices.IndexFunc(trusted, func(e entry) bool { return string(e.kid) == string(kid) }) >= 2
	if !issuerMatches(signer.appliance, a.issuer) && (!later || !faulty("checks-first-issuers-only")) {
		return a, wrongIssuer
	}
	return a, ""
}

// unverified reports whether a wrong fake takes the signature under this kid
// without looking at it, as one that verifies for some trusted keys only.
func unverified(kid []byte, trusted []entry) bool {
	at := slices.IndexFunc(trusted, func(e entry) bool { return string(e.kid) == string(kid) })
	return faulty("verifies-first-key-only") && at > 0 || faulty("verifies-first-keys-only") && at >= 8
}

func issuerMatches(trusted, claimed string) bool {
	switch {
	case faulty("no-issuer-check"):
		return true
	case faulty("issuer-prefix"):
		return len(claimed) <= len(trusted) && trusted[:len(claimed)] == claimed
	default:
		return trusted == claimed
	}
}

// protectedKID reads a protected header that must be exactly {1: -8, 4: kid}.
func protectedKID(protected []byte) ([]byte, string) {
	v, code := decode(protected, protectedLimit)
	if code != "" {
		return nil, envelope
	}
	m, ok := v.(*dict)
	if !ok || len(m.keys) != 2 && !faulty("extra-protected") {
		return nil, envelope
	}
	alg, _ := m.get(1)
	kid, _ := m.get(4)
	if alg != any(negative(7)) && !faulty("any-algorithm") {
		return nil, envelope
	}
	b, ok := kid.([]byte)
	if !ok || len(b) != 16 {
		return nil, envelope
	}
	return b, ""
}

// order is the order of the base point of Ed25519.
var order, _ = new(big.Int).SetString("7237005577332262213973186563042994240857116359379907606001950938285454250989", 10)

func signatureHolds(public, protected, payload, signature []byte) bool {
	structure := append([]byte{0x84, 0x6a}, "Signature1"...)
	for _, part := range [][]byte{protected, {}, payload} {
		structure = append(structure, byteString(part)...)
	}
	if faulty("malleable-signature") {
		// Reduce S modulo the group order before verifying.
		s := slices.Clone(signature[32:])
		slices.Reverse(s)
		reduced := new(big.Int).Mod(new(big.Int).SetBytes(s), order).FillBytes(make([]byte, 32))
		slices.Reverse(reduced)
		signature = append(slices.Clone(signature[:32]), reduced...)
	}
	if ed25519.Verify(public, structure, signature) {
		return true
	}
	// A verifier that also takes a signature over the payload alone.
	return faulty("payload-only-signature") && ed25519.Verify(public, payload, signature)
}

// byteString encodes a byte string shorter than 65536 bytes.
func byteString(b []byte) []byte {
	n := len(b)
	switch {
	case n < 24:
		return append([]byte{0x40 | byte(n)}, b...)
	case n < 256:
		return append([]byte{0x58, byte(n)}, b...)
	default:
		return append([]byte{0x59, byte(n >> 8), byte(n)}, b...) //nolint:gosec // Payloads are at most 1024 bytes.
	}
}

// entries checks an array of key or trust entries in its place.
func entries(v any, most int, trust bool, into *[]entry) string {
	items, ok := v.([]any)
	if !ok || len(items) > most {
		return badValue
	}
	for _, item := range items {
		m, ok := item.(*dict)
		if !ok {
			return badValue
		}
		var e entry
		var fields []field
		base := uint64(1)
		if trust {
			fields = append(fields, field{1, true, func(v any) string { return matching(v, applianceName, &e.appliance) }})
			base = 2
		}
		fields = append(fields,
			field{base, true, func(v any) string {
				s, ok := v.(string)
				if !ok || algorithms[s] == "" {
					return badValue
				}
				e.purpose = s
				return ""
			}},
			field{base + 1, true, func(v any) string { return oneOf(v, &e.alg, "ed25519", "x25519") }},
			field{base + 2, true, func(v any) string { return sized(v, 16, &e.kid) }},
			field{base + 3, true, func(v any) string { return sized(v, 32, &e.public) }},
		)
		if code := checkFields(m, fields); code != "" {
			return code
		}
		sum := sha256.Sum256(e.public)
		if (algorithms[e.purpose] != e.alg || string(sum[:16]) != string(e.kid)) && !faulty("no-entry-rules") {
			return inconsistent
		}
		*into = append(*into, e)
	}
	return ""
}

// verifyAppliance runs steps 1 to 3 and 8 to 13 on a record 10.
func verifyAppliance(data []byte) (appliance, string) {
	var a appliance
	v, code := decode(data, applianceLimit)
	if code != "" {
		return a, code
	}
	keysMost, trustedMost := 16, 64
	if faulty("no-entry-counts") {
		keysMost, trustedMost = 1<<20, 1<<20
	}
	_, code = checkRecord(v, 10, []field{
		{2, true, func(v any) string { return matching(v, applianceName, &a.id) }},
		{3, true, func(v any) string {
			return oneOf(v, &a.role, "CONTROL", "SOURCE", "HIGH-GATEWAY", "LOW-GATEWAY", "HIGH-DROP", "LOW-DROP")
		}},
		{4, true, func(v any) string {
			if faulty("any-environment") {
				a.environment, _ = v.(string)
				return ""
			}
			return oneOf(v, &a.environment, "development", "test", "production")
		}},
		{5, true, func(v any) string { return uintIn(v, 1, parserCeiling, &a.maxPackageSize) }},
		{6, true, func(v any) string { return entries(v, keysMost, false, &a.keys) }},
		{7, true, func(v any) string { return entries(v, trustedMost, true, &a.trusted) }},
		{8, true, func(v any) string { return uintIn(v, 0, maxTime, nil) }},
	})
	if code != "" {
		return a, code
	}
	if !faulty("no-appliance-rules") {
		for _, rule := range []struct {
			list    []entry
			allowed []string
		}{{a.keys, ownPurposes[a.role]}, {a.trusted, trustedPurposes[a.role]}} {
			seen := map[string]bool{}
			for _, e := range rule.list {
				id := e.purpose + "\x00" + string(e.kid)
				if !slices.Contains(rule.allowed, e.purpose) || seen[id] {
					return a, inconsistent
				}
				seen[id] = true
			}
		}
	}
	return a, ""
}

// smallOrder reports whether an Ed25519 public key encodes a point of order 1,
// 2, 4 or 8. Those points have the y coordinates below, written here as their
// little-endian bytes; the top bit of a key, the sign of x, is ignored.
func smallOrder(public []byte) bool {
	y := slices.Clone(public)
	y[len(y)-1] &= 0x7f
	return slices.Contains([]string{
		"0000000000000000000000000000000000000000000000000000000000000000",
		"0100000000000000000000000000000000000000000000000000000000000000",
		"26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
		"c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
		"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
		"edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
		"eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
	}, hex.EncodeToString(y))
}
