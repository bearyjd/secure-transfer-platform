package acceptance

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/judge"
	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/records"
)

// Test_AT_05: an authorization of an unauthorized issuer is rejected
// (docs/ACCEPTANCE.md section 3). Who is authorized is what the appliance's
// configuration says (provisional, docs/requests/T-004.md item 3), so a
// configuration that cannot be used authorizes nobody.
func Test_AT_05(t *testing.T) {
	t.Parallel()
	at05(t, judge.Build(t, authorizationPackage))
}

func at05(t testing.TB, prog judge.Program) {
	b := newAuthzBench(t, prog)
	b.showAccepted()
	untrustedKeys(b)
	wrongIssuers(b)
	everyKeysIssuer(b)
	unusableConfigurations(b)
	otherRoles(b)
	smallOrderKeys(b)
	for _, s := range onTheSystemClock() {
		unauthorizedAsRun(b, s)
	}
}

// unauthorizedAsRun shows who is refused, and with what configuration nobody is
// accepted, where the program reads the system clock, as an appliance does.
func unauthorizedAsRun(b *authzBench, s setting) {
	t := b.t
	t.Helper()
	stranger := records.NewSigningKey(t)
	run := b.shows(s, "a trusted issuer", b.configIn(s), b.control)
	record := run.want
	own := record
	own.Issuer = "control-09"
	run.refuses("signed by a key nobody trusts", "UNTRUSTED_KEY", record.Signed(stranger))
	run.refuses("an unknown issuer with its own key", "UNTRUSTED_KEY", own.Signed(stranger))
	run.refuses("signed by a trusted key under an unknown kid", "UNTRUSTED_KEY",
		b.control.key.SignParts(stranger.KID(), records.Encode(record.Payload())).Envelope())
	run.refuses("the appliance's own signing key", "UNTRUSTED_KEY", record.Signed(b.source))
	for _, c := range []struct {
		label, issuer string
		key           records.SigningKey
	}{
		{"the first issuer's key naming the second", b.second.id, b.control.key},
		{"the second issuer's key naming the first", b.control.id, b.second.key},
		{"a trusted key naming an unknown appliance", "control-03", b.control.key},
		{"a trusted key naming a name that begins its own", "control-0", b.control.key},
	} {
		a := record
		a.Issuer = c.issuer
		run.refuses(c.label, "ISSUER_MISMATCH", a.Signed(c.key))
	}
	for _, purpose := range []string{records.RecipientHigh, records.RecipientLow} {
		config := b.configIn(s)
		config.Trusted = append(config.Trusted, records.Trusted("control-09", purpose, stranger.Public))
		label := "a key trusted only as " + purpose
		b.shows(s, "a trusted issuer beside "+label, config, b.control).
			refuses(label, "UNTRUSTED_KEY", own.Signed(stranger))
	}

	// A configuration that cannot be used, each beside the one that can.
	unusable := func(label string, appliance []byte, authorization []byte) {
		t.Helper()
		r := run.good
		r.appliance, r.authorization = appliance, authorization
		b.refusesBeside(s.label+": "+label, r, "CONFIG_INVALID", run.good, run.want)
	}
	signed := run.good.authorization
	valid := run.good.appliance
	unusable("appliance file with a byte after it", joined(valid, []byte{0}), signed)
	unusable("appliance file that is empty", []byte{}, signed)
	change := func(label string, change func(a *records.Appliance)) {
		t.Helper()
		a := b.configIn(s)
		change(&a)
		unusable(label, a.Bytes(), signed)
	}
	change("appliance file with a trusted key twice", func(a *records.Appliance) {
		a.Trusted = append(a.Trusted, a.Trusted[0])
	})
	change("appliance file in which a SOURCE trusts a manifest key", func(a *records.Appliance) {
		a.Trusted = append(a.Trusted, records.Trusted("other-01", records.ManifestSigning, stranger.Public))
	})
	change("appliance file of another role", func(a *records.Appliance) {
		a.Role, a.Keys, a.Trusted = records.HighGateway, nil, nil
	})
	for _, public := range smallOrderEncodings(t) {
		change(fmt.Sprintf("a trusted key of small order %X", public), func(a *records.Appliance) {
			a.Trusted = append(a.Trusted, records.Trusted("control-09", records.AuthorizationSigning, public))
		})
	}
	// Signed with no private key at all, under the identity point.
	identity := append([]byte{1}, make([]byte, 31)...)
	forged := records.Parts{
		Protected: records.Protected(records.KID(identity)), Unprotected: records.Map{},
		Payload: records.Encode(own.Payload()), Signature: append(slices.Clone(identity), make([]byte, 32)...),
	}
	config := b.configIn(s)
	config.Trusted = append(config.Trusted, records.Trusted(own.Issuer, records.AuthorizationSigning, identity))
	unusable("a forged authorization under a key of small order", config.Bytes(), forged.Envelope())
}

func untrustedKeys(b *authzBench) {
	t := b.t
	t.Helper()
	record := b.record("untrusted")
	stranger := records.NewSigningKey(t)
	b.refuses("signed by a key nobody trusts", b.ordinary(record.Signed(stranger)), "UNTRUSTED_KEY")
	own := record
	own.Issuer = "control-09"
	b.refuses("an unknown issuer with its own key", b.ordinary(own.Signed(stranger)), "UNTRUSTED_KEY")
	b.refuses("signed by a trusted key under an unknown kid",
		b.ordinary(b.control.key.SignParts(stranger.KID(), records.Encode(record.Payload())).Envelope()),
		"UNTRUSTED_KEY")

	// A key trusted for something else authorizes nothing. The recipient
	// entries here hold the bytes of the signer's public key, so only their
	// purpose tells them from an issuer.
	for _, purpose := range []string{records.RecipientHigh, records.RecipientLow} {
		config := b.appliance()
		config.Trusted = append(config.Trusted, records.Trusted("control-09", purpose, stranger.Public))
		r := b.ordinary(own.Signed(stranger))
		r.appliance = config.Bytes()
		b.refuses("a key trusted only as "+purpose, r, "UNTRUSTED_KEY")
	}
	source := record
	source.Issuer = "source-01"
	b.refuses("the appliance's own signing key", b.ordinary(source.Signed(b.source)), "UNTRUSTED_KEY")
	b.refuses("the appliance's own key naming a trusted issuer", b.ordinary(record.Signed(b.source)),
		"UNTRUSTED_KEY")

	for label, trusted := range [][]records.TrustEntry{
		{},
		b.appliance().Trusted[2:], // recipients only
		b.appliance().Trusted[1:2],
	} {
		config := b.appliance()
		config.Trusted = trusted
		r := b.ordinary(record.Signed(b.control.key))
		r.appliance = config.Bytes()
		b.refuses(fmt.Sprintf("an issuer left out of the trusted list %d", label), r, "UNTRUSTED_KEY")
	}

	// The key is looked up before the signature and the payload are checked.
	signed := record.Signed(stranger)
	b.refuses("an unknown key and a changed signature", b.ordinary(flipped(signed, len(signed)-1, 1)),
		"UNTRUSTED_KEY")
	for _, c := range []struct {
		label   string
		payload []byte
	}{
		{"a payload that is not CBOR", []byte{0xff}},
		{"another record type", records.Encode(record.Payload().With(0, records.ManifestType))},
		{"a bad value", records.Encode(record.Payload().With(6, "high"))},
		{"an expired window", records.Encode(record.Payload().With(5, testNow-1))},
		{"an impossible window", records.Encode(record.Payload().With(5, 0))},
	} {
		b.refuses("an unknown key and "+c.label, b.ordinary(stranger.SignPayload(c.payload)), "UNTRUSTED_KEY")
	}
}

func wrongIssuers(b *authzBench) {
	t := b.t
	t.Helper()
	record := b.record("another issuer")
	naming := func(label, issuer string, key records.SigningKey) {
		t.Helper()
		a := record
		a.Issuer = issuer
		b.refuses(label, b.ordinary(a.Signed(key)), "ISSUER_MISMATCH")
	}
	naming("the first issuer's key naming the second", b.second.id, b.control.key)
	naming("the second issuer's key naming the first", b.control.id, b.second.key)
	naming("a trusted key naming an unknown appliance", "control-03", b.control.key)
	naming("a name that begins the issuer's", "control-0", b.control.key)
	naming("a name that extends the issuer's", "control-011", b.control.key)
	naming("a shorter name", "control", b.control.key)
	naming("another number", "control-1", b.control.key)
	naming("the appliance's own name", "source-01", b.control.key)
	naming("a recipient's name", "recipient-high-01", b.control.key)

	for _, c := range []struct {
		label  string
		change func(a *records.Authorization)
	}{
		{"expired", func(a *records.Authorization) { a.ExpiresAt = testNow }},
		{"not yet valid", func(a *records.Authorization) { a.IssuedAt = testNow + 1 }},
		{"of the LOW route", func(a *records.Authorization) { a.Route = records.Low }},
	} {
		a := record
		a.Issuer = b.second.id
		c.change(&a)
		b.refuses("naming another issuer and "+c.label, b.ordinary(a.Signed(b.control.key)), "ISSUER_MISMATCH")
	}
	// A fault of the record itself is found before the issuer is compared.
	a := record
	a.Issuer, a.ExpiresAt = b.second.id, a.IssuedAt
	b.refuses("naming another issuer with an impossible window", b.ordinary(a.Signed(b.control.key)),
		"INCONSISTENT")
}

// everyKeysIssuer: whichever trusted key signed, and wherever it stands in the
// list, it authorizes for its own appliance only.
func everyKeysIssuer(b *authzBench) {
	t := b.t
	t.Helper()
	others := b.fullList()
	for _, s := range append([]setting{toldTheTime()}, onTheSystemClock()...) {
		config := b.trusting(s, others)
		last := others[len(others)-1]
		run := b.shows(s, "the last key of a full list", config, last)
		a := run.want
		a.Issuer = b.control.id
		run.refuses("the last key of a full list naming the first issuer", "ISSUER_MISMATCH", a.Signed(last.key))
		rotated := others[0]
		a.Issuer = b.second.id
		run.refuses("a second key of the first issuer naming the second", "ISSUER_MISMATCH", a.Signed(rotated.key))
	}
	// Every further key, each naming the appliance of the first.
	s := toldTheTime()
	run := b.shows(s, "a full list", b.trusting(s, others), b.control)
	for i, other := range others {
		a := b.recordIn(s, fmt.Sprintf("further key %d of a full list", i))
		if other.id == a.Issuer {
			a.Issuer = b.second.id
		}
		run.refuses(fmt.Sprintf("further key %d of a full list naming another appliance", i),
			"ISSUER_MISMATCH", a.Signed(other.key))
	}
}

// unusableConfigurations gives the program configurations it must not run
// with, each with an authorization the ordinary configuration accepts.
func unusableConfigurations(b *authzBench) {
	t := b.t
	t.Helper()
	good, _ := b.baseline()
	invalid := func(label string, appliance []byte) {
		t.Helper()
		r := good
		r.appliance = appliance
		b.refuses("appliance file "+label, r, "CONFIG_INVALID")
	}
	config := b.appliance()
	valid := config.Bytes()

	for _, c := range []struct {
		label string
		path  func(dir string) string
	}{
		{"that does not exist", func(dir string) string { return filepath.Join(dir, "appliance.cbor") }},
		{"that is a directory", func(dir string) string { return dir }},
		{"that is a dangling link", func(dir string) string {
			path := filepath.Join(dir, "appliance.cbor")
			if err := os.Symlink(filepath.Join(dir, "gone"), path); err != nil {
				t.Fatalf("make a dangling link: %v", err)
			}
			return path
		}},
	} {
		r := good
		r.appliancePath = c.path(t.TempDir())
		b.refuses("appliance file "+c.label, r, "CONFIG_INVALID")
	}

	// Steps 1 to 3: the bytes.
	invalid("that is empty", []byte{})
	invalid("cut short", valid[:len(valid)-1])
	invalid("with a byte after it", joined(valid, []byte{0}))
	invalid("given twice over", joined(valid, valid))
	invalid("that is not CBOR", []byte("environment: test\n"))
	invalid("with a head in a longer form", joined(records.WideHead(records.Dict, 9, 1), valid[1:]))
	invalid("with members out of order", records.Encode(reversed(config.Payload())))
	invalid("over the limit of 65536 bytes", joined(valid, make([]byte, records.ApplianceLimit+1-len(valid))))
	invalid("of 65537 bytes", bytes.Repeat([]byte{0xff}, records.ApplianceLimit+1))
	invalid("that is a mebibyte", make([]byte, 1<<20))

	// Steps 8 to 12: the record.
	invalid("that is an authorization", good.authorization)
	invalid("that is signed", b.control.key.SignPayload(valid))
	invalid("that is an array", records.Encode([]any{config.Payload()}))
	set := func(label string, key int, value any) {
		t.Helper()
		invalid(label, records.Encode(config.Payload().With(key, value)))
	}
	set("of another record type", 0, records.AuthorizationType)
	set("of version 2", 1, 2)
	set("with an unknown field", 9, "x")
	set("with a field for a private key", 9, make([]byte, 32))
	for i, name := range []string{
		"appliance_id", "role", "environment", "max_package_size", "keys", "trusted", "issued_at",
	} {
		invalid("without "+name, records.Encode(config.Payload().Without(i+2)))
	}
	set("with a bad appliance id", 2, "Source-01")
	set("with a role there is not", 3, "SINK")
	set("with a role in small letters", 3, "source")
	set("with an environment there is not", 4, "staging")
	set("with a shortened environment", 4, "prod")
	set("with an environment in capitals", 4, "PRODUCTION")
	set("with a package limit of zero", 5, 0)
	set("with a package limit over the ceiling", 5, records.ParserCeiling+1)
	set("with a package limit as text", 5, "67108864")
	set("with keys that are no array", 6, records.Map{})
	set("with a trusted list that is no array", 7, records.Map{})
	set("with a key entry that is no map", 6, []any{"key"})
	set("with a trust entry that is no map", 7, []any{b.control.key.Public})
	set("issued past the year 9999", 8, uint64(records.MaxTime+1))

	// One bad entry among the good ones.
	extra := records.NewSigningKey(t)
	entry := records.Trusted("control-09", records.AuthorizationSigning, extra.Public).Payload()
	trusted := func(label string, item any) {
		t.Helper()
		list, ok := config.Payload().Get(7).([]any)
		if !ok {
			t.Fatalf("%s: the trusted list is no array", label)
		}
		set("with a trust entry "+label, 7, append(slices.Clone(list), item))
	}
	trusted("with an unknown field", entry.With(6, "x"))
	for i, name := range []string{"appliance_id", "purpose", "alg", "kid", "public_key"} {
		trusted("without "+name, entry.Without(i+1))
	}
	trusted("with a bad appliance id", entry.With(1, "Control-09"))
	trusted("with a purpose there is not", entry.With(2, "authorization"))
	trusted("with an algorithm there is not", entry.With(3, "ed448"))
	trusted("with a kid of 15 bytes", entry.With(4, extra.KID()[:15]))
	trusted("with a public key of 31 bytes", entry.With(5, extra.Public[:31]).With(4, records.KID(extra.Public[:31])))
	trusted("with a public key of 33 bytes",
		entry.With(5, append(slices.Clone(extra.Public), 0)).With(4, records.KID(append(slices.Clone(extra.Public), 0))))
	trusted("with a kid of another key", entry.With(4, records.KID(b.source.Public)))
	trusted("with a changed kid", entry.With(4, flipped(extra.KID(), 0, 1)))
	trusted("with the wrong algorithm", entry.With(3, records.X25519))

	// Steps 13: the rules of the record.
	change := func(label string, change func(a *records.Appliance)) {
		t.Helper()
		a := b.appliance()
		change(&a)
		invalid(label, a.Bytes())
	}
	for _, purpose := range []string{
		records.ManifestSigning, records.ReceiptSigningHigh, records.ReceiptSigningLow, records.PromotionSigning,
	} {
		change("in which a SOURCE trusts a "+purpose+" key", func(a *records.Appliance) {
			a.Trusted = append(a.Trusted, records.Trusted("other-01", purpose, extra.Public))
		})
	}
	for _, purpose := range []string{
		records.AuthorizationSigning, records.ReceiptSigningHigh, records.PromotionSigning, records.RecipientHigh,
	} {
		change("in which a SOURCE holds a "+purpose+" key", func(a *records.Appliance) {
			a.Keys = append(a.Keys, records.OwnKey(purpose, extra.Public))
		})
	}
	change("with a trusted key twice", func(a *records.Appliance) { a.Trusted = append(a.Trusted, a.Trusted[0]) })
	change("with one trusted key for two appliances", func(a *records.Appliance) {
		a.Trusted = append(a.Trusted, records.Trusted("control-09", records.AuthorizationSigning, b.control.key.Public))
	})
	change("with an own key twice", func(a *records.Appliance) { a.Keys = append(a.Keys, a.Keys[0]) })
	change("with an own key whose kid is another's", func(a *records.Appliance) { a.Keys[0].KID = extra.KID() })
	change("with 17 own keys", func(a *records.Appliance) {
		for range 16 {
			a.Keys = append(a.Keys, records.OwnKey(records.ManifestSigning, records.NewSigningKey(t).Public))
		}
	})
	change("with 65 trusted keys", func(a *records.Appliance) {
		for i := len(a.Trusted); i < 65; i++ {
			key := records.NewSigningKey(t)
			a.Trusted = append(a.Trusted,
				records.Trusted(fmt.Sprintf("control-%d", i+100), records.AuthorizationSigning, key.Public))
		}
	})

	// The configuration is checked first: before the clock and before the
	// authorization.
	broken := func(change func(a *records.Appliance)) []byte {
		a := b.appliance()
		a.Environment = records.Production
		change(&a)
		return a.Bytes()
	}
	for _, c := range []struct {
		label string
		bytes []byte
	}{
		{"a production appliance with a trusted key twice", broken(func(a *records.Appliance) {
			a.Trusted = append(a.Trusted, a.Trusted[0])
		})},
		{"a production appliance of another role", broken(func(a *records.Appliance) {
			a.Role, a.Keys, a.Trusted = records.HighGateway, nil, nil
		})},
		{"a production record with a byte after it", joined(broken(func(*records.Appliance) {}), []byte{0})},
	} {
		r := good
		r.appliance = c.bytes
		b.refuses(c.label+" and --now", r, "CONFIG_INVALID")
	}
	for _, c := range []struct {
		label         string
		authorization []byte
	}{
		{"bytes that are no record", []byte{0xff}},
		{"an unknown signer", b.record("unknown").Signed(extra)},
		{"an authorization over the limit", make([]byte, records.AuthorizationLimit+1)},
		{"an expired authorization", func() []byte {
			a := b.record("expired")
			a.ExpiresAt = testNow
			return a.Signed(b.control.key)
		}()},
	} {
		r := good
		r.appliance, r.authorization = joined(valid, []byte{0}), c.authorization
		b.refuses("an unusable appliance file and "+c.label, r, "CONFIG_INVALID")
	}
}

// otherRoles gives the program valid configurations of the other appliances.
func otherRoles(b *authzBench) {
	t := b.t
	t.Helper()
	good, _ := b.baseline()
	signing, recipient := records.NewSigningKey(t), records.NewSigningKey(t)
	own := func(purpose string, key records.SigningKey) records.KeyEntry {
		return records.OwnKey(purpose, key.Public)
	}
	trusts := func(appliance, purpose string) records.TrustEntry {
		return records.Trusted(appliance, purpose, recipient.Public)
	}
	for _, c := range []struct {
		role    string
		keys    []records.KeyEntry
		trusted []records.TrustEntry
	}{
		{records.Control, []records.KeyEntry{own(records.AuthorizationSigning, b.control.key)},
			[]records.TrustEntry{trusts("high-drop-01", records.ReceiptSigningHigh)}},
		{records.HighGateway, nil, []records.TrustEntry{trusts("source-01", records.ManifestSigning)}},
		{records.LowGateway, nil, []records.TrustEntry{trusts("source-01", records.ManifestSigning)}},
		{records.HighDrop, []records.KeyEntry{own(records.ReceiptSigningHigh, signing)},
			[]records.TrustEntry{trusts("source-01", records.ManifestSigning)}},
		{records.LowDrop, []records.KeyEntry{own(records.ReceiptSigningLow, signing)},
			[]records.TrustEntry{trusts("source-01", records.ManifestSigning)}},
		{records.Control, nil, nil},
		{records.HighGateway, nil, nil},
	} {
		a := b.appliance()
		a.Role, a.Keys, a.Trusted = c.role, c.keys, c.trusted
		r := good
		r.appliance = a.Bytes()
		b.refuses(fmt.Sprintf("a valid %s configuration with %d trusted key(s)", c.role, len(c.trusted)), r,
			"CONFIG_INVALID")
	}
}

// smallOrderEncodings are the encodings of the points of order 1, 2, 4 and 8:
// seven y coordinates, each with either sign bit. Under such a key a signature
// made with no private key can verify.
func smallOrderEncodings(t testing.TB) [][]byte {
	t.Helper()
	var all [][]byte
	for _, y := range []string{
		"0000000000000000000000000000000000000000000000000000000000000000",
		"0100000000000000000000000000000000000000000000000000000000000000",
		"26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
		"c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
		"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
		"edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
		"eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
	} {
		for _, sign := range []byte{0, 0x80} {
			public, err := hex.DecodeString(y)
			if err != nil || len(public) != 32 {
				t.Fatalf("a point of small order: %v", err)
			}
			public[31] |= sign
			all = append(all, public)
		}
	}
	return all
}

// smallOrderKeys: a trusted authorization key that the wrappers refuse makes
// the whole configuration unusable (provisional, cryptographic,
// docs/requests/T-004.md item 3).
func smallOrderKeys(b *authzBench) {
	t := b.t
	t.Helper()
	good, record := b.baseline()
	for i, public := range smallOrderEncodings(t) {
		config := b.appliance()
		bad := records.Trusted("control-09", records.AuthorizationSigning, public)
		// First, in the middle and last in the list.
		config.Trusted = slices.Insert(config.Trusted, i%(len(config.Trusted)+1), bad)
		r := good
		r.appliance = config.Bytes()
		b.refuses(fmt.Sprintf("a trusted key of small order %s", strings.ToUpper(hex.EncodeToString(public))), r,
			"CONFIG_INVALID")
	}
	// Under the identity point, R the identity and S zero verify for every
	// message: this authorization was signed with no private key at all.
	identity := append([]byte{1}, make([]byte, 31)...)
	forged := record
	forged.Issuer = "control-09"
	parts := records.Parts{
		Protected: records.Protected(records.KID(identity)), Unprotected: records.Map{},
		Payload: records.Encode(forged.Payload()), Signature: append(slices.Clone(identity), make([]byte, 32)...),
	}
	for _, others := range [][]records.TrustEntry{b.appliance().Trusted, nil} {
		config := b.appliance()
		config.Trusted = append(slices.Clone(others),
			records.Trusted(forged.Issuer, records.AuthorizationSigning, identity))
		r := good
		r.appliance, r.authorization = config.Bytes(), parts.Envelope()
		b.refuses(fmt.Sprintf("a forged authorization under a key of small order, %d other keys", len(others)), r,
			"CONFIG_INVALID")
		config.Environment = records.Production
		r.appliance = config.Bytes()
		b.refuses(fmt.Sprintf("the same in production with --now, %d other keys", len(others)), r, "CONFIG_INVALID")
	}
}
