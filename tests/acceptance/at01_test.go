package acceptance

import (
	"fmt"
	"strings"
	"testing"

	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/judge"
	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/records"
)

// Test_AT_01: a valid authorization is accepted (docs/ACCEPTANCE.md section 3,
// shown without a QR symbol).
func Test_AT_01(t *testing.T) {
	t.Parallel()
	at01(t, judge.Build(t, authorizationPackage))
}

func at01(t testing.TB, prog judge.Program) {
	b := newAuthzBench(t, prog)
	good, record := b.baseline()
	b.accepts("a HIGH authorization inside its window", good, record)
	// The program stores nothing: what it accepted it accepts again.
	b.accepts("the same authorization a second time", good, record)

	// accept signs a changed baseline and expects it back, field for field.
	accept := func(label string, key records.SigningKey, change func(a *records.Authorization)) {
		t.Helper()
		a := b.record(label)
		change(&a)
		signed := a.Signed(key)
		if len(signed) > records.AuthorizationLimit {
			t.Fatalf("%s: the test made %d bytes", label, len(signed))
		}
		b.accepts(label, b.ordinary(signed), a)
	}

	accept("a LOW authorization", b.control.key, func(a *records.Authorization) { a.Route = records.Low })
	accept("an authorization without an operator", b.control.key,
		func(a *records.Authorization) { a.Operator = "" })
	accept("the second trusted issuer", b.second.key,
		func(a *records.Authorization) { a.Issuer = b.second.id })
	accept("the shortest values the contract allows", b.control.key, func(a *records.Authorization) {
		a.Provenance = records.Provenance{Who: "a", What: " ", When: 0, Where: "\"", Why: "é"}
		a.Operator = "0"
	})
	accept("the longest values the contract allows", b.control.key, func(a *records.Authorization) {
		a.Provenance = records.Provenance{
			Who: strings.Repeat("w", 128), What: strings.Repeat("é", 64), When: records.MaxTime,
			Where: strings.Repeat("\U0001f512", 32), Why: strings.Repeat("<", 126) + "é",
		}
		a.Operator = "9" + strings.Repeat("._-z", 7) + "abc"
	})
	accept("text that JSON has to escape", b.control.key, func(a *records.Authorization) {
		a.Provenance = records.Provenance{
			Who: `{"code":"EXPIRED"}`, What: `\`, When: 1, Where: " ", Why: "</script>",
		}
	})
	accept("another transfer, still reported as itself", b.control.key,
		func(a *records.Authorization) { a.TransferID = records.TransferID{6: 0x70, 8: 0x80} })
	accept("a transfer id with every other bit set", b.control.key, func(a *records.Authorization) {
		for i := range a.TransferID {
			a.TransferID[i] = 0xff
		}
		a.TransferID[6], a.TransferID[8] = 0x7f, 0xbf
	})

	// An issuer with the longest name, and two keys of one appliance.
	longest := issuer{"c" + strings.Repeat("-9", 15) + "z", records.NewSigningKey(t)}
	shortest := issuer{"c", records.NewSigningKey(t)}
	rotated := issuer{b.control.id, records.NewSigningKey(t)}
	named := b.appliance()
	for _, other := range []issuer{longest, shortest, rotated} {
		named.Trusted = append(named.Trusted, records.Trusted(other.id, records.AuthorizationSigning, other.key.Public))
	}
	for _, c := range []struct {
		label  string
		signer issuer
	}{
		{"an issuer with a name of 32 characters", longest},
		{"an issuer with a name of one character", shortest},
		{"a second key of the same issuer", rotated},
		{"the first key of that issuer", b.control},
	} {
		a := b.record(c.label)
		a.Issuer = c.signer.id
		r := request{appliance: named.Bytes(), authorization: a.Signed(c.signer.key), now: seconds(testNow)}
		b.accepts(c.label, r, a)
	}

	// The largest configuration: 64 trusted keys and 16 of its own. The key
	// that signed may be anywhere in the list.
	full := b.appliance()
	var issuers []issuer
	for i := range 62 {
		other := issuer{fmt.Sprintf("control-%d", i+10), records.NewSigningKey(t)}
		issuers = append(issuers, other)
	}
	full.Trusted = full.Trusted[2:] // the two recipient keys
	for _, other := range issuers {
		full.Trusted = append(full.Trusted, records.Trusted(other.id, records.AuthorizationSigning, other.key.Public))
	}
	for range 15 {
		full.Keys = append(full.Keys, records.OwnKey(records.ManifestSigning, records.NewSigningKey(t).Public))
	}
	if len(full.Trusted) != 64 || len(full.Keys) != 16 {
		t.Fatalf("the test made %d trusted keys and %d own keys", len(full.Trusted), len(full.Keys))
	}
	for _, i := range []int{0, 31, 61} {
		label := fmt.Sprintf("trusted key %d of a full list", i)
		a := b.record(label)
		a.Issuer = issuers[i].id
		b.accepts(label,
			request{appliance: full.Bytes(), authorization: a.Signed(issuers[i].key), now: seconds(testNow)}, a)
	}

	// The package size limit of the configuration is not a limit on labels.
	small := b.appliance()
	small.MaxPackageSize = 1
	b.accepts("an appliance whose package limit is one byte",
		request{appliance: small.Bytes(), authorization: good.authorization, now: good.now}, record)

	// The widest window and large times: seconds are 64-bit numbers.
	for _, c := range []struct {
		label                string
		issued, expires, now uint64
	}{
		{"the widest window, at its start", 0, records.MaxTime, 0},
		{"the widest window, at its last second", 0, records.MaxTime, records.MaxTime - 1},
		{"times beyond 32 bits", 1<<32 - 1, 1<<32 + 100, 1<<32 + 1},
		{"a window long past by the system clock", 1000, 2000, 1500},
		{"a window far ahead of the system clock", 200_000_000_000, 200_000_000_100, 200_000_000_050},
		{"a window of one second", testNow, testNow + 1, testNow},
	} {
		a := b.record(c.label)
		a.IssuedAt, a.ExpiresAt = c.issued, c.expires
		r := b.ordinary(a.Signed(b.control.key))
		r.now = seconds(c.now)
		b.accepts(c.label, r, a)
	}

	// Every environment. Without --now the system clock is used, so those
	// cases have a window that no date leaves.
	for _, environment := range []string{records.Development, records.Test, records.Production} {
		config := b.appliance()
		config.Environment = environment
		forever := b.record("forever " + environment)
		forever.IssuedAt, forever.ExpiresAt = 0, records.MaxTime
		label := "environment " + environment + " without --now"
		b.accepts(label, request{appliance: config.Bytes(), authorization: forever.Signed(b.control.key)}, forever)
		if environment == records.Production {
			continue
		}
		label = "environment " + environment + " with --now"
		b.accepts(label, request{appliance: config.Bytes(), authorization: good.authorization, now: good.now}, record)
	}

	// Still accepted after everything above.
	b.accepts("the first authorization once more", good, record)
}
