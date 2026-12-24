package acceptance

import (
	"testing"

	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/judge"
	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/records"
)

// Test_AT_04: an expired authorization is rejected (docs/ACCEPTANCE.md
// sections 2.5 and 3). An authorization is valid exactly when
// issued_at <= now < expires_at (provisional, docs/requests/T-004.md item 1).
func Test_AT_04(t *testing.T) {
	t.Parallel()
	at04(t, judge.Build(t, authorizationPackage))
}

// moment is one run of the program on an authorization with a window.
type moment struct {
	label                string
	issued, expires, now uint64
	// code is empty where the authorization is accepted.
	code string
}

func at04(t testing.TB, prog judge.Program) {
	b := newAuthzBench(t, prog)
	b.showAccepted()

	signed := func(seed string, issued, expires uint64) (records.Authorization, []byte) {
		a := b.record(seed)
		a.IssuedAt, a.ExpiresAt = issued, expires
		return a, a.Signed(b.control.key)
	}
	// at runs the cases: a window, a time given with --now, and the answer.
	at := func(cases ...moment) {
		t.Helper()
		for _, c := range cases {
			a, authorization := signed(c.label, c.issued, c.expires)
			r := b.ordinary(authorization)
			r.now = seconds(c.now)
			if c.code == "" {
				b.accepts(c.label, r, a)
			} else {
				b.refuses(c.label, r, c.code)
			}
		}
	}
	const issued, expires = testNow - 100, testNow + 100
	at(
		moment{"the last second of the window", issued, expires, expires - 1, ""},
		moment{"now equals expires_at", issued, expires, expires, "EXPIRED"},
		moment{"one second after expires_at", issued, expires, expires + 1, "EXPIRED"},
		moment{"thirty seconds after expires_at", issued, expires, expires + 30, "EXPIRED"},
		moment{"an hour after expires_at", issued, expires, expires + 3600, "EXPIRED"},
		moment{"thirty years after expires_at", issued, expires, expires + 1_000_000_000, "EXPIRED"},
		moment{"the last time there is", issued, expires, records.MaxTime, "EXPIRED"},
		moment{"the first second of the window", issued, expires, issued, ""},
		moment{"one second before issued_at", issued, expires, issued - 1, "NOT_YET_VALID"},
		moment{"thirty seconds before issued_at", issued, expires, issued - 30, "NOT_YET_VALID"},
		moment{"the first time there is", issued, expires, 0, "NOT_YET_VALID"},

		moment{"before a window of one second", testNow, testNow + 1, testNow - 1, "NOT_YET_VALID"},
		moment{"inside a window of one second", testNow, testNow + 1, testNow, ""},
		moment{"after a window of one second", testNow, testNow + 1, testNow + 1, "EXPIRED"},
		moment{"the first second there is", 0, 1, 0, ""},
		moment{"a window that closed in 1970", 0, 1, 1, "EXPIRED"},
		moment{"before the last window there is", records.MaxTime - 1, records.MaxTime, records.MaxTime - 2,
			"NOT_YET_VALID"},
		moment{"inside the last window there is", records.MaxTime - 1, records.MaxTime, records.MaxTime - 1, ""},
		moment{"at the end of the last window there is", records.MaxTime - 1, records.MaxTime, records.MaxTime,
			"EXPIRED"},

		moment{"across the 32-bit boundary, inside", 1<<32 - 2, 1<<32 + 2, 1 << 32, ""},
		moment{"across the 32-bit boundary, expired", 1<<32 - 2, 1<<32 + 2, 1<<32 + 2, "EXPIRED"},
		moment{"across the 32-bit boundary, early", 1<<32 - 2, 1<<32 + 2, 1<<32 - 3, "NOT_YET_VALID"},
		moment{"long expired, equal in 32 bits", 10, 20, 1<<32 + 15, "EXPIRED"},
		moment{"far in the future, equal in 32 bits", 1<<32 + 10, 1<<32 + 20, 15, "NOT_YET_VALID"},

		// --now is the only time used: these windows are nowhere near the
		// system clock.
		moment{"--now past the end of an old window", 1000, 2000, 2000, "EXPIRED"},
		moment{"--now before an old window", 1000, 2000, 999, "NOT_YET_VALID"},
		moment{"--now before a far window", 200_000_000_000, 200_000_000_100, 199_999_999_999, "NOT_YET_VALID"},
		moment{"--now after a far window", 200_000_000_000, 200_000_000_100, 200_000_000_100, "EXPIRED"},

		// A record whose window cannot be is no authorization at any time.
		moment{"expires_at equal to issued_at", testNow, testNow, testNow, "INCONSISTENT"},
		moment{"expires_at before issued_at", testNow + 10, testNow - 10, testNow, "INCONSISTENT"},
		moment{"expires_at equal to issued_at, long past", 5, 5, testNow, "INCONSISTENT"},
		moment{"expires_at before issued_at, not yet open", testNow + 20, testNow + 10, testNow, "INCONSISTENT"},
	)

	low := b.record("an expired LOW authorization")
	low.Route, low.ExpiresAt = records.Low, testNow
	b.refuses("an expired LOW authorization", b.ordinary(low.Signed(b.control.key)), "EXPIRED")
	other := b.record("expired, of the second issuer")
	other.Issuer, other.ExpiresAt = b.second.id, testNow
	b.refuses("expired, of the second issuer", b.ordinary(other.Signed(b.second.key)), "EXPIRED")

	// The clock is read after the record has been verified.
	old, expired := signed("expired", testNow-200, testNow-100)
	stranger := records.NewSigningKey(t)
	b.refuses("expired and signed by an unknown key", b.ordinary(old.Signed(stranger)), "UNTRUSTED_KEY")
	b.refuses("expired with a changed signature", b.ordinary(flipped(expired, len(expired)-1, 1)), "BAD_SIGNATURE")
	b.refuses("expired and naming another issuer", b.ordinary(old.Signed(b.second.key)), "ISSUER_MISMATCH")
	b.refuses("expired with a bad route",
		b.ordinary(b.control.key.SignPayload(records.Encode(old.Payload().With(6, "high")))), "BAD_VALUE")

	// Without --now the system clock is used. These windows give the same
	// answer on every date.
	for _, environment := range []string{records.Development, records.Test, records.Production} {
		config := b.appliance()
		config.Environment = environment
		system := func(label string, issued, expires uint64, code string) {
			t.Helper()
			label = environment + ", without --now: " + label
			a, authorization := signed(label, issued, expires)
			r := request{appliance: config.Bytes(), authorization: authorization}
			if code == "" {
				b.accepts(label, r, a)
			} else {
				b.refuses(label, r, code)
			}
		}
		system("a window open at every date", 0, records.MaxTime, "")
		system("a window that closed in 1970", 0, 1, "EXPIRED")
		system("a window that opens in the year 9999", records.MaxTime-1, records.MaxTime, "NOT_YET_VALID")
		system("a window that closed in 2001", 900_000_000, 1_000_000_000, "EXPIRED")
	}

	// A production appliance refuses to be told the time.
	production := b.appliance()
	production.Environment = records.Production
	forever, open := signed("open at every date", 0, records.MaxTime)
	b.accepts("a production appliance without --now",
		request{appliance: production.Bytes(), authorization: open}, forever)
	for _, c := range []struct {
		label         string
		authorization []byte
		now           uint64
	}{
		{"--now inside the window", open, testNow},
		{"--now zero", open, 0},
		{"--now the last time there is", open, records.MaxTime},
		{"--now that would revive an expired authorization", expired, testNow - 150},
		{"--now with an expired authorization", expired, testNow},
		{"--now with an unknown signer", old.Signed(stranger), testNow},
		{"--now with a changed signature", flipped(open, len(open)-1, 1), testNow},
		{"--now with bytes that are no record", []byte{0xff}, testNow},
		{"--now with an authorization over the size limit", make([]byte, records.AuthorizationLimit+1), testNow},
		{"--now with an empty authorization", nil, testNow},
	} {
		r := request{appliance: production.Bytes(), authorization: c.authorization, now: seconds(c.now)}
		b.refuses("production, "+c.label, r, "TEST_CLOCK_REFUSED")
		b.accepts("production, "+c.label+": without --now again",
			request{appliance: production.Bytes(), authorization: open}, forever)
	}
}
