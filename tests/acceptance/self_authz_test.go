package acceptance

import "testing"

func TestSelfAT01(t *testing.T) {
	t.Parallel()
	const first = "a HIGH authorization inside its window"
	selfTest(t, at01, authorizationFake,
		fails("refuses-everything", first, "BAD_SIGNATURE"),
		fails("remembers", "the same authorization a second time", "REPLAYED"),
		fails("digest-of-payload", first, "authorization_digest"),
		fails("uppercase-id", first, "transfer_id"),
		fails("extra-member", first, "not allowed [operator]"),
		fails("missing-member", first, "missing [issuer]"),
		fails("swapped-times", first, "issued_at"),
		fails("float-time", first, "not a plain integer"),
		fails("time-as-text", first, "issued_at"),
		fails("two-lines", first, "more than one line"),
		fails("no-newline", first, "no newline"),
		fails("writes-home", first, "in its HOME"),
		fails("changes-input", first, "may change no file"),
		fails("racy", first, "data race"),
		fails("fixed-route", "a LOW authorization", "route"),
		fails("refuses-low-route", "a LOW authorization"),
		fails("first-trusted-only", "the second trusted issuer", "UNTRUSTED_KEY"),
		fails("applies-package-limit", "an appliance whose package limit is one byte", "TOO_LARGE"),
		fails("32-bit-time", "times beyond 32 bits"),
		fails("requires-now", "without --now"),
	)
}

func TestSelfAT02(t *testing.T) {
	t.Parallel()
	selfTest(t, at02, authorizationFake,
		fails("refuses-everything", "the accepted case"),
		fails("accepts-everything", "signature kept, route changed to LOW"),
		fails("no-signature-check", "signature kept, route changed to LOW"),
		fails("payload-first", "signature kept, an unknown field added", "UNKNOWN_FIELD"),
		fails("ignores-trailing-bytes", "a zero byte appended"),
		fails("no-size-limit", "padded to one byte over the limit", "MALFORMED"),
		fails("oversize-as-malformed", "padded to one byte over the limit", "MALFORMED"),
		fails("no-canonical-check", "in a longer form"),
		fails("no-depth-limit", "nine levels of nesting"),
		fails("any-unprotected", "eight levels of nesting"),
		fails("accepts-untagged", "no tag"),
		fails("extra-protected", "protected header with a third member"),
		fails("any-algorithm", "protected header with another algorithm"),
		fails("no-type-check", "signed again, no record type"),
		fails("no-version-check", "signed again, version 2"),
		fails("no-unknown-check", "signed again, an unknown field"),
		fails("any-uuid", "signed again, transfer_id of version 4"),
		fails("any-route", "signed again, route in small letters"),
		fails("no-operator-check", "signed again, operator in capitals"),
		fails("no-provenance-check", "signed again, provenance that is text"),
		fails("long-text", "of 129 bytes"),
		fails("no-text-check", "with the control character"),
		fails("exit-0-refusals", "signature kept, route changed to LOW", "exit status 0"),
		fails("refusal-explains", "signature kept, route changed to LOW", "not allowed [detail]"),
		fails("no-signature-check@system-clock", "without --now", "signature kept"),
		fails("no-signature-check@production", "production, without --now", "signature kept"),
		fails("no-unknown-check@system-clock", "without --now", "an unknown field"),
		fails("no-canonical-check@production", "production, without --now", "in a longer form"),
	)
}

func TestSelfAT03(t *testing.T) {
	t.Parallel()
	selfTest(t, at03, authorizationFake,
		fails("refuses-everything", "the accepted case"),
		fails("accepts-everything", "signature byte 0 changed"),
		fails("no-signature-check", "signature byte 0 changed"),
		fails("bad-signature-as-malformed", "signature byte 0 changed", "MALFORMED"),
		fails("malleable-signature", "the group order added to S"),
		fails("payload-only-signature", "a signature over the payload alone"),
		fails("any-trusted-key", "signed by the other trusted issuer under the first one's kid"),
		fails("payload-first", "a bad signature and another record type", "WRONG_RECORD"),
		fails("time-before-signature", "a bad signature and an expired window", "EXPIRED"),
		fails("verifies-first-key-only", "the second issuer", "signature"),
		fails("verifies-first-keys-only", "the last key of a full list", "signature"),
		fails("verifies-first-key-only@system-clock", "without --now", "the second issuer"),
		fails("verifies-first-key-only@production", "production, without --now", "the second issuer"),
		fails("no-signature-check@system-clock", "without --now", "signature"),
		fails("no-signature-check@production", "production, without --now", "signature"),
	)
}

func TestSelfAT04(t *testing.T) {
	t.Parallel()
	selfTest(t, at04, authorizationFake,
		fails("refuses-everything", "the accepted case"),
		fails("test-refuses-now", "the accepted case", "TEST_CLOCK_REFUSED"),
		fails("ignores-now", "the accepted case", "EXPIRED"),
		fails("inclusive-expiry", "now equals expires_at"),
		fails("tolerates-skew", "now equals expires_at"),
		fails("accepts-everything", "now equals expires_at"),
		fails("no-not-before", "one second before issued_at"),
		fails("32-bit-time", "across the 32-bit boundary"),
		fails("no-cross-rule", "expires_at equal to issued_at"),
		fails("time-before-signature", "expired and signed by an unknown key", "EXPIRED"),
		fails("no-system-clock", "without --now: a window that closed in 1970"),
		fails("requires-now", "without --now"),
		fails("production-accepts-now", "production, --now inside the window"),
	)
}

func TestSelfAT05(t *testing.T) {
	t.Parallel()
	selfTest(t, at05, authorizationFake,
		fails("refuses-everything", "the accepted case"),
		fails("accepts-everything", "signed by a key nobody trusts"),
		fails("any-purpose", "a key trusted only as recipient-high"),
		fails("own-keys", "the appliance's own signing key"),
		fails("first-trusted-only", "the second issuer's key naming the first", "UNTRUSTED_KEY"),
		fails("no-issuer-check", "the first issuer's key naming the second"),
		fails("issuer-prefix", "a name that begins the issuer's"),
		fails("config-fault", "appliance file that does not exist"),
		fails("ignores-trailing-bytes", "appliance file with a byte after it"),
		fails("no-canonical-check", "appliance file with a head in a longer form"),
		fails("no-unknown-check", "appliance file with an unknown field"),
		fails("any-environment", "with an environment there is not"),
		fails("no-entry-rules", "with a kid of another key"),
		fails("no-appliance-rules", "in which a SOURCE trusts"),
		fails("no-entry-counts", "with 17 own keys"),
		fails("clock-before-config", "a production appliance with a trusted key twice and --now"),
		fails("no-role-check", "a production appliance of another role"),
		fails("no-small-order", "a trusted key of small order"),
		fails("drops-small-order-entry", "a trusted key of small order"),
		fails("trusts-unknown-kid@system-clock", "without --now", "nobody trusts"),
		fails("trusts-unknown-kid@production", "production, without --now", "nobody trusts"),
		fails("no-issuer-check@system-clock", "without --now", "naming"),
		fails("no-issuer-check@production", "production, without --now", "naming"),
		fails("no-small-order@system-clock", "without --now", "small order"),
		fails("no-appliance-rules@system-clock", "without --now", "trusted key twice"),
		fails("no-role-check@system-clock", "without --now", "of another role"),
		fails("checks-first-issuers-only", "the last key of a full list naming", "ISSUER_MISMATCH"),
	)
}
