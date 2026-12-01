package acceptance

import (
	"testing"

	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/judge"
)

const promotionFake = "./tests/acceptance/fake/promotion"

// at19Alone is AT-19 with the correct fake receiver beside the promotion program
// that is judged.
func at19Alone(t testing.TB, prog judge.Program) { at19(t, prog, fake(t, receiverFake, "")) }

func TestSelfAT19(t *testing.T) {
	t.Parallel()
	selfTestParts(t, at19Alone, promotionFake,
		partOf("sent", promoted19,
			fails("refuses-everything", "the accepted case"),
			fails("resends-acked", "an acknowledged transfer is not sent again"),
			fails("sends-reversed", "several entries"),
			fails("unsorted", "several entries"),
			fails("removes-from-outbox", "promotion only reads the outbox"),
			fails("wall-clock", "the accepted case", "promoted_at"),
			fails("other-destination", "destination"),
			fails("other-promoter", "does not verify"),
			fails("manual-mode", "want AUTOMATIC"),
			fails("other-authorization", "digests are not the originals'"),
			fails("other-manifest-digest", "digests are not the originals'"),
			fails("other-receipt-digest", "digests are not the originals'"),
			fails("changes-package", "the accepted case"),
			fails("changes-receipt", "byte for byte")),
		partOf("refused", ineligibleAndRefused,
			fails("ignores-recipients", "a package for LOW recipients alone"),
			fails("sends-ineligible-later", "a HIGH package with a LOW receipt naming it"),
			fails("ignores-route", "a HIGH package with a LOW receipt naming it", "BUNDLE_MISMATCH"),
			fails("sends-refused-later", "the run after the entry has gone"),
			fails("no-receipt-check", "a receipt whose signature is changed"),
			fails("no-package-check", "a package whose ciphertext is changed"),
			fails("no-binding-check", "a receipt for another manifest")),
		partOf("answers", lostAnswers,
			fails("new-promotion-each-time", "again, at a later time", "another promotion record"),
			fails("retries-in-run", "closes the connection"),
			fails("sends-queued-when-refused", "queued, then its package changed"),
			fails("sends-queued-when-gone", "queued, then its entry gone"),
			fails("follows-redirect", "a redirect"),
			fails("acks-anything", "200 with another package_digest"),
			fails("acks-wrong-digest", "200 with another package_digest"),
			fails("acks-wrong-id", "200 with another transfer_id"),
			fails("acks-collected", "200 with the result COLLECTED"),
			fails("acks-extra-member", "200 with an added member"),
			fails("acks-text-plain", "200 as text/plain"),
			fails("acks-202", "202 with the right body")),
		partOf("servers", untrustedHigh,
			fails("trusts-ca-only", "another certificate than --server-cert"),
			fails("no-ca-check", "not issued by --server-ca"),
			fails("no-host-check", "for another address"),
			fails("no-expiry-check", "an expired --server-cert"),
			fails("expiry-by-test-clock", "with --now inside its validity"),
			fails("allows-tls12", "at most TLS 1.2"),
			fails("untrusted-as-unavailable", "SERVER_UNTRUSTED")),
		partOf("names", misnamedHigh,
			fails("no-name-check", "a certificate that names the other drop"),
			fails("own-name-only", "a certificate that names both drops"),
			fails("refuses-other-only", "a certificate that names no drop"),
			fails("checks-name-after-sending", "names the other drop", "nothing may be sent")),
	)
}

// TestSelfAT19Receivers shows what AT-19 finds in the receivers it runs
// through.
func TestSelfAT19Receivers(t *testing.T) {
	t.Parallel()
	through := func(t testing.TB, receiver judge.Program) {
		throughReceivers(t, fake(t, promotionFake, ""), receiver)
	}
	selfTest(t, through, receiverFake,
		fails("no-outbox", "LOW-DROP collects", "renamed into place 0 times"),
		fails("promoted-as-direct", "HIGH-DROP's receipt"),
		fails("other-promotion-digest", "HIGH-DROP's receipt"),
		fails("other-authorization-digest", "HIGH-DROP's receipt"),
	)
}
