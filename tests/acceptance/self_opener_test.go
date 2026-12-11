package acceptance

// The self-tests of AT-32 and AT-33: the whole body against the correct fake
// opener and the fake SOURCE, and each part of it against wrong openers.

import (
	"testing"

	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/judge"
)

const openerFake = "./tests/acceptance/fake/opener"

// withFakeSource runs a body of the opener on the fake SOURCE.
func withFakeSource(body func(testing.TB, judge.Program, judge.Program)) func(testing.TB, judge.Program) {
	return func(t testing.TB, opener judge.Program) { body(t, fake(t, sourceFake, ""), opener) }
}

func TestSelfAT32(t *testing.T) {
	t.Parallel()
	selfTestParts(t, withFakeSource(at32), openerFake,
		partOf("routes", withFakeSource(openedByRoute),
			fails("refuses-everything", "a HIGH transfer, a DIRECT HIGH receipt"),
			fails("other-content", "a HIGH transfer", "content is"),
			fails("other-authorization", "a HIGH transfer", "authorization.cose is"),
			fails("wrong-size", "a HIGH transfer", "content_size"),
			fails("wrong-digest", "a HIGH transfer", "content_digest"),
			fails("prints-provenance", "a HIGH transfer", "not allowed [provenance]"),
			fails("world-readable", "a HIGH transfer", "mode"),
			fails("extra-file", "a HIGH transfer", "holds"),
			fails("writes-in-place", "a HIGH transfer", "only by one rename"),
			fails("leaves-temporary", "a HIGH transfer", "beside --out are"),
			fails("writes-export", "nothing may be written there")),
		partOf("promoted", withFakeSource(openedPromoted),
			fails("route-of-collection", "a PROMOTED HIGH receipt"),
			fails("ingest-as-direct", "a PROMOTED HIGH receipt")),
		partOf("bytes", withFakeSource(openedAsBytes),
			fails("refuses-expired", "expired by the system clock"),
			fails("executable-content", "a content that is a script", "mode"),
			fails("first-chunk-only", "several chunks", "content_digest")),
	)
}

func TestSelfAT33(t *testing.T) {
	t.Parallel()
	selfTestParts(t, withFakeSource(at33), openerFake,
		partOf("receipts", withFakeSource(receiptsNotTaken),
			fails("no-receipt-signature", "a receipt with a changed signature"),
			fails("any-receiver", "naming another appliance"),
			fails("accepts-duplicate", "a DUPLICATE receipt"),
			fails("accepts-quarantined", "a QUARANTINED receipt"),
			fails("any-receipt-key", "signed with the trusted LOW receipt key")),
		partOf("low-drop", withFakeSource(receiptsOfLowDrop),
			fails("no-receipt-signature", "signed by HIGH-DROP's key")),
		partOf("packages", withFakeSource(packagesNotTaken),
			fails("no-ciphertext-digest", "a changed ciphertext"),
			fails("no-manifest-signature", "a changed manifest signature"),
			fails("trusts-any-source", "a manifest key that is not trusted")),
		partOf("limit", withFakeSource(packagesOverLimit),
			fails("no-limit", "over max_package_size", "PACKAGE_OVER_LIMIT"),
			fails("strict-limit", "exactly at max_package_size"),
			fails("limit-after-match", "with the receipt of another package")),
		partOf("matching", withFakeSource(receiptsOfOtherPackages),
			fails("no-receipt-match", "the receipt of another transfer"),
			fails("ignores-transfer-id", "another transfer_id"),
			fails("ignores-authorization-digest", "another authorization_digest"),
			fails("ignores-manifest-digest", "another manifest_digest"),
			fails("ignores-ciphertext-digest", "another ciphertext_digest"),
			fails("ignores-original-route", "another original_route")),
		partOf("ciphertexts", withFakeSource(ciphertextsNotOpened),
			fails("decrypt-other-code", "the LOW identity", "CANNOT_DECRYPT"),
			fails("streams-plaintext", "changed in its last chunk", "writes no content"),
			fails("writes-then-removes", "the LOW identity", "nothing may be written there"),
			fails("content-in-tmp", "the LOW identity", "in clear")),
		partOf("authorizations", withFakeSource(authorizationsNotTaken),
			fails("no-authorization-signature", "is not the one that signed"),
			fails("any-control", "another appliance_id", "ISSUER_MISMATCH")),
		partOf("sealed", withFakeSource(manifestsAgainstSealed),
			fails("ignores-sealed-digest", "another authorization_digest than the sealed"),
			fails("ignores-sealed-id", "another transfer_id than the sealed"),
			fails("ignores-sealed-route", "a manifest saying LOW for a sealed HIGH")),
		partOf("export", withFakeSource(exportsNotTaken),
			fails("allows-third-entry", "a third entry", "EXPORT_INVALID"),
			fails("follows-export-links", "a link in place of"),
			fails("follows-export-dir-link", "a link to the export")),
		partOf("config", withFakeSource(openerConfigRefused),
			fails("trims-identity", "a line end after the key"),
			fails("any-role", "as --drop-appliance", "CONFIG_INVALID"),
			fails("no-small-order", "of small order"),
			fails("allows-production", "a production drop record"),
			fails("allows-production-control", "a production control record")),
		partOf("output", withFakeSource(openerOutputsRefused),
			fails("accepts-empty-directory", "an empty directory"),
			fails("replaces-output", "a directory with a file"),
			fails("inside-export", "inside --export", "OUTPUT_UNAVAILABLE"),
			fails("makes-parents", "a directory that is not there")),
		partOf("order", withFakeSource(openerOrder),
			fails("package-before-receipt", "a bad receipt and a bad package", "UNTRUSTED_KEY"),
			fails("export-after-output", "a third entry and --out taken", "EXPORT_INVALID"),
			fails("production-before-config", "a bad identity file and a production record", "CONFIG_INVALID")),
	)
}
