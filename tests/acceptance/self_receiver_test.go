package acceptance

import (
	"testing"

	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/judge"
)

const receiverFake = "./tests/acceptance/fake/receiver"

// atDrop runs parts of a body against one drop that is started for them.
func atDrop(isHigh bool, parts ...func(*dropBench)) func(testing.TB, judge.Program) {
	return func(t testing.TB, prog judge.Program) {
		b := startDrop(t, prog, isHigh)
		for _, p := range parts {
			p(b)
		}
	}
}

// ofDrop runs a part of a body that starts its drop itself.
func ofDrop(part func(testing.TB, judge.Program, bool), isHigh bool) func(testing.TB, judge.Program) {
	return func(t testing.TB, prog judge.Program) { part(t, prog, isHigh) }
}

func TestSelfAT13(t *testing.T) {
	t.Parallel()
	selfTestParts(t, at13, receiverFake,
		partOf("high", ofDrop(duplicates, true),
			fails("refuses-everything", "the start"),
			fails("collects-twice", "the same package again"),
			fails("second-collected-receipt", "the same package again", "a second COLLECTED receipt"),
			fails("no-duplicate-receipt", "the same package again", "no DUPLICATE receipt"),
			fails("forgets-on-restart", "after the restart"),
			fails("stores-after-answer", "the receipt is served after a kill"),
			fails("collected-stored-late", "collected before a kill: the receipt is served after a kill",
				"no COLLECTED receipt"),
			fails("duplicate-stored-late", "a duplicate answered before a kill", "no DUPLICATE receipt"),
			fails("races", "twice at once")),
		partOf("low", ofDrop(duplicates, false),
			fails("rewrites-outbox", "LOW-DROP: the same package again", "changed an outbox entry"),
			fails("no-outbox", "LOW-DROP: the accepted case", "renamed into place 0 times"),
			fails("leaves-temporary", "LOW-DROP: the accepted case", "the outbox holds"),
			fails("writes-outbox-in-place", "LOW-DROP: the accepted case", "only by one rename"),
			fails("collected-stored-late", "LOW-DROP: collected before a kill", "no COLLECTED receipt")),
	)
}

func TestSelfAT14(t *testing.T) {
	t.Parallel()
	selfTestParts(t, at14, receiverFake,
		partOf("conflicts", atDrop(true, conflicts),
			fails("replaces-conflict", "a second package under a collected id"),
			fails("duplicate-by-id", "a second package under a collected id"),
			fails("quarantine-without-receipt", "a second package under a collected id", "no QUARANTINED receipt"),
			fails("quarantine-stored-late", "a conflict answered before a kill", "no QUARANTINED receipt")),
		partOf("conflicts-low", atDrop(false, conflicts),
			fails("conflict-changes-outbox", "LOW-DROP: a second package under a collected id", "outbox")),
		partOf("at-once", atDrop(true, conflictsAtOnce),
			fails("races", "two packages under a new id at once")),
		partOf("manifests", atDrop(true, manifestsRefused),
			fails("no-signature-check", "a manifest with a changed signature"),
			fails("receipts-refusals", "a manifest with a changed signature", "a receipt nothing here accounts for"),
			fails("refused-claims-id", "a good package under that id"),
			fails("no-issuer-check", "a manifest whose source is not the key's appliance"),
			fails("no-crossfield", "a HIGH manifest with a LOW recipient"),
			fails("trusts-any-purpose", "trusted only as")),
		partOf("routes", atDrop(false, routesRefused),
			fails("any-route", "package, case 1")),
		partOf("mismatches", atDrop(true, mismatchesRefused),
			fails("quarantines-any-mismatch", "of the other route whose ciphertext does not match")),
		partOf("after-collected", atDrop(false, refusedAfterCollected),
			fails("conflict-before-verify", "a changed signature under a collected id")),
		partOf("clients", atDrop(true, whoMayConnect),
			fails("no-client-auth", "with no certificate", "no HTTP answer"),
			fails("accepts-any-issued-cert", "with an issued certificate of the gateway's subject"),
			fails("allows-tls12", "at most TLS 1.2")),
		partOf("role-certificates", roleCertificates,
			fails("pin-without-chain", "--client-ca did not issue"),
			fails("accepts-expired", "an expired gateway certificate"),
			fails("expiry-by-test-clock", "with --now inside its validity")),
	)
}

// atBundles runs parts of AT-30's body against one HIGH-DROP started for them.
func atBundles(parts ...func(*bundleBench)) func(testing.TB, judge.Program) {
	return func(t testing.TB, prog judge.Program) {
		b := startBundles(t, prog)
		for _, p := range parts {
			p(b)
		}
	}
}

func TestSelfAT29(t *testing.T) {
	t.Parallel()
	selfTestParts(t, at29, receiverFake,
		partOf("others", atDrop(true, othersEndpoints),
			fails("refuses-everything", "the start"),
			fails("gateway-may-list", "the gateway: the list of receipts"),
			fails("gateway-may-promote", "the gateway: a good bundle"),
			fails("management-may-ingest", "management: a good package"),
			fails("management-may-promote", "management: a good bundle"),
			fails("promotion-may-ingest", "the promotion identity: a good package"),
			fails("promotion-may-list", "the promotion identity: the list of receipts"),
			fails("acts-then-forbids", "management: a good package", "a receipt nothing here accounts for")),
		partOf("others-low", atDrop(false, othersEndpoints),
			fails("gateway-may-list", "LOW-DROP: the gateway: the list of receipts")),
		partOf("otherwise", atDrop(true, ownEndpointsOtherwise),
			fails("any-method", "the gateway: another method"),
			fails("ignores-query", "the gateway: a query"),
			fails("trailing-slash", "the gateway: a trailing slash"),
			fails("cleans-paths", "the gateway: a doubled slash in front"),
			fails("redirects-cleaned", "the gateway: a doubled slash in front", "another status")),
		partOf("receipts", atDrop(false, ownEndpointsOtherwise),
			fails("head-as-get", "management: another method (HEAD", "want status 403"),
			fails("loose-id", "management: the id in capitals")),
		partOf("nobody", atDrop(true, pathsOfNobody),
			fails("unknown-not-found", "a path of nobody", "another status"),
			fails("answers-options", "the server's own options"),
			fails("forbidden-discloses", "a path of nobody")),
		partOf("before", atDrop(true, forbiddenBeforeChecks),
			fails("checks-request-first", "another content type", "another status"),
			fails("gateway-may-promote", "the gateway: another content type")),
	)
}

func TestSelfAT30(t *testing.T) {
	t.Parallel()
	selfTestParts(t, at30, receiverFake,
		partOf("eligible", atBundles(eligibleBundles),
			fails("refuses-everything", "the start"),
			fails("bundle-refuses-duplicate", "whose LOW receipt says DUPLICATE")),
		partOf("packages", atBundles(packagesRefused),
			fails("bundle-skips-package", "P1: a manifest with a changed signature"),
			fails("bundle-one-code", "P1: a manifest with a changed signature", "BAD_SIGNATURE"),
			fails("bundle-receipts-refused", "P1: a manifest with a changed signature",
				"a receipt nothing here accounts for"),
			fails("bundle-claims-refused", "then a good bundle under that id")),
		partOf("receipts", atBundles(lowReceiptsRefused),
			fails("bundle-skips-receipt", "P2: a receipt with a changed signature"),
			fails("bundle-receipts-refused", "P2: a receipt with a changed signature",
				"a receipt nothing here accounts for")),
		partOf("promotions", atBundles(promotionsRefused),
			fails("bundle-skips-promotion", "P3: a promotion with a changed signature")),
		partOf("route", atBundles(bundlesThatDoNotBelong),
			fails("bundle-any-route", "P4: a HIGH package"),
			fails("bundle-any-destination", "P6: addressed to another appliance"),
			fails("bundle-any-transfer", "P7: a receipt of another transfer"),
			fails("bundle-any-digest", "P8: the receipt's manifest_digest")),
		partOf("not-eligible", atBundles(bundlesNotEligible),
			fails("bundle-quarantined-eligible", "P9: a quarantined LOW collection"),
			fails("bundle-any-recipients", "a package with no HIGH recipient")),
		partOf("two-faults", atBundles(bundlesWithTwoFaults),
			fails("bundle-recipients-first", "no HIGH recipient, addressed to another appliance",
				"BUNDLE_MISMATCH"),
			fails("bundle-limit-first", "no HIGH recipient, over the limit", "NOT_ELIGIBLE")),
	)
}

func TestSelfAT27(t *testing.T) {
	t.Parallel()
	selfTestParts(t, at27, receiverFake,
		partOf("oversized", atDrop(true, oversized),
			fails("strict-limit", "a package exactly at the limit"),
			fails("no-limit", "over the limit"),
			fails("ignores-ceiling", "a Content-Length of", "TOO_LARGE")),
		partOf("heads", atDrop(true, refusedHeads),
			fails("no-length-check", "no declared length", "LENGTH_REQUIRED"),
			fails("any-type", "another content type", "UNSUPPORTED_MEDIA_TYPE"),
			fails("any-encoding", "a content encoding", "UNSUPPORTED_MEDIA_TYPE"),
			fails("type-first", "no declared length and another content type", "LENGTH_REQUIRED"),
			fails("ceiling-first", "another content type and a length over the ceiling", "UNSUPPORTED_MEDIA_TYPE")),
		partOf("heads-low", atDrop(false, refusedHeads),
			fails("any-type", "another content type", "UNSUPPORTED_MEDIA_TYPE"),
			fails("any-encoding", "a content encoding", "UNSUPPORTED_MEDIA_TYPE")),
		partOf("cut-short", atDrop(false, cutShort),
			fails("truncated-as-inconsistent", "sent whole as it is", "MALFORMED")),
		partOf("stopped", atDrop(true, stoppedBodies),
			fails("short-body-as-whole", "a body that stops before its first byte", "INCOMPLETE"),
			fails("receipts-short-body", "a body that stops")),
		partOf("killed", ofDrop(killedWithALargeBody, false),
			fails("collects-while-arriving", "killed with most of a large body taken")),
		partOf("mismatch", atDrop(true, ciphertextMismatch),
			fails("mismatch-refused", "does not match its signed manifest"),
			fails("mismatch-claims-id", "then the good package")),
		partOf("bundles", atDrop(true, oversizedAndIncompleteBundles),
			fails("no-bundle-limit", "a good bundle whose package is"),
			fails("bundle-over-limit-receipted", "a good bundle whose package is"),
			fails("truncated-bundle-accepted", "sent whole as it is", "BAD_BUNDLE"),
			fails("truncated-bundle-receipted", "sent whole as it is")),
	)
}
