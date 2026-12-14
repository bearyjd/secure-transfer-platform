package acceptance

import (
	"testing"

	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/judge"
)

// ofExport runs a part of AT-31's body for one drop.
func ofExport(part func(testing.TB, judge.Program, bool), isHigh bool) func(testing.TB, judge.Program) {
	return func(t testing.TB, prog judge.Program) { part(t, prog, isHigh) }
}

func TestSelfAT31(t *testing.T) {
	t.Parallel()
	selfTestParts(t, at31, receiverFake,
		partOf("collected", ofExport(collectedExports, true),
			fails("export-refuses-everything", "the accepted case, while the receiver serves"),
			fails("exports-duplicate", "a package sent twice", "receipt.cose"),
			fails("exports-latest-package", "after a conflict", "RECEIPT_MISMATCH"),
			fails("writes-state", "nothing may be written there"),
			fails("needs-writable-state", "with the state read-only"),
			fails("world-readable", "the accepted case", "mode"),
			fails("extra-file", "the accepted case", "holds"),
			fails("writes-in-place", "the accepted case", "only by one rename"),
			fails("leaves-temporary", "the accepted case", "beside --out are")),
		partOf("collected-low", ofExport(collectedExports, false),
			fails("world-readable", "LOW-DROP: the accepted case", "mode"),
			fails("exports-duplicate", "LOW-DROP: a package sent twice")),
		partOf("promoted", promotedExport,
			fails("route-of-collection", "a promoted package"),
			fails("ingest-as-direct", "a promoted package")),
		partOf("asked", ofExport(exportsRefused, true),
			fails("exports-any-receipt", "an id whose only package was quarantined"),
			fails("any-id", "a transfer id in capitals", "BAD_TRANSFER_ID"),
			fails("any-uuid-version", "not version 7", "BAD_TRANSFER_ID"),
			fails("follows-state-link", "a link to the state")),
		partOf("records", ofExport(exportsRefusedForRecords, true),
			fails("any-role", "CONTROL's record", "CONFIG_INVALID"),
			fails("no-small-order", "of small order"),
			fails("allows-production", "a production record"),
			fails("no-receipt-verify", "the other drop's record"),
			fails("no-package-verify", "another manifest-signing key"),
			fails("transfer-before-production", "a production record and capitals"),
			fails("output-before-state", "no state and --out taken")),
		partOf("output", ofExport(exportOutputsRefused, false),
			fails("accepts-empty-directory", "an empty directory"),
			fails("replaces-output", "a directory with a file"),
			fails("inside-state", "inside --state", "OUTPUT_UNAVAILABLE"),
			fails("makes-parents", "a directory that is not there"),
			fails("writes-before-checks", "nothing may be written there")),
	)
}
