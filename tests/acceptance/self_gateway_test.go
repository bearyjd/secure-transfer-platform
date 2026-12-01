package acceptance

import (
	"testing"

	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/judge"
	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/records"
)

const gatewayFake = "./tests/acceptance/fake/gateway"

// atRole runs a part of a body for one gateway's role.
func atRole(part func(testing.TB, judge.Program, string), role string) func(testing.TB, judge.Program) {
	return func(t testing.TB, prog judge.Program) { part(t, prog, role) }
}

func TestSelfAT09(t *testing.T) {
	t.Parallel()
	selfTestParts(t, at09, gatewayFake,
		partOf("high", atRole(wrongGateway, records.HighGateway),
			fails("refuses-everything", "the accepted case"),
			fails("ignores-route", "package", "WRONG_ROUTE"),
			fails("sends-wrong-route-later", "the run after"),
			fails("trusts-name", "under another id's name", "ID_MISMATCH"),
			fails("id-after-route", "another route's package under another name"),
			fails("keeps-in-spool", "is still in the spool"),
			fails("unsorted", "status", "line.acknowledged[0]")),
		partOf("low", atRole(wrongGateway, records.LowGateway),
			fails("ignores-route", "LOW-GATEWAY: a HIGH package", "WRONG_ROUTE")),
	)
}

func TestSelfAT11(t *testing.T) {
	t.Parallel()
	selfTestParts(t, at11, gatewayFake,
		partOf("intake", atRole(corruptedAtIntake, records.HighGateway),
			fails("no-integrity", "the first byte of the ciphertext changed", "INCONSISTENT"),
			fails("no-signature", "the manifest's signature changed", "BAD_SIGNATURE")),
		partOf("afterwards", atRole(corruptedAfterwards, records.LowGateway),
			fails("conflict-first", "a corrupted copy of an acknowledged package", "INCONSISTENT")),
	)
}

func TestSelfAT16(t *testing.T) {
	t.Parallel()
	selfTestParts(t, at16, gatewayFake,
		partOf("outage", outage,
			fails("drops-pending", "the receiver closes the connection: status"),
			fails("sends-reversed", "one attempt each", "ascending order"),
			fails("resends-held", "the pending one alone is sent again")),
		partOf("servers", atRole(untrustedServers, records.HighGateway),
			fails("trusts-ca-only", "another certificate of the CA"),
			fails("no-ca-check", "not issued by --server-ca"),
			fails("no-host-check", "for another address"),
			fails("no-expiry-check", "an expired --server-cert"),
			fails("expiry-by-test-clock", "with --now inside its validity"),
			fails("allows-tls12", "at most TLS 1.2"),
			fails("untrusted-as-unavailable", "another certificate of the CA", "SERVER_UNTRUSTED")),
		partOf("names-high", atRole(misnamedServers, records.HighGateway),
			fails("no-name-check", "a certificate that names the other drop"),
			fails("any-drop-name", "a certificate that names the other drop"),
			fails("own-name-only", "a certificate that names both drops"),
			fails("refuses-other-only", "a certificate that names no drop"),
			fails("checks-name-after-sending", "names the other drop", "nothing may be sent")),
		partOf("names-low", atRole(misnamedServers, records.LowGateway),
			fails("checks-high-only", "LOW-GATEWAY: a certificate that names the other drop")),
		partOf("answers", doubtfulAnswers,
			fails("retries-in-run", "one upload"),
			fails("follows-redirect", "a redirect"),
			fails("acks-anything", "200 with another package_digest"),
			fails("acks-wrong-digest", "200 with another package_digest"),
			fails("acks-wrong-id", "200 with another transfer_id"),
			fails("acks-any-result", "200 with the result RECEIVED"),
			fails("acks-extra-member", "200 with an added member"),
			fails("acks-text-plain", "200 as text/plain"),
			fails("acks-202", "202 with the body of a 200"),
			fails("holds-any-409", "409 with another package_digest")),
		partOf("held", answersThatHold,
			fails("resends-held", "no later run sends it"),
			fails("holds-any-409", "an exact 409 with INCONSISTENT")),
	)
}

func TestSelfAT28(t *testing.T) {
	t.Parallel()
	selfTestParts(t, at28, gatewayFake,
		partOf("limit", atRole(overTheLimit, records.HighGateway),
			fails("refuses-everything", "the accepted case"),
			fails("no-limit", "one byte over the limit", "PACKAGE_OVER_LIMIT"),
			fails("strict-limit", "exactly at the limit"),
			fails("sends-over-limit-later", "a package one byte over the limit: the run after"),
			fails("over-limit-claims-id", "then a package within the limit under that id")),
		partOf("faulty", atRole(overTheLimitAndFaulty, records.LowGateway),
			fails("limit-after-verify", "over the limit with a changed signature", "PACKAGE_OVER_LIMIT")),
		partOf("away", atRole(overTheLimitWhileAway, records.LowGateway),
			fails("no-limit", "while the receiver is away", "PACKAGE_OVER_LIMIT")),
		partOf("larger", atRole(largerLimit, records.HighGateway),
			fails("fixed-limit", "one byte over the smaller limit")),
	)
}

func TestSelfAT17(t *testing.T) {
	t.Parallel()
	selfTestParts(t, at17, gatewayFake,
		partOf("points", killedAtPoints,
			fails("ignores-crash-flag", "killed at taken", "SIGKILL"),
			fails("exits-instead", "killed at taken", "SIGKILL"),
			fails("speaks-before-crash", "killed at taken", "wrote output"),
			fails("loses-taken", "the run after a kill at taken"),
			fails("recovery-ignores-incoming", "the run after a kill at taken"),
			fails("recovery-quarantines", "the run after a kill at taken"),
			fails("status-hides-quarantine", "a kill at taken with an entry to refuse"),
			fails("queued-in-memory", "killed at queued"),
			fails("sends-before-recording", "killed at queued"),
			fails("forgets-quarantine", "killed at quarantined"),
			fails("records-ack-late", "killed at upload-answered"),
			fails("resends-acked", "a second run after a kill at")),
		partOf("during", killedDuringRequests,
			fails("records-before-answer", "killed while the receiver reads the body: listed in queued"),
			fails("resends-acked", "a second run after: killed while")),
		partOf("unreached", pointsNotReached,
			fails("kills-when-unreached", "does not reach its crash point")),
	)
}
