package acceptance

import "testing"

const controlFake = "./tests/acceptance/fake/control"

func TestSelfAT18(t *testing.T) {
	t.Parallel()
	selfTestParts(t, at18, controlFake,
		partOf("receipts", receiptsRefused,
			fails("refuses-everything", "the accepted case"),
			fails("wrong-position", "the accepted case"),
			fails("forgets-receipts", "the accepted case"),
			fails("no-signature-check", "a payload byte changed"),
			fails("trusts-any-key", "a key CONTROL does not trust"),
			fails("no-issuer-check", "a LOW receipt key signing a HIGH receipt"),
			fails("accepts-unknown", "an id never issued"),
			fails("no-authorization-check", "another authorization's digest"),
			fails("no-route-check", "PROMOTED for a HIGH authorization"),
			fails("records-refused", "the state is unchanged"),
			fails("unsorted-status", "status"),
			fails("unsorted-sync", "several good receipts"),
			fails("replaces-on-sync", "status"),
			fails("low-no-signature-check", "a LOW receipt with a payload byte changed"),
			fails("low-trusts-any-key", "a LOW receipt by a key CONTROL does not trust"),
			fails("low-no-issuer-check", "a HIGH receipt key signing a LOW receipt"),
			fails("low-accepts-unknown", "a LOW receipt for an id never issued"),
			fails("low-no-authorization-check", "another authorization's digest on a LOW receipt")),
		partOf("servers", serversRefused,
			fails("trusts-ca-only", "another certificate than --server-cert"),
			fails("no-ca-check", "not issued by --server-ca"),
			fails("no-host-check", "for another address"),
			fails("no-expiry-check", "an expired --server-cert"),
			fails("allows-tls12", "at most TLS 1.2"),
			fails("untrusted-as-unavailable", "SERVER_UNTRUSTED"),
			fails("failed-sync-reconciles", "the state is unchanged"),
			fails("asks-twice", "sync made 2 request(s)")),
		partOf("answers", answersRefused,
			fails("accepts-503", "status 503 with a good list"),
			fails("follows-redirect", "a redirect"),
			fails("accepts-extra-member", "a good receipt beside an added member"),
			fails("acks-text-plain", "a good list as text/plain"),
			fails("accepts-unpadded", "base64 without its padding"),
			fails("records-bad-response", "the state is unchanged")),
		partOf("disagreeing", receiptsThatDisagree,
			fails("no-conflict", "differ in ciphertext_digest, in one answer"),
			fails("ignores-ciphertext-conflict", "differ in ciphertext_digest"),
			fails("ignores-manifest-conflict", "differ in manifest_digest"),
			fails("conflict-by-time", "differ in received_at alone"),
			fails("conflict-within-one-sync", "the second served later")),
	)
}

func TestSelfAT25(t *testing.T) {
	t.Parallel()
	selfTestParts(t, at25, controlFake,
		partOf("unconfirmed", nothingButReceipts,
			fails("time-reconciles", "with no receipt"),
			fails("issue-submits", "with no receipt"),
			fails("accepts-unsigned", "a submission record saying CDS_SUBMITTED"),
			fails("failed-sync-reconciles", "after syncs that failed"),
			fails("records-bad-response", "after syncs that failed")),
		partOf("states", statesFromReceipts,
			fails("low-reconciles", "a LOW receipt"),
			fails("duplicate-reconciles", "a HIGH receipt DUPLICATE"),
			fails("quarantine-reconciles", "a HIGH receipt QUARANTINED"),
			fails("quarantine-wins", "collected and quarantined at HIGH")),
		partOf("later", laterReceipts,
			fails("latest-wins", "after RECONCILED, a HIGH transfer served a HIGH receipt QUARANTINED"),
			fails("duplicate-reconciles", "a LOW transfer served a HIGH receipt DUPLICATE")),
		partOf("served-again", receiptsServedAgain,
			fails("faults-on-recorded", "the first receipt served again", "exit status"),
			fails("refuses-recorded", "the first receipt served again", "RECORDED"),
			fails("conflicts-on-recorded", "the first receipt served again", "status"),
			fails("numbers-new-receipts", "a LOW receipt after a recorded one", "position"),
			fails("faults-on-twice", "a new receipt twice in one answer", "exit status")),
	)
}
