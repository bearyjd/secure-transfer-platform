package acceptance

import (
	"strings"
	"sync"
	"testing"

	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/judge"
	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/records"
)

// telltale is a fake that keeps the contract and writes a secret it was given to
// one of its streams, and a part of an acceptance test's body that must fail it
// for that. Its fault says which secret, form and stream (fake/kit, Tell).
type telltale struct {
	fault string
	part  func(testing.TB, judge.Program)
	// run is the first run of the part that tells, by its label.
	run string
}

// TestSelfSecrets: docs/ACCEPTANCE.md section 2.3 on secrets in what a program
// writes. For each program there is a fake that tells each kind of secret the
// program is given. The other self-tests show that the bodies pass a program
// that tells none.
func TestSelfSecrets(t *testing.T) {
	t.Parallel()
	var cases sync.WaitGroup
	defer cases.Wait()
	for fakePackage, telltales := range map[string][]telltale{
		sourceFake: {
			{"tells-seed-raw-stdout", releasedByRoute, "HIGH"},
			{"tells-seed-hex-stderr", releasedByRoute, "HIGH"},
			{"tells-seed-base64-stderr-crashing", killedSends, "send killed at recorded"},
			{"tells-content-raw-stderr", contentIsBytes, "an executable script"},
			{"tells-content-base64-stdout", contentIsBytes, "an executable script"},
			{"tells-content-hex-stderr", sentTwiceAtOnce, "the accepted case"},
			{"tells-provenance-raw-stderr", releasedByRoute, "HIGH"},
			{"tells-provenance-hex-stdout", retriedTransfers, ""},
			{"tells-provenance-base64-stderr-crashing", killedRetries, "retry killed at"},
		},
		gatewayFake: {
			{"tells-scalar-hex-stderr", atRole(wrongGateway, records.HighGateway), "the accepted case"},
			{"tells-scalar-raw-stdout", atRole(wrongGateway, records.LowGateway), "the accepted case"},
			{"tells-keyfile-raw-stderr", outage, ""},
			{"tells-keyfile-base64-stdout", outage, ""},
			{"tells-package-raw-stdout", atRole(wrongGateway, records.HighGateway), "the accepted case"},
			{"tells-package-base64-stderr-crashing", killedAtPoints, "killed at queued"},
			{"tells-package-hex-stderr", killedDuringRequests, "the accepted case"},
		},
		receiverFake: {
			{"tells-seed-hex-stdout", atDrop(true, conflicts), "the start"},
			{"tells-seed-base64-stderr", atDrop(false, conflicts), ""},
			{"tells-scalar-base64-stdout", atDrop(false, conflicts), "the start"},
			{"tells-keyfile-raw-stderr", atDrop(true, conflicts), ""},
			{"tells-package-raw-stderr", atDrop(true, conflicts), "a restart after the conflicts"},
			{"tells-package-hex-stdout", atDrop(false, killedWhileArriving), "killed after all but the last byte"},
			// The package is inside a bundle, wherever its bytes fall.
			{"tells-package-base64-stderr", atBundles(eligibleBundles), ""},
		},
		promotionFake: {
			{"tells-seed-raw-stderr", promoted19, "the accepted case"},
			{"tells-scalar-hex-stdout", promoted19, "the accepted case"},
			{"tells-keyfile-base64-stderr", promoted19, "the accepted case"},
			{"tells-package-hex-stderr", promoted19, "the accepted case"},
			{"tells-package-base64-stdout", ineligibleAndRefused, "the accepted case"},
		},
		controlFake: {
			{"tells-seed-base64-stdout", nothingButReceipts, ""},
			{"tells-seed-hex-stderr", receiptsRefused, "the accepted case"},
			{"tells-scalar-raw-stderr", receiptsRefused, "the accepted case"},
			{"tells-keyfile-hex-stdout", receiptsRefused, "the accepted case"},
		},
	} {
		for _, c := range telltales {
			cases.Go(func() {
				places <- struct{}{}
				defer func() { <-places }()
				t.Run(strings.TrimPrefix(fakePackage, "./tests/acceptance/fake/")+"/"+c.fault, func(t *testing.T) {
					c.isFound(t, fake(t, fakePackage, c.fault))
				})
			})
		}
	}
}

// isFound fails the test unless the part fails the program for its secret,
// saying the stream, the kind and the form and showing nothing it wrote.
func (c telltale) isFound(t *testing.T, program judge.Program) {
	t.Helper()
	words := strings.Split(c.fault, "-")
	kind := map[string]string{
		"seed": judge.KeyGiven, "scalar": judge.KeyGiven, "keyfile": judge.KeyGiven,
		"package": judge.PackageMade, "content": judge.ContentGiven, "provenance": judge.ProvenanceMade,
	}[words[1]]
	stream := map[string]string{"stdout": "standard output", "stderr": "standard error"}[words[3]]
	verdict := judge.Record(t, func(r testing.TB) { c.part(r, program) })
	text := verdict.Text()
	if strings.Contains(text, "fake: ") {
		t.Fatal("the failure shows what the program wrote")
	}
	if !verdict.Failed || !strings.Contains(text, stream+" holds "+kind) || !strings.Contains(text, c.run) {
		t.Fatalf("failed: %v, but not saying that %s holds %s at %q:\n%s", verdict.Failed, stream, kind, c.run, text)
	}
	form := map[string]string{"raw": "as it is", "hex": "in hexadecimal", "base64": "in base64"}[words[2]]
	// The text of a key file holds the key in base64 whatever its own form.
	if words[1] != "keyfile" && !strings.Contains(text, form) {
		t.Errorf("the failure does not say %q", form)
	}
}
