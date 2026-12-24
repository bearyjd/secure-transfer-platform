package acceptance

import (
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/judge"
	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/records"
)

// Test_AT_26: SOURCE rejects an invalid or over-limit transfer
// (docs/ACCEPTANCE.md section 10, through the real clapet-sim). An
// authorization that does not verify or is out of its window, a validity longer
// than the policy's, a file over the configured limit, an appliance, key,
// policy or directory SOURCE cannot use, and every send of a production
// appliance are refused with their codes, and nothing is written.
//
// That a production SOURCE sends nothing is a proposal that nobody has approved
// (docs/requests/T-006.md, item 7), and which keys SOURCE accepts is a
// cryptographic choice that needs a person (items 3 and 5).
func Test_AT_26(t *testing.T) {
	t.Parallel()
	at26(t, judge.Build(t, sourcePackage))
}

func at26(t testing.TB, prog judge.Program) {
	acceptedAndOverTheLimit(t, prog)
	onTheClockOfTheSystem(t, prog)
	badAuthorizations(t, prog)
	validityOverThePolicy(t, prog)
	productionAppliance(t, prog)
	unusableAppliance(t, prog)
	unusableSigningKey(t, prog)
	missingDirectories(t, prog)
}

// limitOfAT26 is a configured limit below the parser ceiling and over 65536.
const limitOfAT26 = uint64(200_000)

// acceptedAndOverTheLimit: the configured limit holds for the file, before
// anything is encrypted, and for the package.
func acceptedAndOverTheLimit(t testing.TB, prog judge.Program) {
	t.Helper()
	b := newSourceBench(t, prog)
	b.limit = limitOfAT26
	var sent []parcelOut
	for _, route := range []string{high, low} {
		label := "a file 65536 bytes under the limit, " + route
		p := b.holding(b.record(label, route), b.content(label, int(limitOfAT26)-65536))
		b.sourceAccepts(label, b.sourceSending(p), p)
		sent = append(sent, p)
		for _, c := range []struct {
			label, code string
			length      int
		}{
			{"a file one byte over the limit", "CONTENT_OVER_LIMIT", int(limitOfAT26) + 1},
			{"a file ten times the limit", "CONTENT_OVER_LIMIT", 10 * int(limitOfAT26)},
			{"a file exactly as long as the limit", "PACKAGE_OVER_LIMIT", int(limitOfAT26)},
		} {
			label := c.label + ", " + route
			over := b.holding(b.record(label, route), b.content(label, c.length))
			b.sourceRefuses(label, b.sourceSending(over), c.code)
			// The refused send used nothing up.
			small := b.holding(over.auth, b.content(label+" again", contentLength))
			b.sourceAccepts(label+": the same authorization with a smaller file", b.sourceSending(small), small)
		}
		empty := b.holding(b.record("an empty file "+route, route), []byte{})
		b.sourceRefuses("an empty file, "+route, b.sourceSending(empty), "CONTENT_EMPTY")
		absent := b.sourceParcel("a name that is not there "+route, route)
		there := absent.item
		absent.item = "not-there.bin"
		b.sourceRefuses("a name that is not there, "+route, b.sourceSending(absent), "NO_INPUT")
		absent.item = there
		b.sourceAccepts("the same authorization with the file, "+route, b.sourceSending(absent), absent)
	}
	b.sourceStatus("the files within the limit")
	b.crosses("the files within the limit", sent...)
}

// onTheClockOfTheSystem: without --now the system clock is the time.
func onTheClockOfTheSystem(t testing.TB, prog judge.Program) {
	t.Helper()
	b := newSourceBench(t, prog)
	always := ordinaryPolicy()
	for _, route := range []string{high, low} {
		always = always.with(route, func(r *sourceRule) { r.maxValidity = records.MaxTime })
	}
	auth := b.record("valid at every date", high)
	auth.IssuedAt, auth.ExpiresAt = 0, records.MaxTime
	p := b.holding(auth, b.content("valid at every date", contentLength))
	c := b.sourceSending(p)
	c.rules, c.now = always, nil
	b.sourceAccepts("without --now", c, p)
	b.toSent(p)
	c = b.retrying(p)
	c.rules, c.now = always, nil
	b.sourceAccepts("without --now: retry", c, p)
	// The window of the other cases is long past.
	past := b.sourceParcel("long expired", low)
	c = b.sourceSending(past)
	c.now = nil
	b.sourceRefuses("without --now, an authorization long expired", c, "EXPIRED")
}

// badAuthorizations: nothing is sent for an authorization that does not verify
// or is not valid now, and the good one is then accepted.
func badAuthorizations(t testing.TB, prog judge.Program) {
	t.Helper()
	newSourceBench(t, prog).sourceSends("the accepted case", high)
	for i, c := range []struct {
		label, code string
		spoil       func(b *sourceBench, p parcelOut, call *sourceCall)
	}{
		{"a payload byte changed", "BAD_SIGNATURE", func(_ *sourceBench, p parcelOut, call *sourceCall) {
			call.authorization = changedPayload(t, p)
		}},
		{"a byte appended", "MALFORMED", func(_ *sourceBench, p parcelOut, call *sourceCall) {
			call.authorization = joined(p.envelope, []byte{0})
		}},
		{"a key that is not trusted", "UNTRUSTED_KEY", func(_ *sourceBench, p parcelOut, call *sourceCall) {
			call.authorization = p.auth.Signed(records.NewSigningKey(t))
		}},
		{"a trusted key of another appliance than issuer", "ISSUER_MISMATCH",
			func(b *sourceBench, p parcelOut, call *sourceCall) { call.authorization = p.auth.Signed(b.second.key) }},
		{"now = expires_at", "EXPIRED", func(_ *sourceBench, p parcelOut, call *sourceCall) {
			call.now = seconds(p.auth.ExpiresAt)
		}},
		{"now = issued_at - 1", "NOT_YET_VALID", func(_ *sourceBench, p parcelOut, call *sourceCall) {
			call.now = seconds(p.auth.IssuedAt - 1)
		}},
	} {
		route := []string{high, low}[i%2]
		b := newSourceBench(t, prog)
		p := b.sourceParcel(c.label, route)
		call := b.sourceSending(p)
		c.spoil(b, p, &call)
		// With nothing sent yet, status lists nothing.
		b.refusesOnly(c.label, call, c.code)
		b.sourceStatus(c.label + ": nothing is listed")
		b.sourceAccepts(c.label+": the good authorization", b.sourceSending(p), p)
		b.sourceStatus(c.label + ": then the good one")
	}

	// The valid moments of the window are accepted.
	b := newSourceBench(t, prog)
	for _, c := range []struct {
		label string
		now   func(a records.Authorization) uint64
	}{
		{"now = issued_at", func(a records.Authorization) uint64 { return a.IssuedAt }},
		{"now = expires_at - 1", func(a records.Authorization) uint64 { return a.ExpiresAt - 1 }},
	} {
		p := b.sourceParcel(c.label, low)
		call := b.sourceSending(p)
		call.now = seconds(c.now(p.auth))
		b.sourceAccepts(c.label, call, p)
	}
	// An authorization file of 1025 bytes.
	taken := b.sendsTaken("a transfer before the long files", high)
	long := func(envelope []byte) []byte {
		return joined(envelope, make([]byte, records.AuthorizationLimit+1-len(envelope)))
	}
	p := b.sourceParcel("a long authorization", high)
	send := b.sourceSending(p)
	send.authorization = long(p.envelope)
	b.sourceRefuses("an authorization file of 1025 bytes: send", send, "TOO_LARGE")
	retry := b.retrying(taken)
	retry.authorization = long(taken.envelope)
	b.sourceRefuses("an authorization file of 1025 bytes: retry", retry, "TOO_LARGE")
}

// validityOverThePolicy: a validity longer than the policy's is not released.
func validityOverThePolicy(t testing.TB, prog judge.Program) {
	t.Helper()
	b := newSourceBench(t, prog)
	for _, route := range []string{high, low} {
		rules := ordinaryPolicy().with(route, func(r *sourceRule) { r.maxValidity = 2 * window })
		longer := b.record("a second too long "+route, route)
		longer.ExpiresAt++
		p := b.holding(longer, b.content("a second too long", contentLength))
		c := b.sourceSending(p)
		c.rules = rules
		b.sourceRefuses("a validity a second over max_validity_seconds, "+route, c, "VALIDITY_TOO_LONG")
		exact := b.sourceParcel("exactly the longest "+route, route)
		c = b.sourceSending(exact)
		c.rules = rules
		b.sourceAccepts("a validity exactly max_validity_seconds, "+route, c, exact)
	}
}

// productionAppliance: a production SOURCE sends nothing, and takes no test
// flag.
func productionAppliance(t testing.TB, prog judge.Program) {
	t.Helper()
	b := newSourceBench(t, prog)
	taken := b.sendsTaken("a transfer by a test appliance", high)
	inProduction := func(c sourceCall) sourceCall {
		c.config.Environment = records.Production
		return c
	}
	other := b.sourceParcel("another authorization", low)
	for _, c := range []sourceCall{b.retrying(taken), b.sourceSending(other)} {
		without := inProduction(c)
		without.now = nil
		b.sourceRefuses("a production appliance without --now: "+c.command, without, "TEST_POLICY_REFUSED")
		b.sourceRefuses("a production appliance with --now: "+c.command, inProduction(c), "TEST_CLOCK_REFUSED")
		for _, point := range []string{crashRecorded, crashWritten} {
			hooked := without
			hooked.crashAt = point
			// Refused, so the program is not killed.
			b.sourceRefuses("a production appliance with --crash-at "+point+": "+c.command, hooked, "TEST_HOOK_REFUSED")
		}
	}
	b.sourceAccepts("the test appliance again: retry", b.retrying(taken), taken)
	b.sourceAccepts("the test appliance again: send", b.sourceSending(other), other)
}

// smallOrderKey is the encoding of the identity point, an Ed25519 public key of
// order one.
func smallOrderKey() []byte {
	key := make([]byte, 32)
	key[0] = 1
	return key
}

// unusableAppliance: an appliance file SOURCE cannot use refuses every command.
func unusableAppliance(t testing.TB, prog judge.Program) {
	t.Helper()
	b := newSourceBench(t, prog)
	taken := b.sendsTaken("the accepted case", high)
	// every refuses a send, a retry and a status, each changed in one way.
	every := func(label string, change func(c *sourceCall)) {
		t.Helper()
		p := b.sourceParcel(label, low)
		for _, c := range []sourceCall{b.sourceSending(p), b.retrying(taken), b.asking()} {
			change(&c)
			b.sourceRefuses(label+": "+c.command, c, "CONFIG_INVALID")
		}
	}
	every("an --appliance that is not there", func(c *sourceCall) {
		c.appliancePath = filepath.Join(b.keys, "no-appliance.cbor")
	})
	every("an --appliance that is not a record", func(c *sourceCall) { c.appliance = []byte("not a record") })
	every("an --appliance that is another record", func(c *sourceCall) { c.appliance = taken.envelope })
	every("an --appliance with a byte appended", func(c *sourceCall) {
		c.appliance = joined(c.config.Bytes(), []byte{0})
	})
	control := records.Appliance{
		ID: sourceID, Role: records.Control, Environment: records.Test, MaxPackageSize: usualLimit,
		Keys: []records.KeyEntry{records.OwnKey(records.AuthorizationSigning, b.control.key.Public)},
		Trusted: []records.TrustEntry{
			records.Trusted("high-drop-01", records.ReceiptSigningHigh, b.second.key.Public),
		},
	}
	every("an --appliance of the role CONTROL", func(c *sourceCall) { c.appliance = control.Bytes() })
	gateway := records.Appliance{
		ID: sourceID, Role: records.HighGateway, Environment: records.Test, MaxPackageSize: usualLimit,
		Trusted: []records.TrustEntry{records.Trusted(sourceID, records.ManifestSigning, b.signer.Public)},
	}
	every("an --appliance of the role HIGH-GATEWAY", func(c *sourceCall) { c.appliance = gateway.Bytes() })
	beside := func(label, appliance, purpose string, key []byte) {
		t.Helper()
		every(label, func(c *sourceCall) {
			c.config.Trusted = append(c.config.Trusted, records.Trusted(appliance, purpose, key))
		})
	}
	beside("a trusted authorization-signing key of small order beside the good ones",
		"control-03", records.AuthorizationSigning, smallOrderKey())
	beside("an all-zero recipient-high key beside a good one", "recipient-high-09", records.RecipientHigh,
		make([]byte, 32))
	beside("an all-zero recipient-low key beside a good one", "recipient-low-09", records.RecipientLow,
		make([]byte, 32))
}

// unusableSigningKey: send signs with one of the appliance's own manifest keys
// and no other.
func unusableSigningKey(t testing.TB, prog judge.Program) {
	t.Helper()
	b := newSourceBench(t, prog)
	b.sourceSends("the accepted case", high)
	seed := b.signer.Seed()
	for _, c := range []struct {
		label string
		key   []byte
	}{
		{"of 31 bytes", seed[:31]},
		{"of 33 bytes", joined(seed, []byte{0})},
		{"of 33 bytes, a newline after the seed", joined(seed, []byte("\n"))},
		{"in hexadecimal", []byte(hex.EncodeToString(seed))},
		{"empty", []byte{}},
		{"a seed that is not the appliance's", records.NewSigningKey(t).Seed()},
		{"the seed of a trusted authorization key", b.control.key.Seed()},
	} {
		p := b.sourceParcel("a signing key "+c.label, low)
		call := b.sourceSending(p)
		call.key = c.key
		b.sourceRefuses("a signing key file "+c.label, call, "CONFIG_INVALID")
		b.sourceAccepts("a signing key file "+c.label+": the same send with the key", b.sourceSending(p), p)
	}
	p := b.sourceParcel("no signing key", high)
	call := b.sourceSending(p)
	call.keyPath = filepath.Join(b.keys, "no-key")
	b.sourceRefuses("a signing key file that is not there", call, "CONFIG_INVALID")

	// With two of its own, either signs.
	second := records.NewSigningKey(t)
	call = b.sourceSending(p)
	call.config.Keys = append(call.config.Keys, records.OwnKey(records.ManifestSigning, second.Public))
	call.signer = second
	b.sourceAccepts("the second of two manifest keys", call, p)
}

// missingDirectories: SOURCE makes none of the directories it is given.
func missingDirectories(t testing.TB, prog judge.Program) {
	t.Helper()
	b := newSourceBench(t, prog)
	taken := b.sendsTaken("the accepted case", high)
	stateFile := filepath.Join(b.root, "state-file")
	b.sourceWrite(stateFile, []byte("not a directory"))
	for _, state := range []string{filepath.Join(b.root, "state-missing"), stateFile} {
		label := "--state " + filepath.Base(state)
		p := b.sourceParcel(label, high)
		for _, c := range []sourceCall{b.sourceSending(p), b.retrying(taken), b.asking()} {
			c.state = state
			b.sourceRefuses(label+": "+c.command, c, "STATE_UNAVAILABLE")
		}
		if info, ok := b.exists(state); ok && (state != stateFile || !info.Mode().IsRegular()) {
			t.Fatalf("%s: the run made it", label)
		}
	}
	ingestFile := filepath.Join(b.root, "ingest-file")
	b.sourceWrite(ingestFile, []byte("not a directory"))
	for _, ingest := range []string{filepath.Join(b.root, "no-ingest"), ingestFile} {
		label := "--ingest " + filepath.Base(ingest)
		p := b.sourceParcel(label, low)
		c := b.sourceSending(p)
		c.ingest = ingest
		b.sourceRefuses(label+": send", c, "INGEST_UNAVAILABLE")
		b.sourceAccepts(label+": the same send with the directory", b.sourceSending(p), p)
	}
	if _, err := os.Lstat(filepath.Join(b.root, "no-ingest")); err == nil {
		t.Fatalf("--ingest no-ingest: a run made it")
	}
}
