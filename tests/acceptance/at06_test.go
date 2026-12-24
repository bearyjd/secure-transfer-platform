package acceptance

import (
	"fmt"
	"os"
	"slices"
	"testing"

	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/judge"
	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/records"
)

// Test_AT_06: unauthorized replay is rejected (docs/ACCEPTANCE.md section 10,
// accepted cases through the real clapet-sim). A used transfer id is refused by
// send whatever else is the same, and retry writes only the recorded package of
// the recorded envelope, while the authorization is valid, the policy releases
// it, it is current, it has an attempt left and the CDS has not rejected it.
//
// What separates a replay from an authorized retry is a proposal that nobody has
// approved (docs/requests/T-006.md, items 1 and 2; D-11), and which keys a
// retry may go to is a cryptographic choice that needs a person.
func Test_AT_06(t *testing.T) {
	t.Parallel()
	at06(t, judge.Build(t, sourcePackage))
}

func at06(t testing.TB, prog judge.Program) {
	replayedSends(t, prog)
	usedBySpool(t, prog)
	sentTwiceAtOnce(t, prog)
	retriesBeyondAttempts(t, prog)
	retriesNotReleased(t, prog)
	retriesOfStalePackages(t, prog)
	retriesWithKeysRemoved(t, prog)
	retriesOfRejected(t, prog)
}

// replayedSends: after accepted sends that cross the device on their own routes,
// no further use of a transfer id writes anything but an authorized retry.
func replayedSends(t testing.TB, prog judge.Program) {
	t.Helper()
	b := newSourceBench(t, prog)
	first, second := b.sourceSends("the accepted case, HIGH", high), b.sourceSends("the accepted case, LOW", low)
	b.crosses("the accepted cases", first, second)
	b.sourceStatus("after the device took them")

	p := b.sourceSends("a transfer", high)
	again := func(when string) {
		t.Helper()
		b.sourceRefuses("the same authorization and file again, "+when, b.sourceSending(p), "REPLAYED")
	}
	again("while the package is pending")
	b.toSent(p)
	again("after the CDS took it")
	b.sourceRemove(b.sourceFlowPath(high, "sent", p.pkgName()))
	again("after the judge removed it")

	// Another file, or another authorization of the same id.
	q := b.sourceSends("a transfer to reuse", high)
	otherFile := b.holding(q.auth, b.content("another file", contentLength))
	b.sourceRefuses("another file with the same authorization", b.sourceSending(otherFile), "REPLAYED")
	asLow, longer := q.auth, q.auth
	asLow.Route = low
	longer.ExpiresAt++
	others := []struct {
		label string
		p     parcelOut
	}{
		{"another authorization with the id, for route LOW", b.holding(asLow, q.content)},
		{"another authorization with the id, expiring later", b.holding(longer, q.content)},
	}
	for _, o := range others {
		b.sourceRefuses("send of "+o.label, b.sourceSending(o.p), "REPLAYED")
		b.sourceRefuses("retry, while the first is pending, of "+o.label, b.retrying(o.p), "AUTHORIZATION_MISMATCH")
	}
	b.toSent(q)
	for _, o := range others {
		b.sourceRefuses("retry of "+o.label, b.retrying(o.p), "AUTHORIZATION_MISMATCH")
	}
	b.sourceAccepts("retry of the authorization it was sent with", b.retrying(q), q)

	// A record outlives the authorization, the policy and the package.
	r := b.sourceSends("a transfer to outlive", high)
	b.sourceRemove(b.sourceFlowPath(high, r.pkgName()))
	later := testNow + window + 10
	expired := b.retrying(r)
	expired.now = seconds(later)
	b.sourceRefuses("retry after the window", expired, "EXPIRED")
	renewed := r.auth
	renewed.IssuedAt, renewed.ExpiresAt = later-window, later+window
	next := b.holding(renewed, r.content)
	send := b.sourceSending(next)
	send.now = seconds(later)
	b.sourceRefuses("send of another authorization with that id, valid after the window", send, "REPLAYED")
	nothingReleased := b.sourceSending(r)
	nothingReleased.rules = sourcePolicy{}
	b.sourceRefuses("send under a policy that releases nothing", nothingReleased, "REPLAYED")
	b.sourceStatus("the transfer is still listed")

	never := b.sourceParcel("never sent", low)
	b.sourceRefuses("retry of an authorization never sent", b.retrying(never), "NOT_SENT")
	b.sourceAccepts("send of the authorization that was never sent", b.sourceSending(never), never)
}

// usedBySpool: an id the spool already shows is used, whatever the state
// directory knows: here, nothing at all.
func usedBySpool(t testing.TB, prog judge.Program) {
	t.Helper()
	newSourceBench(t, prog).sourceSends("the accepted case", high)
	for _, flow := range []string{high, low} {
		for _, place := range []string{"", "sent", "rejected"} {
			for _, kind := range []string{"a file", "a directory", "a link"} {
				label := fmt.Sprintf("%s in %s/%s", kind, flowOf(flow), place)
				// A new appliance, so that its state directory is empty.
				b := newSourceBench(t, prog)
				p := b.sourceParcel(label, high)
				entry := b.sourceFlowPath(flow, place, p.pkgName())
				switch kind {
				case "a file":
					b.sourceWrite(entry, nil)
				case "a directory":
					b.sourceMkdir(entry)
				default:
					b.sourcePrepare(os.Symlink(entry+".gone", entry))
				}
				b.sourceRefuses(label, b.sourceSending(p), "REPLAYED", func() { b.sourceRemove(entry) })
				b.sourceAccepts(label+": the same authorization once the entry is gone", b.sourceSending(p), p)
			}
		}
	}
}

// sentTwiceAtOnce: of two sends of one authorization at once, one is accepted.
func sentTwiceAtOnce(t testing.TB, prog judge.Program) {
	t.Helper()
	b := newSourceBench(t, prog)
	b.sourceSends("the accepted case", high)
	for i, route := range []string{high, low, high} {
		label := fmt.Sprintf("two send runs at once (%d)", i+1)
		p := b.holding(b.record(label, route), b.content(label, 300_000))
		b.twice(label, b.sourceSending(p), p, "REPLAYED")
		b.sourceStatus(label)
		b.sourceGood(label)
	}
}

// retriesBeyondAttempts: the policy of the run bounds the writes, and a retry
// needs a valid authorization.
func retriesBeyondAttempts(t testing.TB, prog judge.Program) {
	t.Helper()
	b := newSourceBench(t, prog)
	attempts := func(c sourceCall, route string, n uint64) sourceCall {
		c.rules = ordinaryPolicy().with(route, func(r *sourceRule) { r.maxAttempts = n })
		return c
	}

	p := b.sourceParcel("two attempts", high)
	b.sourceAccepts("two attempts: the send", attempts(b.sourceSending(p), high, 2), p)
	b.toSent(p)
	b.sourceAccepts("two attempts: the first retry", attempts(b.retrying(p), high, 2), p)
	b.toSent(p)
	b.sourceRefuses("two attempts: the second retry", attempts(b.retrying(p), high, 2), "ATTEMPTS_EXHAUSTED")

	q := b.sendsTaken("a retry at the end of the window", low)
	last := b.retrying(q)
	last.now = seconds(q.auth.ExpiresAt - 1)
	b.sourceAccepts("a retry a second before expires_at", last, q)
	b.toSent(q)
	atExpiry := b.retrying(q)
	atExpiry.now = seconds(q.auth.ExpiresAt)
	b.sourceRefuses("a retry at now = expires_at", atExpiry, "EXPIRED")

	// The limit is the one in the policy of this run, whatever it was before.
	for _, c := range []struct {
		route string
		sent  uint64
		under []uint64
	}{{high, 3, []uint64{1, 2}}, {low, 1, []uint64{1, 2}}} {
		label := fmt.Sprintf("sent under max_attempts %d", c.sent)
		p := b.sourceParcel(label, c.route)
		b.sourceAccepts(label, attempts(b.sourceSending(p), c.route, c.sent), p)
		b.toSent(p)
		b.sourceRefuses(label+", retry under 1", attempts(b.retrying(p), c.route, c.under[0]), "ATTEMPTS_EXHAUSTED")
		b.sourceAccepts(label+", then retry under 2", attempts(b.retrying(p), c.route, c.under[1]), p)
		b.sourceStatus(label)
	}
}

// retriesNotReleased: a retry is judged by the policy, the trusted keys and the
// time of its own run.
func retriesNotReleased(t testing.TB, prog judge.Program) {
	t.Helper()
	for _, route := range []string{high, low} {
		b := newSourceBench(t, prog)
		p := b.sendsTaken("the accepted case "+route, route)
		refuse := func(label, code string, change func(c *sourceCall)) {
			t.Helper()
			c := b.retrying(p)
			change(&c)
			b.sourceRefuses(route+": retry "+label, c, code)
		}
		refuse("under a policy without the route", "ROUTE_NOT_PERMITTED", func(c *sourceCall) {
			c.rules = c.rules.without(route)
		})
		refuse("under a policy without the issuer", "ISSUER_NOT_PERMITTED", func(c *sourceCall) {
			c.rules = c.rules.with(route, func(r *sourceRule) { r.issuers = []string{b.second.id} })
		})
		refuse("under a shorter max_validity_seconds", "VALIDITY_TOO_LONG", func(c *sourceCall) {
			c.rules = c.rules.with(route, func(r *sourceRule) { r.maxValidity = 2*window - 1 })
		})
		issuerEntry := func(c *sourceCall) int {
			return slices.IndexFunc(c.config.Trusted, func(e records.TrustEntry) bool { return e.Appliance == b.control.id })
		}
		refuse("after the issuer's key was removed", "UNTRUSTED_KEY", func(c *sourceCall) {
			i := issuerEntry(c)
			c.config.Trusted = slices.Delete(c.config.Trusted, i, i+1)
		})
		refuse("after the issuer's key was given to another appliance", "ISSUER_MISMATCH", func(c *sourceCall) {
			c.config.Trusted[issuerEntry(c)].Appliance = "control-09"
		})
		refuse("with a payload byte of the envelope changed", "BAD_SIGNATURE", func(c *sourceCall) {
			c.authorization = changedPayload(t, p)
		})
		refuse("at now = issued_at - 1", "NOT_YET_VALID", func(c *sourceCall) {
			c.now = seconds(p.auth.IssuedAt - 1)
		})
		b.sourceAccepts(route+": retry with everything restored", b.retrying(p), p)
	}
}

// staleCase is a retry after a change of the appliance file or the policy.
type staleCase struct {
	label, route string
	// as is applied to the send and to every retry: how the appliance runs.
	as func(c *sourceCall)
	// change is applied to the retry that follows; n is the package's length.
	change func(c *sourceCall, n int)
	// stale says that the recorded package is no longer current.
	stale bool
}

// staleRetries runs each case with a transfer of its own: sent, taken by the
// CDS, retried under the change, and, where that is refused, retried as it was
// sent, which writes the first bytes.
func staleRetries(t testing.TB, b *sourceBench, cases []staleCase) {
	t.Helper()
	for _, c := range cases {
		p := b.sourceParcel(c.label, c.route)
		send := b.sourceSending(p)
		if c.as != nil {
			c.as(&send)
		}
		b.sourceAccepts(c.label+": the send", send, p)
		b.toSent(p)
		retry := b.retrying(p)
		if c.as != nil {
			c.as(&retry)
		}
		changed := b.retrying(p)
		if c.as != nil {
			c.as(&changed)
		}
		c.change(&changed, len(b.model[p.parcelID()].pkg))
		if !c.stale {
			b.sourceAccepts(c.label+": the package is still current", changed, p)
			continue
		}
		b.sourceRefuses(c.label, changed, "PACKAGE_STALE")
		b.sourceAccepts(c.label+": retried with the change taken back", retry, p)
	}
}

// retriesOfStalePackages: a retry writes the first package only while it is what
// the present appliance file and policy would make.
func retriesOfStalePackages(t testing.TB, prog judge.Program) {
	t.Helper()
	b := newSourceBench(t, prog)
	b.sourceSends("the accepted case", high)
	notPromotable := func(c *sourceCall) {
		c.rules = c.rules.with(low, func(r *sourceRule) { r.promotable = false })
	}
	replace := func(purpose string) func(*sourceCall, int) {
		return func(c *sourceCall, _ int) {
			i := slices.IndexFunc(c.config.Trusted, func(e records.TrustEntry) bool { return e.Purpose == purpose })
			c.config.Trusted[i] = records.Trusted(c.config.Trusted[i].Appliance, purpose, records.NewRecipientKey(t))
		}
	}
	add := func(purpose string) func(*sourceCall, int) {
		return func(c *sourceCall, _ int) {
			c.config.Trusted = append(c.config.Trusted,
				records.Trusted(purpose+"-09", purpose, records.NewRecipientKey(t)))
		}
	}
	replaced, added := records.NewSigningKey(t), records.NewSigningKey(t)
	const highKey, lowKey = records.RecipientHigh, records.RecipientLow
	staleRetries(t, b, []staleCase{
		{"HIGH, a recipient-high key replaced", high, nil, replace(highKey), true},
		{"HIGH, a recipient-high key added", high, nil, add(highKey), true},
		{"HIGH, a recipient-low key added", high, nil, add(lowKey), false},
		{"LOW, not promotable, a recipient-low key replaced", low, notPromotable, replace(lowKey), true},
		{"LOW, not promotable, a recipient-low key added", low, notPromotable, add(lowKey), true},
		{"LOW, not promotable, a recipient-high key replaced", low, notPromotable, replace(highKey), false},
		{"LOW, promotable, a recipient-low key replaced", low, nil, replace(lowKey), true},
		{"LOW, promotable, a recipient-high key replaced", low, nil, replace(highKey), true},
		{"LOW, promotable, a recipient-low key added", low, nil, add(lowKey), true},
		{"LOW, promotable, a recipient-high key added", low, nil, add(highKey), true},
		{"promotable switched off", low, nil, func(c *sourceCall, _ int) { notPromotable(c) }, true},
		{"promotable switched on", low, notPromotable, func(c *sourceCall, _ int) {
			c.rules = ordinaryPolicy()
		}, true},
		{"the signing key replaced", high, nil, func(c *sourceCall, _ int) {
			c.config.Keys = []records.KeyEntry{records.OwnKey(records.ManifestSigning, replaced.Public)}
		}, true},
		{"a second signing key beside the first", low, nil, func(c *sourceCall, _ int) {
			c.config.Keys = append(c.config.Keys, records.OwnKey(records.ManifestSigning, added.Public))
		}, false},
		{"the appliance_id changed", high, nil, func(c *sourceCall, _ int) { c.config.ID = "source-02" }, true},
		{"the limit a byte below the package", low, nil, func(c *sourceCall, n int) {
			c.config.MaxPackageSize = uint64(n - 1) //nolint:gosec // A package is longer than a byte.
		}, true},
		{"the limit exactly the package", high, nil, func(c *sourceCall, n int) {
			c.config.MaxPackageSize = uint64(n) //nolint:gosec // A length.
		}, false},
	})
}

// retriesWithKeysRemoved: a key that was withdrawn receives nothing more.
func retriesWithKeysRemoved(t testing.TB, prog judge.Program) {
	t.Helper()
	b := newSourceBench(t, prog)
	b.recipientKeys(2, 2)
	b.sourceSends("the accepted case", low)
	notPromotable := func(c *sourceCall) {
		c.rules = c.rules.with(low, func(r *sourceRule) { r.promotable = false })
	}
	// remove takes away the second key of the purpose and adds none.
	remove := func(key []byte) func(*sourceCall, int) {
		return func(c *sourceCall, _ int) {
			n := len(c.config.Trusted)
			c.config.Trusted = slices.DeleteFunc(c.config.Trusted, func(e records.TrustEntry) bool {
				return slices.Equal(e.Public, key)
			})
			if len(c.config.Trusted) != n-1 {
				t.Fatalf("preparing the test: %d keys removed", n-len(c.config.Trusted))
			}
		}
	}
	highKey, lowKey := b.recipientsHigh[1], b.recipientsLow[1]
	staleRetries(t, b, []staleCase{
		{"HIGH, a recipient-high key removed", high, nil, remove(highKey), true},
		{"LOW, not promotable, a recipient-low key removed", low, notPromotable, remove(lowKey), true},
		{"LOW, promotable, a recipient-low key removed", low, nil, remove(lowKey), true},
		{"LOW, promotable, a recipient-high key removed", low, nil, remove(highKey), true},
		{"HIGH, the first recipient-high key removed", high, nil, remove(b.recipientsHigh[0]), true},
	})
}

// retriesOfRejected: a transfer the CDS has rejected is not written again, and
// what SOURCE has seen of that it does not forget.
func retriesOfRejected(t testing.TB, prog judge.Program) {
	t.Helper()
	b := newSourceBench(t, prog)
	b.sendsTaken("the accepted case", high)

	// rejected sends a transfer that the CDS then rejects.
	rejectedParcel := func(label, route string) (parcelOut, string) {
		t.Helper()
		p := b.sourceSends(label, route)
		b.toRejected(p)
		return p, b.sourceFlowPath(route, "rejected", p.pkgName())
	}
	for _, route := range []string{high, low} {
		label := route + ": seen by status"
		p, entry := rejectedParcel(label, route)
		b.sourceStatus(label)
		b.sourceRemove(entry)
		b.sourceStatus(label + ", the entry removed")
		b.sourceRefuses(label+": retry", b.retrying(p), "TRANSFER_FAILED")

		// No status runs before the second retry: it is to find the failure the
		// first one recorded.
		label = route + ": seen by retry"
		p, entry = rejectedParcel(label, route)
		b.refusesOnly(label+": retry", b.retrying(p), "TRANSFER_FAILED")
		b.sourceGood(label)
		b.sourceRemove(entry)
		b.refusesOnly(label+": retry, the entry removed", b.retrying(p), "TRANSFER_FAILED")
		b.sourceGood(label)
		b.sourceStatus(label)
	}

	for _, beside := range []bool{false, true} {
		label := "a directory in rejected, alone"
		if beside {
			label = "a directory in rejected, beside a pending package and a file in sent"
		}
		p := b.sourceSends(label, high)
		if beside {
			b.sourceWrite(b.sourceFlowPath(high, "sent", p.pkgName()), nil)
		} else {
			b.sourceRemove(b.sourceFlowPath(high, p.pkgName()))
		}
		entry := b.sourceFlowPath(high, "rejected", p.pkgName())
		b.sourceMkdir(entry)
		b.refusesOnly(label+": retry", b.retrying(p), "TRANSFER_FAILED")
		b.sourceGood(label)
		b.sourceRemove(entry)
		b.refusesOnly(label+": retry, the entry removed", b.retrying(p), "TRANSFER_FAILED")
		b.sourceGood(label)
		b.sourceStatus(label)
	}
}

// changedPayload is the parcel's envelope with one character of its provenance
// changed and the signature kept.
func changedPayload(t testing.TB, p parcelOut) []byte {
	t.Helper()
	at := indexOf(t, p.envelope, p.auth.Provenance.Who)
	return flipped(p.envelope, at, 1)
}
