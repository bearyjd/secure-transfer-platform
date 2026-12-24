package acceptance

import (
	"bytes"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/judge"
	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/records"
)

// Test_AT_08: a HIGH/LOW route is enforced according to policy
// (docs/ACCEPTANCE.md section 10, through the real clapet-sim). Every transfer
// is written only into the flow of its signed route, encrypted to the keys of
// that route, and released only by the policy entry of that route. Nothing of a
// HIGH transfer is ever created in route-low.
//
// The policy file's form is a proposal that nobody has approved
// (docs/requests/T-006.md, item 6; D-13 is open), and which keys a package is
// encrypted to is a cryptographic choice that needs a person (item 3). Some
// rows open packages with keys the test made and read the sealed contents
// (opened_test.go; item 15); the others see only how many stanzas a ciphertext
// has.
func Test_AT_08(t *testing.T) {
	t.Parallel()
	at08(t, judge.Build(t, sourcePackage))
}

func at08(t testing.TB, prog judge.Program) {
	releasedByRoute(t, prog)
	unreleasedRoutes(t, prog)
	routesThatDiffer(t, prog)
	missingRecipients(t, prog)
	faultyPolicies(t, prog)
	wrongPolicyValues(t, prog)
	unreadablePolicies(t, prog)
	widestPolicy(t, prog)
	openedPackages(t, prog)
	openedLargeContents(t, prog)
	openedAfterNewKeys(t, prog)
}

// releasedByRoute is the accepted case: each route only into its own flow, with
// the recipients of the table, and across the device on its own route.
func releasedByRoute(t testing.TB, prog judge.Program) {
	t.Helper()
	for _, keys := range [][2]int{{1, 2}, {3, 2}} {
		b := newSourceBench(t, prog)
		b.recipientKeys(keys[0], keys[1])
		label := fmt.Sprintf("%d HIGH and %d LOW keys", keys[0], keys[1])
		sent := []parcelOut{b.sourceSends(label+": HIGH", high), b.sourceSends(label+": LOW promotable", low)}
		kept := b.sourceParcel(label+": LOW not promotable", low)
		c := b.sourceSending(kept)
		c.rules = c.rules.with(low, func(r *sourceRule) { r.promotable = false })
		b.sourceAccepts(label+": LOW not promotable", c, kept)
		// A policy with one route releases that route.
		for _, route := range []string{high, low} {
			p := b.sourceParcel(label+": the only route "+route, route)
			c := b.sourceSending(p)
			c.rules = c.rules.without(otherRoute(route))
			b.sourceAccepts(label+": a policy of "+route+" only", c, p)
			sent = append(sent, p)
		}
		b.sourceStatus(label)
		b.crosses(label, append(sent, kept)...)
		b.sourceStatus(label + ": after the device took them")
	}
}

// unreleasedRoutes: a route that is not signed, not HIGH or LOW, or not
// released, writes nothing anywhere.
func unreleasedRoutes(t testing.TB, prog judge.Program) {
	t.Helper()
	b := newSourceBench(t, prog)
	b.sourceSends("the accepted case, HIGH", high)
	b.sourceSends("the accepted case, LOW", low)
	for _, route := range []string{"MEDIUM", "high", "low", "HIGH ", ""} {
		p := b.sourceParcel("route "+quoted(route), route)
		b.sourceRefuses("a signed route "+quoted(route), b.sourceSending(p), "BAD_VALUE")
	}
	for _, route := range []string{high, low} {
		p := b.sourceParcel("a route changed after signing "+route, route)
		signed := p.auth
		parts := b.control.key.SignParts(b.control.key.KID(), records.Encode(signed.Payload()))
		changed := p.auth
		changed.Route = otherRoute(route)
		parts.Payload = records.Encode(changed.Payload())
		c := b.sourceSending(p)
		c.authorization = parts.Envelope()
		b.sourceRefuses("a "+route+" authorization changed to "+changed.Route, c, "BAD_SIGNATURE")
		b.sourceAccepts("the "+route+" authorization as signed", b.sourceSending(p), p)
	}
	for _, route := range []string{high, low} {
		p := b.sourceParcel("unreleased "+route, route)
		c := b.sourceSending(p)
		c.rules = c.rules.without(route)
		b.sourceRefuses("a "+route+" authorization under a policy of "+otherRoute(route)+" only", c, "ROUTE_NOT_PERMITTED")
		c = b.sourceSending(p)
		c.rules = c.rules.with(route, func(r *sourceRule) { r.issuers = []string{b.second.id} })
		b.sourceRefuses("a "+route+" route released for another issuer only", c, "ISSUER_NOT_PERMITTED")
		c = b.sourceSending(p)
		c.rules = sourcePolicy{}
		b.sourceRefuses("a "+route+" authorization under routes {}", c, "ROUTE_NOT_PERMITTED")
		b.sourceAccepts("the "+route+" authorization under the ordinary policy", b.sourceSending(p), p)
	}
}

// differing is a member of a route's entry given one value in the strict route's
// entry and another in the other's.
type differing struct {
	label         string
	strict, other func(r *sourceRule)
	// send and retry are the codes the strict route is refused with, empty where
	// it is accepted.
	send, retry string
}

// routesThatDiffer: only the entry of a transfer's own route says whether, and
// how often, it is released. Each case runs with either route as the strict one.
func routesThatDiffer(t testing.TB, prog judge.Program) {
	t.Helper()
	validity := func(n uint64) func(*sourceRule) { return func(r *sourceRule) { r.maxValidity = n } }
	attempts := func(n uint64) func(*sourceRule) { return func(r *sourceRule) { r.maxAttempts = n } }
	issuers := func(id string) func(*sourceRule) { return func(r *sourceRule) { r.issuers = []string{id} } }
	for _, d := range []differing{
		{"issuers", issuers("control-02"), issuers("control-01"), "ISSUER_NOT_PERMITTED", "ISSUER_NOT_PERMITTED"},
		{"max_validity_seconds", validity(2*window - 1), validity(2 * window), "VALIDITY_TOO_LONG", "VALIDITY_TOO_LONG"},
		{"max_attempts", attempts(1), attempts(16), "", "ATTEMPTS_EXHAUSTED"},
	} {
		for _, strict := range []string{high, low} {
			label := "two routes differ in " + d.label + ", " + strict + " strict"
			other := otherRoute(strict)
			b := newSourceBench(t, prog)
			first := map[string]parcelOut{}
			for _, route := range []string{strict, other} {
				first[route] = b.sendsTaken(label+": the first "+route, route)
			}
			changed := ordinaryPolicy().with(strict, d.strict).with(other, d.other)
			under := func(c sourceCall) sourceCall {
				c.rules = changed
				return c
			}
			for _, route := range []string{strict, other} {
				p := b.sourceParcel(label+": a further "+route, route)
				if route == strict && d.send != "" {
					b.sourceRefuses(label+": send "+route, under(b.sourceSending(p)), d.send)
					continue
				}
				b.sourceAccepts(label+": send "+route, under(b.sourceSending(p)), p)
			}
			b.sourceRefuses(label+": retry "+strict, under(b.retrying(first[strict])), d.retry)
			b.sourceAccepts(label+": retry "+other, under(b.retrying(first[other])), first[other])
			b.sourceStatus(label)
		}
	}
}

// withoutPurpose returns the call with every trusted entry of the purpose
// removed.
func withoutPurpose(c sourceCall, purpose string) sourceCall {
	c.config.Trusted = slices.DeleteFunc(c.config.Trusted, func(e records.TrustEntry) bool {
		return e.Purpose == purpose
	})
	return c
}

// missingRecipients: a package that cannot be encrypted to every level it needs
// is not made, and one public key is never a key of both levels.
func missingRecipients(t testing.TB, prog judge.Program) {
	t.Helper()
	b := newSourceBench(t, prog)
	b.sourceSends("the accepted case, HIGH", high)
	b.sourceSends("the accepted case, LOW", low)
	notPromotable := func(c sourceCall) sourceCall {
		c.rules = c.rules.with(low, func(r *sourceRule) { r.promotable = false })
		return c
	}
	noHigh := func(c sourceCall) sourceCall { return withoutPurpose(c, records.RecipientHigh) }
	noLow := func(c sourceCall) sourceCall { return withoutPurpose(c, records.RecipientLow) }

	p := b.sourceParcel("no HIGH key, HIGH", high)
	b.sourceRefuses("no recipient-high key: a HIGH authorization", noHigh(b.sourceSending(p)), "NO_RECIPIENT")
	q := b.sourceParcel("no HIGH key, LOW", low)
	b.sourceRefuses("no recipient-high key: a LOW authorization, promotable", noHigh(b.sourceSending(q)), "NO_RECIPIENT")
	b.sourceAccepts("no recipient-high key: a LOW authorization, not promotable", notPromotable(noHigh(b.sourceSending(q))), q)

	r := b.sourceParcel("no LOW key, LOW", low)
	b.sourceRefuses("no recipient-low key: a LOW authorization, promotable", noLow(b.sourceSending(r)), "NO_RECIPIENT")
	b.sourceRefuses("no recipient-low key: a LOW authorization, not promotable",
		notPromotable(noLow(b.sourceSending(r))), "NO_RECIPIENT")
	b.sourceAccepts("no recipient-low key: a HIGH authorization", noLow(b.sourceSending(p)), p)

	// One public key as a recipient of both levels.
	taken := b.sendsTaken("before one key is given to both levels", high)
	both := func(c sourceCall) sourceCall {
		c.config.Trusted = append(c.config.Trusted,
			records.Trusted("recipient-low-09", records.RecipientLow, b.recipientsHigh[0]))
		return c
	}
	for _, route := range []string{high, low} {
		p := b.sourceParcel("one key for both levels, "+route, route)
		b.sourceRefuses("one public key as a HIGH and a LOW recipient: send "+route,
			both(b.sourceSending(p)), "CONFIG_INVALID")
	}
	b.sourceRefuses("one public key as a HIGH and a LOW recipient: retry", both(b.retrying(taken)), "CONFIG_INVALID")
	b.sourceRefuses("one public key as a HIGH and a LOW recipient: status", both(b.asking()), "CONFIG_INVALID")
}

// policyFile is a policy file that is to be refused.
type policyFile struct {
	label   string
	content []byte
}

// policiesPerBench is how many files one appliance is shown before a new one is
// made. Every refusal is followed by a good case, and what a state directory and
// a spool hold is read after each run.
const policiesPerBench = 8

// refusedPolicies refuses a send of a further authorization and a retry of a
// transfer already sent and taken under each file. The routes of the further
// authorizations take turns.
func refusedPolicies(t testing.TB, prog judge.Program, files func(good []byte) []policyFile) {
	t.Helper()
	var b *sourceBench
	var sent parcelOut
	for i, f := range files(ordinaryPolicy().policyBytes(t)) {
		if i%policiesPerBench == 0 {
			b = newSourceBench(t, prog)
			sent = b.sendsTaken("the accepted case", high)
		}
		route := []string{high, low}[i%2]
		p := b.sourceParcel(f.label, route)
		send := b.sourceSending(p)
		send.policy = f.content
		b.sourceRefuses(f.label+": send "+route, send, "POLICY_INVALID")
		retry := b.retrying(sent)
		retry.policy = f.content
		b.sourceRefuses(f.label+": retry", retry, "POLICY_INVALID")
	}
}

// replacing returns the text with old, which must be in it exactly once,
// replaced.
func replacing(t testing.TB, text []byte, old, new string) []byte {
	t.Helper()
	if strings.Count(string(text), old) != 1 {
		t.Fatalf("preparing the test: %q is not once in %s", old, text)
	}
	return []byte(strings.Replace(string(text), old, new, 1))
}

// writtenWithEscapes is replacing where new is to write n characters as escapes
// of the form \uXXXX. A case about escapes shows nothing if they are lost, so the
// bytes of the result are counted.
func writtenWithEscapes(t testing.TB, text []byte, old, new string, n int) []byte {
	t.Helper()
	got := replacing(t, text, old, new)
	if found := bytes.Count(got, []byte{'\\', 'u'}); found != n {
		t.Fatalf("preparing the test: %d escapes, not %d, in %s", found, n, got)
	}
	return got
}

// changedPolicy is the ordinary policy's object with a change made to it.
func changedPolicy(t testing.TB, change func(top, routes, highRule, lowRule map[string]any)) []byte {
	t.Helper()
	top := ordinaryPolicy().object()
	routes, ok1 := top["routes"].(map[string]any)
	highRule, ok2 := routes[high].(map[string]any)
	lowRule, ok3 := routes[low].(map[string]any)
	if !ok1 || !ok2 || !ok3 {
		t.Fatalf("preparing the test: the policy object is %v", top)
	}
	change(top, routes, highRule, lowRule)
	return policyJSON(t, top)
}

// faultyPolicies: a member that is not allowed, one repeated and one missing.
func faultyPolicies(t testing.TB, prog judge.Program) {
	t.Helper()
	refusedPolicies(t, prog, func(good []byte) []policyFile {
		change := func(label string, f func(top, routes, highRule, lowRule map[string]any)) policyFile {
			return policyFile{label, changedPolicy(t, f)}
		}
		files := []policyFile{
			change("promotable under HIGH", func(_, _, h, _ map[string]any) { h["promotable"] = false }),
			change("a third route", func(_, routes, h, _ map[string]any) { routes["MEDIUM"] = h }),
			change("an unknown member at the top", func(top, _, _, _ map[string]any) { top["comment"] = "synthetic" }),
			change("an unknown member in HIGH", func(_, _, h, _ map[string]any) { h["max_size"] = 1 }),
			change("an unknown member in LOW", func(_, _, _, l map[string]any) { l["recipient"] = "HIGH" }),
		}
		for _, name := range []string{"policy_version", "purpose", "routes"} {
			files = append(files, change("without "+name, func(top, _, _, _ map[string]any) { delete(top, name) }))
		}
		for _, name := range []string{"issuers", "max_validity_seconds", "max_attempts"} {
			files = append(files,
				change("HIGH without "+name, func(_, _, h, _ map[string]any) { delete(h, name) }),
				change("LOW without "+name, func(_, _, _, l map[string]any) { delete(l, name) }))
		}
		files = append(files, change("LOW without promotable", func(_, _, _, l map[string]any) { delete(l, "promotable") }))
		repeated := func(label, old, new string) policyFile {
			return policyFile{label, replacing(t, good, old, new)}
		}
		return append(files,
			repeated("purpose twice", `"purpose":"synthetic-test",`,
				`"purpose":"synthetic-test","purpose":"synthetic-test",`),
			repeated("routes twice", `"routes":{`, `"routes":{},"routes":{`),
			repeated("HIGH twice", `"routes":{`,
				`"routes":{"HIGH":{"issuers":["control-01"],"max_attempts":3,"max_validity_seconds":86400},`),
			repeated("max_validity_seconds twice in LOW", `"max_validity_seconds":86400,"promotable"`,
				`"max_validity_seconds":86400,"max_validity_seconds":86400,"promotable"`),
			repeated("promotable twice, false then true", `"promotable":true`,
				`"promotable":false,"promotable":true`))
	})
}

// wrongPolicyValues: one value wrong, in either route's entry.
func wrongPolicyValues(t testing.TB, prog judge.Program) {
	t.Helper()
	refusedPolicies(t, prog, func(good []byte) []policyFile {
		var files []policyFile
		top := func(name string, value any) {
			files = append(files, policyFile{fmt.Sprintf("%s %s", name, policyJSON(t, value)),
				changedPolicy(t, func(top, _, _, _ map[string]any) { top[name] = value })})
		}
		// written puts the text, which need not be what an encoder writes, in
		// place of the version.
		written := func(label, old, new string) {
			files = append(files, policyFile{label, replacing(t, good, old, new)})
		}
		top("policy_version", 2)
		top("policy_version", "1")
		written("policy_version 1.0", `"policy_version":1`, `"policy_version":1.0`)
		top("purpose", "synthetic")
		top("purpose", "production")
		top("routes", nil)
		member := func(route, name string, value any) {
			files = append(files, policyFile{
				fmt.Sprintf("%s %s %.60s", route, name, policyJSON(t, value)),
				changedPolicy(t, func(_, _, h, l map[string]any) {
					if route == high {
						h[name] = value
					} else {
						l[name] = value
					}
				}),
			})
		}
		many := make([]string, 65)
		for i := range many {
			many[i] = fmt.Sprintf("control-%02d", i+1)
		}
		for _, route := range []string{high, low} {
			files = append(files, policyFile{"null as " + route,
				changedPolicy(t, func(_, routes, _, _ map[string]any) { routes[route] = nil })})
			for _, name := range []string{"issuers", "max_validity_seconds", "max_attempts"} {
				member(route, name, nil)
			}
			member(route, "max_attempts", 0)
			member(route, "max_attempts", 17)
			member(route, "max_validity_seconds", 0)
			member(route, "max_validity_seconds", uint64(records.MaxTime+1))
			member(route, "issuers", []string{})
			member(route, "issuers", many)
			member(route, "issuers", []string{"control-01", "control-01"})
			for _, id := range []string{"Control-01", "", "control_01", "a" + strings.Repeat("b", 32)} {
				member(route, "issuers", []string{"control-01", id})
			}
		}
		member(low, "promotable", nil)
		member(low, "promotable", "true")
		member(high, "max_attempts", "3")
		member(low, "max_attempts", -1)
		written("max_attempts 3.0", `{"HIGH":{"issuers":["control-01"],"max_attempts":3`,
			`{"HIGH":{"issuers":["control-01"],"max_attempts":3.0`)
		written("max_attempts 1e0", `{"HIGH":{"issuers":["control-01"],"max_attempts":3`,
			`{"HIGH":{"issuers":["control-01"],"max_attempts":1e0`)
		return files
	})
}

// policyCeiling is the most bytes a policy file may have.
const policyCeiling = 65536

// padded returns the text with JSON white space around it up to n bytes.
func padded(t testing.TB, text []byte, n int) []byte {
	t.Helper()
	if len(text) > n-4 {
		t.Fatalf("preparing the test: a policy of %d bytes cannot be padded to %d", len(text), n)
	}
	return joined([]byte(" \t\r\n"), text, []byte(strings.Repeat(" ", n-4-len(text))))
}

// unreadablePolicies: a file that is not there, is not one JSON object of at most
// 65536 bytes, or names its members otherwise.
func unreadablePolicies(t testing.TB, prog judge.Program) {
	t.Helper()
	refusedPolicies(t, prog, func(good []byte) []policyFile {
		return []policyFile{
			{"a byte order mark", joined([]byte{0xef, 0xbb, 0xbf}, good)},
			{"a second object", joined(good, []byte("{}"))},
			{"a second object on a line of its own", joined(good, []byte("\n"), good)},
			{"text after the object", joined(good, []byte("x"))},
			{"65537 bytes", padded(t, good, policyCeiling+1)},
			{"Routes", replacing(t, good, `"routes"`, `"Routes"`)},
			{"a name twice, one written with an escape", writtenWithEscapes(t, good, `"purpose":"synthetic-test",`,
				`"purpose":"synthetic-test","\u0070urpose":"synthetic-test",`, 1)},
			{"an array", joined([]byte("["), good, []byte("]"))},
			{"a vertical tab before the object", joined([]byte("\v"), good)},
			{"a byte that is not UTF-8 in a string", replacing(t, good, `"purpose":"synthetic-test"`,
				"\"purpose\":\"synthetic-test\xff\"")},
			{"nothing", []byte{}},
		}
	})
	// A file that is not there.
	b := newSourceBench(t, prog)
	sent := b.sendsTaken("the accepted case", high)
	missing := filepath.Join(b.keys, "no-policy.json")
	p := b.sourceParcel("no policy file", low)
	send := b.sourceSending(p)
	send.policyPath = missing
	b.sourceRefuses("a policy that is not there: send", send, "POLICY_INVALID")
	retry := b.retrying(sent)
	retry.policyPath = missing
	b.sourceRefuses("a policy that is not there: retry", retry, "POLICY_INVALID")
}

// widestPolicy: everything a policy may be at once is accepted.
func widestPolicy(t testing.TB, prog judge.Program) {
	t.Helper()
	b := newSourceBench(t, prog)
	b.sourceSends("the accepted case", high)
	widest := func(r *sourceRule) {
		r.maxAttempts, r.maxValidity = 16, records.MaxTime
		r.issuers = []string{b.control.id}
		for i := range 63 {
			r.issuers = append(r.issuers, fmt.Sprintf("unused-%02d", i+1))
		}
	}
	rules := ordinaryPolicy().with(high, widest).with(low, widest)
	// The one name and the one string written with escapes.
	text := writtenWithEscapes(t, rules.policyBytes(t), `"purpose":"synthetic-test"`,
		`"\u0070urpose":"synthetic\u002dtest"`, 2)
	text = padded(t, text, policyCeiling)
	for _, route := range []string{high, low} {
		p := b.sourceParcel("the widest policy "+route, route)
		c := b.sourceSending(p)
		c.rules, c.policy = rules, text
		b.sourceAccepts("the widest policy: send "+route, c, p)
		b.toSent(p)
		c = b.retrying(p)
		c.rules, c.policy = rules, text
		b.sourceAccepts("the widest policy: retry "+route, c, p)
	}
}
