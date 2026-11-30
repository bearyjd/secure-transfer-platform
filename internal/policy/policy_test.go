package policy_test

import (
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/bearyjd/secure-transfer-platform/internal/authorization"
	"github.com/bearyjd/secure-transfer-platform/internal/authorization/wire"
	"github.com/bearyjd/secure-transfer-platform/internal/policy"
)

const (
	high = authorization.High
	low  = authorization.Low
)

// good is a policy with both routes.
const good = `{"policy_version":1,"purpose":"synthetic-test","routes":{` +
	`"HIGH":{"issuers":["control-01"],"max_validity_seconds":3600,"max_attempts":2},` +
	`"LOW":{"issuers":["control-01","control-02"],"max_validity_seconds":86400,"max_attempts":16,"promotable":false}}}`

func expectCode(t testing.TB, label string, err error, want wire.Code) {
	t.Helper()
	code, ok := wire.CodeOf(err)
	if want == "" {
		if err != nil {
			t.Errorf("%s: refused: %v", label, err)
		}
		return
	}
	if !ok || code != want {
		t.Errorf("%s: code %q, error %v; want %s", label, code, err, want)
	}
}

func mustParse(t testing.TB, text string) policy.Policy {
	t.Helper()
	p, err := policy.Parse([]byte(text))
	if err != nil {
		t.Fatalf("parse %s: %v", text, err)
	}
	return p
}

// replaced returns good with old, which is in it once, replaced.
func replaced(t testing.TB, old, new string) string {
	t.Helper()
	if strings.Count(good, old) != 1 {
		t.Fatalf("%q is not once in the policy", old)
	}
	return strings.Replace(good, old, new, 1)
}

func TestParseReadsEachRoute(t *testing.T) {
	p := mustParse(t, good)
	rule, ok := p.Rule(high)
	if !ok || !slices.Equal(rule.Issuers, []string{"control-01"}) || rule.MaxValiditySeconds != 3600 ||
		rule.MaxAttempts != 2 || rule.Promotable {
		t.Errorf("HIGH: %+v, %v", rule, ok)
	}
	rule, ok = p.Rule(low)
	if !ok || !slices.Equal(rule.Issuers, []string{"control-01", "control-02"}) || rule.MaxValiditySeconds != 86400 ||
		rule.MaxAttempts != 16 || rule.Promotable {
		t.Errorf("LOW: %+v, %v", rule, ok)
	}
	p = mustParse(t, replaced(t, `"promotable":false`, `"promotable":true`))
	if rule, _ := p.Rule(low); !rule.Promotable {
		t.Error("promotable true is not read")
	}
	if rule, _ := p.Rule(high); rule.Promotable {
		t.Error("HIGH is promotable")
	}
	for _, route := range []authorization.Route{"", "high", "low", "HIGH ", "MEDIUM"} {
		if rule, ok := p.Rule(route); ok {
			t.Errorf("route %q has a rule: %+v", route, rule)
		}
	}
}

func TestParseRoutesAreOptional(t *testing.T) {
	const head = `{"policy_version":1,"purpose":"synthetic-test","routes":`
	only := map[authorization.Route]string{
		high: head + `{"HIGH":{"issuers":["a"],"max_validity_seconds":1,"max_attempts":1}}}`,
		low:  head + `{"LOW":{"issuers":["a"],"max_validity_seconds":1,"max_attempts":1,"promotable":true}}}`,
	}
	for route, text := range only {
		p := mustParse(t, text)
		for _, other := range []authorization.Route{high, low} {
			if _, ok := p.Rule(other); ok != (other == route) {
				t.Errorf("a policy of %s only: a rule for %s: %v", route, other, ok)
			}
		}
	}
	p := mustParse(t, head+`{}}`)
	for _, route := range []authorization.Route{high, low} {
		if _, ok := p.Rule(route); ok {
			t.Errorf("routes {}: a rule for %s", route)
		}
	}
	var zero policy.Policy
	for _, route := range []authorization.Route{high, low} {
		if _, ok := zero.Rule(route); ok {
			t.Errorf("the zero policy has a rule for %s", route)
		}
		_, err := zero.Release(authorization.Authorization{Route: route, Issuer: "a", IssuedAt: 1, ExpiresAt: 2})
		expectCode(t, "the zero policy", err, policy.RouteNotPermitted)
	}
}

func TestParseAcceptsOtherSpellings(t *testing.T) {
	padding := strings.Repeat(" ", policy.Limit-len(good))
	for label, text := range map[string]string{
		"white space around":     " \t\r\n" + good + "\n\r\t ",
		"white space within":     strings.ReplaceAll(good, ",", " ,\n\t"),
		"members in any order":   `{"routes":{},"purpose":"synthetic-test","policy_version":1}`,
		"a name with an escape":  replaced(t, `"purpose"`, `"purpose"`),
		"a value with an escape": replaced(t, `"synthetic-test"`, `"synthetic-test"`),
		"a route with an escape": replaced(t, `"HIGH"`, `"HIGH"`),
		"exactly the limit":      good + padding,
		"the widest values": replaced(t, `"max_validity_seconds":3600`,
			fmt.Sprintf(`"max_validity_seconds":%d`, wire.MaxTime)),
		"64 issuers":                   replaced(t, `["control-01"]`, issuers(64)),
		"an issuer of 32 characters":   replaced(t, `["control-01"]`, `["a`+strings.Repeat("b", 31)+`"]`),
		"an issuer of one character":   replaced(t, `["control-01"]`, `["a"]`),
		"an issuer with a hyphen last": replaced(t, `["control-01"]`, `["a-"]`),
	} {
		if _, err := policy.Parse([]byte(text)); err != nil {
			t.Errorf("%s: %v", label, err)
		}
	}
}

// issuers is a JSON array of n different appliance ids.
func issuers(n int) string {
	ids := make([]string, n)
	for i := range ids {
		ids[i] = fmt.Sprintf("control-%02d", i+1)
	}
	data, err := json.Marshal(ids)
	if err != nil {
		panic(err)
	}
	return string(data)
}

func TestParseRefuses(t *testing.T) {
	highRule := `{"issuers":["control-01"],"max_validity_seconds":3600,"max_attempts":2}`
	cases := map[string]string{
		"nothing":                 "",
		"white space only":        " \n",
		"not JSON":                "policy",
		"a byte order mark":       "\xef\xbb\xbf" + good,
		"a vertical tab before":   "\v" + good,
		"a form feed after":       good + "\f",
		"a no-break space before": " " + good,
		"a second object":         good + "{}",
		"the object twice":        good + "\n" + good,
		"text after":              good + "x",
		"a comma after":           good + ",",
		"a comment":               good + " // synthetic",
		"over the limit":          good + strings.Repeat(" ", policy.Limit-len(good)+1),
		"an array":                "[" + good + "]",
		"a string":                `"policy"`,
		"a number":                "1",
		"null":                    "null",
		"true":                    "true",
		"not UTF-8":               replaced(t, "synthetic-test", "synthetic-test\xff"),
		"not UTF-8 in a name":     replaced(t, `"purpose"`, "\"purpose\xc3\""),
		"a control character":     replaced(t, "synthetic-test", "synthetic\ttest"),
		"a trailing comma":        replaced(t, `"max_attempts":2}`, `"max_attempts":2,}`),
		"truncated":               good[:len(good)-1],
	}
	for _, c := range []struct{ label, old, new string }{
		{"version 2", `"policy_version":1`, `"policy_version":2`},
		{"version 0", `"policy_version":1`, `"policy_version":0`},
		{"version as a string", `"policy_version":1`, `"policy_version":"1"`},
		{"version 1.0", `"policy_version":1`, `"policy_version":1.0`},
		{"version 1e0", `"policy_version":1`, `"policy_version":1e0`},
		{"version null", `"policy_version":1`, `"policy_version":null`},
		{"no version", `"policy_version":1,`, ``},
		{"another purpose", `"synthetic-test"`, `"production"`},
		{"the purpose in capitals", `"synthetic-test"`, `"Synthetic-Test"`},
		{"the purpose with a space", `"synthetic-test"`, `"synthetic-test "`},
		{"purpose a number", `"synthetic-test"`, `1`},
		{"no purpose", `"purpose":"synthetic-test",`, ``},
		{"a member twice", `"policy_version":1,`, `"policy_version":1,"policy_version":1,`},
		{"a member twice with an escape", `"policy_version":1,`, `"policy_version":1,"policy_version":1,`},
		{"an unknown member", `"policy_version":1,`, `"policy_version":1,"comment":"x",`},
		{"the version's name in capitals", `"policy_version"`, `"Policy_Version"`},
		{"Routes", `"routes"`, `"Routes"`},
		{"routes twice", `"routes":{`, `"routes":{},"routes":{`},
		{"HIGH twice", `"routes":{`, `"routes":{"HIGH":` + highRule + `,`},
		{"a third route", `"routes":{`, `"routes":{"MEDIUM":` + highRule + `,`},
		{"a route in small letters", `"HIGH"`, `"high"`},
		{"HIGH null", highRule, `null`},
		{"HIGH an array", highRule, `[]`},
		{"HIGH empty", highRule, `{}`},
		{"promotable under HIGH", `"max_attempts":2`, `"max_attempts":2,"promotable":false`},
		{"an unknown member of a route", `"max_attempts":2`, `"max_attempts":2,"max_size":1`},
		{"a member of a route twice", `"max_attempts":2`, `"max_attempts":2,"max_attempts":2`},
		{"no issuers", `"issuers":["control-01"],"max_validity_seconds":3600`, `"max_validity_seconds":3600`},
		{"empty issuers", `["control-01"]`, `[]`},
		{"issuers a string", `["control-01"]`, `"control-01"`},
		{"issuers null", `["control-01"]`, `null`},
		{"an issuer null", `["control-01"]`, `[null]`},
		{"an issuer a number", `["control-01"]`, `[1]`},
		{"an issuer an array", `["control-01"]`, `[["control-01"]]`},
		{"65 issuers", `["control-01"]`, issuers(65)},
		{"an issuer twice", `["control-01"]`, `["control-01","control-01"]`},
		{"an issuer twice with an escape", `["control-01"]`, `["control-01","control-01"]`},
		{"an issuer in capitals", `["control-01"]`, `["Control-01"]`},
		{"an issuer with an underscore", `["control-01"]`, `["control_01"]`},
		{"an issuer starting with a digit", `["control-01"]`, `["1control"]`},
		{"an issuer of 33 characters", `["control-01"]`, `["a` + strings.Repeat("b", 32) + `"]`},
		{"an issuer empty", `["control-01"]`, `[""]`},
		{"an issuer with a space", `["control-01"]`, `["control-01 "]`},
		{"an issuer with a lone surrogate", `["control-01"]`, `["a\ud800"]`},
		{"no validity", `"max_validity_seconds":3600,`, ``},
		{"validity 0", `3600`, `0`},
		{"validity over the last time", `3600`, fmt.Sprintf("%d", wire.MaxTime+1)},
		{"validity over 64 bits", `3600`, `18446744073709551616`},
		{"validity negative", `3600`, `-1`},
		{"validity negative zero", `3600`, `-0`},
		{"validity a fraction", `3600`, `3600.0`},
		{"validity with an exponent", `3600`, `36e2`},
		{"validity a string", `3600`, `"3600"`},
		{"validity null", `3600`, `null`},
		{"no attempts", `,"max_attempts":2`, ``},
		{"attempts 0", `"max_attempts":2`, `"max_attempts":0`},
		{"attempts 17", `"max_attempts":16`, `"max_attempts":17`},
		{"attempts 2.0", `"max_attempts":2`, `"max_attempts":2.0`},
		{"attempts a string", `"max_attempts":2`, `"max_attempts":"2"`},
		{"attempts true", `"max_attempts":2`, `"max_attempts":true`},
		{"attempts null", `"max_attempts":2`, `"max_attempts":null`},
		{"no promotable", `,"promotable":false`, ``},
		{"promotable a string", `"promotable":false`, `"promotable":"false"`},
		{"promotable a number", `"promotable":false`, `"promotable":0`},
		{"promotable null", `"promotable":false`, `"promotable":null`},
		{"promotable twice", `"promotable":false`, `"promotable":true,"promotable":false`},
		{"nested deeper than the form", `["control-01"]`, `[{"a":[{"b":[]}]}]`},
	} {
		cases[c.label] = replaced(t, c.old, c.new)
	}
	cases["routes null"] = `{"policy_version":1,"purpose":"synthetic-test","routes":null}`
	cases["routes an array"] = `{"policy_version":1,"purpose":"synthetic-test","routes":[]}`
	cases["no routes"] = `{"policy_version":1,"purpose":"synthetic-test"}`
	cases["an empty object"] = `{}`
	cases["nested without end"] = strings.Repeat("[", 20000) + strings.Repeat("]", 20000)

	for label, text := range cases {
		p, err := policy.Parse([]byte(text))
		expectCode(t, label, err, policy.Invalid)
		for _, route := range []authorization.Route{high, low} {
			if _, ok := p.Rule(route); ok {
				t.Errorf("%s: a refused policy releases %s", label, route)
			}
		}
	}
}

func TestRelease(t *testing.T) {
	p := mustParse(t, good)
	of := func(route authorization.Route, issuer string, validity uint64) authorization.Authorization {
		return authorization.Authorization{Route: route, Issuer: issuer, IssuedAt: 1000, ExpiresAt: 1000 + validity}
	}
	for _, c := range []struct {
		label string
		a     authorization.Authorization
		code  wire.Code
	}{
		{"HIGH as long as allowed", of(high, "control-01", 3600), ""},
		{"HIGH a second longer", of(high, "control-01", 3601), policy.ValidityTooLong},
		{"LOW as long as allowed", of(low, "control-02", 86400), ""},
		{"LOW a second longer", of(low, "control-02", 86401), policy.ValidityTooLong},
		{"LOW longer than HIGH allows", of(low, "control-01", 3601), ""},
		{"HIGH for a LOW issuer", of(high, "control-02", 1), policy.IssuerNotPermitted},
		{"an issuer not named", of(low, "control-03", 1), policy.IssuerNotPermitted},
		{"no issuer", of(low, "", 1), policy.IssuerNotPermitted},
		{"an issuer in capitals", of(low, "CONTROL-01", 1), policy.IssuerNotPermitted},
		{"no route", of("", "control-01", 1), policy.RouteNotPermitted},
		{"another route", of("MEDIUM", "control-01", 1), policy.RouteNotPermitted},
		{"expiring when issued", of(high, "control-01", 0), policy.ValidityTooLong},
		{"expiring before it was issued", authorization.Authorization{
			Route: high, Issuer: "control-01", IssuedAt: 10, ExpiresAt: 9}, policy.ValidityTooLong},
		{"the issuer is checked before the validity", of(high, "control-03", 99999), policy.IssuerNotPermitted},
	} {
		rule, err := p.Release(c.a)
		expectCode(t, c.label, err, c.code)
		if err == nil {
			want, _ := p.Rule(c.a.Route)
			if rule.MaxAttempts != want.MaxAttempts || rule.Promotable != want.Promotable {
				t.Errorf("%s: the rule of another route: %+v", c.label, rule)
			}
		} else if rule.MaxAttempts != 0 || rule.Issuers != nil {
			t.Errorf("%s: a refusal returned a rule: %+v", c.label, rule)
		}
	}
}

// What a caller does to a rule changes nothing in the policy.
func TestRuleIsACopy(t *testing.T) {
	p := mustParse(t, good)
	rule, _ := p.Rule(high)
	rule.Issuers[0], rule.MaxAttempts = "control-09", 16
	again, _ := p.Rule(high)
	if again.Issuers[0] != "control-01" || again.MaxAttempts != 2 {
		t.Errorf("the policy changed: %+v", again)
	}
}

// The example file that is installed with the repository is a policy this
// package reads.
func TestExampleFile(t *testing.T) {
	data, err := os.ReadFile("../../config/source.example.yaml")
	if err != nil {
		t.Fatalf("read the example: %v", err)
	}
	p, err := policy.Parse(data)
	if err != nil {
		t.Fatalf("the example: %v", err)
	}
	for _, route := range []authorization.Route{high, low} {
		if _, ok := p.Rule(route); !ok {
			t.Errorf("the example releases no %s", route)
		}
	}
}

func FuzzParse(f *testing.F) {
	f.Add([]byte(good))
	f.Add([]byte(`{"policy_version":1,"purpose":"synthetic-test","routes":{}}`))
	f.Add([]byte(`{"routes":{"HIGH":{"promotable":true}}}`))
	f.Add([]byte("\xef\xbb\xbf{}"))
	f.Fuzz(func(t *testing.T, data []byte) {
		p, err := policy.Parse(data)
		rules := map[authorization.Route]policy.Rule{}
		for _, route := range []authorization.Route{high, low} {
			if rule, ok := p.Rule(route); ok {
				rules[route] = rule
			}
		}
		if err != nil {
			if code, ok := wire.CodeOf(err); !ok || code != policy.Invalid {
				t.Fatalf("an error that is not %s: %v", policy.Invalid, err)
			}
			if len(rules) != 0 {
				t.Fatalf("a refused policy releases %v", rules)
			}
			return
		}
		if len(data) > policy.Limit || !json.Valid(data) {
			t.Fatalf("accepted %q", data)
		}
		for route, rule := range rules {
			if len(rule.Issuers) < 1 || len(rule.Issuers) > 64 || rule.MaxAttempts < 1 || rule.MaxAttempts > 16 ||
				rule.MaxValiditySeconds < 1 || rule.MaxValiditySeconds > wire.MaxTime {
				t.Fatalf("accepted %q with the rule %+v", data, rule)
			}
			for i, id := range rule.Issuers {
				if !wire.ValidApplianceID(id) || slices.Index(rule.Issuers, id) != i {
					t.Fatalf("accepted %q with the issuers %q", data, rule.Issuers)
				}
			}
			if route == high && rule.Promotable {
				t.Fatalf("accepted %q with a promotable HIGH", data)
			}
		}
	})
}
