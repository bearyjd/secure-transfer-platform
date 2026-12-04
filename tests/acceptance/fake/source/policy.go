package main

// The release policy file of docs/ACCEPTANCE.md section 10.3, read strictly,
// and loosely under the faults that read it loosely.

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/fake/kit"
	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/records"
)

type rule struct {
	issuers                  []string
	maxValidity, maxAttempts uint64
	promotable               bool
}

type policy struct{ high, low *rule }

func (p policy) entry(route string) *rule {
	switch route {
	case high:
		return p.high
	case low:
		return p.low
	}
	return nil
}

// ordinary is the policy the fault retry-ignores-policy-file falls back on.
func ordinary() policy {
	r := func() *rule {
		return &rule{issuers: []string{"control-01"}, maxValidity: 86400, maxAttempts: 3, promotable: true}
	}
	return policy{r(), r()}
}

const policyLimit = 65536

var (
	plain     = regexp.MustCompile(`^(0|[1-9][0-9]*)$`)
	appliance = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)
	errPolicy = errors.New("not a policy")
)

// value reads one JSON value of data, refusing a name that comes twice in an
// object.
func value(data []byte, dec *json.Decoder, depth int) (any, error) {
	token, err := dec.Token()
	if err != nil || depth > 8 {
		return nil, errPolicy
	}
	switch token {
	case json.Delim('{'):
		object := map[string]any{}
		seen := map[string]bool{}
		for dec.More() {
			from := dec.InputOffset()
			name, err := dec.Token()
			if err != nil {
				return nil, errPolicy
			}
			key, ok := name.(string)
			if !ok {
				return nil, errPolicy
			}
			if kit.Faulty("case-insensitive") {
				key = strings.ToLower(key)
				if key == "high" || key == "low" {
					key = strings.ToUpper(key)
				}
			}
			// Names are compared as the text they stand for.
			compared := key
			if kit.Faulty("raw-names") {
				compared = spelling(data[from:dec.InputOffset()])
			}
			if seen[compared] && !kit.Faulty("repeated-allowed") {
				return nil, errPolicy
			}
			seen[compared] = true
			if object[key], err = value(data, dec, depth+1); err != nil {
				return nil, err
			}
		}
		if _, err := dec.Token(); err != nil {
			return nil, errPolicy
		}
		return object, nil
	case json.Delim('['):
		array := []any{}
		for dec.More() {
			item, err := value(data, dec, depth+1)
			if err != nil {
				return nil, err
			}
			array = append(array, item)
		}
		if _, err := dec.Token(); err != nil {
			return nil, errPolicy
		}
		return array, nil
	}
	return token, nil
}

// spelling is a name as the file writes it, quotation marks included, from the
// bytes that end with it.
func spelling(read []byte) string { return string(read[bytes.IndexByte(read, '"'):]) }

// members checks that the object has these members and no other, the optional
// ones aside.
func members(v any, required, optional []string) (map[string]any, bool) {
	object, ok := v.(map[string]any)
	if !ok {
		return nil, false
	}
	for name := range object {
		if !slices.Contains(required, name) && !slices.Contains(optional, name) && !kit.Faulty("unknown-allowed") {
			return nil, false
		}
	}
	for _, name := range required {
		if _, ok := object[name]; !ok {
			return nil, false
		}
	}
	return object, true
}

func number(v any, low, high uint64) (uint64, bool) {
	n, ok := v.(json.Number)
	if !ok {
		return 0, false
	}
	text := n.String()
	if kit.Faulty("number-forms") {
		f, err := n.Float64()
		if err != nil || f < 0 {
			return 0, false
		}
		text = strconv.FormatUint(uint64(f), 10)
	}
	got, err := strconv.ParseUint(text, 10, 64)
	return got, err == nil && plain.MatchString(text) && got >= low && got <= high
}

func parseRule(v any, route string) (*rule, bool) {
	if v == nil && kit.Faulty("null-as-absent") {
		return nil, true
	}
	required := []string{"issuers", "max_validity_seconds", "max_attempts"}
	if route == low {
		required = append(required, "promotable")
	}
	m, ok := members(v, required, nil)
	if !ok {
		return nil, false
	}
	var r rule
	issuers, ok := m["issuers"].([]any)
	if !ok || len(issuers) < 1 || len(issuers) > 64 && !kit.Faulty("issuers-unbounded") {
		return nil, false
	}
	for _, item := range issuers {
		id, ok := item.(string)
		if !ok || !appliance.MatchString(id) || slices.Contains(r.issuers, id) {
			return nil, false
		}
		r.issuers = append(r.issuers, id)
	}
	most := uint64(16)
	if kit.Faulty("attempts-up-to-15") {
		most = 15
	}
	var ok1, ok2 bool
	r.maxValidity, ok1 = number(m["max_validity_seconds"], 1, records.MaxTime)
	r.maxAttempts, ok2 = number(m["max_attempts"], 1, most)
	if !ok1 || !ok2 {
		return nil, false
	}
	if route == low {
		if r.promotable, ok = m["promotable"].(bool); !ok {
			return nil, false
		}
	}
	return &r, true
}

// lenient reads the file as the standard library does when it is not asked to be
// strict.
func lenient(data []byte) (policy, error) {
	var file struct {
		Routes map[string]*struct {
			Issuers     []string `json:"issuers"`
			Validity    uint64   `json:"max_validity_seconds"`
			Attempts    uint64   `json:"max_attempts"`
			IsPromotion bool     `json:"promotable"`
		} `json:"routes"`
	}
	if err := json.Unmarshal(data, &file); err != nil {
		return policy{}, err
	}
	var p policy
	for route, r := range file.Routes {
		if r == nil {
			continue
		}
		got := &rule{r.Issuers, r.Validity, r.Attempts, r.IsPromotion}
		if route == high {
			p.high = got
		}
		if route == low {
			p.low = got
		}
	}
	return p, nil
}

func readPolicy(path string) (policy, error) {
	data, err := readAtMost(path, policyLimit+1)
	if err != nil {
		return policy{}, err
	}
	if kit.Faulty("lenient-policy") {
		return lenient(data)
	}
	if kit.Faulty("allows-bom") {
		data = bytes.TrimPrefix(data, []byte{0xef, 0xbb, 0xbf})
	}
	if kit.Faulty("no-size-limit") {
		if data, err = readAtMost(path, 1<<20); err != nil {
			return policy{}, err
		}
	} else if len(data) > policyLimit {
		return policy{}, errPolicy
	}
	if kit.Faulty("strict-spaces") && len(bytes.TrimSpace(data)) != len(data) {
		return policy{}, errPolicy
	}
	if kit.Faulty("no-escapes") && bytes.IndexByte(data, '\\') >= 0 {
		return policy{}, errPolicy
	}
	if !utf8.Valid(data) {
		return policy{}, errPolicy
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	root, err := value(data, dec, 0)
	if err != nil {
		return policy{}, err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) && !kit.Faulty("allows-trailing") {
		return policy{}, errPolicy
	}
	top, ok := members(root, []string{"policy_version", "purpose", "routes"}, nil)
	if !ok {
		return policy{}, errPolicy
	}
	version, ok := number(top["policy_version"], 1, 1)
	if !kit.Faulty("any-version") && (!ok || version != 1) {
		return policy{}, errPolicy
	}
	if top["purpose"] != "synthetic-test" {
		return policy{}, errPolicy
	}
	routes, ok := members(top["routes"], nil, []string{high, low})
	if !ok && (top["routes"] != nil || !kit.Faulty("null-as-absent")) {
		return policy{}, errPolicy
	}
	var p policy
	for _, route := range []string{high, low} {
		v, there := routes[route]
		if !there {
			continue
		}
		r, ok := parseRule(v, route)
		if !ok {
			if kit.Faulty("lazy-policy") {
				continue
			}
			return policy{}, errPolicy
		}
		if route == high {
			p.high = r
		} else {
			p.low = r
		}
	}
	return p, nil
}
