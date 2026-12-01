// Package policy holds SOURCE's own release authority: the release policy file
// of docs/ACCEPTANCE.md section 10.3, and the question whether it releases a
// transfer (ADR 0007; D-14, provisional).
//
// The file's form is a synthetic test format. The owner has answered that this
// work builds it, as strict JSON marked synthetic-test whose retry limit is the
// present policy's; what that answer leaves open is provisional
// (docs/requests/T-006.md, item 6). It decides no handling rule: D-13 is open. A
// SOURCE in a production environment must not release anything by it.
//
// A policy only narrows. It names no key, flow, directory or destination, and
// nothing it can say changes a transfer's route. Reading is strict: whatever is
// not exactly the form is refused whole, and no member has a default. The zero
// Policy releases nothing.
package policy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"unicode/utf8"

	"github.com/bearyjd/secure-transfer-platform/internal/authorization"
	"github.com/bearyjd/secure-transfer-platform/internal/authorization/wire"
)

// Limit is the most bytes a policy file may have.
const Limit = 65536

// The refusals of this package (docs/ACCEPTANCE.md section 10, provisional).
const (
	Invalid            wire.Code = "POLICY_INVALID"
	RouteNotPermitted  wire.Code = "ROUTE_NOT_PERMITTED"
	IssuerNotPermitted wire.Code = "ISSUER_NOT_PERMITTED"
	ValidityTooLong    wire.Code = "VALIDITY_TOO_LONG"
)

// The values of the form.
const (
	version = 1
	purpose = "synthetic-test"

	mostIssuers  = 64
	mostAttempts = 16
	// mostDepth is deeper than the form goes: the top object, routes, a route
	// and its issuers.
	mostDepth = 4

	nameVersion     = "policy_version"
	namePurpose     = "purpose"
	nameRoutes      = "routes"
	nameIssuers     = "issuers"
	nameMaxValidity = "max_validity_seconds"
	nameMaxAttempts = "max_attempts"
	namePromotable  = "promotable"
)

// Rule is a policy's entry for one route.
type Rule struct {
	// Issuers are who may authorize the route.
	Issuers []string
	// MaxValiditySeconds is the longest expires_at - issued_at released.
	MaxValiditySeconds uint64
	// MaxAttempts is how many times one transfer may be written into the flow,
	// the first included.
	MaxAttempts uint64
	// Promotable says that a LOW package is also encrypted to the HIGH
	// recipients (D-16, provisional). It is never set for HIGH.
	Promotable bool
}

// Policy is a release policy that was read. The zero value releases nothing.
type Policy struct {
	// high and low are the entries of the routes, nil where a route is not
	// released.
	high, low *Rule
}

// Parse reads a release policy file. Anything that is not exactly the form of
// docs/ACCEPTANCE.md section 10.3 is refused with POLICY_INVALID, and no part
// of it is used.
func Parse(data []byte) (Policy, error) {
	p, err := parse(data)
	if err != nil {
		return Policy{}, wire.Refusef(Invalid, "release policy: %w", err)
	}
	return p, nil
}

func parse(data []byte) (Policy, error) {
	switch {
	case len(data) > Limit:
		return Policy{}, fmt.Errorf("over %d bytes", Limit)
	case !utf8.Valid(data):
		return Policy{}, errors.New("not UTF-8")
	// One value with nothing but JSON white space around it. A byte order mark
	// is no white space.
	case !json.Valid(data):
		return Policy{}, errors.New("not one JSON value")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	root, err := read(decoder, 0)
	if err != nil {
		return Policy{}, err
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return Policy{}, errors.New("something follows the value")
	}
	return fromValue(root)
}

// read reads the next value: a map[string]any, a []any, or what the decoder
// gives for the rest. A name that comes twice in an object, compared as the text
// it stands for, is an error.
func read(decoder *json.Decoder, depth int) (any, error) {
	token, err := decoder.Token()
	if err != nil {
		return nil, fmt.Errorf("not JSON: %w", err)
	}
	opening, ok := token.(json.Delim)
	if !ok {
		return token, nil
	}
	if depth >= mostDepth {
		return nil, errors.New("nested too deeply")
	}
	var value any
	switch opening {
	case '{':
		object := map[string]any{}
		for decoder.More() {
			token, err := decoder.Token()
			if err != nil {
				return nil, fmt.Errorf("not JSON: %w", err)
			}
			name, ok := token.(string)
			if !ok {
				return nil, errors.New("a name is not a string")
			}
			if _, twice := object[name]; twice {
				return nil, errors.New("a member is given twice")
			}
			if object[name], err = read(decoder, depth+1); err != nil {
				return nil, err
			}
		}
		value = object
	case '[':
		array := []any{}
		for decoder.More() {
			item, err := read(decoder, depth+1)
			if err != nil {
				return nil, err
			}
			array = append(array, item)
		}
		value = array
	default:
		return nil, errors.New("not JSON")
	}
	// The closing delimiter.
	if _, err := decoder.Token(); err != nil {
		return nil, fmt.Errorf("not JSON: %w", err)
	}
	return value, nil
}

// members returns the value as an object that holds every required member, may
// hold the optional ones, and holds no other.
func members(value any, required, optional []string) (map[string]any, error) {
	object, ok := value.(map[string]any)
	if !ok {
		return nil, errors.New("not an object")
	}
	for name := range object {
		if !slices.Contains(required, name) && !slices.Contains(optional, name) {
			return nil, errors.New("an unknown member")
		}
	}
	for _, name := range required {
		if _, ok := object[name]; !ok {
			return nil, fmt.Errorf("without %s", name)
		}
	}
	return object, nil
}

// number returns a JSON number written as plain decimal, from low to high.
func number(value any, low, high uint64) (uint64, error) {
	written, ok := value.(json.Number)
	if !ok {
		return 0, errors.New("not a number")
	}
	text := written.String()
	n, err := strconv.ParseUint(text, 10, 64)
	// Formatting the number again leaves no sign, fraction, exponent or leading
	// zero.
	if err != nil || strconv.FormatUint(n, 10) != text || n < low || n > high {
		return 0, fmt.Errorf("not a plain decimal number from %d to %d", low, high)
	}
	return n, nil
}

func fromValue(root any) (Policy, error) {
	top, err := members(root, []string{nameVersion, namePurpose, nameRoutes}, nil)
	if err != nil {
		return Policy{}, err
	}
	if _, err := number(top[nameVersion], version, version); err != nil {
		return Policy{}, fmt.Errorf("%s: %w", nameVersion, err)
	}
	if top[namePurpose] != any(purpose) {
		return Policy{}, fmt.Errorf("%s is not %q", namePurpose, purpose)
	}
	routes, err := members(top[nameRoutes], nil, []string{string(authorization.High), string(authorization.Low)})
	if err != nil {
		return Policy{}, fmt.Errorf("%s: %w", nameRoutes, err)
	}
	var p Policy
	for _, route := range []authorization.Route{authorization.High, authorization.Low} {
		value, there := routes[string(route)]
		if !there {
			continue
		}
		r, err := rule(value, route)
		if err != nil {
			return Policy{}, fmt.Errorf("route %s: %w", route, err)
		}
		if route == authorization.High {
			p.high = &r
		} else {
			p.low = &r
		}
	}
	return p, nil
}

func rule(value any, route authorization.Route) (Rule, error) {
	required := []string{nameIssuers, nameMaxValidity, nameMaxAttempts}
	if route == authorization.Low {
		required = append(required, namePromotable)
	}
	object, err := members(value, required, nil)
	if err != nil {
		return Rule{}, err
	}
	var r Rule
	if r.Issuers, err = issuers(object[nameIssuers]); err != nil {
		return Rule{}, fmt.Errorf("%s: %w", nameIssuers, err)
	}
	if r.MaxValiditySeconds, err = number(object[nameMaxValidity], 1, wire.MaxTime); err != nil {
		return Rule{}, fmt.Errorf("%s: %w", nameMaxValidity, err)
	}
	if r.MaxAttempts, err = number(object[nameMaxAttempts], 1, mostAttempts); err != nil {
		return Rule{}, fmt.Errorf("%s: %w", nameMaxAttempts, err)
	}
	if route == authorization.Low {
		promotable, ok := object[namePromotable].(bool)
		if !ok {
			return Rule{}, fmt.Errorf("%s is not true or false", namePromotable)
		}
		r.Promotable = promotable
	}
	return r, nil
}

// issuers reads an array of 1 to 64 different appliance ids.
func issuers(value any) ([]string, error) {
	list, ok := value.([]any)
	if !ok || len(list) < 1 || len(list) > mostIssuers {
		return nil, fmt.Errorf("not an array of 1 to %d strings", mostIssuers)
	}
	var ids []string
	for _, item := range list {
		id, ok := item.(string)
		if !ok || !wire.ValidApplianceID(id) {
			return nil, errors.New("not an appliance id")
		}
		if slices.Contains(ids, id) {
			return nil, errors.New("one appliance id twice")
		}
		ids = append(ids, id)
	}
	return ids, nil
}

// Rule returns the policy's entry for the route, and false if the route is not
// released. A value that is no route has no entry.
func (p Policy) Rule(route authorization.Route) (Rule, bool) {
	var entry *Rule
	switch route {
	case authorization.High:
		entry = p.high
	case authorization.Low:
		entry = p.low
	}
	if entry == nil {
		return Rule{}, false
	}
	r := *entry
	r.Issuers = slices.Clone(r.Issuers)
	return r, true
}

// Release runs steps 5 to 7 of docs/ACCEPTANCE.md section 10.5 on a verified
// authorization, with the entry of its own route and no other, and returns that
// entry. The refusals are ROUTE_NOT_PERMITTED, ISSUER_NOT_PERMITTED and
// VALIDITY_TOO_LONG.
//
// It looks at neither the signature nor the time.
func (p Policy) Release(a authorization.Authorization) (Rule, error) {
	r, ok := p.Rule(a.Route)
	if !ok {
		return Rule{}, wire.Refusef(RouteNotPermitted, "the policy does not release the route")
	}
	if !slices.Contains(r.Issuers, a.Issuer) {
		return Rule{}, wire.Refusef(IssuerNotPermitted, "the policy does not release the route for the issuer")
	}
	// A verified authorization expires after it was issued; one that does not is
	// not released either.
	if a.ExpiresAt <= a.IssuedAt || a.ExpiresAt-a.IssuedAt > r.MaxValiditySeconds {
		return Rule{}, wire.Refusef(ValidityTooLong, "the authorization is valid for longer than the policy releases")
	}
	return r, nil
}
