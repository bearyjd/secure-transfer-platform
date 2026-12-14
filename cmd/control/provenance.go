package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"strconv"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/bearyjd/secure-transfer-platform/internal/authorization/wire"
	"github.com/bearyjd/secure-transfer-platform/internal/provenance"
)

// provenanceLimit is the largest provenance file, in bytes.
const provenanceLimit = 4096

// errProvenance says only that the file is not in its form: what it holds is
// never repeated.
var errProvenance = errors.New("the provenance file is not one JSON object with exactly who, what, when, where and why")

// parseProvenance reads the five Ws from a provenance file (docs/ACCEPTANCE.md
// section 9.1, step 6): at most provenanceLimit bytes of UTF-8 holding one JSON
// object with exactly the members who, what, when, where and why, each once.
// when is a time written as a plain integer; the others are strings that are a
// text-128. Nothing is repaired: bytes that are not UTF-8, and an escape that
// is half of a pair, are refused rather than replaced.
func parseProvenance(data []byte) (provenance.Provenance, error) {
	var none provenance.Provenance
	// json.Valid accepts exactly one value and what white space JSON allows
	// around it.
	if len(data) > provenanceLimit || !utf8.Valid(data) || !json.Valid(data) || !pairedSurrogates(data) {
		return none, errProvenance
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	if token, err := decoder.Token(); err != nil || token != json.Delim('{') {
		return none, errProvenance
	}
	var p provenance.Provenance
	texts := map[string]*string{"who": &p.Who, "what": &p.What, "where": &p.Where, "why": &p.Why}
	seen := map[string]bool{}
	for decoder.More() {
		name, err := decoder.Token()
		if err != nil {
			return none, errProvenance
		}
		member, ok := name.(string)
		if !ok || seen[member] {
			return none, errProvenance
		}
		seen[member] = true
		value, err := decoder.Token()
		if err != nil {
			return none, errProvenance
		}
		if member == "when" {
			number, ok := value.(json.Number)
			if !ok {
				return none, errProvenance
			}
			// No sign, fraction or exponent.
			when, ok := plainDecimal(number.String())
			if !ok || when > wire.MaxTime {
				return none, errProvenance
			}
			p.When = when
			continue
		}
		into, known := texts[member]
		text, isText := value.(string)
		if !known || !isText || !wire.ValidText128(text) {
			return none, errProvenance
		}
		*into = text
	}
	if token, err := decoder.Token(); err != nil || token != json.Delim('}') {
		return none, errProvenance
	}
	if len(seen) != len(texts)+1 {
		return none, errProvenance
	}
	return p, nil
}

// pairedSurrogates reports whether every \u escape of a valid JSON text that
// names half of a UTF-16 pair stands with its other half. A decoder would put
// U+FFFD in the place of a lone one.
func pairedSurrogates(data []byte) bool {
	// In valid JSON a backslash stands only in a string, and begins an escape.
	for i := 0; i < len(data); i++ {
		if data[i] != '\\' {
			continue
		}
		first, ok := escapedUnit(data[i:])
		if !ok {
			i++ // another escape: skip the character it names
			continue
		}
		i += 5
		if !utf16.IsSurrogate(first) {
			continue
		}
		second, ok := escapedUnit(data[i+1:])
		if !ok || utf16.DecodeRune(first, second) == utf8.RuneError {
			return false
		}
		i += 6
	}
	return true
}

// escapedUnit reads the escape \uXXXX that data begins with.
func escapedUnit(data []byte) (rune, bool) {
	if len(data) < 6 || data[0] != '\\' || data[1] != 'u' {
		return 0, false
	}
	unit, err := strconv.ParseUint(string(data[2:6]), 16, 16)
	if err != nil {
		return 0, false
	}
	return rune(unit), true
}
