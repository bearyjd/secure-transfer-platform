package judge

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

// lineDepth bounds how deeply the values of a line may be nested. No line of
// the acceptance interface needs more than four levels.
const lineDepth = 16

// integer is a JSON number with no fraction and no exponent.
var integer = regexp.MustCompile(`^-?(0|[1-9][0-9]*)$`)

// ParseLine reads what a program wrote on standard output, as docs/ACCEPTANCE.md
// section 2.3 defines the line: UTF-8, one JSON object, one newline at the end
// and nowhere else, at most MaxOutput bytes, no member name twice, and values
// that are only strings, integers, arrays and objects. Strings are returned as
// string, integers as json.Number, arrays as []any and objects as
// map[string]any.
func ParseLine(output []byte) (map[string]any, error) {
	switch {
	case len(output) == 0:
		return nil, errors.New("nothing was written")
	case len(output) > MaxOutput:
		return nil, fmt.Errorf("longer than %d bytes", MaxOutput)
	case !utf8.Valid(output):
		return nil, errors.New("not UTF-8")
	case output[len(output)-1] != '\n':
		return nil, errors.New("no newline at the end")
	case bytes.IndexByte(output, '\n') != len(output)-1:
		return nil, errors.New("more than one line")
	}
	body := output[:len(output)-1]
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	first, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf("not JSON: %w", err)
	}
	if first != json.Delim('{') {
		return nil, errors.New("not a JSON object")
	}
	object, err := parseObject(dec, 1)
	if err != nil {
		return nil, err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("something follows the JSON object")
	}
	return object, nil
}

func parseObject(dec *json.Decoder, depth int) (map[string]any, error) {
	object := map[string]any{}
	for dec.More() {
		token, err := dec.Token()
		if err != nil {
			return nil, fmt.Errorf("not JSON: %w", err)
		}
		name, ok := token.(string)
		if !ok {
			return nil, errors.New("not JSON: a member name is not a string")
		}
		if _, twice := object[name]; twice {
			return nil, fmt.Errorf("the member %q appears twice", name)
		}
		value, err := parseValue(dec, depth)
		if err != nil {
			return nil, fmt.Errorf("member %q: %w", name, err)
		}
		object[name] = value
	}
	if err := parseEnd(dec, '}'); err != nil {
		return nil, err
	}
	return object, nil
}

func parseValue(dec *json.Decoder, depth int) (any, error) {
	token, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf("not JSON: %w", err)
	}
	switch v := token.(type) {
	case string:
		return v, nil
	case json.Number:
		if !integer.MatchString(v.String()) {
			return nil, fmt.Errorf("the number %s is not a plain integer", v)
		}
		return v, nil
	case json.Delim:
		if depth >= lineDepth {
			return nil, errors.New("nested too deeply")
		}
		switch v {
		case '{':
			return parseObject(dec, depth+1)
		case '[':
			array := []any{}
			for dec.More() {
				item, err := parseValue(dec, depth+1)
				if err != nil {
					return nil, err
				}
				array = append(array, item)
			}
			if err := parseEnd(dec, ']'); err != nil {
				return nil, err
			}
			return array, nil
		}
		return nil, fmt.Errorf("not JSON: unexpected %s", v)
	default:
		return nil, fmt.Errorf("%v is not a string, an integer, an array or an object", token)
	}
}

// parseEnd reads the delimiter that closes an array or an object.
func parseEnd(dec *json.Decoder, want json.Delim) error {
	token, err := dec.Token()
	if err != nil {
		return fmt.Errorf("not JSON: %w", err)
	}
	if token != want {
		return fmt.Errorf("not JSON: %v where %s should be", token, want)
	}
	return nil
}

// Expect returns nil only if the program answered with this exit status and a
// line holding exactly these members with these values. In want, a value is a
// string, an int, int64 or uint64, a []any or a map[string]any.
func (r Result) Expect(status int, want map[string]any) error {
	got := describe(r.Line)
	if r.Status != status {
		return fmt.Errorf("exit status %d with line %s; want status %d with line %s",
			r.Status, got, status, describe(want))
	}
	if err := match("line", r.Line, want); err != nil {
		return fmt.Errorf("exit status %d with line %s: %w; want %s", r.Status, got, err, describe(want))
	}
	return nil
}

// Accepts returns nil only if the program accepted with exactly this line.
func (r Result) Accepts(want map[string]any) error { return r.Expect(Accepted, want) }

// RefusesWith returns nil only if the program refused with exactly the line
// {"code":"<code>"}.
func (r Result) RefusesWith(code string) error {
	return r.Expect(Refused, map[string]any{"code": code})
}

// match compares a parsed value with the one expected, member by member.
func match(at string, got, want any) error {
	switch w := want.(type) {
	case string:
		g, ok := got.(string)
		if !ok || g != w {
			return fmt.Errorf("%s is %s, want the string %q", at, describe(got), w)
		}
	case int:
		return matchNumber(at, got, strconv.FormatInt(int64(w), 10))
	case int64:
		return matchNumber(at, got, strconv.FormatInt(w, 10))
	case uint64:
		return matchNumber(at, got, strconv.FormatUint(w, 10))
	case []any:
		g, ok := got.([]any)
		if !ok {
			return fmt.Errorf("%s is %s, want an array", at, describe(got))
		}
		if len(g) != len(w) {
			return fmt.Errorf("%s has %d element(s), want %d", at, len(g), len(w))
		}
		for i := range w {
			if err := match(fmt.Sprintf("%s[%d]", at, i), g[i], w[i]); err != nil {
				return err
			}
		}
	case map[string]any:
		g, ok := got.(map[string]any)
		if !ok {
			return fmt.Errorf("%s is %s, want an object", at, describe(got))
		}
		var missing, extra []string
		for name := range w {
			if _, ok := g[name]; !ok {
				missing = append(missing, name)
			}
		}
		for name := range g {
			if _, ok := w[name]; !ok {
				extra = append(extra, name)
			}
		}
		if len(missing)+len(extra) != 0 {
			slices.Sort(missing)
			slices.Sort(extra)
			return fmt.Errorf("%s has the wrong members: missing [%s], not allowed [%s]",
				at, strings.Join(missing, " "), strings.Join(extra, " "))
		}
		names := make([]string, 0, len(w))
		for name := range w {
			names = append(names, name)
		}
		slices.Sort(names)
		for _, name := range names {
			if err := match(at+"."+name, g[name], w[name]); err != nil {
				return err
			}
		}
	default:
		return fmt.Errorf("%s: the test expects a value of type %T, which no line can hold", at, want)
	}
	return nil
}

func matchNumber(at string, got any, want string) error {
	g, ok := got.(json.Number)
	if !ok || g.String() != want {
		return fmt.Errorf("%s is %s, want the integer %s", at, describe(got), want)
	}
	return nil
}

// describe renders a value as JSON for a failure message.
func describe(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return fmt.Sprintf("%v", v)
	}
	const most = 600
	if len(b) > most {
		return string(b[:most]) + "..."
	}
	return string(b)
}
