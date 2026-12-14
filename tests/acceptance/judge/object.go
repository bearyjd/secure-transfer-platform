package judge

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"unicode/utf8"
)

// ParseObject reads a body that is one JSON object and nothing else but white
// space, as an HTTP answer or request of docs/ACCEPTANCE.md section 5.5 is:
// UTF-8, no member name twice, and values that are only strings, integers,
// arrays and objects, returned as ParseLine returns them.
func ParseObject(body []byte) (map[string]any, error) {
	if !utf8.Valid(body) {
		return nil, errors.New("not UTF-8")
	}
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

// Match returns nil only if the object has exactly these members with these
// values, which are as Result.Expect takes them.
func Match(got, want map[string]any) error { return match("object", got, want) }

// Done is closed when the program has ended. A test that waits for the program
// to do something waits for this too, so that a program that ends instead is
// found at once.
func (r *Running) Done() <-chan struct{} { return r.exited }
