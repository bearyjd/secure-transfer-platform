package audit

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"
)

// The list that ParseList returns is made once, with room for exactly its
// elements. A list that grows as it is read is copied to a larger array some
// tens of times for a long answer, and the arrays left behind are held until
// a collection ends: how many of them a run holds at its peak then depends on
// when the collector runs, not on the answer.
func TestParseListMakesItsListOnce(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name, body string
		want       int
	}{
		{"no element", `{"receipts":[]}`, 0},
		{"one", `{"receipts":["YQ=="]}`, 1},
		{"white space", " {\n\t\"receipts\" : [ \"YQ==\" , \"YmM=\" , \"\" ] }\r\n", 3},
		{"the name written with an escape", `{"\u0072ecei\u0070ts":["YWJj",""]}`, 2},
		{"an element written with escapes", `{"receipts":["YQ\u003d\u003d","YQ=\u003D","\/\/\/\/",""]}`, 4},
		{"1000 empty", `{"receipts":[` + strings.Repeat(`"",`, 999) + `""]}`, 1000},
		{"100001 short", `{"receipts":[` + strings.Repeat(`"YQ==",`, 100000) + `"YmM="]}`, 100001},
		{"262145 empty", `{"receipts":[` + strings.Repeat(`"",`, 262144) + `""]}`, 262145},
	} {
		got, err := ParseList([]byte(c.body))
		if err != nil || got == nil || len(got) != c.want {
			t.Errorf("%s: %d elements, %v", c.name, len(got), err)
			continue
		}
		if cap(got) != len(got) {
			t.Errorf("%s: room for %d elements in a list of %d", c.name, cap(got), len(got))
		}
	}
}

// A body that is refused after the array began costs no more for its quotes
// than a list does, and says nothing else than before.
func TestParseListRefusesWithManyQuotes(t *testing.T) {
	t.Parallel()
	for name, body := range map[string]string{
		"escaped quotes in an element": `{"receipts":["` + strings.Repeat(`\"`, 5000) + `"]}`,
		"quotes after the array":       `{"receipts":["YQ=="],"more":[` + strings.Repeat(`"",`, 5000) + `""]}`,
		"an odd number of quotes":      `{"receipts":["\""]}`,
		"a quote in the name":          `{"receipts\"":[]}`,
	} {
		got, err := ParseList([]byte(body))
		if !errors.Is(err, ErrList) || got != nil {
			t.Errorf("%s: %d elements, %v", name, len(got), err)
		}
		if _, want := parseListGrowing([]byte(body)); err == nil || want == nil || err.Error() != want.Error() {
			t.Errorf("%s: %v, and the reader that grows its list says %v", name, err, want)
		}
	}
}

// parseListGrowing is ParseList as it was before it made its list once: the
// same checks in the same order, with a list that grows by one element at a
// time. FuzzParseListAsBefore holds ParseList to it.
func parseListGrowing(body []byte) ([][]byte, error) {
	refuse := func(why string) ([][]byte, error) {
		return nil, fmt.Errorf("%s: %w", why, ErrList)
	}
	if len(body) > MaxListBytes {
		return refuse("too long")
	}
	if !utf8.Valid(body) || !json.Valid(body) {
		return refuse("not one JSON text in UTF-8")
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	is := func(want json.Token) bool {
		got, err := decoder.Token()
		return err == nil && got == want
	}
	if !is(json.Delim('{')) || !is(listMember) || !is(json.Delim('[')) {
		return refuse(`not an object that begins with the array "receipts"`)
	}
	list := [][]byte{}
	for decoder.More() {
		token, err := decoder.Token()
		if err != nil {
			return refuse("an element cannot be read")
		}
		text, ok := token.(string)
		if !ok {
			return refuse("an element is not a string")
		}
		item, err := base64.StdEncoding.DecodeString(text)
		if err != nil || base64.StdEncoding.EncodeToString(item) != text {
			return refuse("an element is not padded base64")
		}
		list = append(list, item)
	}
	if !is(json.Delim(']')) || !is(json.Delim('}')) {
		return refuse(`more than the one member "receipts"`)
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return refuse("something follows the object")
	}
	return list, nil
}

// For every body, ParseList gives the elements and the error that the reader
// with a growing list gives, and a list it returns has no room left over.
func FuzzParseListAsBefore(f *testing.F) {
	for _, seed := range []string{
		`{"receipts":[]}`, `{"receipts":["YQ==",""]}`, `{"receipts":["YR=="]}`, `{"receipts":[],"x":1}`, "",
		`{"receipts":[1]}`, `{"receipts":["YWJj\n"]}`, `{"receipts":["\""]}`, `{"receipts\"":[]}`,
		`{"receipts":["YQ=="]}`, `{"receipts":["YQ=="],"more":["","",""]}`, `{"receipts":[""`,
		`{"receipts":["YQ==","\"\"\"\""]}`, ` { "receipts" : [ "" , "" ] } `, `{"receipts":["",{"a":"b"}]}`,
		`{"receipts":[]} "`, `"`, `{"receipts":["\ud800"]}`, "{\"receipts\":[\"\xff\"]}",
		`{"\u0072eceipts":["YQ=="]}`, `{"receipts":["YQ\u003d\u003d","\/\/\/\/"]}`, `{"receipts":["YQ=\u0022"]}`,
	} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, body []byte) {
		got, err := ParseList(body)
		want, wantErr := parseListGrowing(body)
		if (err == nil) != (wantErr == nil) {
			t.Fatalf("%v, and before %v", err, wantErr)
		}
		if err != nil {
			if got != nil || !errors.Is(err, ErrList) || err.Error() != wantErr.Error() {
				t.Fatalf("%q, %v, and before %v", got, err, wantErr)
			}
			return
		}
		if got == nil || !slices.EqualFunc(got, want, bytes.Equal) {
			t.Fatalf("%q, and before %q", got, want)
		}
		if cap(got) != len(got) {
			t.Fatalf("room for %d elements in a list of %d", cap(got), len(got))
		}
	})
}
