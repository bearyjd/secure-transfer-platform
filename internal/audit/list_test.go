package audit

import (
	"bytes"
	"encoding/base64"
	"errors"
	"slices"
	"strings"
	"testing"
)

func TestParseList(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name, body string
		want       [][]byte
	}{
		{"empty", `{"receipts":[]}`, [][]byte{}},
		{"two, with white space", " {\n\t\"receipts\" : [ \"YQ==\" , \"YmM=\" ] }\r\n",
			[][]byte{[]byte("a"), []byte("bc")}},
		{"an empty string", `{"receipts":[""]}`, [][]byte{{}}},
		{"the name written with an escape", `{"receipts":["YWJj"]}`, [][]byte{[]byte("abc")}},
	} {
		got, err := ParseList([]byte(c.body))
		if err != nil || got == nil || !slices.EqualFunc(got, c.want, bytes.Equal) {
			t.Errorf("%s: %q, %v", c.name, got, err)
		}
	}
}

func TestParseListRefuses(t *testing.T) {
	t.Parallel()
	for name, body := range map[string]string{
		"nothing":                 "",
		"not JSON":                "receipts",
		"an array":                `["YQ=="]`,
		"a string":                `"receipts"`,
		"null":                    `null`,
		"no member":               `{}`,
		"another member":          `{"receipt":[]}`,
		"capitals":                `{"Receipts":[]}`,
		"an added member":         `{"receipts":[],"more":[]}`,
		"an added member first":   `{"more":[],"receipts":[]}`,
		"the member twice":        `{"receipts":[],"receipts":[]}`,
		"not an array":            `{"receipts":"YQ=="}`,
		"null for the array":      `{"receipts":null}`,
		"an object for the array": `{"receipts":{}}`,
		"a number":                `{"receipts":["YQ==",1]}`,
		"a null element":          `{"receipts":[null]}`,
		"a nested array":          `{"receipts":[["YQ=="]]}`,
		"an object element":       `{"receipts":[{}]}`,
		"not base64":              `{"receipts":["****"]}`,
		"no padding":              `{"receipts":["YQ"]}`,
		"too much padding":        `{"receipts":["YQ==="]}`,
		"the URL alphabet":        `{"receipts":["-_8="]}`,
		"unused bits set":         `{"receipts":["YR=="]}`,
		"a line break":            `{"receipts":["YWJj\nYWJj"]}`,
		"a carriage return":       `{"receipts":["YWJj\r"]}`,
		"a space":                 `{"receipts":["YWJj "]}`,
		"cut short":               `{"receipts":["YQ=="]`,
		"two objects":             `{"receipts":[]}{}`,
		"text after it":           `{"receipts":[]}x`,
		"a trailing comma":        `{"receipts":["YQ==",]}`,
		"a missing comma":         `{"receipts":["YQ==" "YQ=="]}`,
		"a missing colon":         `{"receipts" []}`,
		"a byte order mark":       "\xef\xbb\xbf" + `{"receipts":[]}`,
		"not UTF-8":               "{\"receipts\":[\"\xff\"]}",
		"deeply nested":           strings.Repeat("[", 20000) + strings.Repeat("]", 20000),
	} {
		got, err := ParseList([]byte(body))
		if !errors.Is(err, ErrList) || got != nil {
			t.Errorf("%s: %q, %v", name, got, err)
		}
	}
}

// The limit is on the whole body: a good list of exactly MaxListBytes is read,
// and one byte more is not.
func TestParseListLimit(t *testing.T) {
	t.Parallel()
	list := `{"receipts":[]}`
	at := []byte(list + strings.Repeat(" ", MaxListBytes-len(list)))
	if _, err := ParseList(at); err != nil {
		t.Errorf("at the limit: %v", err)
	}
	if _, err := ParseList(append(at, ' ')); !errors.Is(err, ErrList) {
		t.Errorf("over the limit: %v", err)
	}
}

func FuzzParseList(f *testing.F) {
	for _, seed := range []string{
		`{"receipts":[]}`, `{"receipts":["YQ==",""]}`, `{"receipts":["YR=="]}`, `{"receipts":[],"x":1}`, "",
		`{"receipts":[1]}`, `{"receipts":["YWJj\n"]}`,
	} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, body []byte) {
		list, err := ParseList(body)
		if err != nil {
			if !errors.Is(err, ErrList) || list != nil {
				t.Fatalf("%q, %v", list, err)
			}
			return
		}
		// What was read, written in the one form, reads the same.
		var again []string
		for _, item := range list {
			again = append(again, `"`+base64.StdEncoding.EncodeToString(item)+`"`)
		}
		same, err := ParseList([]byte(`{"receipts":[` + strings.Join(again, ",") + `]}`))
		if err != nil || !slices.EqualFunc(same, list, bytes.Equal) {
			t.Fatalf("read again: %q, %v", same, err)
		}
	})
}
