package judge_test

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/judge"
)

func TestParseLine(t *testing.T) {
	t.Parallel()
	good := []string{
		"{}\n",
		`{"a":"","b":0,"c":-7,"d":18446744073709551616,"e":[1,[{}]],"f":{"a":{"b":"c"}}}` + "\n",
		"{\"a\":\"\\u0000 \\n é\"}\n",
		`{"a":1,"A":2}` + "\n",
		"  {\t}  \r\n",
	}
	for _, line := range good {
		if _, err := judge.ParseLine([]byte(line)); err != nil {
			t.Errorf("%q: %v", line, err)
		}
	}
	bad := []string{
		"", "\n", "{}", "{}\n\n", "{}\n ", "{\n}\n", "null\n", "1\n", `"a"` + "\n", "[]\n", "{\n",
		`{"a":null}` + "\n", `{"a":true}` + "\n", `{"a":false}` + "\n", `{"a":1.0}` + "\n",
		`{"a":1e3}` + "\n", `{"a":1E3}` + "\n", `{"a":-0.5}` + "\n", `{"a":01}` + "\n",
		`{"a":+1}` + "\n", `{"a":NaN}` + "\n", `{"a":[1.5]}` + "\n", `{"a":{"b":2.0}}` + "\n",
		`{"a":1,"a":2}` + "\n", `{"a":{"b":1,"b":1}}` + "\n", `{"a":[{"b":1,"b":1}]}` + "\n",
		`{"a":1,}` + "\n", `{a:1}` + "\n", `{'a':1}` + "\n", `{"a" 1}` + "\n", `{"a":}` + "\n",
		`{} {}` + "\n", `{}x` + "\n", `{}]` + "\n", `{"a":"` + "\xff" + `"}` + "\n",
		"\ufeff{}\n", `{"a":"b"` + "\n", `{"a":[1}` + "\n", `// no` + "\n" + `{}` + "\n",
		`{"a":` + strings.Repeat("[", 40) + strings.Repeat("]", 40) + "}\n",
		`{"a":"` + strings.Repeat("x", judge.MaxOutput) + `"}` + "\n",
	}
	for _, line := range bad {
		if got, err := judge.ParseLine([]byte(line)); err == nil {
			t.Errorf("%.80q was read as %.80v", line, got)
		}
	}
}

func TestExpect(t *testing.T) {
	t.Parallel()
	line, err := judge.ParseLine([]byte(
		`{"s":"x","n":7,"big":253402300799,"a":[{"name":"p","size":3},{"name":"q","size":4}],"e":[]}` + "\n"))
	if err != nil {
		t.Fatal(err)
	}
	want := func() map[string]any {
		return map[string]any{
			"s": "x", "n": 7, "big": uint64(253402300799), "e": []any{},
			"a": []any{
				map[string]any{"name": "p", "size": 3},
				map[string]any{"name": "q", "size": int64(4)},
			},
		}
	}
	result := judge.Result{Status: judge.Accepted, Line: line}
	if err := result.Accepts(want()); err != nil {
		t.Fatalf("the line itself does not match: %v", err)
	}
	if err := result.Expect(judge.Refused, want()); err == nil {
		t.Error("another status matched")
	}
	for name, change := range map[string]func(m map[string]any){
		"another string":      func(m map[string]any) { m["s"] = "y" },
		"a prefix":            func(m map[string]any) { m["s"] = "" },
		"a string for number": func(m map[string]any) { m["n"] = "7" },
		"a number for string": func(m map[string]any) { m["s"] = 1 },
		"another number":      func(m map[string]any) { m["n"] = 8 },
		"a missing member":    func(m map[string]any) { delete(m, "n") },
		"an extra member":     func(m map[string]any) { m["x"] = "" },
		"a shorter array":     func(m map[string]any) { m["a"] = []any{map[string]any{"name": "p", "size": 3}} },
		"another order": func(m map[string]any) {
			m["a"] = []any{map[string]any{"name": "q", "size": 4}, map[string]any{"name": "p", "size": 3}}
		},
		"an element's member": func(m map[string]any) {
			m["a"] = []any{map[string]any{"name": "p"}, map[string]any{"name": "q", "size": 4}}
		},
		"an array for object":   func(m map[string]any) { m["s"] = []any{} },
		"an object for array":   func(m map[string]any) { m["e"] = map[string]any{} },
		"a value of no JSON":    func(m map[string]any) { m["n"] = 7.0 },
		"an array that is more": func(m map[string]any) { m["e"] = []any{"z"} },
	} {
		m := want()
		change(m)
		if err := result.Accepts(m); err == nil {
			t.Errorf("%s matched", name)
		}
	}
	refusal := judge.Result{Status: judge.Refused, Line: map[string]any{"code": "EXPIRED"}}
	if err := refusal.RefusesWith("EXPIRED"); err != nil {
		t.Error(err)
	}
	if refusal.RefusesWith("MALFORMED") == nil {
		t.Error("another code matched")
	}
	refusal.Line["why"] = "x"
	if refusal.RefusesWith("EXPIRED") == nil {
		t.Error("a refusal with a second member matched")
	}
	accepted := judge.Result{Status: judge.Accepted, Line: map[string]any{"code": "EXPIRED"}}
	if accepted.RefusesWith("EXPIRED") == nil {
		t.Error("a refusal line with status 0 matched")
	}
}

// FuzzParseLine: whatever a program writes, reading it neither panics nor
// accepts anything but one valid JSON object on one line.
func FuzzParseLine(f *testing.F) {
	for _, seed := range []string{
		"{}\n", `{"code":"X"}` + "\n", `{"a":[1,{"b":-2}]}` + "\n", "{", "[]\n", "{\"a\":1}{}\n",
		"{\"a\":1.5}\n", "{\"\\ud800\":1}\n", "{}\r\n",
	} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, output []byte) {
		object, err := judge.ParseLine(output)
		if err != nil {
			return
		}
		if object == nil || len(output) > judge.MaxOutput || !utf8.Valid(output) {
			t.Fatalf("accepted %q", output)
		}
		if bytes.Count(output, []byte("\n")) != 1 || output[len(output)-1] != '\n' {
			t.Fatalf("accepted %q, which is not one line", output)
		}
		if !json.Valid(output) {
			t.Fatalf("accepted %q, which is not JSON", output)
		}
	})
}
