package judge_test

import (
	"strings"
	"testing"

	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/judge"
)

func TestParseObject(t *testing.T) {
	t.Parallel()
	object, err := judge.ParseObject([]byte(" {\n \"a\": \"b\",\n \"c\": [1, {}]\n}\n\n"))
	if err != nil {
		t.Fatal(err)
	}
	if err := judge.Match(object, map[string]any{"a": "b", "c": []any{1, map[string]any{}}}); err != nil {
		t.Fatal(err)
	}
	if err := judge.Match(object, map[string]any{"a": "b"}); err == nil || !strings.Contains(err.Error(), "c") {
		t.Fatalf("a member too many: %v", err)
	}
	for name, body := range map[string]string{
		"nothing": "", "an array": "[]", "two objects": "{}{}", "text after": "{} x", "a member twice": `{"a":1,"a":1}`,
		"true": `{"a":true}`, "a fraction": `{"a":1.5}`, "not UTF-8": "{\"a\":\"\xff\"}", "open": `{"a":1`,
	} {
		if _, err := judge.ParseObject([]byte(body)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func FuzzParseObject(f *testing.F) {
	for _, seed := range []string{`{}`, `{"a":["b",1,{}]}`, `{"a":1}{}`, "{\"a\":\"\\ud800\"}", `[`, ""} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, body []byte) {
		if object, err := judge.ParseObject(body); err == nil && object == nil {
			t.Fatalf("%q: no object and no error", body)
		}
	})
}
