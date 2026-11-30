package main

import (
	"encoding/json"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/bearyjd/secure-transfer-platform/internal/provenance"
)

// withMember is a good provenance file with one member written as given.
func withMember(name, written string) string {
	members := []string{`"who":"w"`, `"what":"x"`, `"when":1`, `"where":"y"`, `"why":"z"`}
	for i, m := range members {
		if strings.HasPrefix(m, `"`+name+`":`) {
			members[i] = `"` + name + `":` + written
		}
	}
	return "{" + strings.Join(members, ",") + "}"
}

// badProvenanceFiles are files that are each wrong in one way.
func badProvenanceFiles() []string {
	good := withMember("who", `"w"`)
	bad := []string{
		"",
		" ",
		"{}",
		"[]",
		"null",
		`"who"`,
		"[" + good + "]",
		good + good,
		good + "x",
		good + "}",
		good[:len(good)-1],
		"\xef\xbb\xbf" + good,
		good + "\x00",
		good + strings.Repeat(" ", provenanceLimit-len(good)+1),
		// Members: one missing, one more, one twice, and names in another case.
		`{"who":"w","what":"x","when":1,"where":"y"}`,
		`{"who":"w","what":"x","where":"y","why":"z"}`,
		strings.TrimSuffix(good, "}") + `,"how":"h"}`,
		strings.TrimSuffix(good, "}") + `,"who":"w"}`,
		strings.TrimSuffix(good, "}") + `,"wh\u006f":"w"}`,
		strings.Replace(good, `"who"`, `"Who"`, 1),
		strings.Replace(good, `"who"`, `"who "`, 1),
		strings.Replace(good, `"when"`, `"WHEN"`, 1),
		strings.Replace(good, `"why":"z"`, `"how":"z"`, 1),
	}
	for _, name := range []string{"who", "what", "where", "why"} {
		for _, written := range []string{
			`""`, `1`, `null`, `true`, `["a"]`, `{"a":"b"}`,
			`"` + strings.Repeat("a", 129) + `"`,
			`"` + strings.Repeat("é", 65) + `"`,
			`"a\u0000"`, `"a\nb"`, `"a\u001f"`, `"\u007f"`, `"\u0085"`, `"\u009f"`,
			"\"a\tb\"", "\"\x7f\"", "\"\u0085\"",
			// Bytes that are not UTF-8, and halves of a pair.
			"\"\xff\"", "\"\xc3\"", "\"\xed\xa0\x80\"",
			`"\ud800"`, `"\udc00"`, `"\ud800a"`, `"\ud800\n"`, `"\ud800\u0041"`,
			`"\udc00\ud800"`, `"\ud800\ud800"`, `"a\\\ud800"`, `"\uD83D"`,
		} {
			bad = append(bad, withMember(name, written))
		}
	}
	for _, written := range []string{
		`"1"`, `null`, `true`, `[1]`, `{}`, `-1`, `-0`, `1.0`, `1.5`, `1e0`, `1E3`, `01`, `+1`,
		`253402300800`, `18446744073709551616`,
	} {
		bad = append(bad, withMember("when", written))
	}
	return bad
}

func TestParseProvenance(t *testing.T) {
	t.Parallel()
	want := provenance.Provenance{Who: "w", What: "x", When: 1, Where: "y", Why: "z"}
	got, err := parseProvenance([]byte(withMember("who", `"w"`)))
	if err != nil || got != want {
		t.Fatalf("%+v, %v", got, err)
	}
	long := strings.Repeat("é", 64)
	for written, text := range map[string]string{
		`"a"`:                                "a",
		`"` + strings.Repeat("a", 128) + `"`: strings.Repeat("a", 128),
		`"` + long + `"`:                     long,
		`"\"\\\/ "`:                          `"\/ `,
		`"\u00e9\u00A0"`:                     "\u00e9\u00a0",
		`"\ud83d\udd12"`:                     "\U0001f512",
		`"\uD83D\uDD12!"`:                    "\U0001f512!",
		`"\\ud800"`:                          `\ud800`,
		`"\\\\u"`:                            `\\u`,
		`"\ufffd"`:                           "\ufffd",
		"\"\ufffd\"":                         "\ufffd",
		`"{\"who\":1}"`:                      `{"who":1}`,
	} {
		got, err := parseProvenance([]byte(withMember("where", written)))
		if err != nil || got.Where != text {
			t.Errorf("%s: %q, %v", written, got.Where, err)
		}
	}
	for written, when := range map[string]uint64{"0": 0, "253402300799": 253402300799} {
		got, err := parseProvenance([]byte(withMember("when", written)))
		if err != nil || got.When != when {
			t.Errorf("%s: %d, %v", written, got.When, err)
		}
	}
	// Order and white space are free, and a name may be written with escapes.
	spaced := " {\n\t\"why\" : \"z\" , \"where\":\"y\",\"when\":1,\"what\":\"x\",\"wh\\u006f\":\"w\"}\r\n"
	if got, err := parseProvenance([]byte(spaced)); err != nil || got != want {
		t.Errorf("%+v, %v", got, err)
	}
	for _, data := range badProvenanceFiles() {
		got, err := parseProvenance([]byte(data))
		if err == nil || got != (provenance.Provenance{}) {
			t.Errorf("%q: accepted as %+v, %v", data, got, err)
		}
	}
}

// What is accepted is a valid record 2 and says what the file says: nothing is
// repaired or dropped.
func FuzzParseProvenance(f *testing.F) {
	f.Add([]byte(provenanceFile))
	f.Add([]byte(withMember("who", `"\ud83d\udd12"`)))
	for _, data := range badProvenanceFiles() {
		f.Add([]byte(data))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		p, err := parseProvenance(data)
		if err != nil {
			if p != (provenance.Provenance{}) {
				t.Fatal("something came with a refusal")
			}
			return
		}
		if len(data) > provenanceLimit || !utf8.Valid(data) {
			t.Fatal("accepted a file that is too long or not UTF-8")
		}
		if _, err := p.Value(); err != nil {
			t.Fatalf("not a record 2: %v", err)
		}
		var members map[string]any
		if err := json.Unmarshal(data, &members); err != nil || len(members) != 5 {
			t.Fatalf("%d members, %v", len(members), err)
		}
		for name, text := range map[string]string{"who": p.Who, "what": p.What, "where": p.Where, "why": p.Why} {
			if members[name] != text {
				t.Fatalf("%s differs from the file", name)
			}
		}
		if when, ok := members["when"].(float64); !ok || when != float64(p.When) {
			t.Fatal("when differs from the file")
		}
		// Written again, it reads the same.
		again, err := json.Marshal(map[string]any{
			"who": p.Who, "what": p.What, "when": p.When, "where": p.Where, "why": p.Why,
		})
		if err != nil {
			t.Fatal(err)
		}
		if len(again) <= provenanceLimit {
			if q, err := parseProvenance(again); err != nil || q != p {
				t.Fatalf("written again: %v", err)
			}
		}
	})
}
