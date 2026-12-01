package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

var testSHA = strings.Repeat("0123456789", 4)

// checkDoc and nextDoc are requests as scripts/unit-input.py writes them, to be
// changed by each case.
func checkDoc() map[string]any {
	return map[string]any{
		"mode": "check", "task": "T-020", "base": testSHA, "unit": "internal/a:Verify",
		"units": []any{
			map[string]any{"package": "internal/a", "function": "Verify", "tests": []any{"TestVerify", "FuzzVerify"}},
			map[string]any{"package": ".", "function": "Store.Put", "tests": []any{"TestVerify"}},
		},
		"changed": map[string]any{"internal/a/a.go": []any{[]any{1, 3}, []any{9, 9}}},
	}
}

func nextDoc() map[string]any {
	d := checkDoc()
	delete(d, "base")
	delete(d, "unit")
	delete(d, "changed")
	d["mode"], d["head"], d["uncommitted"] = "next", testSHA, 2
	return d
}

func encode(t *testing.T, doc any) []byte {
	t.Helper()
	data, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func firstUnit(d map[string]any) map[string]any { return d["units"].([]any)[0].(map[string]any) }

func TestParseRequestReadsACheckAndANextRequest(t *testing.T) {
	got, err := parseRequest(append(encode(t, checkDoc()), '\n'), modeCheck)
	if err != nil {
		t.Fatalf("check: %v", err)
	}
	want := request{
		Mode: "check", Task: "T-020", Base: testSHA, Unit: "internal/a:Verify",
		Units: []unit{
			oneUnit("internal/a", "Verify", "TestVerify", "FuzzVerify"),
			// The same test name in another package is another test.
			oneUnit(".", "Store.Put", "TestVerify"),
		},
		Changed: map[string][][]int{"internal/a/a.go": {{1, 3}, {9, 9}}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("check: got %+v, want %+v", got, want)
	}
	if got.index("internal/a:Verify") != 0 || got.index(".:Store.Put") != 1 || got.index("internal/a:Other") != -1 {
		t.Fatalf("index gives wrong positions")
	}
	next, err := parseRequest(encode(t, nextDoc()), modeNext)
	if err != nil {
		t.Fatalf("next: %v", err)
	}
	if next.Head != testSHA || next.Uncommitted != 2 || len(next.Units) != 2 {
		t.Fatalf("next: got %+v", next)
	}
}

func TestParseRequestRefuses(t *testing.T) {
	many := make([]any, maxUnits+1)
	for i := range many {
		many[i] = map[string]any{"package": "p", "function": fmt.Sprintf("F%d", i), "tests": []any{fmt.Sprintf("TestF%d", i)}}
	}
	set := func(key string, value any) func(map[string]any) {
		return func(d map[string]any) { d[key] = value }
	}
	inUnit := func(key string, value any) func(map[string]any) {
		return func(d map[string]any) { firstUnit(d)[key] = value }
	}
	changed := func(name string, ranges ...any) func(map[string]any) {
		return set("changed", map[string]any{name: ranges})
	}
	cases := map[string]struct {
		change func(map[string]any)
		want   string
	}{
		"another mode":           {set("mode", "next"), "mode"},
		"unknown key":            {set("extra", 1), "unknown field"},
		"unknown unit key":       {inUnit("extra", 1), "unknown field"},
		"bad task":               {set("task", "T-20"), "not a task id"},
		"no units":               {set("units", []any{}), "1 to 20"},
		"too many units":         {set("units", many), "1 to 20"},
		"package leaves tree":    {inUnit("package", "../x"), "not a package"},
		"package is absolute":    {inUnit("package", "/etc"), "not a package"},
		"package is a flag":      {inUnit("package", "-exec=x"), "not a package"},
		"package pattern":        {inUnit("package", "internal/..."), "not a package"},
		"package inner pattern":  {inUnit("package", "internal..."), "not a package"},
		"package under tests":    {inUnit("package", "tests/acceptance"), "not a package"},
		"package testdata":       {inUnit("package", "a/testdata/b"), "not a package"},
		"package vendor":         {inUnit("package", "vendor/b"), "not a package"},
		"package empty":          {inUnit("package", ""), "not a package"},
		"function init":          {inUnit("function", "init"), "not a function"},
		"function blank":         {inUnit("function", "T._"), "not a function"},
		"function with space":    {inUnit("function", "a b"), "not a function"},
		"function two dots":      {inUnit("function", "a.b.c"), "not a function"},
		"no tests":               {inUnit("tests", []any{}), "lists no test"},
		"test is a pattern":      {inUnit("tests", []any{"Test.*"}), "cannot be a unit test"},
		"test is a lower name":   {inUnit("tests", []any{"Testing"}), "cannot be a unit test"},
		"test main":              {inUnit("tests", []any{"TestMain"}), "cannot be a unit test"},
		"acceptance test":        {inUnit("tests", []any{"Test_AT_01"}), "cannot be a unit test"},
		"test twice":             {inUnit("tests", []any{"TestA", "TestA"}), "listed twice"},
		"unit twice":             {func(d map[string]any) { d["units"] = []any{firstUnit(d), firstUnit(d)} }, "listed twice"},
		"unit not listed":        {set("unit", "internal/a:Other"), "not one of the units"},
		"no base":                {set("base", ""), "base commit"},
		"base is a ref":          {set("base", "origin/main"), "base commit"},
		"no changed lines":       {set("changed", nil), "changed lines"},
		"changed outside":        {changed("../a.go", []any{1, 1}), "not a Go source file"},
		"changed absolute":       {changed("/a.go", []any{1, 1}), "not a Go source file"},
		"changed unclean":        {changed("a//b.go", []any{1, 1}), "not a Go source file"},
		"changed test file":      {changed("a_test.go", []any{1, 1}), "not a Go source file"},
		"changed other file":     {changed("a.txt", []any{1, 1}), "not a Go source file"},
		"range from zero":        {changed("a.go", []any{0, 1}), "not a range"},
		"range backwards":        {changed("a.go", []any{3, 2}), "not a range"},
		"range of one number":    {changed("a.go", []any{3}), "not a range"},
		"range of three numbers": {changed("a.go", []any{1, 2, 3}), "not a range"},
		"range past any file":    {changed("a.go", []any{1, maxRequest + 1}), "not a range"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			doc := checkDoc()
			c.change(doc)
			got, err := parseRequest(encode(t, doc), modeCheck)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("got %+v, %v; want an error holding %q", got, err, c.want)
			}
		})
	}
}

func TestParseRequestRefusesBadNextRequestsAndBadBytes(t *testing.T) {
	short := nextDoc()
	short["head"] = "abc"
	negative := nextDoc()
	negative["uncommitted"] = -1
	for name, data := range map[string][]byte{
		"short head":     encode(t, short),
		"negative count": encode(t, negative),
		"empty":          nil,
		"not JSON":       []byte("task = 1"),
		"two values":     append(encode(t, nextDoc()), "{}"...),
		"trailing junk":  append(encode(t, nextDoc()), " x"...),
		"an array":       []byte("[]"),
		"null":           []byte("null"),
	} {
		if got, err := parseRequest(data, modeNext); err == nil {
			t.Errorf("%s: accepted as %+v", name, got)
		}
	}
}

func TestReadCappedRefusesAFileOverTheLimit(t *testing.T) {
	name := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(name, []byte("12345"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := readCapped(name, 5); err != nil || string(got) != "12345" {
		t.Fatalf("at the limit: %q, %v", got, err)
	}
	if _, err := readCapped(name, 4); err == nil || !strings.Contains(err.Error(), "size limit") {
		t.Fatalf("over the limit: %v", err)
	}
	if _, err := readCapped(name+".missing", 4); err == nil {
		t.Fatal("a missing file was read")
	}
}

// FuzzParseRequest: whatever is accepted names only packages of the tree and
// tests, and stays within D-30.
func FuzzParseRequest(f *testing.F) {
	for _, doc := range []any{checkDoc(), nextDoc()} {
		data, err := json.Marshal(doc)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(data, modeCheck)
		f.Add(data, modeNext)
	}
	f.Add([]byte("{"), modeNext)
	f.Fuzz(func(t *testing.T, data []byte, mode string) {
		r, err := parseRequest(data, mode)
		if err != nil {
			return
		}
		if len(r.Units) < 1 || len(r.Units) > maxUnits {
			t.Fatalf("%d units accepted", len(r.Units))
		}
		for _, u := range r.Units {
			if strings.HasPrefix(u.Package, "-") || strings.HasPrefix(u.Package, "/") ||
				strings.Contains("/"+u.Package+"/", "/../") || strings.Contains(u.Package, "...") {
				t.Fatalf("package %q accepted", u.Package)
			}
			if len(u.Tests) == 0 {
				t.Fatalf("unit %s accepted with no test", u.id())
			}
			for _, name := range u.Tests {
				if strings.ContainsAny(name, "/|^$.* \n") {
					t.Fatalf("test %q accepted", name)
				}
			}
		}
		for name := range r.Changed {
			if mode == modeCheck && (strings.HasPrefix(name, "/") || strings.HasPrefix(name, "../")) {
				t.Fatalf("changed file %q accepted", name)
			}
		}
	})
}
