package appliance_test

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/bearyjd/secure-transfer-platform/integration/cds/internal/appliance"
)

// vectors are the golden vectors of record 10. They are only read here: their
// published keys configure nothing.
type vectors struct {
	Valid []struct {
		Name string `json:"name"`
		Hex  string `json:"hex"`
		Diag string `json:"diag"`
	} `json:"valid"`
	Invalid []struct {
		Name  string `json:"name"`
		Hex   string `json:"hex"`
		Error string `json:"error"`
	} `json:"invalid"`
}

func goldenVectors(t testing.TB) vectors {
	t.Helper()
	data, err := os.ReadFile("../../../../tests/fixtures/vectors/appliance.json")
	if err != nil {
		t.Fatal(err)
	}
	var v vectors
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatal(err)
	}
	if len(v.Valid) < 3 || len(v.Invalid) < 3 {
		t.Fatalf("too few vectors: %d valid, %d invalid", len(v.Valid), len(v.Invalid))
	}
	return v
}

func unhex(t testing.TB, text string) []byte {
	t.Helper()
	data, err := hex.DecodeString(text)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestValidVectors(t *testing.T) {
	for _, v := range goldenVectors(t).Valid {
		got, err := appliance.Environment(unhex(t, v.Hex))
		if err != nil {
			t.Errorf("%s: %v", v.Name, err)
			continue
		}
		if !strings.Contains(v.Diag, `4: "`+got+`"`) {
			t.Errorf("%s: environment %q, which is not what the record says", v.Name, got)
		}
	}
}

// Faults the contract finds in the encoding, the type, the version and the set
// of keys are all refused. Faults inside other fields are not this package's to
// find.
func TestInvalidVectors(t *testing.T) {
	refused := []string{"MALFORMED", "NON_CANONICAL", "WRONG_RECORD", "UNSUPPORTED_VERSION", "UNKNOWN_FIELD", "MISSING_FIELD"}
	seen := 0
	for _, v := range goldenVectors(t).Invalid {
		// A private key hidden in a key entry is an unknown field inside
		// another field, which is not looked into.
		if !slices.Contains(refused, v.Error) || v.Name == "private-key-field" {
			continue
		}
		seen++
		if got, err := appliance.Environment(unhex(t, v.Hex)); !errors.Is(err, appliance.ErrRecord) || got != "" {
			t.Errorf("%s (%s): %q, %v; want ErrRecord", v.Name, v.Error, got, err)
		}
	}
	if seen < 5 {
		t.Fatalf("only %d vectors tried", seen)
	}
	// An environment the contract does not name is refused.
	for _, v := range goldenVectors(t).Invalid {
		if v.Name == "unknown-environment" {
			if _, err := appliance.Environment(unhex(t, v.Hex)); !errors.Is(err, appliance.ErrRecord) {
				t.Errorf("an unknown environment: %v", err)
			}
		}
	}
}

// The encoders below write what the tests need, rightly or wrongly.

func head(major byte, n uint64) []byte {
	first := major << 5
	switch {
	case n < 24:
		return []byte{first | byte(n&0x1f)}
	case n < 1<<8:
		return append([]byte{first | 24}, binary.BigEndian.AppendUint64(nil, n)[7:]...)
	case n < 1<<16:
		return append([]byte{first | 25}, binary.BigEndian.AppendUint64(nil, n)[6:]...)
	default:
		return append([]byte{first | 26}, binary.BigEndian.AppendUint64(nil, n)[4:]...)
	}
}

func uintItem(n uint64) []byte { return head(0, n) }
func bytesItem(n int) []byte {
	return append(head(2, uint64(n)), make([]byte, n)...) //nolint:gosec // A length is not negative.
}
func textItem(s string) []byte { return append(head(3, uint64(len(s))), s...) }
func arrayOf(items ...[]byte) []byte {
	return append(head(4, uint64(len(items))), bytes.Join(items, nil)...)
}
func mapOf(pairs ...[]byte) []byte {
	return append(head(5, uint64(len(pairs)/2)), bytes.Join(pairs, nil)...)
}

// record returns a record 10 naming the environment, with the fields changed as
// given.
func record(environment string, change func(fields [][]byte)) []byte {
	fields := [][]byte{
		uintItem(10), uintItem(1), textItem("source-01"), textItem("SOURCE"), textItem(environment),
		uintItem(67108864), arrayOf(), arrayOf(), uintItem(1795737600),
	}
	if change != nil {
		change(fields)
	}
	var pairs [][]byte
	for key, value := range fields {
		pairs = append(pairs, uintItem(uint64(key)), value)
	}
	return mapOf(pairs...)
}

func TestEnvironments(t *testing.T) {
	for _, want := range []string{"development", "test", "production"} {
		got, err := appliance.Environment(record(want, nil))
		if err != nil || got != want {
			t.Errorf("%s: %q, %v", want, got, err)
		}
	}
}

// nested returns an item with the given number of arrays around an integer.
func nested(levels int) []byte {
	item := uintItem(1)
	for range levels {
		item = arrayOf(item)
	}
	return item
}

func TestDepthAndTags(t *testing.T) {
	with := func(value []byte) []byte {
		return record("test", func(f [][]byte) { f[6] = value })
	}
	// The record's map is level 1, so seven more are allowed.
	for name, value := range map[string][]byte{
		"seven levels":     nested(7),
		"the allowed tag":  append(head(6, 18), arrayOf()...),
		"a negative":       head(1, 5),
		"a nested map":     mapOf(uintItem(1), uintItem(2), uintItem(24), bytesItem(32)),
		"keys by encoding": mapOf(uintItem(255), uintItem(0), uintItem(256), uintItem(0)),
		"a long array":     arrayOf(slices.Repeat([][]byte{uintItem(0)}, 300)...),
		"a long string":    textItem(strings.Repeat("a", 300)),
	} {
		if _, err := appliance.Environment(with(value)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, value := range map[string][]byte{
		"eight levels":           nested(8),
		"an empty ninth level":   append(slices.Repeat([]byte{0x81}, 7), 0x80),
		"another tag":            append(head(6, 19), arrayOf()...),
		"a tag at the ninth":     append(slices.Repeat([]byte{0x81}, 7), 0xd2, 0x00),
		"false":                  {0xf4},
		"null":                   {0xf6},
		"a float":                {0xf9, 0x3c, 0x00},
		"an indefinite array":    {0x9f, 0xff},
		"a reserved value":       {0x1c},
		"a long form of 23":      {0x18, 0x17},
		"a long form of 255":     {0x19, 0x00, 0xff},
		"a long form of 65535":   {0x1a, 0x00, 0x00, 0xff, 0xff},
		"a long form of 2^32-1":  {0x1b, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff},
		"text that is not UTF-8": {0x61, 0xff},
		"keys out of order":      mapOf(uintItem(2), uintItem(0), uintItem(1), uintItem(0)),
		"keys by value":          mapOf(uintItem(256), uintItem(0), uintItem(255), uintItem(0)),
		"a repeated key":         mapOf(uintItem(1), uintItem(0), uintItem(1), uintItem(0)),
		"a huge array":           {0x9b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
		"a huge map":             {0xbb, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
		"a huge string":          {0x5b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
	} {
		if got, err := appliance.Environment(with(value)); !errors.Is(err, appliance.ErrRecord) || got != "" {
			t.Errorf("%s: %q, %v; want ErrRecord", name, got, err)
		}
	}
}

func TestRefusedRecords(t *testing.T) {
	good := record("test", nil)
	changed := func(key int, value []byte) []byte {
		return record("test", func(f [][]byte) { f[key] = value })
	}
	// pairs returns a map of the good record's first n fields and then more.
	pairs := func(n int, more ...[]byte) []byte {
		all := [][]byte{
			uintItem(0), uintItem(10), uintItem(1), uintItem(1), uintItem(2), textItem("a"), uintItem(3), textItem("SOURCE"),
			uintItem(4), textItem("test"), uintItem(5), uintItem(1), uintItem(6), arrayOf(), uintItem(7), arrayOf(),
			uintItem(8), uintItem(0),
		}
		return mapOf(append(all[:2*n:2*n], more...)...)
	}
	if _, err := appliance.Environment(pairs(9)); err != nil {
		t.Fatalf("the helper's whole record: %v", err)
	}
	for name, data := range map[string][]byte{
		"nothing":                      {},
		"an array":                     arrayOf(),
		"an empty map":                 mapOf(),
		"eight fields":                 pairs(8),
		"ten fields":                   pairs(9, uintItem(9), uintItem(0)),
		"another ninth key":            pairs(8, uintItem(9), uintItem(0)),
		"a second environment":         pairs(5, uintItem(4), textItem("test"), uintItem(6), arrayOf(), uintItem(7), arrayOf(), uintItem(8), uintItem(0)),
		"a text key":                   pairs(8, textItem("8"), uintItem(0)),
		"another type":                 changed(0, uintItem(1)),
		"a type that is text":          changed(0, textItem("10")),
		"another version":              changed(1, uintItem(2)),
		"a version that is negative":   changed(1, head(1, 1)),
		"production in capitals":       record("PRODUCTION", nil),
		"an empty environment":         record("", nil),
		"test with a space":            record("test ", nil),
		"an environment of bytes":      changed(4, append(head(2, 4), "test"...)),
		"an environment in an array":   changed(4, arrayOf(textItem("test"))),
		"bytes after it":               append(slices.Clone(good), 0),
		"the record twice":             append(slices.Clone(good), good...),
		"a record over the size limit": changed(6, bytesItem(appliance.MaxRecordSize)),
	} {
		if got, err := appliance.Environment(data); !errors.Is(err, appliance.ErrRecord) || got != "" {
			t.Errorf("%s: %q, %v; want ErrRecord", name, got, err)
		}
	}
	// Every shorter part of a good record is refused.
	for n := range len(good) {
		if _, err := appliance.Environment(good[:n]); !errors.Is(err, appliance.ErrRecord) {
			t.Fatalf("the first %d bytes: %v", n, err)
		}
	}
}

func TestSizeLimit(t *testing.T) {
	pad := func(total int) []byte {
		empty := len(record("test", func(f [][]byte) { f[6] = bytesItem(1000) })) - 1000
		data := record("test", func(f [][]byte) { f[6] = bytesItem(total - empty) })
		if len(data) != total {
			t.Fatalf("made %d bytes, want %d", len(data), total)
		}
		return data
	}
	if _, err := appliance.Environment(pad(appliance.MaxRecordSize)); err != nil {
		t.Errorf("a record at the limit: %v", err)
	}
	if _, err := appliance.Environment(pad(appliance.MaxRecordSize + 1)); !errors.Is(err, appliance.ErrRecord) {
		t.Errorf("a record over the limit: %v", err)
	}
}

func FuzzEnvironment(f *testing.F) {
	v := goldenVectors(f)
	for _, valid := range v.Valid {
		f.Add(unhex(f, valid.Hex))
	}
	for _, invalid := range v.Invalid {
		f.Add(unhex(f, invalid.Hex))
	}
	f.Add(record("production", nil))
	f.Add(record("development", func(fields [][]byte) { fields[6] = nested(7) }))
	f.Fuzz(func(t *testing.T, data []byte) {
		got, err := appliance.Environment(data)
		if err != nil {
			if got != "" || !errors.Is(err, appliance.ErrRecord) {
				t.Fatalf("refused with %q, %v", got, err)
			}
			return
		}
		switch got {
		case appliance.Development, appliance.Test, appliance.Production:
		default:
			t.Fatalf("accepted the environment %q", got)
		}
		// What is accepted names its environment under key 4, and a record
		// that ends early or goes on is not accepted.
		if len(data) > appliance.MaxRecordSize || data[0] != 0xa9 ||
			!bytes.Contains(data, append([]byte{4}, textItem(got)...)) {
			t.Fatalf("accepted %x as %q", data, got)
		}
		for _, other := range [][]byte{data[:len(data)-1], append(slices.Clone(data), 0)} {
			if _, err := appliance.Environment(other); err == nil {
				t.Fatalf("accepted %x too", other)
			}
		}
	})
}
