package wire_test

import (
	"errors"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/bearyjd/secure-transfer-platform/internal/authorization/wire"
)

func TestCheckRecord(t *testing.T) {
	t.Parallel()
	var order []uint64
	field := func(key uint64, required bool) wire.Field {
		return wire.Field{Key: key, Required: required, Check: func(value any) error {
			order = append(order, key)
			_, err := wire.Uint(value, 0, 9)
			return err
		}}
	}
	fields := []wire.Field{field(2, true), field(3, false), field(4, true)}
	head := func(pairs ...wire.Pair) wire.Map {
		return append(wire.Map{{Key: uint64(0), Value: uint64(7)}, {Key: uint64(1), Value: uint64(1)}}, pairs...)
	}
	two := wire.Pair{Key: uint64(2), Value: uint64(2)}
	four := wire.Pair{Key: uint64(4), Value: uint64(4)}
	bad := wire.Pair{Key: uint64(2), Value: "x"}
	unknown := wire.Pair{Key: uint64(9), Value: uint64(0)}
	for _, c := range []struct {
		label string
		item  any
		want  wire.Code
	}{
		{"the required fields", head(four, two), ""},
		{"with the optional one", head(two, wire.Pair{Key: uint64(3), Value: uint64(3)}, four), ""},
		{"not a map", []any{}, wire.WrongRecord},
		{"nothing", nil, wire.WrongRecord},
		{"an empty map", wire.Map{}, wire.WrongRecord},
		{"another type", wire.Map{{Key: uint64(0), Value: uint64(8)}}, wire.WrongRecord},
		{"a type of text", wire.Map{{Key: uint64(0), Value: "7"}}, wire.WrongRecord},
		{"a type of bytes", wire.Map{{Key: uint64(0), Value: []byte{7}}}, wire.WrongRecord},
		{"no version", wire.Map{{Key: uint64(0), Value: uint64(7)}}, wire.UnsupportedVersion},
		{"version 2", wire.Map{{Key: uint64(0), Value: uint64(7)}, {Key: uint64(1), Value: uint64(2)}},
			wire.UnsupportedVersion},
		{"a version of bytes", wire.Map{{Key: uint64(0), Value: uint64(7)}, {Key: uint64(1), Value: []byte{1}}},
			wire.UnsupportedVersion},
		{"an unknown key before a missing one", head(unknown), wire.UnknownField},
		{"a text key", head(two, four, wire.Pair{Key: "2", Value: uint64(2)}), wire.UnknownField},
		{"a negative key", head(two, four, wire.Pair{Key: wire.Negative(1), Value: uint64(2)}), wire.UnknownField},
		{"a missing field before a bad one", head(bad), wire.MissingField},
		{"a bad field", head(bad, four), wire.BadValue},
		{"a value out of range", head(two, wire.Pair{Key: uint64(4), Value: uint64(10)}), wire.BadValue},
	} {
		err := wire.CheckRecord(c.item, 7, fields)
		wantCode(t, c.label, err, c.want)
	}
	// Values are checked in ascending key order, whatever the order of the map.
	order = nil
	if err := wire.CheckRecord(head(four, wire.Pair{Key: uint64(3), Value: uint64(0)}, two), 7, fields); err != nil {
		t.Fatal(err)
	}
	if len(order) != 3 || order[0] != 2 || order[1] != 3 || order[2] != 4 {
		t.Errorf("order of the checks: %v", order)
	}
}

// A field's refusal keeps its code, and an error without one is a bad value.
func TestFieldCodes(t *testing.T) {
	t.Parallel()
	for label, c := range map[string]struct {
		err  error
		want wire.Code
	}{
		"an inner code": {wire.Refusef(wire.Inconsistent, "inner"), wire.Inconsistent},
		"a plain error": {errors.New("plain"), wire.BadValue},
	} {
		err := wire.CheckFields(wire.Map{{Key: uint64(0), Value: uint64(0)}},
			[]wire.Field{{Key: 0, Check: func(any) error { return c.err }}})
		wantCode(t, label, err, c.want)
		if !errors.Is(err, c.err) {
			t.Errorf("%s: the cause is lost: %v", label, err)
		}
	}
}

func TestValues(t *testing.T) {
	t.Parallel()
	for _, value := range []any{nil, "1", wire.Negative(0), []byte{1}, uint64(wire.MaxTime + 1)} {
		if n, err := wire.Time(value); err == nil {
			t.Errorf("Time(%v) = %d", value, n)
		}
	}
	for _, want := range []uint64{0, wire.MaxTime} {
		if n, err := wire.Time(want); err != nil || n != want {
			t.Errorf("Time(%d) = %d, %v", want, n, err)
		}
	}
	if _, err := wire.Uint(uint64(0), 1, 2); err == nil {
		t.Error("below the range")
	}
	for _, value := range []any{nil, "abcd", []byte{1, 2, 3}, []byte{1, 2, 3, 4, 5}} {
		if _, err := wire.FixedBytes(value, 4); err == nil {
			t.Errorf("FixedBytes(%v)", value)
		}
	}
	if _, err := wire.Enum("high", "HIGH", "LOW"); err == nil {
		t.Error("Enum is case-sensitive")
	}
	if _, err := wire.Enum([]byte("HIGH"), "HIGH"); err == nil {
		t.Error("Enum takes text only")
	}
	if got, err := wire.Enum("LOW", "HIGH", "LOW"); err != nil || got != "LOW" {
		t.Errorf("Enum = %q, %v", got, err)
	}
}

func TestNames(t *testing.T) {
	t.Parallel()
	long := "a" + strings.Repeat("0", 31)
	for s, want := range map[string]bool{
		"a": true, "control-01": true, long: true, long + "0": false, "": false, "1a": false, "-a": false, "A": false,
		"a_b": false, "a.b": false, "a b": false, "a\n": false, "\na": false, "é": false,
	} {
		if wire.ValidApplianceID(s) != want {
			t.Errorf("ValidApplianceID(%q) != %t", s, want)
		}
	}
	for s, want := range map[string]bool{
		"0": true, "a._-9": true, long: true, long + "0": false, "": false, ".a": false, "_a": false, "-a": false,
		"A": false, "a b": false, "a\n": false,
	} {
		if wire.ValidOperatorID(s) != want {
			t.Errorf("ValidOperatorID(%q) != %t", s, want)
		}
	}
	for s, want := range map[string]bool{
		"a": true, " ": true, strings.Repeat("é", 64): true, strings.Repeat("a", 128): true,
		strings.Repeat("a", 129): false, strings.Repeat("é", 64) + "a": false, "": false, "\x00": false,
		"a\tb": false, "a\n": false, "\x1f": false, "\x7f": false, "\u0080": false, "\u009f": false,
		" ": true, " ": true, "\xff": false, "�": true,
	} {
		if wire.ValidText128(s) != want {
			t.Errorf("ValidText128(%q) != %t", s, want)
		}
	}
}

// FuzzCheckRecord: a record that passes is a map of the type, version 1, with
// no key but those of the schema.
func FuzzCheckRecord(f *testing.F) {
	for _, name := range []string{"authorization", "provenance", "appliance"} {
		v := goldenVectors(f, name)
		for _, c := range append(v.Valid, v.Invalid...) {
			f.Add(unhex(f, c.Hex), uint64(2))
		}
	}
	f.Fuzz(func(t *testing.T, data []byte, recordType uint64) {
		item, err := wire.Decode(data, 65536)
		if err != nil {
			return
		}
		fields := []wire.Field{{Key: 2, Required: true, Check: func(value any) error {
			_, err := wire.Text(value, wire.ValidText128)
			return err
		}}}
		if wire.CheckRecord(item, recordType, fields) != nil {
			return
		}
		m, ok := item.(wire.Map)
		if !ok || len(m) != 3 {
			t.Fatalf("accepted %x", data)
		}
		if kind, _ := m.Get(0); kind != any(recordType) {
			t.Fatalf("accepted %x as type %d", data, recordType)
		}
		if version, _ := m.Get(1); version != any(uint64(1)) {
			t.Fatalf("accepted version %v", version)
		}
	})
}

// FuzzValues holds the checks of single values to a second statement of the
// rules.
func FuzzValues(f *testing.F) {
	for _, s := range []string{"", "a", "control-01", "op.0_1", "é", "\x7f", strings.Repeat("a", 129)} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		lower := func(r rune) bool { return r >= 'a' && r <= 'z' }
		digit := func(r rune) bool { return r >= '0' && r <= '9' }
		name := func(first func(rune) bool, rest string) bool {
			if s == "" || len(s) > 32 || !first(rune(s[0])) {
				return false
			}
			return strings.IndexFunc(s[1:], func(r rune) bool {
				return !lower(r) && !digit(r) && !strings.ContainsRune(rest, r)
			}) < 0
		}
		if got, want := wire.ValidApplianceID(s), name(lower, "-"); got != want {
			t.Fatalf("ValidApplianceID(%q) = %t", s, got)
		}
		operatorFirst := func(r rune) bool { return lower(r) || digit(r) }
		if got, want := wire.ValidOperatorID(s), name(operatorFirst, "._-"); got != want {
			t.Fatalf("ValidOperatorID(%q) = %t", s, got)
		}
		control := strings.IndexFunc(s, func(r rune) bool { return r <= 0x1f || (r >= 0x7f && r <= 0x9f) }) >= 0
		if got, want := wire.ValidText128(s), s != "" && len(s) <= 128 && utf8.ValidString(s) && !control; got != want {
			t.Fatalf("ValidText128(%q) = %t", s, got)
		}
		for _, value := range []any{s, []byte(s)} {
			if got, err := wire.Text(value, wire.ValidText128); err == nil && got != s {
				t.Fatalf("Text(%q) = %q", s, got)
			}
			if b, err := wire.FixedBytes(value, 16); err == nil && string(b) != s {
				t.Fatalf("FixedBytes(%q) = %x", s, b)
			}
			if got, err := wire.Enum(value, "HIGH", "LOW"); err == nil && got != "HIGH" && got != "LOW" {
				t.Fatalf("Enum(%q) = %q", s, got)
			}
		}
	})
}
