package wire_test

import (
	"bytes"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/bearyjd/secure-transfer-platform/internal/authorization/wire"
)

const testLimit = 1 << 17

func TestEncodingVectors(t *testing.T) {
	t.Parallel()
	v := goldenVectors(t, "cbor-profile")
	for _, c := range append(v.Valid, v.Invalid...) {
		_, err := wire.Decode(unhex(t, c.Hex), 1024)
		wantCode(t, c.Name, err, wire.Code(c.Error))
	}
}

func TestDecodeCodes(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		label, hex string
		want       wire.Code
	}{
		{"nothing", "", wire.Malformed},
		{"zero", "00", ""},
		{"23 in the head", "17", ""},
		{"24 in one byte", "1818", ""},
		{"23 in one byte", "1817", wire.NonCanonical},
		{"255 in two bytes", "1900ff", wire.NonCanonical},
		{"256 in two bytes", "190100", ""},
		{"65535 in four bytes", "1a0000ffff", wire.NonCanonical},
		{"65536 in four bytes", "1a00010000", ""},
		{"2^32-1 in eight bytes", "1b00000000ffffffff", wire.NonCanonical},
		{"2^32 in eight bytes", "1b0000000100000000", ""},
		{"the largest integer", "1bffffffffffffffff", ""},
		{"the smallest integer", "3bffffffffffffffff", ""},
		{"minus one in one byte", "3800", wire.NonCanonical},
		{"truncated argument", "19ff", wire.Malformed},
		{"truncated head only", "18", wire.Malformed},
		{"reserved 28", "1c", wire.Malformed},
		{"reserved 29", "3d", wire.Malformed},
		{"reserved 30", "5e", wire.Malformed},
		{"reserved in a tag", "dc00", wire.Malformed},
		{"indefinite integer", "1f", wire.Malformed},
		{"indefinite negative", "3f", wire.Malformed},
		{"indefinite tag", "df00", wire.Malformed},
		{"a lone break", "ff", wire.Malformed},
		{"a break in an array", "81ff", wire.Malformed},
		{"a break as a map value", "a100ff", wire.Malformed},
		{"two items", "0000", wire.Malformed},
		{"bytes cut short", "4261", wire.Malformed},
		{"a length of 2^64-1", "5bffffffffffffffff", wire.Malformed},
		{"an array of 2^64-1", "9bffffffffffffffff00", wire.Malformed},
		{"a map of 2^64-1", "bbffffffffffffffff0000", wire.Malformed},
		{"text that is not UTF-8", "62c328", wire.Malformed},
		{"a UTF-16 surrogate", "63eda080", wire.Malformed},
		{"false", "f4", wire.NonCanonical},
		{"null", "f6", wire.NonCanonical},
		{"a simple value of one byte", "f820", wire.NonCanonical},
		{"a simple value that must not take a byte", "f81f", wire.Malformed},
		{"a simple value cut short", "f8", wire.Malformed},
		{"a half float", "f93c00", wire.NonCanonical},
		{"a double cut short", "fb3ff0", wire.Malformed},
		{"reserved simple", "fc", wire.Malformed},
		{"tag 18", "d200", ""},
		{"tag 18 in a longer form", "d81200", wire.NonCanonical},
		{"another tag", "c100", wire.NonCanonical},
		{"a tag with nothing in it", "d2", wire.Malformed},
		{"indefinite bytes", "5f4100ff", wire.NonCanonical},
		{"indefinite bytes with no chunk", "5fff", wire.NonCanonical},
		{"indefinite bytes with a text chunk", "5f6100ff", wire.Malformed},
		{"indefinite bytes with an indefinite chunk", "5f5fffff", wire.Malformed},
		{"indefinite bytes without an end", "5f4100", wire.Malformed},
		{"indefinite text", "7f6161ff", wire.NonCanonical},
		{"indefinite text splitting a character", "7f61c361a9ff", wire.Malformed},
		{"indefinite array", "9f00ff", wire.NonCanonical},
		{"indefinite map", "bf0000ff", wire.NonCanonical},
		{"indefinite map with a key only", "bf00ff", wire.Malformed},
		{"keys in order", "a200000100", ""},
		{"keys out of order", "a201000000", wire.NonCanonical},
		{"a key twice", "a200000000", wire.NonCanonical},
		{"a key twice with others between", "a3000001000000", wire.NonCanonical},
		{"a text key", "a1616100", ""},
		{"a negative key", "a12000", ""},
		{"a byte string key", "a14000", wire.NonCanonical},
		{"an array key", "a18000", wire.NonCanonical},
		{"integer keys before text keys", "a2 0000 616100", ""},
		{"a text key before an integer key", "a2 616100 0000", wire.NonCanonical},
		{"a shorter key first", "a2 186400 19010000", ""},
		// Step 2 is settled for the whole input before step 3.
		{"not canonical and then truncated", "8218 00", wire.Malformed},
		{"a float and then a break", "82f93c00ff", wire.Malformed},
		{"not canonical and a trailing byte", "180000", wire.Malformed},
	} {
		_, err := wire.Decode(unhex(t, strings.ReplaceAll(c.hex, " ", "")), testLimit)
		wantCode(t, c.label, err, c.want)
	}
}

func TestDecodeLimit(t *testing.T) {
	t.Parallel()
	data := []byte{0x42, 0, 0}
	_, err := wire.Decode(data, 3)
	wantCode(t, "at the limit", err, "")
	_, err = wire.Decode(data, 2)
	wantCode(t, "over the limit", err, wire.TooLarge)
	_, err = wire.Decode([]byte{0xff, 0xff, 0xff}, 2)
	wantCode(t, "over the limit and malformed", err, wire.TooLarge)
	_, err = wire.Decode(nil, -1)
	wantCode(t, "a negative limit", err, wire.TooLarge)
}

func TestDepth(t *testing.T) {
	t.Parallel()
	nested := func(open []byte, levels int) []byte {
		return append(bytes.Repeat(open, levels), 0)
	}
	for label, open := range map[string][]byte{
		"arrays": {0x81}, "tags": {0xd2}, "maps as values": {0xa1, 0x00}, "indefinite arrays": {0x9f},
	} {
		deepest := nested(open, wire.MaxDepth)
		tooDeep := nested(open, wire.MaxDepth+1)
		want := wire.Code("")
		if label == "indefinite arrays" {
			deepest = append(deepest, bytes.Repeat([]byte{0xff}, wire.MaxDepth)...)
			tooDeep = append(tooDeep, bytes.Repeat([]byte{0xff}, wire.MaxDepth+1)...)
			want = wire.NonCanonical
		}
		_, err := wire.Decode(deepest, testLimit)
		wantCode(t, label+" at the deepest", err, want)
		_, err = wire.Decode(tooDeep, testLimit)
		wantCode(t, label+" too deep", err, wire.Malformed)
		// A very deep input is refused, not followed.
		_, err = wire.Decode(nested(open, 60000), 1<<20)
		wantCode(t, label+" far too deep", err, wire.Malformed)
	}
}

func TestRoundTrip(t *testing.T) {
	t.Parallel()
	long := bytes.Repeat([]byte{7}, 65536)
	items := []any{
		uint64(0), uint64(23), uint64(24), uint64(255), uint64(256), uint64(65535), uint64(65536),
		uint64(1<<32 - 1), uint64(1 << 32), ^uint64(0), wire.Negative(0), wire.Negative(7), wire.Negative(1 << 40),
		[]byte{}, []byte{1, 2, 3}, long[:23], long[:24], long[:256], long, "", "é\U0001f512", strings.Repeat("x", 300),
		[]any{}, []any{uint64(1), "two", []byte{3}}, wire.Map{},
		wire.Map{{Key: uint64(1), Value: "one"}, {Key: uint64(256), Value: []any{}}, {Key: wire.Negative(0), Value: uint64(2)},
			{Key: "a", Value: wire.Map{}}},
		wire.Tag{Number: 18, Content: []any{uint64(1)}},
	}
	for _, item := range items {
		data, err := wire.Encode(item)
		if err != nil {
			t.Fatalf("encode a %T: %v", item, err)
		}
		got, err := wire.Decode(data, testLimit)
		if err != nil {
			t.Fatalf("decode %.40x: %v", data, err)
		}
		if !reflect.DeepEqual(got, item) {
			t.Errorf("%.40x decodes to %#.80v", data, got)
		}
	}
}

func TestEncodeSortsKeys(t *testing.T) {
	t.Parallel()
	m := wire.Map{{Key: "a", Value: uint64(0)}, {Key: uint64(256), Value: uint64(0)},
		{Key: wire.Negative(0), Value: uint64(0)}, {Key: uint64(2), Value: uint64(0)}}
	reversed := slices.Clone(m)
	slices.Reverse(reversed)
	first, err := wire.Encode(m)
	if err != nil {
		t.Fatal(err)
	}
	second, err := wire.Encode(reversed)
	if err != nil {
		t.Fatal(err)
	}
	// Bytewise order of the encoded keys: 02, 19 01 00, 20, 61 61.
	if want := unhex(t, "a40200190100002000616100"); !bytes.Equal(first, want) || !bytes.Equal(second, want) {
		t.Errorf("%x and %x, want %x", first, second, want)
	}
	if m[0].Key != any("a") {
		t.Error("Encode changed the order of its argument")
	}
}

func TestEncodeRefusals(t *testing.T) {
	t.Parallel()
	deep := any(uint64(0))
	for range wire.MaxDepth {
		deep = []any{deep}
	}
	if _, err := wire.Encode(deep); err != nil {
		t.Fatalf("the deepest item: %v", err)
	}
	for label, item := range map[string]any{
		"nothing": nil, "a boolean": true, "an int": 1, "a float": 1.0, "another slice": []string{"a"},
		"a Go map": map[string]int{}, "text that is not UTF-8": "\xc3\x28", "another tag": wire.Tag{Number: 17, Content: uint64(0)},
		"a key twice":       wire.Map{{Key: uint64(1), Value: uint64(0)}, {Key: uint64(1), Value: uint64(1)}},
		"a byte string key": wire.Map{{Key: []byte{1}, Value: uint64(0)}},
		"a bad value":       wire.Map{{Key: uint64(1), Value: nil}},
		"a bad key":         wire.Map{{Key: "\xff", Value: uint64(0)}},
		"a bad element":     []any{false},
		"a bad content":     wire.Tag{Number: 18, Content: 0},
		"too deep":          []any{deep},
		"a tag too deep":    wire.Tag{Number: 18, Content: deep},
		"a map too deep":    wire.Map{{Key: uint64(0), Value: deep}},
	} {
		if data, err := wire.Encode(item); err == nil {
			t.Errorf("%s: encoded as %x", label, data)
		}
	}
}

func TestDecodeKeepsNoInput(t *testing.T) {
	t.Parallel()
	data := unhex(t, "82424142626364")
	item, err := wire.Decode(data, testLimit)
	if err != nil {
		t.Fatal(err)
	}
	clear(data)
	if want := []any{[]byte("AB"), "cd"}; !reflect.DeepEqual(item, want) {
		t.Errorf("after the input changed: %#v", item)
	}
}

func TestMapGet(t *testing.T) {
	t.Parallel()
	m := wire.Map{{Key: "1", Value: "text"}, {Key: uint64(1), Value: "number"}}
	if v, ok := m.Get(1); !ok || v != any("number") {
		t.Errorf("Get(1) = %v, %t", v, ok)
	}
	if v, ok := m.Get(2); ok {
		t.Errorf("Get(2) = %v", v)
	}
}

func TestErrors(t *testing.T) {
	t.Parallel()
	inner := errors.New("inner")
	err := wire.Refusef(wire.BadValue, "field: %w", inner)
	if err.Error() != "BAD_VALUE: field: inner" || !errors.Is(err, inner) {
		t.Errorf("%v", err)
	}
	outer := wire.Refusef(wire.Envelope, "outer: %w", err)
	if code, ok := wire.CodeOf(outer); !ok || code != wire.Envelope {
		t.Errorf("the outermost code: %s, %t", code, ok)
	}
	for _, other := range []error{nil, inner} {
		if code, ok := wire.CodeOf(other); ok {
			t.Errorf("%v has the code %s", other, code)
		}
	}
	if got := (&wire.Error{Code: wire.Malformed}).Error(); got != "MALFORMED" {
		t.Errorf("a refusal without a cause: %q", got)
	}
}

// FuzzDecode: whatever is accepted is within the limit and is the one encoding
// of what it decodes to, and whatever is refused has one of the three codes.
func FuzzDecode(f *testing.F) {
	for _, name := range []string{"cbor-profile", "authorization", "appliance", "provenance"} {
		v := goldenVectors(f, name)
		for _, c := range append(v.Valid, v.Invalid...) {
			f.Add(unhex(f, c.Hex), 1024)
		}
	}
	f.Add([]byte{0x9b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, 64)
	f.Fuzz(func(t *testing.T, data []byte, limit int) {
		item, err := wire.Decode(data, limit)
		if err != nil {
			code, ok := wire.CodeOf(err)
			if !ok || (code != wire.TooLarge && code != wire.Malformed && code != wire.NonCanonical) {
				t.Fatalf("%x: %v", data, err)
			}
			if (code == wire.TooLarge) != (len(data) > limit) || item != nil {
				t.Fatalf("%d bytes, limit %d: %s, item %v", len(data), limit, code, item)
			}
			return
		}
		again, err := wire.Encode(item)
		if err != nil || !bytes.Equal(again, data) || len(data) > limit {
			t.Fatalf("accepted %x, which encodes as %x (%v), limit %d", data, again, err, limit)
		}
		n, isUint := item.(uint64)
		if got, err := wire.Time(item); (err == nil) != (isUint && n <= wire.MaxTime) || (err == nil && got != n) {
			t.Fatalf("Time(%x) = %d, %v", data, got, err)
		}
		if got, err := wire.Uint(item, 1, 16); (err == nil) != (isUint && n >= 1 && n <= 16) || (err == nil && got != n) {
			t.Fatalf("Uint(%x) = %d, %v", data, got, err)
		}
	})
}

// A map inside other items is put in order where it stands, and a key given
// twice is found although the two are apart.
func TestEncodeSortsKeysInside(t *testing.T) {
	t.Parallel()
	inner := wire.Map{{Key: uint64(3), Value: []byte("ccc")}, {Key: uint64(1), Value: "a"}, {Key: uint64(2), Value: uint64(500)}}
	data, err := wire.Encode([]any{"before", wire.Map{{Key: uint64(9), Value: inner}, {Key: uint64(4), Value: uint64(0)}}, "after"})
	if err != nil {
		t.Fatal(err)
	}
	if want := unhex(t, "83666265666f7265a2040009a3016161021901f40343636363656166746572"); !bytes.Equal(data, want) {
		t.Errorf("%x, want %x", data, want)
	}
	apart := wire.Map{{Key: uint64(1), Value: uint64(0)}, {Key: uint64(0), Value: uint64(0)}, {Key: uint64(1), Value: uint64(1)}}
	if data, err := wire.Encode(apart); err == nil {
		t.Errorf("a key given twice, apart: %x", data)
	}
}
