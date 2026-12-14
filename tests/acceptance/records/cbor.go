// Package records writes the shared records the tests give to programs under
// test (docs/PROTOCOL.md), well formed and broken in chosen ways, with keys the
// tests make themselves. It encodes only: nothing here reads a record, and
// nothing here is shared with the code under test. It uses the standard
// library's cryptography, as AGENTS.md allows under tests/acceptance/.
package records

import (
	"bytes"
	"fmt"
	"slices"
)

// CBOR major types (RFC 8949 section 3.1).
const (
	Unsigned byte = 0
	Negative byte = 1
	Bytes    byte = 2
	Text     byte = 3
	Array    byte = 4
	Dict     byte = 5
	Tagged   byte = 6
	Simple   byte = 7
)

// Raw is spliced into an encoding as it stands, to write what the profile does
// not allow.
type Raw []byte

// Tag is a tagged item.
type Tag struct {
	Number  uint64
	Content any
}

// Pair is one member of a map.
type Pair struct{ Key, Value any }

// Map is a map that is encoded canonically: members sorted by the bytes of
// their encoded keys. It keeps a key given twice, so that a test can write one.
type Map []Pair

// Unsorted is a map encoded with its members in the order given.
type Unsorted []Pair

// Encode returns the deterministic encoding of RFC 8949 section 4.2.1 of v,
// which is an unsigned or signed int, uint64, a []byte, a string, a []any, a
// Map, an Unsorted map, a Tag or Raw bytes. Another type is a mistake in the
// test that passes it, and panics.
func Encode(v any) []byte {
	switch x := v.(type) {
	case Raw:
		return slices.Clone(x)
	case uint64:
		return Head(Unsigned, x)
	case int:
		return integer(int64(x))
	case int64:
		return integer(x)
	case []byte:
		return append(Head(Bytes, uint64(len(x))), x...)
	case string:
		return append(Head(Text, uint64(len(x))), x...)
	case []any:
		out := Head(Array, uint64(len(x)))
		for _, item := range x {
			out = append(out, Encode(item)...)
		}
		return out
	case Map:
		members := make([][2][]byte, len(x))
		for i, pair := range x {
			members[i] = [2][]byte{Encode(pair.Key), Encode(pair.Value)}
		}
		slices.SortStableFunc(members, func(a, b [2][]byte) int { return bytes.Compare(a[0], b[0]) })
		out := Head(Dict, uint64(len(x)))
		for _, member := range members {
			out = append(append(out, member[0]...), member[1]...)
		}
		return out
	case Unsorted:
		out := Head(Dict, uint64(len(x)))
		for _, pair := range x {
			out = append(append(out, Encode(pair.Key)...), Encode(pair.Value)...)
		}
		return out
	case Tag:
		return append(Head(Tagged, x.Number), Encode(x.Content)...)
	default:
		panic(fmt.Sprintf("records: cannot encode a %T", v))
	}
}

func integer(n int64) []byte {
	if n < 0 {
		return Head(Negative, uint64(-(n + 1))) //nolint:gosec // -(n+1) is from 0 to the largest int64.
	}
	return Head(Unsigned, uint64(n))
}

// Head returns the shortest head of an item of the major type with the
// argument n.
func Head(major byte, n uint64) []byte {
	if n < 24 {
		return []byte{major<<5 | byte(n)}
	}
	for _, width := range []int{1, 2, 4} {
		if n < 1<<(8*width) {
			return WideHead(major, n, width)
		}
	}
	return WideHead(major, n, 8)
}

// WideHead returns a head that carries n in exactly width bytes: 1, 2, 4 or 8.
// With more bytes than needed it is not the shortest form.
func WideHead(major byte, n uint64, width int) []byte {
	info, ok := map[int]byte{1: 24, 2: 25, 4: 26, 8: 27}[width]
	if !ok {
		panic(fmt.Sprintf("records: no head of %d bytes", width))
	}
	out := []byte{major<<5 | info}
	for shift := 8 * (width - 1); shift >= 0; shift -= 8 {
		out = append(out, byte(n>>shift)) //nolint:gosec // The byte at this place is meant.
	}
	return out
}

// Get returns the value of the first member with this key.
func (m Map) Get(key any) any {
	want := Encode(key)
	for _, pair := range m {
		if bytes.Equal(Encode(pair.Key), want) {
			return pair.Value
		}
	}
	panic(fmt.Sprintf("records: no member %v", key))
}

// With returns a copy of m in which the member with this key has the value,
// adding the member if there is none.
func (m Map) With(key, value any) Map {
	want := Encode(key)
	out := slices.Clone(m)
	for i := range out {
		if bytes.Equal(Encode(out[i].Key), want) {
			out[i].Value = value
			return out
		}
	}
	return append(out, Pair{key, value})
}

// Without returns a copy of m with no member of this key, which must be there.
func (m Map) Without(key any) Map {
	want := Encode(key)
	out := Map{}
	for _, pair := range m {
		if !bytes.Equal(Encode(pair.Key), want) {
			out = append(out, pair)
		}
	}
	if len(out) == len(m) {
		panic(fmt.Sprintf("records: no member %v to leave out", key))
	}
	return out
}
