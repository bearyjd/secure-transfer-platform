package wire

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"unicode/utf8"
)

// MaxDepth is the most levels of nested arrays, maps and tags in one item.
const MaxDepth = 8

// signedTag is the only tag of the profile: COSE_Sign1_Tagged.
const signedTag = 18

// CBOR major types (RFC 8949 section 3.1).
const (
	majorUnsigned = 0
	majorNegative = 1
	majorBytes    = 2
	majorText     = 3
	majorArray    = 4
	majorMap      = 5
	majorTag      = 6
	majorSimple   = 7

	indefinite = 31
	breakByte  = 0xff
)

// The items of the profile, as Decode returns them and Encode takes them, are
// uint64, Negative, []byte, string, []any, Map and Tag. Nothing else is in the
// profile.
type (
	// Negative is the negative integer -1 - n.
	Negative uint64
	// Pair is one member of a map.
	Pair struct{ Key, Value any }
	// Map is a map. Its keys are uint64, Negative or string.
	Map []Pair
	// Tag is a tagged item. The profile has tag 18 only.
	Tag struct {
		Number  uint64
		Content any
	}
)

// Get returns the value under an unsigned integer key.
func (m Map) Get(key uint64) (any, bool) {
	for _, pair := range m {
		if k, ok := pair.Key.(uint64); ok && k == key {
			return pair.Value, true
		}
	}
	return nil, false
}

// Decode runs steps 1 to 3 of the verification order on data, which must be
// exactly one item of the deterministic profile of at most limit bytes: it
// returns TOO_LARGE, MALFORMED or NON_CANONICAL, in that order of precedence.
// It never repairs input. The result shares no memory with data.
func Decode(data []byte, limit int) (any, error) {
	if len(data) > limit {
		return nil, Refusef(TooLarge, "%d bytes, limit %d", len(data), limit)
	}
	// Step 2 is settled over the whole input before step 3: the reader goes on
	// past what the profile does not allow, and notes it.
	d := decoder{data: data}
	item, err := d.item(0)
	if err != nil {
		return nil, Refusef(Malformed, "at byte %d: %w", d.at, err)
	}
	if d.at != len(data) {
		return nil, Refusef(Malformed, "%d bytes after the item", len(data)-d.at)
	}
	if d.nonCanonical {
		return nil, Refusef(NonCanonical, "outside the deterministic profile")
	}
	// The contract's check of the encoding: encoding the decoded value again
	// must give the input.
	again, err := Encode(item)
	if err != nil {
		return nil, Refusef(NonCanonical, "outside the deterministic profile: %w", err)
	}
	if !bytes.Equal(again, data) {
		return nil, Refusef(NonCanonical, "not the deterministic encoding")
	}
	return item, nil
}

var (
	errTruncated = errors.New("truncated")
	errReserved  = errors.New("reserved or misplaced head")
	errTooDeep   = errors.New("nested too deeply")
	errUTF8      = errors.New("text is not UTF-8")
)

// decoder reads well-formed CBOR. It allocates in step with the bytes it has
// read, never by a length or a count an input merely states.
type decoder struct {
	data []byte
	at   int
	// nonCanonical is set where the input is well formed but outside the
	// profile. What item returns is then not used.
	nonCanonical bool
}

func (d *decoder) take(n uint64) ([]byte, error) {
	rest := d.data[d.at:]
	if n > uint64(len(rest)) {
		return nil, errTruncated
	}
	d.at += int(n) //nolint:gosec // n is at most the length of what is left.
	return rest[:n], nil
}

func (d *decoder) byte() (byte, error) {
	b, err := d.take(1)
	if err != nil {
		return 0, err
	}
	return b[0], nil
}

// atBreak consumes a break byte if one is next.
func (d *decoder) atBreak() (bool, error) {
	if d.at >= len(d.data) {
		return false, errTruncated
	}
	if d.data[d.at] != breakByte {
		return false, nil
	}
	d.at++
	return true, nil
}

// argument reads the argument of a head whose additional information is info.
func (d *decoder) argument(info byte) (uint64, error) {
	if info < 24 {
		return uint64(info), nil
	}
	if info > 27 {
		return 0, errReserved
	}
	b, err := d.take(1 << (info - 24))
	if err != nil {
		return 0, err
	}
	var wide [8]byte
	copy(wide[8-len(b):], b)
	return binary.BigEndian.Uint64(wide[:]), nil
}

// item reads one item with depth arrays, maps and tags around it.
func (d *decoder) item(depth int) (any, error) {
	first, err := d.byte()
	if err != nil {
		return nil, err
	}
	major, info := first>>5, first&0x1f
	if first == breakByte {
		return nil, errReserved
	}
	if major >= majorArray && major <= majorTag && depth >= MaxDepth {
		return nil, errTooDeep
	}
	if major == majorSimple {
		return nil, d.simple(info)
	}
	if info == indefinite {
		d.nonCanonical = true
		return nil, d.indefinite(major, depth)
	}
	n, err := d.argument(info)
	if err != nil {
		return nil, err
	}
	switch major {
	case majorUnsigned:
		return n, nil
	case majorNegative:
		return Negative(n), nil
	case majorBytes:
		b, err := d.take(n)
		if err != nil {
			return nil, err
		}
		return append([]byte{}, b...), nil
	case majorText:
		return d.text(n)
	case majorArray:
		return d.array(n, depth)
	case majorMap:
		return d.mapping(n, depth)
	default: // majorTag
		if n != signedTag {
			d.nonCanonical = true
		}
		content, err := d.item(depth + 1)
		if err != nil {
			return nil, err
		}
		return Tag{Number: n, Content: content}, nil
	}
}

// simple reads the rest of a simple value or a float. None is in the profile.
func (d *decoder) simple(info byte) error {
	d.nonCanonical = true
	switch {
	case info < 24:
		return nil
	case info == 24:
		value, err := d.byte()
		if err != nil {
			return err
		}
		// RFC 8949 section 3.3: not well formed below 32.
		if value < 32 {
			return errReserved
		}
		return nil
	case info <= 27:
		_, err := d.take(1 << (info - 24))
		return err
	default:
		return errReserved
	}
}

func (d *decoder) text(n uint64) (string, error) {
	b, err := d.take(n)
	if err != nil {
		return "", err
	}
	if !utf8.Valid(b) {
		return "", errUTF8
	}
	return string(b), nil
}

func (d *decoder) array(n uint64, depth int) (any, error) {
	items := []any{}
	for range n {
		item, err := d.item(depth + 1)
		if err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, nil
}

func (d *decoder) mapping(n uint64, depth int) (any, error) {
	m := Map{}
	var previous []byte
	for range n {
		start := d.at
		key, err := d.item(depth + 1)
		if err != nil {
			return nil, err
		}
		// Keys strictly ascending by their encoding: in order, and no key twice.
		encoded := d.data[start:d.at]
		if previous != nil && bytes.Compare(previous, encoded) >= 0 {
			d.nonCanonical = true
		}
		previous = encoded
		if !keyType(key) {
			d.nonCanonical = true
		}
		value, err := d.item(depth + 1)
		if err != nil {
			return nil, err
		}
		m = append(m, Pair{Key: key, Value: value})
	}
	return m, nil
}

// indefinite reads the rest of an item of indefinite length. It is outside the
// profile, so only whether it is well formed matters.
func (d *decoder) indefinite(major byte, depth int) error {
	if major != majorBytes && major != majorText && major != majorArray && major != majorMap {
		return errReserved
	}
	items := 0
	for {
		done, err := d.atBreak()
		if err != nil {
			return err
		}
		if done {
			break
		}
		items++
		if major == majorArray || major == majorMap {
			if _, err := d.item(depth + 1); err != nil {
				return err
			}
			continue
		}
		if err := d.chunk(major); err != nil {
			return err
		}
	}
	if major == majorMap && items%2 != 0 {
		return errReserved
	}
	return nil
}

// chunk reads one chunk of a string of indefinite length: a definite string of
// the same type, and for text one that is UTF-8 on its own (RFC 8949 section
// 3.2.3).
func (d *decoder) chunk(major byte) error {
	first, err := d.byte()
	if err != nil {
		return err
	}
	if first>>5 != major || first&0x1f == indefinite {
		return errReserved
	}
	n, err := d.argument(first & 0x1f)
	if err != nil {
		return err
	}
	if major == majorText {
		_, err = d.text(n)
		return err
	}
	_, err = d.take(n)
	return err
}

func keyType(key any) bool {
	switch key.(type) {
	case uint64, Negative, string:
		return true
	}
	return false
}

// Encode returns the deterministic encoding of RFC 8949 section 4.2.1 of an
// item of the profile. Anything outside the profile is an error: another Go
// type, text that is not UTF-8, a key that is not an integer or text, a key
// given twice, a tag other than 18, or more than MaxDepth levels.
func Encode(item any) ([]byte, error) {
	out, err := appendItem(nil, item, 0)
	if err != nil {
		return nil, fmt.Errorf("encode: %w", err)
	}
	return out, nil
}

func appendItem(out []byte, item any, depth int) ([]byte, error) {
	switch v := item.(type) {
	case uint64:
		return appendHead(out, majorUnsigned, v), nil
	case Negative:
		return appendHead(out, majorNegative, uint64(v)), nil
	case []byte:
		return append(appendHead(out, majorBytes, uint64(len(v))), v...), nil
	case string:
		if !utf8.ValidString(v) {
			return nil, errUTF8
		}
		return append(appendHead(out, majorText, uint64(len(v))), v...), nil
	}
	if depth >= MaxDepth {
		return nil, errTooDeep
	}
	switch v := item.(type) {
	case []any:
		out = appendHead(out, majorArray, uint64(len(v)))
		for _, element := range v {
			var err error
			if out, err = appendItem(out, element, depth+1); err != nil {
				return nil, err
			}
		}
		return out, nil
	case Map:
		return appendMap(out, v, depth)
	case Tag:
		if v.Number != signedTag {
			return nil, fmt.Errorf("tag %d is outside the profile", v.Number)
		}
		return appendItem(appendHead(out, majorTag, v.Number), v.Content, depth+1)
	default:
		return nil, fmt.Errorf("a %T is outside the profile", item)
	}
}

// appendMap encodes the members where they are to stay, and moves them only if
// their keys are not in order.
func appendMap(out []byte, m Map, depth int) ([]byte, error) {
	out = appendHead(out, majorMap, uint64(len(m)))
	first := len(out)
	// Where a member is in out: its key, its value, and the end of it.
	type member struct{ key, value, end int }
	members := make([]member, 0, len(m))
	for _, pair := range m {
		if !keyType(pair.Key) {
			return nil, fmt.Errorf("a map key of type %T is outside the profile", pair.Key)
		}
		entry := member{key: len(out)}
		var err error
		if out, err = appendItem(out, pair.Key, depth+1); err != nil {
			return nil, err
		}
		entry.value = len(out)
		if out, err = appendItem(out, pair.Value, depth+1); err != nil {
			return nil, err
		}
		entry.end = len(out)
		members = append(members, entry)
	}
	byKey := func(a, b member) int { return bytes.Compare(out[a.key:a.value], out[b.key:b.value]) }
	inOrder := slices.IsSortedFunc(members, byKey)
	if !inOrder {
		slices.SortFunc(members, byKey)
	}
	for i := 1; i < len(members); i++ {
		if byKey(members[i-1], members[i]) == 0 {
			return nil, errors.New("a map key is given twice")
		}
	}
	if inOrder {
		return out, nil
	}
	given := bytes.Clone(out[first:])
	out = out[:first]
	for _, entry := range members {
		out = append(out, given[entry.key-first:entry.end-first]...)
	}
	return out, nil
}

// appendHead appends the shortest head of the major type with the argument n.
func appendHead(out []byte, major byte, n uint64) []byte {
	var wide [8]byte
	binary.BigEndian.PutUint64(wide[:], n)
	switch {
	case n < 24:
		return append(out, major<<5|wide[7])
	case n <= 0xff:
		return append(out, major<<5|24, wide[7])
	case n <= 0xffff:
		return append(append(out, major<<5|25), wide[6:]...)
	case n <= 0xffffffff:
		return append(append(out, major<<5|26), wide[4:]...)
	default:
		return append(append(out, major<<5|27), wide[:]...)
	}
}
