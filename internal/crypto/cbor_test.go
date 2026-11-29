package crypto_test

// A reader for the golden vectors' CBOR, for these tests only. It handles the
// definite-length items of the contract's profile and nothing else. It is not
// a record parser: it checks no canonical form, limit or schema.

import (
	"encoding/binary"
	"errors"
	"fmt"
)

const (
	majorUint   = 0
	majorNegint = 1
	majorBytes  = 2
	majorText   = 3
	majorArray  = 4
	majorMap    = 5
	majorTag    = 6
)

type item struct {
	raw   []byte // the item exactly as encoded
	major byte
	n     uint64 // integer value, string length, element count or tag number
	str   []byte // content of a byte or text string
	kids  []item // array elements, keys and values of a map in turn, or the tagged item
}

// field returns the value under an unsigned integer key of a map.
func (it item) field(key uint64) (item, bool) {
	if it.major != majorMap {
		return item{}, false
	}
	for i := 0; i+1 < len(it.kids); i += 2 {
		if it.kids[i].major == majorUint && it.kids[i].n == key {
			return it.kids[i+1], true
		}
	}
	return item{}, false
}

// decodeItem decodes data, which must hold exactly one item.
func decodeItem(data []byte) (item, error) {
	it, rest, err := decodeFirst(data, 0)
	if err != nil {
		return item{}, err
	}
	if len(rest) != 0 {
		return item{}, errors.New("cbor: trailing bytes")
	}
	return it, nil
}

func decodeFirst(data []byte, depth int) (item, []byte, error) {
	if len(data) == 0 || depth > 16 {
		return item{}, nil, errors.New("cbor: truncated or too deep")
	}
	major, info := data[0]>>5, data[0]&31
	rest := data[1:]
	var n uint64
	switch {
	case info < 24:
		n = uint64(info)
	case info <= 27:
		width := 1 << (info - 24)
		if len(rest) < width {
			return item{}, nil, errors.New("cbor: truncated head")
		}
		var buf [8]byte
		copy(buf[8-width:], rest[:width])
		n = binary.BigEndian.Uint64(buf[:])
		rest = rest[width:]
	default:
		return item{}, nil, errors.New("cbor: indefinite or reserved length")
	}
	it := item{major: major, n: n}
	var children uint64
	switch major {
	case majorUint, majorNegint:
	case majorBytes, majorText:
		if n > uint64(len(rest)) {
			return item{}, nil, errors.New("cbor: truncated string")
		}
		it.str, rest = rest[:n], rest[n:]
	case majorArray, majorMap, majorTag:
		if n > uint64(len(rest)) && major != majorTag {
			return item{}, nil, errors.New("cbor: truncated container")
		}
		switch major {
		case majorArray:
			children = n
		case majorMap:
			children = 2 * n
		default:
			children = 1
		}
	default:
		return item{}, nil, fmt.Errorf("cbor: major type %d", major)
	}
	for range children {
		kid, after, err := decodeFirst(rest, depth+1)
		if err != nil {
			return item{}, nil, err
		}
		it.kids, rest = append(it.kids, kid), after
	}
	it.raw = data[:len(data)-len(rest)]
	return it, rest, nil
}

// head encodes the shortest head of an item of fewer than 65536 bytes or
// elements, enough for a Sig_structure.
func head(major byte, n int) []byte {
	m := major << 5
	switch {
	case n < 24:
		return []byte{m | byte(n&0x1f)}
	case n < 256:
		return []byte{m | 24, byte(n & 0xff)}
	default:
		return []byte{m | 25, byte(n >> 8 & 0xff), byte(n & 0xff)}
	}
}

// sigStructure is the encoding of the array holding "Signature1", the
// protected header, an empty byte string and the payload (docs/PROTOCOL.md,
// "Signed records").
func sigStructure(protected, payload []byte) []byte {
	out := head(majorArray, 4)
	out = append(out, head(majorText, len("Signature1"))...)
	out = append(out, "Signature1"...)
	out = append(out, head(majorBytes, len(protected))...)
	out = append(out, protected...)
	out = append(out, head(majorBytes, 0)...)
	out = append(out, head(majorBytes, len(payload))...)
	return append(out, payload...)
}
