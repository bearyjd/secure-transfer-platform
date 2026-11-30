package main

// The decoder of the fake: steps 1 to 3 of PROTOCOL.md's verification order,
// written apart from the tests' encoder so that the two do not share a mistake.
// It is checked against the golden vectors.

import (
	"bytes"
	"unicode/utf8"
)

// Verification codes of PROTOCOL.md.
const (
	tooLarge      = "TOO_LARGE"
	malformed     = "MALFORMED"
	nonCanonical  = "NON_CANONICAL"
	envelope      = "ENVELOPE"
	untrustedKey  = "UNTRUSTED_KEY"
	badSignature  = "BAD_SIGNATURE"
	wrongRecord   = "WRONG_RECORD"
	badVersion    = "UNSUPPORTED_VERSION"
	unknownField  = "UNKNOWN_FIELD"
	missingField  = "MISSING_FIELD"
	badValue      = "BAD_VALUE"
	inconsistent  = "INCONSISTENT"
	wrongIssuer   = "ISSUER_MISMATCH"
	maxDepth      = 8
	breakByte     = 0xff
	indefiniteArg = 31
)

// Decoded values are uint64, negative, []byte, string, []any, *dict, tagged or
// forbidden.
type (
	negative uint64 // the value -1-n
	tagged   struct {
		number  uint64
		content any
	}
	forbidden struct{}
	// dict keeps the members of a map in order.
	dict struct{ keys, values []any }
)

// get returns the value of the first member with an unsigned key.
func (d *dict) get(key uint64) (any, bool) {
	for i, k := range d.keys {
		if n, ok := k.(uint64); ok && n == key {
			return d.values[i], true
		}
	}
	return nil, false
}

type decoder struct {
	data         []byte
	at           int
	nonCanonical bool
}

// failure unwinds the decoder with a code.
type failure string

func (d *decoder) fail() { panic(failure(malformed)) }

func (d *decoder) take(n uint64) []byte {
	if n > uint64(len(d.data)-d.at) { //nolint:gosec // at never passes the end, so this is not negative.
		d.fail()
	}
	b := d.data[d.at : d.at+int(n)] //nolint:gosec // n is at most what is left.
	d.at += int(n)                  //nolint:gosec // n is at most what is left.
	return b
}

func (d *decoder) peek() byte {
	if d.at >= len(d.data) {
		d.fail()
	}
	return d.data[d.at]
}

// argument reads the argument of a head and notes one that is not the shortest.
func (d *decoder) argument(info byte) uint64 {
	if info < 24 {
		return uint64(info)
	}
	if info > 27 {
		d.fail()
	}
	var n uint64
	for _, b := range d.take(1 << (info - 24)) {
		n = n<<8 | uint64(b)
	}
	floor := map[byte]uint64{24: 24, 25: 1 << 8, 26: 1 << 16, 27: 1 << 32}[info]
	if n < floor {
		d.nonCanonical = true
	}
	return n
}

func (d *decoder) item(depth int) any {
	first := d.take(1)[0]
	major, info := first>>5, first&0x1f
	if first == breakByte {
		d.fail()
	}
	if major >= 4 && major <= 6 && depth >= maxDepth && !faulty("no-depth-limit") {
		d.fail()
	}
	if major == 7 {
		switch {
		case info == 24:
			if d.take(1)[0] < 32 {
				d.fail()
			}
		case info >= 25 && info <= 27:
			d.take(1 << (info - 24))
		case info >= 28:
			d.fail()
		}
		d.nonCanonical = true
		return forbidden{}
	}
	if info == indefiniteArg {
		if major == 0 || major == 1 || major == 6 {
			d.fail()
		}
		d.nonCanonical = true
		return d.indefinite(major, depth)
	}
	n := d.argument(info)
	switch major {
	case 0:
		return n
	case 1:
		return negative(n)
	case 2:
		return bytes.Clone(d.take(n))
	case 3:
		return d.text(d.take(n))
	case 4:
		items := []any{}
		for range n {
			items = append(items, d.item(depth+1))
		}
		return items
	case 5:
		m := &dict{}
		var previous []byte
		for i := range n {
			start := d.at
			key := d.item(depth + 1)
			encoded := d.data[start:d.at]
			if i > 0 && bytes.Compare(previous, encoded) >= 0 {
				d.nonCanonical = true
			}
			previous = encoded
			d.put(m, key, d.item(depth+1))
		}
		return m
	default:
		if n != 18 {
			d.nonCanonical = true
		}
		return tagged{n, d.item(depth + 1)}
	}
}

func (d *decoder) put(m *dict, key, value any) {
	switch key.(type) {
	case uint64, negative, string:
	default:
		d.nonCanonical = true
	}
	m.keys = append(m.keys, key)
	m.values = append(m.values, value)
}

func (d *decoder) text(b []byte) string {
	if !utf8.Valid(b) {
		d.fail()
	}
	return string(b)
}

func (d *decoder) indefinite(major byte, depth int) any {
	switch major {
	case 2, 3:
		var all []byte
		for d.peek() != breakByte {
			first := d.take(1)[0]
			if first>>5 != major || first&0x1f == indefiniteArg {
				d.fail()
			}
			chunk := d.take(d.argument(first & 0x1f))
			if major == 3 {
				d.text(chunk)
			}
			all = append(all, chunk...)
		}
		d.take(1)
		if major == 2 {
			return all
		}
		return d.text(all)
	case 4:
		items := []any{}
		for d.peek() != breakByte {
			items = append(items, d.item(depth+1))
		}
		d.take(1)
		return items
	case 5:
		m := &dict{}
		for d.peek() != breakByte {
			key := d.item(depth + 1)
			if d.peek() == breakByte {
				d.fail()
			}
			d.put(m, key, d.item(depth+1))
		}
		d.take(1)
		return m
	default:
		d.fail()
		return nil
	}
}

// decode runs steps 1 to 3 on data and returns the item and its encoding, or
// the code of the first step that fails.
func decode(data []byte, limit int) (value any, code string) {
	if len(data) > limit && !faulty("no-size-limit") {
		return nil, tooLarge
	}
	d := &decoder{data: data}
	defer func() {
		if p := recover(); p != nil {
			f, ok := p.(failure)
			if !ok {
				panic(p)
			}
			value, code = nil, string(f)
		}
	}()
	v := d.item(0)
	if d.at != len(data) && !faulty("ignores-trailing-bytes") {
		return nil, malformed
	}
	if d.nonCanonical && !faulty("no-canonical-check") {
		return nil, nonCanonical
	}
	// Duplicate keys do not pass the order check, which is strict.
	return v, ""
}
