// Package contract reads and verifies the shared records of docs/PROTOCOL.md,
// for the acceptance tests and their fake programs: the receipts, promotions
// and authorizations a program under test makes have to be judged, and a fake
// gateway, receiver, promotion or CONTROL has to refuse what the contract
// refuses.
//
// It is written from the contract, apart from the code under test and the
// vector generator, and is checked against every golden vector of the records it
// reads: each valid one passes and each invalid one fails with its code. It
// verifies with the standard library's cryptography, as AGENTS.md allows under
// tests/acceptance/.
package contract

import (
	"bytes"
	"errors"
	"unicode/utf8"
)

// The codes of PROTOCOL.md's verification order, and of its section 8a.
const (
	TooLarge       = "TOO_LARGE"
	Malformed      = "MALFORMED"
	NonCanonical   = "NON_CANONICAL"
	Envelope       = "ENVELOPE"
	UntrustedKey   = "UNTRUSTED_KEY"
	BadSignature   = "BAD_SIGNATURE"
	WrongRecord    = "WRONG_RECORD"
	BadVersion     = "UNSUPPORTED_VERSION"
	UnknownField   = "UNKNOWN_FIELD"
	MissingField   = "MISSING_FIELD"
	BadValue       = "BAD_VALUE"
	Inconsistent   = "INCONSISTENT"
	IssuerMismatch = "ISSUER_MISMATCH"
	BundleMismatch = "BUNDLE_MISMATCH"
	NotEligible    = "NOT_ELIGIBLE"
)

// maxDepth is how many arrays, maps and tags may be nested.
const maxDepth = 8

// Failure is a record the contract refuses: the code of the first step that
// fails, and a word for a person.
type Failure struct{ Code, Why string }

func (f *Failure) Error() string { return f.Code + ": " + f.Why }

// Code returns the contract's code of an error: empty for nil, and "?" for an
// error that carries none.
func Code(err error) string {
	if err == nil {
		return ""
	}
	var f *Failure
	if errors.As(err, &f) {
		return f.Code
	}
	return "?"
}

// Decoded items are uint64, Negative, []byte, string, []any, *Map, Tag or
// Forbidden.
type (
	// Negative is the integer -1-n.
	Negative uint64
	// Tag is a tagged item.
	Tag struct {
		Number  uint64
		Content any
	}
	// Forbidden is a floating-point number or a simple value.
	Forbidden struct{}
	// Map is a map, its members in the order read. Raw holds each value's
	// encoding.
	Map struct {
		Keys, Values []any
		Raw          [][]byte
	}
)

// index is the place of the member with an unsigned key, or -1.
func (m *Map) index(key uint64) int {
	for i, k := range m.Keys {
		if n, ok := k.(uint64); ok && n == key {
			return i
		}
	}
	return -1
}

type decoder struct {
	data         []byte
	at           int
	nonCanonical bool
}

// unwind carries a failure out of the decoder and the verifiers.
type unwind struct{ failure *Failure }

func fail(code, why string) { panic(unwind{&Failure{code, why}}) }

// catch turns an unwinding failure into the error it points to. Any other panic
// goes on.
func catch(err *error) {
	switch p := recover().(type) {
	case nil:
	case unwind:
		*err = p.failure
	default:
		panic(p)
	}
}

func (d *decoder) take(n uint64) []byte {
	if n > uint64(len(d.data)-d.at) { //nolint:gosec // at never passes the end, so this is not negative.
		fail(Malformed, "truncated")
	}
	end := d.at + int(n) //nolint:gosec // n is at most what is left.
	b := d.data[d.at:end]
	d.at = end
	return b
}

func (d *decoder) peek() byte {
	if d.at >= len(d.data) {
		fail(Malformed, "truncated")
	}
	return d.data[d.at]
}

// argument reads the argument of a head and notes one that is not the shortest.
func (d *decoder) argument(info byte) uint64 {
	if info < 24 {
		return uint64(info)
	}
	if info > 27 {
		fail(Malformed, "a reserved value")
	}
	var n uint64
	for _, b := range d.take(1 << (info - 24)) {
		n = n<<8 | uint64(b)
	}
	shortest := [...]uint64{24, 1 << 8, 1 << 16, 1 << 32}
	if n < shortest[info-24] {
		d.nonCanonical = true
	}
	return n
}

// item reads one item that is inside depth arrays, maps and tags.
func (d *decoder) item(depth int) any {
	first := d.take(1)[0]
	major, info := first>>5, first&0x1f
	if major >= 4 && major <= 6 && depth >= maxDepth {
		fail(Malformed, "nested too deeply")
	}
	if major == 7 {
		switch {
		case info == 24:
			if d.take(1)[0] < 32 {
				fail(Malformed, "a simple value in two bytes")
			}
		case info >= 25 && info <= 27:
			d.take(1 << (info - 24))
		case info >= 28:
			fail(Malformed, "a reserved value or a stray break")
		}
		d.nonCanonical = true
		return Forbidden{}
	}
	if info == 31 {
		if major < 2 || major > 5 {
			fail(Malformed, "no indefinite length here")
		}
		d.nonCanonical = true
		return d.indefinite(major, depth)
	}
	n := d.argument(info)
	switch major {
	case 0:
		return n
	case 1:
		return Negative(n)
	case 2:
		return bytes.Clone(d.take(n))
	case 3:
		return text(d.take(n))
	case 4:
		items := []any{}
		for range n {
			items = append(items, d.item(depth+1))
		}
		return items
	case 5:
		m := &Map{}
		var previous []byte
		for i := range n {
			start := d.at
			key := d.item(depth + 1)
			encoded := d.data[start:d.at]
			if i > 0 && bytes.Compare(previous, encoded) >= 0 {
				d.nonCanonical = true
			}
			previous = encoded
			d.member(m, key, depth)
		}
		return m
	default:
		if n != 18 {
			d.nonCanonical = true
		}
		return Tag{n, d.item(depth + 1)}
	}
}

func (d *decoder) member(m *Map, key any, depth int) {
	start := d.at
	value := d.item(depth + 1)
	m.Keys = append(m.Keys, key)
	m.Values = append(m.Values, value)
	m.Raw = append(m.Raw, d.data[start:d.at])
}

func text(b []byte) string {
	if !utf8.Valid(b) {
		fail(Malformed, "text that is not UTF-8")
	}
	return string(b)
}

func (d *decoder) indefinite(major byte, depth int) any {
	switch major {
	case 2, 3:
		all := []byte{}
		for d.peek() != 0xff {
			first := d.take(1)[0]
			if first>>5 != major || first&0x1f == 31 {
				fail(Malformed, "a wrong chunk")
			}
			chunk := d.take(d.argument(first & 0x1f))
			if major == 3 {
				text(chunk)
			}
			all = append(all, chunk...)
		}
		d.take(1)
		if major == 2 {
			return all
		}
		return string(all)
	case 4:
		items := []any{}
		for d.peek() != 0xff {
			items = append(items, d.item(depth+1))
		}
		d.take(1)
		return items
	default:
		m := &Map{}
		for d.peek() != 0xff {
			key := d.item(depth + 1)
			if d.peek() == 0xff {
				fail(Malformed, "a key without a value")
			}
			d.member(m, key, depth)
		}
		d.take(1)
		return m
	}
}

// decode runs steps 1 to 3 on data and unwinds with the code of the first that
// fails.
func decode(data []byte, limit int) any {
	if len(data) > limit {
		fail(TooLarge, "longer than the limit")
	}
	d := &decoder{data: data}
	v := d.item(0)
	if d.at != len(data) {
		fail(Malformed, "something follows the item")
	}
	if d.nonCanonical {
		fail(NonCanonical, "not the deterministic encoding of the profile")
	}
	return v
}

// Decode reads exactly one item of the contract's profile, of at most limit
// bytes: steps 1 to 3 of the verification order.
func Decode(data []byte, limit int) (value any, err error) {
	defer catch(&err)
	return decode(data, limit), nil
}
