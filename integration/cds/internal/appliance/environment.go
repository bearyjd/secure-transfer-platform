// Package appliance reads the one thing a test-only component of the CDS
// integration needs from an appliance's configuration, record 10 of
// docs/PROTOCOL.md: the environment it names.
//
// It is not a verifier of record 10. It accepts nothing it is in doubt about,
// but it does not check every field, so that no service may use it to decide
// that a configuration is valid.
package appliance

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"unicode/utf8"
)

// MaxRecordSize is the limit of record 10 in bytes.
const MaxRecordSize = 65536

// The environments record 10 may name.
const (
	Development = "development"
	Test        = "test"
	Production  = "production"
)

// The keys of record 10: 0 to 8, all required, and the values this package
// reads.
const (
	keyType        = 0
	keyVersion     = 1
	keyEnvironment = 4
	keys           = 9

	recordType    = 10
	schemaVersion = 1
)

// The CBOR major types and the one tag the contract's profile allows.
const (
	majorUint     = 0
	majorNegative = 1
	majorBytes    = 2
	majorText     = 3
	majorArray    = 4
	majorMap      = 5
	majorTag      = 6

	allowedTag = 18
	maxDepth   = 8
)

// ErrRecord says that the bytes are not a record 10 this package can read an
// environment from.
var ErrRecord = errors.New("not a readable appliance configuration record")

func bad(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrRecord, fmt.Sprintf(format, a...))
}

// Environment returns the environment a record 10 names: Development, Test or
// Production. The input must be at most MaxRecordSize bytes, one item in the
// deterministic encoding of the contract's profile, a map with exactly the keys
// 0 to 8, of record type 10 and schema version 1. Anything else is ErrRecord.
func Environment(record []byte) (string, error) {
	if len(record) > MaxRecordSize {
		return "", bad("over %d bytes", MaxRecordSize)
	}
	top, rest, err := head(record)
	if err != nil {
		return "", err
	}
	if top.major != majorMap || top.n != keys {
		return "", bad("not a map of %d fields", keys)
	}
	environment := ""
	// Keys in ascending order without a duplicate, nine of them from 0 to 8,
	// are each of them once, in order.
	for want := range uint64(keys) {
		key, after, err := head(rest)
		if err != nil {
			return "", err
		}
		if key.major != majorUint || key.n != want {
			return "", bad("key %d is missing or out of order", want)
		}
		value, afterHead, err := head(after)
		if err != nil {
			return "", err
		}
		rest, err = skip(after, 2)
		if err != nil {
			return "", err
		}
		switch want {
		case keyType:
			if value.major != majorUint || value.n != recordType {
				return "", bad("not record type %d", recordType)
			}
		case keyVersion:
			if value.major != majorUint || value.n != schemaVersion {
				return "", bad("not schema version %d", schemaVersion)
			}
		case keyEnvironment:
			if value.major != majorText {
				return "", bad("the environment is not text")
			}
			// skip has checked that the text is all there.
			switch text := string(afterHead[:value.n]); text {
			case Development, Test, Production:
				environment = text
			default:
				return "", bad("an unknown environment")
			}
		}
	}
	if len(rest) != 0 {
		return "", bad("bytes follow the record")
	}
	return environment, nil
}

// item is the head of a CBOR item.
type item struct {
	major byte
	// n is the integer's value, the string's length, the number of elements
	// or pairs, or the tag.
	n uint64
}

// head reads an item's first byte and argument, in their shortest definite
// form, and returns what follows them.
func head(data []byte) (item, []byte, error) {
	if len(data) == 0 {
		return item{}, nil, bad("truncated")
	}
	major, info := data[0]>>5, data[0]&0x1f
	data = data[1:]
	if info < 24 {
		return item{major, uint64(info)}, data, nil
	}
	if info > 27 {
		return item{}, nil, bad("an indefinite length or a reserved value")
	}
	size := 1 << (info - 24)
	if len(data) < size {
		return item{}, nil, bad("truncated")
	}
	var buffer [8]byte
	copy(buffer[8-size:], data[:size])
	n := binary.BigEndian.Uint64(buffer[:])
	least := [...]uint64{24, 1 << 8, 1 << 16, 1 << 32}[info-24]
	if n < least {
		return item{}, nil, bad("not the shortest form")
	}
	return item{major, n}, data[size:], nil
}

// skip checks one whole item, which is at the given level of nesting if it is an
// array, a map or a tag, and returns what follows it.
func skip(data []byte, level int) ([]byte, error) {
	it, rest, err := head(data)
	if err != nil {
		return nil, err
	}
	if it.major >= majorArray && level > maxDepth {
		return nil, bad("nested over %d levels", maxDepth)
	}
	switch it.major {
	case majorUint, majorNegative:
		return rest, nil
	case majorBytes, majorText:
		if it.n > uint64(len(rest)) {
			return nil, bad("truncated")
		}
		if it.major == majorText && !utf8.Valid(rest[:it.n]) {
			return nil, bad("text that is not UTF-8")
		}
		return rest[it.n:], nil
	case majorArray:
		// Every element takes a byte at least, so a count over the bytes
		// left cannot be met, and the loop is bounded by the input.
		if it.n > uint64(len(rest)) {
			return nil, bad("truncated")
		}
		for range it.n {
			if rest, err = skip(rest, level+1); err != nil {
				return nil, err
			}
		}
		return rest, nil
	case majorMap:
		if it.n > uint64(len(rest))/2 {
			return nil, bad("truncated")
		}
		var previous []byte
		for range it.n {
			after, err := skip(rest, level+1)
			if err != nil {
				return nil, err
			}
			key := rest[:len(rest)-len(after)]
			if previous != nil && bytes.Compare(previous, key) >= 0 {
				return nil, bad("map keys out of order or repeated")
			}
			previous = key
			if rest, err = skip(after, level+1); err != nil {
				return nil, err
			}
		}
		return rest, nil
	case majorTag:
		if it.n != allowedTag {
			return nil, bad("a tag that is not allowed")
		}
		return skip(rest, level+1)
	default:
		return nil, bad("a floating-point number or a simple value")
	}
}
