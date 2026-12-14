package wire

import (
	"regexp"
	"slices"
	"unicode/utf8"
)

// Limits of the contract's values.
const (
	// SchemaVersion is key 1 of every record.
	SchemaVersion = 1
	// MaxTime is the largest time, 9999-12-31T23:59:59Z in seconds since 1970.
	MaxTime = 253402300799
	// ParserCeiling is the contract's parser-ceiling: no size above it is well
	// typed. It is not the configured transfer limit (D-08).
	ParserCeiling = 67108864
	// MaxTextBytes is the length of the longest text-128.
	MaxTextBytes = 128
)

// Every record has these keys.
const (
	keyRecordType uint64 = 0
	keyVersion    uint64 = 1
)

// Field is one key of a record or of an entry in it: whether it must be there
// and what it must hold. Check returns a refusal; for an embedded record or
// entry it returns the inner one's.
type Field struct {
	Key      uint64
	Required bool
	Check    func(value any) error
}

// CheckFields runs steps 10 to 12 on a map: no unknown key, every required key
// present, then each value in ascending key order. fields are in ascending key
// order.
func CheckFields(m Map, fields []Field) error {
	for _, pair := range m {
		key, ok := pair.Key.(uint64)
		if !ok || !slices.ContainsFunc(fields, func(f Field) bool { return f.Key == key }) {
			return Refusef(UnknownField, "a key that is not in the schema")
		}
	}
	for _, f := range fields {
		if _, ok := m.Get(f.Key); f.Required && !ok {
			return Refusef(MissingField, "key %d", f.Key)
		}
	}
	for _, f := range fields {
		if value, ok := m.Get(f.Key); ok {
			if err := f.Check(value); err != nil {
				return annotate(f.Key, err)
			}
		}
	}
	return nil
}

// annotate adds the key to a value's refusal and keeps its code. An error that
// carries no code is a refused value.
func annotate(key uint64, err error) error {
	code, ok := CodeOf(err)
	if !ok {
		code = BadValue
	}
	return Refusef(code, "key %d: %w", key, err)
}

// CheckRecord runs steps 8 to 12 on a decoded record of the given type. fields
// are the record's keys without 0 and 1, in ascending order.
func CheckRecord(item any, recordType uint64, fields []Field) error {
	m, ok := item.(Map)
	if !ok {
		return Refusef(WrongRecord, "not a map")
	}
	if got, ok := m.Get(keyRecordType); !ok || got != any(recordType) {
		return Refusef(WrongRecord, "not a record of type %d", recordType)
	}
	if got, ok := m.Get(keyVersion); !ok || got != any(uint64(SchemaVersion)) {
		return Refusef(UnsupportedVersion, "not schema version %d", SchemaVersion)
	}
	checked := func(any) error { return nil }
	all := append([]Field{{keyRecordType, true, checked}, {keyVersion, true, checked}}, fields...)
	return CheckFields(m, all)
}

// Uint returns an unsigned integer from low to high.
func Uint(value any, low, high uint64) (uint64, error) {
	n, ok := value.(uint64)
	if !ok || n < low || n > high {
		return 0, Refusef(BadValue, "not an unsigned integer from %d to %d", low, high)
	}
	return n, nil
}

// Time returns a time: seconds since 1970, at most MaxTime.
func Time(value any) (uint64, error) { return Uint(value, 0, MaxTime) }

// FixedBytes returns a byte string of exactly n bytes.
func FixedBytes(value any, n int) ([]byte, error) {
	b, ok := value.([]byte)
	if !ok || len(b) != n {
		return nil, Refusef(BadValue, "not a byte string of %d bytes", n)
	}
	return b, nil
}

// Text returns a text string that valid accepts.
func Text(value any, valid func(string) bool) (string, error) {
	s, ok := value.(string)
	if !ok || !valid(s) {
		return "", Refusef(BadValue, "not text of the allowed form")
	}
	return s, nil
}

// Enum returns a text string that is exactly one of the allowed values.
func Enum(value any, allowed ...string) (string, error) {
	return Text(value, func(s string) bool { return slices.Contains(allowed, s) })
}

var (
	applianceID = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)
	operatorID  = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,31}$`)
)

// ValidApplianceID reports whether s is an appliance-id.
func ValidApplianceID(s string) bool { return applianceID.MatchString(s) }

// ValidOperatorID reports whether s is an operator-id.
func ValidOperatorID(s string) bool { return operatorID.MatchString(s) }

// ValidText128 reports whether s is a text-128: 1 to 128 bytes of UTF-8 with no
// character from U+0000 to U+001F or U+007F to U+009F.
func ValidText128(s string) bool {
	if s == "" || len(s) > MaxTextBytes || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if r < 0x20 || (r >= 0x7f && r <= 0x9f) {
			return false
		}
	}
	return true
}
