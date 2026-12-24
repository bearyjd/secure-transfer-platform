package wire_test

import (
	"bytes"
	"testing"

	"github.com/bearyjd/secure-transfer-platform/internal/authorization/wire"
)

// arrayOf is the encoding of an array of n zeros: n+1 items.
func arrayOf(n int) []byte {
	return append([]byte{0x99, byte(n >> 8), byte(n)}, make([]byte, n)...) //nolint:gosec // n fits two bytes.
}

func TestBoundItems(t *testing.T) {
	t.Parallel()
	wantCode(t, "one item too many", wire.BoundItems(arrayOf(wire.MaxItems)), wire.Malformed)
	for label, data := range map[string][]byte{
		"nothing":                nil,
		"as many as are allowed": arrayOf(wire.MaxItems - 1),
		// What a string holds is no item, whatever width its length has.
		"a byte string":               append([]byte{0x59, 0x20, 0x00}, make([]byte, 0x2000)...),
		"a text":                      append([]byte{0x7a, 0, 0, 0x20, 0x00}, make([]byte, 0x2000)...),
		"a string cut short":          append([]byte{0x5a, 0, 1, 0, 0}, make([]byte, 0x2000)...),
		"a length cut short":          {0x5b, 0, 0},
		"a reserved head, then items": append([]byte{0x1c}, make([]byte, 0x2000)...),
	} {
		if err := wire.BoundItems(data); err != nil {
			t.Errorf("%s: %v", label, err)
		}
	}
	// A string of indefinite length has its chunks as items.
	chunks := append([]byte{0x5f}, bytes.Repeat([]byte{0x40}, wire.MaxItems)...)
	wantCode(t, "chunks", wire.BoundItems(chunks), wire.Malformed)
}

// countItems is the number of items in what Decode returned.
func countItems(item any) int {
	n := 1
	switch v := item.(type) {
	case []any:
		for _, element := range v {
			n += countItems(element)
		}
	case wire.Map:
		for _, pair := range v {
			n += countItems(pair.Key) + countItems(pair.Value)
		}
	case wire.Tag:
		n += countItems(v.Content)
	}
	return n
}

// What Decode takes is refused exactly if it has more than MaxItems items, and
// every refusal is MALFORMED.
func FuzzBoundItems(f *testing.F) {
	f.Add([]byte{0xa1, 0x00, 0x82, 0x41, 0x05, 0x61, 0x61})
	f.Add(arrayOf(wire.MaxItems))
	f.Add(arrayOf(wire.MaxItems - 1))
	f.Add([]byte{0x5f, 0x41, 0x00, 0xff})
	f.Add([]byte{0x5b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff})
	f.Fuzz(func(t *testing.T, data []byte) {
		err := wire.BoundItems(data)
		if code, _ := wire.CodeOf(err); err != nil && (code != wire.Malformed || len(data) <= wire.MaxItems) {
			t.Fatalf("%d bytes: %v", len(data), err)
		}
		if item, decodeErr := wire.Decode(data, 1<<20); decodeErr == nil && (err != nil) != (countItems(item) > wire.MaxItems) {
			t.Fatalf("%d items: %v", countItems(item), err)
		}
	})
}
