package pkgrecord

import (
	"testing"

	"github.com/bearyjd/secure-transfer-platform/internal/authorization/wire"
)

// itemsOf counts the data items of a decoded value.
func itemsOf(value any) int {
	n := 1
	switch v := value.(type) {
	case []any:
		for _, element := range v {
			n += itemsOf(element)
		}
	case wire.Map:
		for _, pair := range v {
			n += itemsOf(pair.Key) + itemsOf(pair.Value)
		}
	case wire.Tag:
		n += itemsOf(v.Content)
	}
	return n
}

// FuzzMoreItemsThan holds the count to the decoder's: of whatever the decoder
// accepts it counts exactly the items decoded, and it never panics.
func FuzzMoreItemsThan(f *testing.F) {
	for _, item := range []any{
		uint64(1 << 40), wire.Negative(300), []byte{0x80, 0x80}, "text",
		[]any{[]any{}, wire.Map{{Key: uint64(1), Value: "x"}}},
		wire.Tag{Number: 18, Content: []any{[]byte{}, wire.Map{}}},
	} {
		data, err := wire.Encode(item)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(data)
	}
	f.Add([]byte{0x9f, 0x5f, 0x41, 0x00, 0xff, 0xff})
	f.Add([]byte{0x1c, 0x00})
	f.Add([]byte{0x5b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff})
	f.Add([]byte{0x9b, 0x00})
	f.Fuzz(func(t *testing.T, data []byte) {
		// More than one item for each byte there cannot be.
		if moreItemsThan(data, len(data)) {
			t.Fatalf("more than %d items in %x", len(data), data)
		}
		item, err := wire.Decode(data, len(data))
		if err != nil {
			return
		}
		n := itemsOf(item)
		if moreItemsThan(data, n) || !moreItemsThan(data, n-1) {
			t.Fatalf("not %d items in %x", n, data)
		}
	})
}

// A record 4 that is accepted is far below the bound.
func TestAPackageIsOfFewItems(t *testing.T) {
	data, err := wire.Encode(wire.Map{
		{Key: uint64(0), Value: uint64(4)}, {Key: uint64(1), Value: uint64(1)},
		{Key: uint64(2), Value: wire.Tag{Number: 18, Content: []any{
			[]byte("protected"), wire.Map{}, []byte("payload"), []byte("signature"),
		}}},
		{Key: uint64(3), Value: []byte("ciphertext")},
	})
	if err != nil {
		t.Fatal(err)
	}
	if moreItemsThan(data, 14) || !moreItemsThan(data, 13) || maxItems < 14 {
		t.Errorf("not 14 items, or a bound of %d below them", maxItems)
	}
}
