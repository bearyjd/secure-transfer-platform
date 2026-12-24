package wire

import "encoding/binary"

// MaxItems is the most CBOR items BoundItems lets an input have. The longest
// record it is meant for has a few dozen. Decode allocates for every item, so
// 64 MiB of one-byte items would take over a gigabyte.
const MaxItems = 4096

// BoundItems refuses an input of more than MaxItems items, as MALFORMED, before
// Decode allocates for them. It is for the callers of Decode whose limit is
// large. It walks the heads in the order they stand in and passes over the
// content of strings. It judges nothing else: where it cannot go on, Decode
// fails at the same place or earlier.
func BoundItems(data []byte) error {
	for count := 0; len(data) > 0; count++ {
		if count >= MaxItems {
			return Refusef(Malformed, "more than %d items", MaxItems)
		}
		major, info := data[0]>>5, data[0]&0x1f
		data = data[1:]
		argument := uint64(info)
		switch {
		case info >= 24 && info <= 27:
			width := 1 << (info - 24)
			if len(data) < width {
				return nil
			}
			var wide [8]byte
			copy(wide[8-width:], data[:width])
			argument = binary.BigEndian.Uint64(wide[:])
			data = data[width:]
		case info > 27 && info != indefinite:
			return nil // reserved
		}
		if (major == majorBytes || major == majorText) && info != indefinite {
			if argument > uint64(len(data)) {
				return nil
			}
			data = data[argument:]
		}
	}
	return nil
}
