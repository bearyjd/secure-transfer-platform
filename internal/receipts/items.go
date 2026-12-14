package receipts

import (
	"encoding/binary"

	"github.com/bearyjd/secure-transfer-platform/internal/authorization/wire"
)

// maxItems bounds the number of CBOR items of a package or of a bundle. A
// package has fewer than twenty and a bundle four. The decoder allocates for
// every item, so 64 MiB of one-byte items would take over a gigabyte.
const maxItems = 4096

// The major types and additional information of CBOR (RFC 8949) that the count
// looks at.
const (
	majorBytes     = 2
	majorText      = 3
	infoOneByte    = 24
	infoEightBytes = 27
	infoIndefinite = 31
)

// boundItems refuses an input of more than maxItems items, as MALFORMED, before
// the decoder allocates for them. It walks the heads in the order they stand in
// and passes over the content of strings. It judges nothing else: where it
// cannot go on, the decoder fails at the same place or earlier.
func boundItems(data []byte) error {
	for count := 0; len(data) > 0; count++ {
		if count >= maxItems {
			return wire.Refusef(wire.Malformed, "more than %d items", maxItems)
		}
		major, info := data[0]>>5, data[0]&0x1f
		data = data[1:]
		argument := uint64(info)
		switch {
		case info >= infoOneByte && info <= infoEightBytes:
			width := 1 << (info - infoOneByte)
			if len(data) < width {
				return nil
			}
			var wide [8]byte
			copy(wide[8-width:], data[:width])
			argument = binary.BigEndian.Uint64(wide[:])
			data = data[width:]
		case info > infoEightBytes && info != infoIndefinite:
			return nil // reserved
		}
		if (major == majorBytes || major == majorText) && info != infoIndefinite {
			if argument > uint64(len(data)) {
				return nil
			}
			data = data[argument:]
		}
	}
	return nil
}
