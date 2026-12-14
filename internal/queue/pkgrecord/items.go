package pkgrecord

import "encoding/binary"

// maxItems is the most data items a package may be made of before Verify refuses
// it without decoding it. A record 4 that passes verification is made of 14,
// whatever its sizes, so no bound from there up refuses a package that would be
// accepted; one that is over it would be refused in any case, perhaps with
// another code. The bound, and that its code is TOO_LARGE, are PROVISIONAL
// (docs/requests/T-070.md): the contract sets no such bound.
const maxItems = 1024

// moreItemsThan reports whether data holds the heads of more than limit data
// items.
//
// It is not a decoder and judges nothing else. A CBOR item is its head, followed
// for a string by its content and otherwise by the items in it, so reading one
// head after another, and stepping over the content of strings, meets every item
// however deeply it lies. Nothing is allocated. At a head that cannot be read it
// stops and reports no excess: the decoder reads the same heads in the same
// order and refuses the input there at the latest, so it never makes values for
// more items than were counted here.
func moreItemsThan(data []byte, limit int) bool {
	const (
		bytesMajor, textMajor = 2, 3
		tagMajor              = 6
		breakByte             = 0xff
		indefinite            = 31
	)
	items := 0
	for at := 0; at < len(data); {
		first := data[at]
		at++
		if first == breakByte {
			continue // ends an item and is none
		}
		if items++; items > limit {
			return true
		}
		major, info := first>>5, first&0x1f
		var argument uint64
		switch {
		case info < 24:
			argument = uint64(info)
		case info <= 27:
			width := 1 << (info - 24)
			if width > len(data)-at {
				return false
			}
			var wide [8]byte
			copy(wide[8-width:], data[at:at+width])
			argument = binary.BigEndian.Uint64(wide[:])
			at += width
		case info == indefinite && major >= bytesMajor && major < tagMajor:
			continue // what is in it follows, up to a break
		default:
			return false // reserved
		}
		if major != bytesMajor && major != textMajor {
			continue
		}
		if argument > uint64(len(data)-at) { //nolint:gosec // at is never past the end.
			return false
		}
		at += int(argument)
	}
	return false
}
