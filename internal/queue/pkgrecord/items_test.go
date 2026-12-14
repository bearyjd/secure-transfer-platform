package pkgrecord_test

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/bearyjd/secure-transfer-platform/internal/authorization/wire"
	"github.com/bearyjd/secure-transfer-platform/internal/queue/pkgrecord"
)

// bound is the most data items a package may be made of before it is refused
// undecoded (docs/requests/T-070.md).
const bound = 1024

// empties is a definite array of n empty arrays, in the deterministic encoding:
// n+1 data items.
func empties(n int) []byte {
	var head []byte
	if n <= 0xffff {
		head = binary.BigEndian.AppendUint16([]byte{0x99}, uint16(n)) //nolint:gosec // At most 0xffff.
	} else {
		head = binary.BigEndian.AppendUint32([]byte{0x9a}, uint32(n)) //nolint:gosec // A test's own count.
	}
	return append(head, bytes.Repeat([]byte{0x80}, n)...)
}

// Decoding makes a value for every data item, so a package of very many small
// items costs many times its size in memory before any check of what it is.
func TestAPackageOfVeryManyItemsIsRefusedBeforeItIsDecoded(t *testing.T) {
	const many = 1 << 20
	m := newMaker(t)
	good := encode(t, pack(m.sign(t, manifest(t)), ciphertext))
	// A signed package with one key more, which holds the items.
	extended := append([]byte{0xa5}, good[1:]...)
	extended = append(append(extended, 0x04), empties(many)...)
	chunks := append([]byte{0x5f}, bytes.Repeat([]byte{0x40}, many)...)
	for name, data := range map[string][]byte{
		"an array":                          empties(many),
		"a package with an array in it":     extended,
		"an array of indefinite length":     append(append([]byte{0x9f}, bytes.Repeat([]byte{0x80}, many)...), 0xff),
		"maps":                              append(binary.BigEndian.AppendUint32([]byte{0x9a}, many), bytes.Repeat([]byte{0xa0}, many)...),
		"a string of very many chunks":      append(chunks, 0xff),
		"very many items one after another": bytes.Repeat([]byte{0x00}, many),
		"an array that is cut short":        empties(many)[:many/2],
	} {
		var err error
		allocations := testing.AllocsPerRun(1, func() { _, err = pkgrecord.Verify(data, m.signers) })
		wantCode(t, name, err, wire.TooLarge)
		if allocations > 100 {
			t.Errorf("%s: %.0f allocations to refuse it", name, allocations)
		}
	}
}

// Up to the bound, the verification order decides as ever.
func TestTheBoundOnItemsIsExact(t *testing.T) {
	signers := newMaker(t).signers
	for _, c := range []struct {
		name string
		data []byte
		code wire.Code
	}{
		{"as many items as the bound", empties(bound - 1), wire.WrongRecord},
		{"one item more", empties(bound), wire.TooLarge},
		{"cut short within the bound", empties(bound)[:bound/2], wire.Malformed},
		{"a reserved head before very many items", append([]byte{0x1c}, empties(2*bound)...), wire.Malformed},
		{"a string that holds what looks like items", append([]byte{0x59, 0x10, 0x00}, make([]byte, 0x1000)...), wire.WrongRecord},
	} {
		_, err := pkgrecord.Verify(c.data, signers)
		wantCode(t, c.name, err, c.code)
	}
}
