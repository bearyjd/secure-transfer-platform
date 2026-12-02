package audit

import (
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"slices"
	"strings"
	"syscall"

	"github.com/bearyjd/secure-transfer-platform/internal/authorization/wire"
	"github.com/bearyjd/secure-transfer-platform/internal/crypto"
)

// The inbox is a directory of files that a networked part wrote, which the
// authoritative state does not trust: nothing in it is believed until its
// receipts pass Check against the authoritative state (docs/ACCEPTANCE.md
// section 9.4; provisional, docs/requests/F1.md). Reading it writes nothing,
// follows no link, and is bounded in the entries and the bytes it takes.
const (
	// MaxInboxEntries is the number of entries one run reads (provisional).
	MaxInboxEntries = 256
	// MaxInboxBytes is the number of bytes one run reads in all (provisional).
	MaxInboxBytes = 64 << 20
	// MaxEntryBytes is the longest entry: the longest batch.
	MaxEntryBytes = maxBatchSize
)

// The codes of one inbox entry that is not taken, in the order of the checks
// (docs/ACCEPTANCE.md section 9.4).
const (
	InboxLimit      wire.Code = "INBOX_LIMIT"
	EntryNotRegular wire.Code = "ENTRY_NOT_REGULAR"
	EntryName       wire.Code = "ENTRY_NAME"
	EntryTooLarge   wire.Code = "ENTRY_TOO_LARGE"
	EntryDigest     wire.Code = "ENTRY_DIGEST"
	EntryMalformed  wire.Code = "ENTRY_MALFORMED"
)

// readChunk is how many names are read from the directory at once.
const readChunk = 1024

// InboxEntry is one entry of an inbox, at its position in the list that
// ReadInbox returns.
type InboxEntry struct {
	// Refused is the code of the first check the entry fails, and empty for an
	// entry that is a well-formed batch.
	Refused wire.Code
	// Envelopes are the signed receipts of a batch, not yet checked. There is
	// at least one where Refused is empty, and none where it is not.
	Envelopes [][]byte
}

// ParseEntry runs the checks of an entry that need only its name and bytes, in
// order: the name is 64 lowercase hexadecimal digits and ".receipts"
// (EntryName); the bytes are at most MaxEntryBytes (EntryTooLarge); the name is
// the SHA-256 of the bytes (EntryDigest); the bytes are exactly one CBOR array
// of at least one byte string, in the deterministic form (EntryMalformed). It
// returns the byte strings, which share no memory with data, or the code of the
// first check that fails. Nothing it returns has been judged as a receipt.
func ParseEntry(name string, data []byte) ([][]byte, wire.Code) {
	if !isEntryName(name) {
		return nil, EntryName
	}
	if len(data) > MaxEntryBytes {
		return nil, EntryTooLarge
	}
	digest, err := crypto.Sum(data)
	if err != nil || hex.EncodeToString(digest[:])+batchSuffix != name {
		return nil, EntryDigest
	}
	item, err := wire.Decode(data, MaxEntryBytes)
	if err != nil {
		return nil, EntryMalformed
	}
	list, ok := item.([]any)
	if !ok || len(list) == 0 {
		return nil, EntryMalformed
	}
	envelopes := make([][]byte, len(list))
	for i, element := range list {
		envelope, ok := element.([]byte)
		if !ok {
			return nil, EntryMalformed
		}
		envelopes[i] = envelope
	}
	return envelopes, ""
}

// isEntryName reports whether name is 64 lowercase hexadecimal digits and
// ".receipts".
func isEntryName(name string) bool {
	text, ok := strings.CutSuffix(name, batchSuffix)
	if !ok || len(text) != 2*len(crypto.Digest{}) {
		return false
	}
	for i := range len(text) {
		if c := text[i]; (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// ReadInbox reads the entries directly in dir, sorted by name as bytes, the
// first at position 0 in the list it returns. Names that begin with a dot are
// unfinished writes: they are only counted, in ignored, and take no place in
// the list. Nothing below an entry is read, and nothing is written or removed.
//
// Each entry gets the first check that fails, as section 9.4 orders them, and
// a refused entry is not an error. The first entry that would be read after
// MaxInboxEntries entries or MaxInboxBytes bytes is refused with InboxLimit and
// ends the list. What is returned as an error is a directory that is not one
// (a link to one included) or that cannot be read, or an entry that cannot be
// read for a reason that says nothing about it.
func ReadInbox(dir string) (entries []InboxEntry, ignored int, err error) {
	info, err := os.Lstat(dir)
	if err != nil {
		return nil, 0, fmt.Errorf("audit: read the inbox: %w", err)
	}
	if !info.IsDir() {
		return nil, 0, errors.New("audit: read the inbox: not a directory, or a link")
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, 0, fmt.Errorf("audit: read the inbox: %w", err)
	}
	defer func() {
		if closeErr := root.Close(); closeErr != nil && err == nil {
			entries, ignored, err = nil, 0, fmt.Errorf("audit: read the inbox: %w", closeErr)
		}
	}()
	// What was opened is the directory that was looked at.
	if opened, statErr := root.Stat("."); statErr != nil || !os.SameFile(info, opened) {
		return nil, 0, errors.New("audit: read the inbox: the directory was replaced while it was opened")
	}
	names, ignored, err := listNames(root)
	if err != nil {
		return nil, 0, err
	}
	var read int
	for position, name := range names {
		if position >= MaxInboxEntries || read >= MaxInboxBytes {
			entries = append(entries, InboxEntry{Refused: InboxLimit})
			break
		}
		entry, size, err := readEntry(root, name)
		if err != nil {
			return nil, 0, err
		}
		read += size
		entries = append(entries, entry)
	}
	return entries, ignored, nil
}

// listNames returns the first MaxInboxEntries+1 names that do not begin with a
// dot, sorted as bytes, and the number of names that do. It keeps no more than
// that, however many names the directory holds.
func listNames(root *os.Root) (names []string, ignored int, err error) {
	d, err := root.Open(".")
	if err != nil {
		return nil, 0, fmt.Errorf("audit: read the inbox: %w", err)
	}
	defer func() {
		if closeErr := d.Close(); closeErr != nil && err == nil {
			names, ignored, err = nil, 0, fmt.Errorf("audit: read the inbox: %w", closeErr)
		}
	}()
	for {
		chunk, readErr := d.ReadDir(readChunk)
		for _, e := range chunk {
			if strings.HasPrefix(e.Name(), ".") {
				ignored++
				continue
			}
			names = append(names, e.Name())
		}
		slices.Sort(names)
		names = names[:min(len(names), MaxInboxEntries+1)]
		if errors.Is(readErr, io.EOF) {
			return names, ignored, nil
		}
		if readErr != nil {
			return nil, 0, fmt.Errorf("audit: read the inbox: %w", readErr)
		}
	}
}

// readEntry applies the checks of one entry that need the file, then
// ParseEntry's. It returns the number of bytes it read.
func readEntry(root *os.Root, name string) (entry InboxEntry, size int, err error) {
	info, err := root.Lstat(name)
	if errors.Is(err, fs.ErrNotExist) {
		return InboxEntry{Refused: EntryNotRegular}, 0, nil
	}
	if err != nil {
		return InboxEntry{}, 0, fmt.Errorf("audit: read the inbox: look at an entry: %w", err)
	}
	if !info.Mode().IsRegular() {
		return InboxEntry{Refused: EntryNotRegular}, 0, nil
	}
	if !isEntryName(name) {
		return InboxEntry{Refused: EntryName}, 0, nil
	}
	// Without O_NONBLOCK, opening a pipe nobody writes to would not return;
	// without O_NOFOLLOW, an entry could be changed into a link after it was
	// looked at.
	f, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	switch {
	case err == nil:
	case errors.Is(err, fs.ErrNotExist), errors.Is(err, fs.ErrPermission),
		errors.Is(err, syscall.ELOOP), errors.Is(err, syscall.ENXIO):
		// An entry that cannot be opened to read is not taken.
		return InboxEntry{Refused: EntryNotRegular}, 0, nil
	default:
		return InboxEntry{}, 0, fmt.Errorf("audit: read the inbox: open an entry: %w", err)
	}
	defer func() {
		if closeErr := f.Close(); closeErr != nil && err == nil {
			entry, size, err = InboxEntry{}, 0, fmt.Errorf("audit: read the inbox: %w", closeErr)
		}
	}()
	opened, err := f.Stat()
	if err != nil {
		return InboxEntry{}, 0, fmt.Errorf("audit: read the inbox: look at an entry: %w", err)
	}
	if !opened.Mode().IsRegular() {
		return InboxEntry{Refused: EntryNotRegular}, 0, nil
	}
	if opened.Size() > MaxEntryBytes {
		return InboxEntry{Refused: EntryTooLarge}, 0, nil
	}
	data, err := io.ReadAll(io.LimitReader(f, MaxEntryBytes+1))
	if err != nil {
		return InboxEntry{}, 0, fmt.Errorf("audit: read the inbox: read an entry: %w", err)
	}
	envelopes, code := ParseEntry(name, data)
	if code != "" {
		return InboxEntry{Refused: code}, len(data), nil
	}
	return InboxEntry{Envelopes: envelopes}, len(data), nil
}
