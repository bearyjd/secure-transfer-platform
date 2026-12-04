package audit

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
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
	// MinEnvelopeBytes is the shortest element of an entry (provisional,
	// docs/requests/T-100.md): the length of the signature that every signed
	// envelope holds. It bounds the envelopes of an entry by its size, so that
	// the memory a decoded entry takes is a small multiple of its bytes.
	MinEnvelopeBytes = crypto.SignatureSize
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
// of at least one byte string, each of at least MinEnvelopeBytes, in the
// deterministic form (EntryMalformed). It reads the heads of the array and of
// its elements before it decodes anything, so that an entry of millions of tiny
// items is refused for the memory it would take to decode. It returns the byte
// strings, which share no memory with data, or the code of the first check that
// fails. Nothing it returns has been judged as a receipt.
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
	if !plausibleList(data) {
		return nil, EntryMalformed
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

// plausibleList reports whether data begins with the head of an array of at
// least one item, followed by that many byte strings of at least
// MinEnvelopeBytes each and nothing else. It reads heads only: it allocates
// nothing, and an item that is not a byte string is not looked into. Whether
// the bytes are the deterministic encoding is for wire.Decode.
func plausibleList(data []byte) bool {
	const (
		arrayMajor = 4
		bytesMajor = 2
	)
	major, count, rest, ok := cborHead(data)
	if !ok || major != arrayMajor || count == 0 || count > uint64(len(data)/(MinEnvelopeBytes+1)) {
		return false
	}
	for range count {
		var length uint64
		major, length, rest, ok = cborHead(rest)
		if !ok || major != bytesMajor || length < MinEnvelopeBytes || length > uint64(len(rest)) {
			return false
		}
		rest = rest[length:]
	}
	return len(rest) == 0
}

// cborHead reads the head of a CBOR item that has a definite length or a value:
// its major type, its argument, and what follows. It reports false for no
// bytes, a head that is cut short, and the indefinite and reserved forms.
func cborHead(data []byte) (major byte, argument uint64, rest []byte, ok bool) {
	if len(data) == 0 {
		return 0, 0, nil, false
	}
	major, info := data[0]>>5, data[0]&0x1f
	data = data[1:]
	if info < 24 {
		return major, uint64(info), data, true
	}
	if info > 27 {
		return 0, 0, nil, false
	}
	size := 1 << (info - 24)
	if len(data) < size {
		return 0, 0, nil, false
	}
	for _, b := range data[:size] {
		argument = argument<<8 | uint64(b)
	}
	return major, argument, data[size:], true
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

// ReadInbox collects what WalkInbox passes, so that it holds every entry until
// the caller is done: the memory it takes grows with the inbox. It is for tests
// and for small tools; the import does not use it.
func ReadInbox(dir string) (entries []InboxEntry, ignored int, err error) {
	ignored, err = WalkInbox(dir, func(_ int, entry InboxEntry) error {
		entries = append(entries, entry)
		return nil
	})
	if err != nil {
		return nil, 0, err
	}
	return entries, ignored, nil
}

// WalkInbox reads the entries directly in dir, sorted by name as bytes, and
// passes each in turn to visit with its position in that list, the first at
// position 0, in the order of the positions. It reads, parses and passes one
// entry at a time and keeps none, so that what it holds is what one entry
// takes, whatever the inbox holds. Names that begin with a dot are unfinished
// writes: they are only counted, in ignored, and take no place in the list. The
// names InboxMarker and ArchiveMarker are neither counted nor listed.
// Nothing below an entry is read, and nothing is written or removed.
//
// Each entry gets the first check that fails, as section 9.4 orders them, and
// a refused entry is not an error. The first entry that would be read after
// MaxInboxEntries entries or MaxInboxBytes bytes is passed with InboxLimit and
// ends the walk. What is returned as an error is a directory that is not one
// (a link to one included) or that cannot be read, an entry that cannot be read
// for a reason that says nothing about it, or the error of visit, which stops
// the walk. Entries passed before an error were passed. ignored is not
// meaningful with an error.
func WalkInbox(dir string, visit func(position int, entry InboxEntry) error) (ignored int, err error) {
	return walkInbox(dir, func(_ *os.Root, position int, _ string, _ []byte, entry InboxEntry) error {
		return visit(position, entry)
	})
}

// walkInbox is WalkInbox for a caller that also acts on the inbox: visit gets
// the opened directory, and the name and the bytes of an entry that was read.
// The name is empty for the entry that InboxLimit refuses, and the bytes are nil
// for an entry that was refused before it was read.
func walkInbox(dir string, visit func(root *os.Root, position int, name string, data []byte, entry InboxEntry) error) (ignored int, err error) {
	root, err := openInbox(dir)
	if err != nil {
		return 0, err
	}
	defer func() {
		if closeErr := root.Close(); closeErr != nil && err == nil {
			ignored, err = 0, fmt.Errorf("audit: read the inbox: %w", closeErr)
		}
	}()
	return walkRoot(root, visit)
}

// openInbox opens a directory to be read as an inbox, which must not be a link.
func openInbox(dir string) (*os.Root, error) {
	// The path that is looked at is the path that is opened: with a trailing
	// separator or a final "." element, the system follows a link that Lstat
	// would otherwise report as one.
	dir = filepath.Clean(dir)
	info, err := os.Lstat(dir)
	if err != nil {
		return nil, fmt.Errorf("audit: read the inbox: %w", err)
	}
	if !info.IsDir() {
		return nil, errors.New("audit: read the inbox: not a directory, or a link")
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("audit: read the inbox: %w", err)
	}
	// What was opened is the directory that was looked at.
	if opened, statErr := root.Stat("."); statErr != nil || !os.SameFile(info, opened) {
		return nil, errors.Join(errors.New("audit: read the inbox: the directory was replaced while it was opened"), root.Close())
	}
	return root, nil
}

// walkRoot is walkInbox of a directory that is open.
func walkRoot(root *os.Root, visit func(root *os.Root, position int, name string, data []byte, entry InboxEntry) error) (ignored int, err error) {
	names, ignored, err := listNames(root)
	if err != nil {
		return 0, err
	}
	var read int
	for position, name := range names {
		if position >= MaxInboxEntries || read >= MaxInboxBytes {
			return ignored, visit(root, position, "", nil, InboxEntry{Refused: InboxLimit})
		}
		entry, data, err := readEntry(root, name)
		if err != nil {
			return 0, err
		}
		read += len(data)
		if err := visit(root, position, name, data, entry); err != nil {
			return 0, err
		}
	}
	return ignored, nil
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
			// The markers of retire are neither entries nor unfinished writes.
			if e.Name() == InboxMarker || e.Name() == ArchiveMarker {
				continue
			}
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
// ParseEntry's. It returns the bytes it read, which are nil for an entry that
// was refused before it was read.
func readEntry(root *os.Root, name string) (entry InboxEntry, data []byte, err error) {
	info, err := root.Lstat(name)
	if errors.Is(err, fs.ErrNotExist) {
		return InboxEntry{Refused: EntryNotRegular}, nil, nil
	}
	if err != nil {
		return InboxEntry{}, nil, fmt.Errorf("audit: read the inbox: look at an entry: %w", err)
	}
	if !info.Mode().IsRegular() {
		return InboxEntry{Refused: EntryNotRegular}, nil, nil
	}
	if !isEntryName(name) {
		return InboxEntry{Refused: EntryName}, nil, nil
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
		return InboxEntry{Refused: EntryNotRegular}, nil, nil
	default:
		return InboxEntry{}, nil, fmt.Errorf("audit: read the inbox: open an entry: %w", err)
	}
	defer func() {
		if closeErr := f.Close(); closeErr != nil && err == nil {
			entry, data, err = InboxEntry{}, nil, fmt.Errorf("audit: read the inbox: %w", closeErr)
		}
	}()
	opened, err := f.Stat()
	if err != nil {
		return InboxEntry{}, nil, fmt.Errorf("audit: read the inbox: look at an entry: %w", err)
	}
	if !opened.Mode().IsRegular() {
		return InboxEntry{Refused: EntryNotRegular}, nil, nil
	}
	if opened.Size() > MaxEntryBytes {
		return InboxEntry{Refused: EntryTooLarge}, nil, nil
	}
	// The room is made once, for the size that was looked at and what
	// ReadFrom needs beyond it, so that reading does not grow a buffer by
	// doubling it. A file that grows is read up to one byte over the limit.
	var buffer bytes.Buffer
	buffer.Grow(int(opened.Size()) + bytes.MinRead)
	if _, err := buffer.ReadFrom(io.LimitReader(f, MaxEntryBytes+1)); err != nil {
		return InboxEntry{}, nil, fmt.Errorf("audit: read the inbox: read an entry: %w", err)
	}
	data = buffer.Bytes()
	envelopes, code := ParseEntry(name, data)
	if code != "" {
		return InboxEntry{Refused: code}, data, nil
	}
	return InboxEntry{Envelopes: envelopes}, data, nil
}
