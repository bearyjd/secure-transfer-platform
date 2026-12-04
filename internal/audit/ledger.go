package audit

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"strings"
	"syscall"

	"github.com/bearyjd/secure-transfer-platform/internal/authorization/wire"
	"github.com/bearyjd/secure-transfer-platform/internal/crypto"
	"github.com/bearyjd/secure-transfer-platform/internal/receipts"
)

// The layout of the ledger (provisional, docs/requests/T-100.md):
//
//	<state>/receipts/<digest>.receipts
//
// Each file is one batch: the receipts that one Record kept, as a CBOR array of
// byte strings, each the whole signed envelope. Its name is the SHA-256 of the
// file in lowercase hexadecimal. A file appears under that name only when it is
// complete, so the receipts of one Record are kept all together or not at all:
// a run that is killed cannot keep one of two receipts that disagree. A file is
// never rewritten or removed. Names beginning with a dot are unfinished writes
// and mean nothing.
const (
	ledgerDir    = "receipts"
	batchSuffix  = ".receipts"
	unfinished   = ".unfinished-*"
	maxBatchSize = MaxListBytes
	dirMode      = 0o700
)

// ErrInvalid reports a ledger that is not as this package left it, or that
// holds a receipt which no longer passes Check.
var ErrInvalid = errors.New("the ledger of receipts is invalid")

// Ledger is the receipts CONTROL recorded, in its state directory. The zero
// value knows no transfer and records nothing. A Ledger is not used by several
// goroutines at once; several processes may record in one state directory, and
// each sees what was recorded when it opened it.
type Ledger struct {
	state  string
	keys   receipts.ReceiptKeys
	issued Issued
	// recorded holds the digest of every recorded envelope.
	recorded map[crypto.Digest]bool
	// byID holds the recorded receipts of each transfer.
	byID map[receipts.ID][]receipts.Receipt
}

// Open reads the ledger of a state directory, which must exist. Every receipt
// in it must pass Check again, with these keys and the authorizations that
// issued returns: one that does not, a file under another name than its
// content's, or anything else that is not a batch is ErrInvalid. A state
// directory without a ledger has an empty one. Open writes no file; it has the
// names it read put on storage, in case an earlier run stopped before that.
//
// issued is called once, after the batches to read are listed. An authorization
// is recorded before any receipt for it can be, so one that another run issues
// and receipts while this one reads does not make the ledger look damaged. The
// error of issued is returned, wrapped.
func Open(state string, keys receipts.ReceiptKeys, issued func() (Issued, error)) (*Ledger, error) {
	if issued == nil {
		return nil, errors.New("audit: open the ledger: no way to read the authorizations")
	}
	l := &Ledger{
		state: state, keys: keys,
		recorded: map[crypto.Digest]bool{}, byID: map[receipts.ID][]receipts.Receipt{},
	}
	if err := l.load(issued); err != nil {
		return nil, fmt.Errorf("audit: open the ledger: %w", err)
	}
	return l, nil
}

func (l *Ledger) dir() string { return within(l.state, ledgerDir) }

// within is the path of a name in a directory, the directory as it is written:
// nothing is tidied away, since "link/.." need not be where the link stands.
// Every path the ledger uses is made with it, so that all of them lead to one
// directory.
func within(dir, name string) string { return dir + string(os.PathSeparator) + name }

func (l *Ledger) load(issued func() (Issued, error)) error {
	entries, there, err := l.list()
	if err != nil {
		return err
	}
	found, err := issued()
	if err != nil {
		return err
	}
	l.issued = maps.Clone(found)
	if !there {
		return nil
	}
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasPrefix(name, ".") {
			continue
		}
		if err := l.loadBatch(name, entry.Type()); err != nil {
			return fmt.Errorf("%q: %w", name, err)
		}
	}
	if err := syncDir(l.dir()); err != nil {
		return err
	}
	return syncDir(l.state)
}

// list returns what the ledger's directory holds, and false where there is
// none.
func (l *Ledger) list() ([]fs.DirEntry, bool, error) {
	info, err := os.Lstat(l.dir())
	if errors.Is(err, fs.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	if !info.IsDir() {
		return nil, false, fmt.Errorf("%s is not a directory: %w", ledgerDir, ErrInvalid)
	}
	entries, err := os.ReadDir(l.dir())
	if err != nil {
		return nil, false, err
	}
	return entries, true, nil
}

func (l *Ledger) loadBatch(name string, kind fs.FileMode) error {
	digits, ok := strings.CutSuffix(name, batchSuffix)
	if !ok || !kind.IsRegular() {
		return fmt.Errorf("not a batch of receipts: %w", ErrInvalid)
	}
	data, err := readBatch(within(l.dir(), name))
	if err != nil {
		return err
	}
	digest, err := crypto.Sum(data)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	if hex.EncodeToString(digest[:]) != digits {
		return fmt.Errorf("the content is not what the name says: %w", ErrInvalid)
	}
	item, err := wire.Decode(data, maxBatchSize)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	envelopes, ok := item.([]any)
	if !ok || len(envelopes) == 0 {
		return fmt.Errorf("not a list of receipts: %w", ErrInvalid)
	}
	for position, element := range envelopes {
		envelope, ok := element.([]byte)
		if !ok {
			return fmt.Errorf("element %d is not a byte string: %w", position, ErrInvalid)
		}
		r, err := Check(envelope, l.keys, l.issued)
		if err != nil {
			return fmt.Errorf("receipt %d: %w: %w", position, ErrInvalid, err)
		}
		of, err := crypto.Sum(envelope)
		if err != nil {
			return fmt.Errorf("receipt %d: %w: %w", position, ErrInvalid, err)
		}
		// Two runs at once may each have kept a receipt.
		if !l.recorded[of] {
			l.keep(of, r)
		}
	}
	return nil
}

func (l *Ledger) keep(digest crypto.Digest, r receipts.Receipt) {
	l.recorded[digest] = true
	l.byID[r.TransferID] = append(l.byID[r.TransferID], r)
}

// Verdict is what Record says of one receipt.
type Verdict struct {
	// Refused is the code of the check that failed, and empty for a receipt
	// that passed.
	Refused wire.Code
	// Receipt is the receipt that passed. It is the zero value where Refused is
	// not empty.
	Receipt receipts.Receipt
	// New says that this Record is what put the receipt in the ledger: it was
	// not there, and no earlier element of the same list is the same bytes.
	New bool
}

// Record judges each envelope with Check and records, durably and all together,
// those that pass and are not recorded yet. It returns a verdict for each, in
// order. A refused one changes nothing and does not keep the others out.
//
// On an error no verdict is returned, and whether the receipts were recorded is
// known only to the next Open. A list of millions of envelopes costs a verdict
// for each; RecordEach costs none.
func (l *Ledger) Record(envelopes [][]byte) ([]Verdict, error) {
	verdicts := make([]Verdict, len(envelopes))
	if err := l.RecordEach(envelopes, func(position int, v Verdict) { verdicts[position] = v }); err != nil {
		return nil, err
	}
	return verdicts, nil
}

// RecordEach is Record for a caller that keeps no list of verdicts: it passes
// each verdict, in order, to each, which is called once for each envelope and
// before anything is written, and the ledger itself holds none. What it holds
// beyond the batch is bounded by the bytes of the envelopes, not by their
// number, so that a list of millions of empty ones costs no more than the
// list.
//
// On an error the verdicts passed so far mean nothing, and whether the
// receipts were recorded is known only to the next Open.
func (l *Ledger) RecordEach(envelopes [][]byte, each func(position int, v Verdict)) error {
	batch, fresh, _, err := l.judge(envelopes, false, each)
	if err != nil {
		return err
	}
	return l.commit(batch, fresh)
}

// RecordAll is Record for envelopes that are kept together or not at all: if
// any envelope is refused, nothing is recorded, and RecordAll returns the code
// of the first one that is and no verdicts. Otherwise it records the ones not
// recorded yet in one batch, and returns a verdict for each, in order. It
// stops judging at the first refusal.
func (l *Ledger) RecordAll(envelopes [][]byte) ([]Verdict, wire.Code, error) {
	verdicts := make([]Verdict, len(envelopes))
	batch, fresh, refused, err := l.judge(envelopes, true, func(position int, v Verdict) { verdicts[position] = v })
	if err != nil {
		return nil, "", err
	}
	if refused != "" {
		return nil, refused, nil
	}
	if err := l.commit(batch, fresh); err != nil {
		return nil, "", err
	}
	return verdicts, "", nil
}

// judge passes a verdict for each envelope to each, and makes the batch of
// those that are new, without writing. Where stop is set it returns at the
// first refusal, with that verdict passed last and the code returned.
func (l *Ledger) judge(envelopes [][]byte, stop bool, each func(int, Verdict)) ([]any, map[crypto.Digest]receipts.Receipt, wire.Code, error) {
	if l == nil || l.recorded == nil {
		return nil, nil, "", errors.New("audit: the ledger was not opened")
	}
	var batch []any
	fresh := map[crypto.Digest]receipts.Receipt{}
	for position, envelope := range envelopes {
		r, err := Check(envelope, l.keys, l.issued)
		if err != nil {
			code, refused := wire.CodeOf(err)
			if !refused {
				return nil, nil, "", fmt.Errorf("audit: judge receipt %d: %w", position, err)
			}
			each(position, Verdict{Refused: code})
			if stop {
				return nil, nil, code, nil
			}
			continue
		}
		digest, err := crypto.Sum(envelope)
		if err != nil {
			return nil, nil, "", fmt.Errorf("audit: receipt %d: %w", position, err)
		}
		_, here := fresh[digest]
		isNew := !here && !l.recorded[digest]
		if isNew {
			fresh[digest] = r
			batch = append(batch, envelope)
		}
		each(position, Verdict{Receipt: r, New: isNew})
	}
	return batch, fresh, "", nil
}

// commit records a batch that judge made, and keeps what it holds.
func (l *Ledger) commit(batch []any, fresh map[crypto.Digest]receipts.Receipt) error {
	if len(batch) == 0 {
		return nil
	}
	if err := l.write(batch); err != nil {
		return fmt.Errorf("audit: record the receipts: %w", err)
	}
	for digest, r := range fresh {
		l.keep(digest, r)
	}
	return nil
}

// Holds reports whether the ledger holds every one of these envelopes: the
// same signed bytes, each recorded by this ledger or read by its Open. It
// judges no receipt and writes nothing. No envelopes are not held.
func (l *Ledger) Holds(envelopes [][]byte) (bool, error) {
	if l == nil || l.recorded == nil {
		return false, errors.New("audit: the ledger was not opened")
	}
	for position, envelope := range envelopes {
		digest, err := crypto.Sum(envelope)
		if err != nil {
			return false, fmt.Errorf("audit: receipt %d: %w", position, err)
		}
		if !l.recorded[digest] {
			return false, nil
		}
	}
	return len(envelopes) > 0, nil
}

// State returns what the recorded receipts show of a transfer. It reports false
// for an id that has no authorization, which has no state.
func (l *Ledger) State(id receipts.ID) (State, bool) {
	if l == nil {
		return "", false
	}
	if _, ok := l.issued[id]; !ok {
		return "", false
	}
	return stateOf(l.byID[id]), true
}

// write puts a batch on storage and returns only when it is there.
func (l *Ledger) write(batch []any) (err error) {
	data, err := wire.Encode(batch)
	if err != nil {
		return err
	}
	// What is written is read again by the next Open.
	if len(data) > maxBatchSize {
		return fmt.Errorf("a batch of %d bytes is too long", len(data))
	}
	digest, err := crypto.Sum(data)
	if err != nil {
		return err
	}
	if err := os.Mkdir(l.dir(), dirMode); err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	info, err := os.Lstat(l.dir())
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("%s is not a directory: %w", ledgerDir, ErrInvalid)
	}
	// Every time, in case an earlier run stopped between making it and this.
	if err := syncDir(l.state); err != nil {
		return err
	}
	temp, err := os.CreateTemp(l.dir(), unfinished)
	if err != nil {
		return err
	}
	defer func() {
		if removeErr := os.Remove(temp.Name()); removeErr != nil && err == nil {
			err = removeErr
		}
	}()
	_, err = temp.Write(data)
	if err == nil {
		err = temp.Sync()
	}
	if closeErr := temp.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	name := within(l.dir(), hex.EncodeToString(digest[:])+batchSuffix)
	// A link, unlike a rename, fails where the name is taken.
	if err := os.Link(temp.Name(), name); err != nil {
		if !errors.Is(err, fs.ErrExist) {
			return err
		}
		// Another run recorded the same batch. It counts only if it is that.
		there, readErr := readBatch(name)
		if readErr != nil {
			return readErr
		}
		if !bytes.Equal(there, data) {
			return fmt.Errorf("another content under a batch's name: %w", ErrInvalid)
		}
	}
	return syncDir(l.dir())
}

// readBatch returns the content of a regular file of at most maxBatchSize
// bytes. It follows no link.
func readBatch(path string) (data []byte, err error) {
	// Without O_NONBLOCK, opening a pipe nobody writes to would not return.
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) //nolint:gosec // A file of the program's own state directory.
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := f.Close(); closeErr != nil && err == nil {
			data, err = nil, closeErr
		}
	}()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("not a regular file: %w", ErrInvalid)
	}
	data, err = io.ReadAll(io.LimitReader(f, maxBatchSize+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxBatchSize {
		return nil, fmt.Errorf("a batch is too long: %w", ErrInvalid)
	}
	return data, nil
}

// syncDir has the names in a directory put on storage.
func syncDir(path string) error {
	d, err := os.Open(path) //nolint:gosec // A directory of the program's own state.
	if err != nil {
		return fmt.Errorf("open a directory to sync it: %w", err)
	}
	err = d.Sync()
	if closeErr := d.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return fmt.Errorf("sync a directory: %w", err)
	}
	return nil
}
