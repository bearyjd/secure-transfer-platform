package storage

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"strconv"
	"strings"
)

// PackageSource gives a collected package, byte for byte, and its COLLECTED
// receipt. The error is ErrNotCollected if there is no such package.
type PackageSource interface {
	Collected(transferID string) (pkg, receipt []byte, err error)
}

// ErrNotCollected reports an id under which nothing is collected.
var ErrNotCollected = errors.New("no package of this id is collected")

// Reader reads what a state directory holds as collected. It writes nothing,
// takes no lock and waits for no Store that holds the same directory. It sees
// the receipts that were there when it was opened, and perhaps later ones not.
type Reader struct {
	dir string
	// collected holds the COLLECTED receipt of every collected id.
	collected map[string][]byte
}

var _ PackageSource = (*Reader)(nil)

// OpenReader reads and checks every receipt of the state in dir, which must be
// a directory and not a link. Every receipt must satisfy inspect, as for Open,
// their numbers must be without a gap, and no id may have two COLLECTED ones.
func OpenReader(dir string, inspect func(envelope []byte) (Receipt, error)) (*Reader, error) {
	if inspect == nil {
		return nil, errors.New("storage: no way to verify receipts")
	}
	if err := requireDir(dir); err != nil {
		return nil, fmt.Errorf("storage: state: %w", err)
	}
	r := &Reader{dir: dir, collected: map[string][]byte{}}
	count, err := lastReceipt(filepath.Join(dir, receiptsDir))
	if err != nil {
		return nil, fmt.Errorf("storage: %w", err)
	}
	// By number, not by what the listing held: a receiver may be adding
	// records, and every one below a number that is there is there too.
	paths := &Store{dir: dir}
	for n := uint64(1); n <= count; n++ {
		envelope, err := readFile(paths.recordPath(receiptsDir, n, receiptSuffix), maxRecord)
		if err != nil {
			return nil, fmt.Errorf("storage: receipt %d: %w", n, err)
		}
		got, err := inspect(envelope)
		if err != nil {
			return nil, fmt.Errorf("storage: receipt %d: %w", n, err)
		}
		if !transferID.MatchString(got.TransferID) || !digestText.MatchString(got.Manifest) {
			return nil, fmt.Errorf("storage: receipt %d: no transfer id or manifest digest", n)
		}
		if !got.Collected {
			continue
		}
		if _, twice := r.collected[got.TransferID]; twice {
			return nil, fmt.Errorf("storage: receipt %d: a second COLLECTED receipt of one transfer", n)
		}
		r.collected[got.TransferID] = envelope
	}
	return r, nil
}

// lastReceipt returns the highest number among the records of a directory,
// zero if there is none or no directory yet.
func lastReceipt(dir string) (uint64, error) {
	if err := requireDir(dir); errors.Is(err, fs.ErrNotExist) {
		return 0, nil
	} else if err != nil {
		return 0, fmt.Errorf("%s: %w", receiptsDir, err)
	}
	names, err := list(dir)
	if err != nil {
		return 0, err
	}
	var last uint64
	for _, name := range names {
		number, ok := strings.CutSuffix(name, receiptSuffix)
		n, err := strconv.ParseUint(number, 10, 64)
		if !ok || len(number) != sequenceDigits || err != nil || n == 0 {
			return 0, fmt.Errorf("%s: holds what is no record", receiptsDir)
		}
		last = max(last, n)
	}
	return last, nil
}

// Collected returns the collected package of the id and its receipt. The
// package must be a regular file of at most the parser ceiling. It is not
// judged here: the caller verifies it and that the receipt is of it.
func (r *Reader) Collected(id string) (pkg, receipt []byte, err error) {
	receipt, ok := r.collected[id]
	if !ok {
		return nil, nil, ErrNotCollected
	}
	if err := requireDir(filepath.Join(r.dir, packagesDir)); err != nil {
		return nil, nil, fmt.Errorf("storage: %s: %w", packagesDir, err)
	}
	pkg, err = readFile((&Store{dir: r.dir}).packagePath(id), maxPackage)
	if err != nil {
		return nil, nil, fmt.Errorf("storage: the collected package: %w", err)
	}
	return pkg, bytes.Clone(receipt), nil
}
