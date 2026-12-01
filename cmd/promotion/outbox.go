package main

// Reading LOW-DROP's promotion outbox (docs/ACCEPTANCE.md section 7.6) and
// judging each entry of it (section 8.3). Nothing here writes to the outbox.

import (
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
	"github.com/bearyjd/secure-transfer-platform/internal/receipts"
)

const (
	entrySuffix  = ".promote"
	entryPackage = "package.pkg"
	entryReceipt = "receipt.cose"
)

// The codes of eligibility that are not the contract's of a record.
const (
	codeBadName          wire.Code = "BAD_NAME"
	codeBadEntry         wire.Code = "BAD_ENTRY"
	codePackageOverLimit wire.Code = "PACKAGE_OVER_LIMIT"
	codeConflict         wire.Code = "CONFLICT"
)

// listOutbox returns the names of the entries of the outbox, in ascending byte
// order, without the temporary ones. The outbox must itself be a directory.
func listOutbox(outbox string) (names []string, err error) {
	dir, err := openDirectory(outbox)
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, dir.Close()) }()
	all, err := dir.Readdirnames(-1)
	if err != nil {
		return nil, err
	}
	for _, name := range all {
		if !strings.HasPrefix(name, ".") && !strings.HasSuffix(name, ".tmp") {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	return names, nil
}

// openDirectory opens what is itself a directory: a link to one is refused.
func openDirectory(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) //nolint:gosec // A directory the operator names, or an entry of it.
}

// absent reports an error that says an entry, or a file of it, is not there or
// is not of the kind it has to be: a fact about the entry, not a fault.
func absent(err error) bool {
	for _, kind := range []error{
		fs.ErrNotExist, syscall.ENOTDIR, syscall.ELOOP, syscall.ENXIO,
	} {
		if errors.Is(err, kind) {
			return true
		}
	}
	return false
}

// rejected is an entry that is refused: nothing of it is sent.
type rejected struct {
	code  wire.Code
	cause error
}

func (r *rejected) Error() string { return string(r.code) + ": " + r.cause.Error() }

func (r *rejected) Unwrap() error { return r.cause }

func reject(code wire.Code, format string, a ...any) error {
	return &rejected{code: code, cause: fmt.Errorf(format, a...)}
}

// errIneligible is an entry that passes every check and that SOURCE did not
// mark for promotion: it is not sent, and it is not a refusal (D-16,
// provisional).
var errIneligible = errors.New("the manifest does not name HIGH among its recipients")

// candidate is an entry that passed every check of this run. The bytes are the
// ones that were checked, and the ones that are sent.
type candidate struct {
	id               receipts.ID
	pkg, receipt     []byte
	manifest         receipts.Manifest
	packageDigest    crypto.Digest
	lowReceiptDigest crypto.Digest
}

// examine runs the checks of section 8.3 on one entry, in their order. The
// error is a *rejected, errIneligible, or a fault of this program or its host.
// held returns the promotion record the state holds under an id.
func (c config) examine(outbox, name string, held func(receipts.ID) (stored, bool)) (candidate, error) {
	none := candidate{}
	text, named := strings.CutSuffix(name, entrySuffix) // step 1
	id, err := receipts.ParseID(text)
	if !named || err != nil {
		return none, reject(codeBadName, "not <transfer id>%s", entrySuffix)
	}
	pkg, receipt, err := readEntry(filepath.Join(outbox, name)) // step 2
	if err != nil {
		return none, err
	}
	opened, err := receipts.OpenPackage(pkg, c.manifest) // step 3
	if err != nil {
		return none, refusedRecord(err)
	}
	m := opened.Manifest
	r, err := receipts.OpenReceipt(receipt, c.lowReceipts) // step 4
	if err != nil {
		return none, refusedRecord(err)
	}
	// Step 5. A HIGH transfer is never sent from here, whatever its receipt
	// says.
	switch {
	case m.Route != receipts.Low:
		return none, reject(receipts.BundleMismatch, "the manifest's route is not LOW")
	case r.Collection != receipts.Low || r.Receiver != c.applianceID:
		return none, reject(receipts.BundleMismatch, "the receipt is not this appliance's LOW collection")
	case m.TransferID != id || r.TransferID != id:
		return none, reject(receipts.BundleMismatch, "the entry, the manifest and the receipt name different transfers")
	case r.ManifestDigest != m.Digest || r.AuthorizationDigest != m.AuthorizationDigest ||
		r.CiphertextDigest != m.CiphertextDigest:
		return none, reject(receipts.BundleMismatch, "the receipt's digests are not the package's")
	case r.Outcome != receipts.Collected: // step 6
		return none, reject(receipts.NotEligible, "the receipt's outcome is not COLLECTED")
	case uint64(len(pkg)) > c.maxPackageSize: // step 7
		return none, reject(codePackageOverLimit, "%d bytes", len(pkg))
	}
	found := candidate{id: id, pkg: pkg, receipt: receipt, manifest: m}
	if found.packageDigest, err = crypto.Sum(pkg); err != nil {
		return none, fmt.Errorf("digest of the package: %w", err)
	}
	if found.lowReceiptDigest, err = crypto.Sum(receipt); err != nil {
		return none, fmt.Errorf("digest of the receipt: %w", err)
	}
	if s, ok := held(id); ok { // step 8
		if err := c.matches(s, found); err != nil {
			return none, err
		}
	}
	if !slices.Contains(m.Recipients, receipts.High) {
		return none, errIneligible
	}
	return found, nil
}

// matches refuses an entry that is not the one the state holds under its id. The
// stored record's digests name the manifest, the authorization and the receipt.
// A package that passes record 4 has the one encoding of its manifest and the
// ciphertext that manifest names, so the manifest's digest names the package.
//
// A record not yet acknowledged that names another destination than the run's
// is refused too (PROVISIONAL, docs/requests/T-090.md): the stored bytes are
// neither sent to a HIGH-DROP they do not name nor replaced.
func (c config) matches(s stored, found candidate) error {
	p := s.promotion
	switch {
	case p.ManifestDigest != found.manifest.Digest || p.AuthorizationDigest != found.manifest.AuthorizationDigest ||
		p.LowReceiptDigest != found.lowReceiptDigest:
		return reject(codeConflict, "the state holds another package or receipt under this id")
	case !s.acknowledged && p.Destination != c.destination:
		return reject(codeConflict, "the stored promotion record names another destination")
	}
	return nil
}

// refusedRecord gives the entry the code with which the contract refused one of
// its records.
func refusedRecord(err error) error {
	code, ok := wire.CodeOf(err)
	if !ok {
		return fmt.Errorf("verify a record: %w", err)
	}
	return &rejected{code: code, cause: err}
}

// readEntry is step 2: the entry is itself a directory holding exactly the two
// files, each itself a regular file. Both files are opened in the directory
// that was listed, whatever the name leads to by then, and no link is followed.
// A file longer than its record may be is refused as TOO_LARGE.
func readEntry(path string) (pkg, receipt []byte, err error) {
	bad := func(why error) error { return reject(codeBadEntry, "%w", why) }
	dir, err := openDirectory(path)
	if err != nil {
		if absent(err) {
			return nil, nil, bad(err)
		}
		return nil, nil, err
	}
	defer func() { err = errors.Join(err, dir.Close()) }()
	// One name more than an entry has tells that it holds too much.
	names, err := dir.Readdirnames(3)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, nil, fmt.Errorf("list the entry: %w", err)
	}
	slices.Sort(names)
	if !slices.Equal(names, []string{entryPackage, entryReceipt}) {
		return nil, nil, bad(errors.New("it does not hold exactly the package and the receipt"))
	}
	// Both are known to be regular files before either is read.
	pkgFile, err := openIn(dir, entryPackage)
	if err != nil {
		return nil, nil, err
	}
	defer func() { err = errors.Join(err, pkgFile.Close()) }()
	receiptFile, err := openIn(dir, entryReceipt)
	if err != nil {
		return nil, nil, err
	}
	defer func() { err = errors.Join(err, receiptFile.Close()) }()
	if pkg, err = readRecord(pkgFile, wire.ParserCeiling); err != nil {
		return nil, nil, fmt.Errorf("read the package: %w", err)
	}
	if receipt, err = readRecord(receiptFile, receipts.ReceiptLimit); err != nil {
		return nil, nil, fmt.Errorf("read the receipt: %w", err)
	}
	return pkg, receipt, nil
}

// openIn opens a file of an entry, which must itself be a regular file: no link
// is followed, and a pipe is not waited for.
func openIn(dir *os.File, name string) (*os.File, error) {
	const flags = syscall.O_RDONLY | syscall.O_NOFOLLOW | syscall.O_NONBLOCK | syscall.O_CLOEXEC
	fd, err := syscall.Openat(int(dir.Fd()), name, flags, 0)
	if err != nil {
		err = fmt.Errorf("open %s: %w", name, err)
		if absent(err) {
			return nil, reject(codeBadEntry, "%w", err)
		}
		return nil, err
	}
	f := os.NewFile(uintptr(fd), name)
	info, err := f.Stat()
	switch {
	case err != nil:
		return nil, errors.Join(err, f.Close())
	case !info.Mode().IsRegular():
		return nil, errors.Join(reject(codeBadEntry, "%s is not a regular file", name), f.Close())
	}
	return f, nil
}

// readRecord reads one byte more than the record may have, so that the check of
// the record, in its place in the order, refuses one that is too long.
func readRecord(f *os.File, limit int) ([]byte, error) {
	return io.ReadAll(io.LimitReader(f, int64(limit)+1))
}
