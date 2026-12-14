package cds

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"slices"
	"syscall"
)

// Reception asks for what is in one egress spool to be taken out of it. The
// three directories are different ones, none inside another. Receive creates
// none of them.
type Reception struct {
	// Spool is one egress spool of the device.
	Spool string
	// Dest takes the packages received.
	Dest string
	// Quarantine takes the entries refused. It is on the same file system as
	// Spool.
	Quarantine string
	// MaxPackageSize is the configured limit, from 1 to MaxPackageSizeCeiling.
	// Zero is no limit configured, which is refused.
	MaxPackageSize uint64
}

// Report says what one call of Receive did with the entries of the spool. Each
// list is in ascending byte order of name.
type Report struct {
	// Received are the packages now in the destination. They crossed the
	// device. Nothing about them has been verified, and receiving is not
	// delivery.
	Received []ReceivedPackage
	// Duplicates are the names of entries removed because the destination
	// already held the same bytes under the name.
	Duplicates []string
	// Refused are the entries moved to the quarantine directory.
	Refused []RefusedEntry
}

// ReceivedPackage is a package moved from the spool to the destination.
type ReceivedPackage struct {
	// Name is its name in both: <transfer id>.pkg.
	Name string
	Size uint64
}

// RefusedEntry is an entry moved from the spool to the quarantine directory.
type RefusedEntry struct {
	// Name is the name it had in the spool, which may be any file name.
	Name string
	Code Code
	// StoredAs is its name in the quarantine directory.
	StoredAs string
}

// receivedMode keeps a received package to the receiving user.
const receivedMode fs.FileMode = 0o600

// maxQuarantined bounds the search for a free name in the quarantine directory.
const maxQuarantined = 1_000_000

// Receive takes every entry directly in the egress spool, except those whose
// name starts with "." or ends with ".tmp", in ascending byte order of name, as
// docs/ACCEPTANCE.md section 4.4 says: a complete new package moves to the
// destination, where it appears complete and replaces nothing; one the
// destination already holds byte for byte is removed; anything else is moved,
// itself, to the quarantine directory. An entry leaves the spool only once it
// is in the destination or the quarantine directory, or is such a duplicate.
//
// A size limit that is none, and a directory that is unavailable, are refused
// (*Refusal) before anything is read from the spool or moved. A directory that
// is, holds or lies in an earlier one of the three is unavailable.
//
// Any other error is a fault. An entry that causes one stays in the spool, or
// is in the destination or the quarantine as well, and the others are still
// handled: the report then holds what was done, beside the error.
func Receive(r Reception) (Report, error) {
	if !validLimit(r.MaxPackageSize) {
		return Report{}, refuse(CodeConfigInvalid, "the size limit is not from 1 to %d", MaxPackageSizeCeiling)
	}
	run := &reception{limit: r.MaxPackageSize, taken: map[string]int{}}
	defer func() { _ = run.close() }() // everything that matters was synced
	if err := run.open(r); err != nil {
		return Report{}, err
	}
	if err := lockAll(run.spool, run.dest, run.quarantine); err != nil {
		return Report{}, fmt.Errorf("receive: %w", err)
	}
	names, err := run.spool.file.Readdirnames(-1)
	if err != nil {
		return Report{}, fmt.Errorf("receive: list the spool: %w", err)
	}
	slices.Sort(names) // byte order
	var faults []error
	for _, name := range names {
		if ignored(name) {
			continue
		}
		if err := run.take(name); err != nil {
			faults = append(faults, fmt.Errorf("receive %q: %w", name, err))
		}
	}
	return run.report, errors.Join(faults...)
}

// reception is one call of Receive at work.
type reception struct {
	spool, dest, quarantine *directory
	limit                   uint64
	report                  Report
	// taken is the last number tried for a name in the quarantine, by its
	// start.
	taken map[string]int
}

// open opens the three directories, in the order their checks have, and then
// requires them to be separate: a package received into the spool would be its
// own duplicate and be removed.
func (r *reception) open(from Reception) error {
	for _, d := range []struct {
		to   **directory
		path string
		code Code
	}{
		{&r.spool, from.Spool, CodeSpoolUnavailable},
		{&r.dest, from.Dest, CodeDestUnavailable},
		{&r.quarantine, from.Quarantine, CodeQuarantineUnavailable},
	} {
		opened, err := openDirectory(d.path)
		if err != nil {
			return refuse(d.code, "%v", err)
		}
		*d.to = opened
	}
	spool, dest := held{r.spool, from.Spool}, held{r.dest, from.Dest}
	quarantine := held{r.quarantine, from.Quarantine}
	for _, pair := range []struct {
		a, b held
		code Code
	}{
		{spool, dest, CodeDestUnavailable},
		{spool, quarantine, CodeQuarantineUnavailable},
		{dest, quarantine, CodeQuarantineUnavailable},
	} {
		overlap, err := overlapping(pair.a, pair.b)
		if err != nil {
			return refuse(pair.code, "%v", err)
		}
		if overlap {
			return refuse(pair.code, "%q and %q are not two separate directories", pair.a.path, pair.b.path)
		}
	}
	return nil
}

func (r *reception) close() error {
	var errs []error
	for _, d := range []*directory{r.spool, r.dest, r.quarantine} {
		if d != nil {
			errs = append(errs, d.close())
		}
	}
	return errors.Join(errs...)
}

// held is an open directory and the path it was opened by.
type held struct {
	*directory
	path string
}

// overlapping reports whether two directories are one, or one lies in the other.
func overlapping(a, b held) (bool, error) {
	// The two that are held open, whatever their paths lead to by now.
	if os.SameFile(a.info, b.info) {
		return true, nil
	}
	if inside, err := lies(a.path, b.info); inside || err != nil {
		return inside, err
	}
	return lies(b.path, a.info)
}

// lies reports whether the directory at path is the outer one or lies in it: it
// compares the outer one with the directory and everything above it. The system
// resolves each "..", so that links in the path lead where they lead.
func lies(path string, outer fs.FileInfo) (bool, error) {
	info, err := os.Stat(path)
	if err != nil {
		return false, fmt.Errorf("look above %q: %w", path, err)
	}
	// The path grows with every step, so that the system's limit on the length
	// of a path ends the walk if nothing else does.
	for above := path; ; {
		if os.SameFile(info, outer) {
			return true, nil
		}
		above += "/.."
		parent, err := os.Stat(above)
		if err != nil {
			return false, fmt.Errorf("look above %q: %w", path, err)
		}
		if os.SameFile(parent, info) {
			return false, nil // the root is its own parent
		}
		info = parent
	}
}

// lockAll locks the directories, which are all different, in the order of their
// device and inode numbers, so that two calls cannot each hold what the other
// waits for.
func lockAll(dirs ...*directory) error {
	identity := func(d *directory) (uint64, uint64) {
		s, ok := d.info.Sys().(*syscall.Stat_t)
		if !ok {
			return 0, 0
		}
		return uint64(s.Dev), s.Ino //nolint:unconvert // Dev is narrower on some systems.
	}
	slices.SortFunc(dirs, func(a, b *directory) int {
		aDev, aIno := identity(a)
		bDev, bIno := identity(b)
		return cmp.Or(cmp.Compare(aDev, bDev), cmp.Compare(aIno, bIno))
	})
	for _, d := range dirs {
		if err := d.lock(); err != nil {
			return err
		}
	}
	return nil
}

// take gives one entry of the spool the first outcome that holds for it.
func (r *reception) take(name string) error {
	if _, err := ParsePackageName(name); err != nil {
		return r.refuseEntry(name, CodeBadName)
	}
	seen, err := r.spool.root.Lstat(name)
	if err != nil {
		return fmt.Errorf("look at the entry: %w", err)
	}
	if !seen.Mode().IsRegular() {
		return r.refuseEntry(name, CodeNotRegular)
	}
	if code := lengthRefusal(uint64(seen.Size()), r.limit); code != "" { //nolint:gosec // A file's length is not negative.
		return r.refuseEntry(name, code)
	}
	there, err := r.dest.lookup(name)
	if err != nil {
		return fmt.Errorf("look in the destination: %w", err)
	}
	switch {
	case there == nil:
		return r.move(name, seen)
	case !there.Mode().IsRegular():
		return r.refuseEntry(name, CodeConflict)
	}
	same, err := r.sameContent(name, seen, there)
	if err != nil {
		return err
	}
	if !same {
		return r.refuseEntry(name, CodeConflict)
	}
	return r.drop(name, seen, there)
}

// lengthRefusal judges the length of an entry, or returns no code.
func lengthRefusal(n, limit uint64) Code {
	switch {
	case n == 0:
		return CodePackageEmpty
	case n > limit:
		return CodePackageOverLimit
	}
	return ""
}

// move puts a new copy of the package in the destination and then removes the
// entry. The copy is the receiver's own file, so that what was measured here is
// what the destination holds, whoever else has the spool's file open.
func (r *reception) move(name string, seen fs.FileInfo) (err error) {
	src, err := r.spool.openEntry(name, seen)
	if err != nil {
		return err
	}
	defer func() { _ = src.Close() }() // read only
	n, err := r.dest.writeTemporary(name, src, r.limit, receivedMode)
	if err != nil {
		return err
	}
	temporary := temporaryName(name)
	published := false
	defer func() {
		if !published {
			err = errors.Join(err, r.dest.remove(temporary))
		}
	}()
	if code := lengthRefusal(n, r.limit); code != "" {
		// The bytes read decide, whatever the file system said before.
		return r.refuseEntry(name, code)
	}
	// A package is complete when it appears in the spool. One that changes is
	// not to be taken for a package.
	if n != uint64(seen.Size()) { //nolint:gosec // A file's length is not negative.
		return fmt.Errorf("read %d bytes of %d: %w", n, seen.Size(), errChanged)
	}
	if err := r.spool.unchanged(name, seen); err != nil {
		return err
	}
	// Unlike a rename, a link never replaces what has the name.
	if err := r.dest.root.Link(temporary, name); err != nil {
		return fmt.Errorf("put the package in the destination: %w", err)
	}
	published = true
	if err := r.dest.remove(temporary); err != nil {
		return err
	}
	if err := r.dest.sync(); err != nil {
		return err
	}
	if err := r.spool.remove(name); err != nil {
		return err
	}
	r.report.Received = append(r.report.Received, ReceivedPackage{Name: name, Size: n})
	return r.spool.sync()
}

// sameContent reports whether the entry and the destination's file of that name
// hold the same bytes.
func (r *reception) sameContent(name string, seen, there fs.FileInfo) (bool, error) {
	if seen.Size() != there.Size() {
		return false, nil
	}
	ours, err := r.spool.openEntry(name, seen)
	if err != nil {
		return false, err
	}
	defer func() { _ = ours.Close() }() // read only
	theirs, err := r.dest.openEntry(name, there)
	if err != nil {
		return false, fmt.Errorf("the destination: %w", err)
	}
	defer func() { _ = theirs.Close() }() // read only
	same, err := equalBytes(ours, theirs, seen.Size())
	if err != nil {
		return false, err
	}
	// A difference found in a file that changed says nothing about it.
	if err := r.spool.unchanged(name, seen); err != nil {
		return false, err
	}
	return same, nil
}

// equalBytes reports whether both give the same n bytes. A file that ends
// before that has changed.
func equalBytes(a, b io.Reader, n int64) (bool, error) {
	var left, right [32 << 10]byte
	for n > 0 {
		step := int(min(n, int64(len(left))))
		if _, err := io.ReadFull(a, left[:step]); err != nil {
			return false, fmt.Errorf("compare: %w", err)
		}
		if _, err := io.ReadFull(b, right[:step]); err != nil {
			return false, fmt.Errorf("compare with the destination: %w", err)
		}
		if !bytes.Equal(left[:step], right[:step]) {
			return false, nil
		}
		n -= int64(step)
	}
	return true, nil
}

// drop removes an entry whose bytes the destination already holds, once they are
// durable there.
func (r *reception) drop(name string, seen, there fs.FileInfo) error {
	kept, err := r.dest.openEntry(name, there)
	if err != nil {
		return fmt.Errorf("the destination: %w", err)
	}
	if err := errors.Join(kept.Sync(), kept.Close()); err != nil {
		return fmt.Errorf("sync the destination's file: %w", err)
	}
	// A run that was stopped may have left a second name for the file.
	temporary := temporaryName(name)
	left, err := r.dest.lookup(temporary)
	if err != nil {
		return err
	}
	if left != nil && os.SameFile(left, there) {
		if err := r.dest.remove(temporary); err != nil {
			return err
		}
	}
	if err := r.dest.sync(); err != nil {
		return err
	}
	if err := r.spool.unchanged(name, seen); err != nil {
		return err
	}
	if err := r.spool.remove(name); err != nil {
		return err
	}
	r.report.Duplicates = append(r.report.Duplicates, name)
	return r.spool.sync()
}

// refuseEntry moves the entry itself, never what a link points to, into the
// quarantine directory under a name of its own, replacing nothing.
func (r *reception) refuseEntry(name string, code Code) error {
	stored, err := r.freeName(name)
	if err != nil {
		return err
	}
	// Both directories are locked, so nothing of this package's takes the name
	// between the look and the rename.
	err = syscall.Renameat(int(r.spool.file.Fd()), name, int(r.quarantine.file.Fd()), stored)
	if err != nil {
		return fmt.Errorf("move to the quarantine (%s): %w", code, err)
	}
	r.report.Refused = append(r.report.Refused, RefusedEntry{Name: name, Code: code, StoredAs: stored})
	return errors.Join(r.quarantine.sync(), r.spool.sync())
}

// freeName returns a name the quarantine directory does not hold. It keeps the
// name of a package and no other: any other name may be hostile, or too long to
// add to. No name it returns ends like a package's.
func (r *reception) freeName(name string) (string, error) {
	start := "entry"
	if _, err := ParsePackageName(name); err == nil {
		start = name
	}
	for n := r.taken[start] + 1; n <= maxQuarantined; n++ {
		free := fmt.Sprintf("%s.%d.quarantined", start, n)
		there, err := r.quarantine.lookup(free)
		if err != nil {
			return "", fmt.Errorf("look in the quarantine: %w", err)
		}
		if there == nil {
			r.taken[start] = n
			return free, nil
		}
	}
	return "", errors.New("no free name in the quarantine")
}
