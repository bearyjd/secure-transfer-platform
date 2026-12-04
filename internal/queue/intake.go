package queue

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"slices"
	"strings"

	"github.com/bearyjd/secure-transfer-platform/integration/cds"
	"github.com/bearyjd/secure-transfer-platform/internal/authorization/wire"
	"github.com/bearyjd/secure-transfer-platform/internal/crypto"
	"github.com/bearyjd/secure-transfer-platform/internal/queue/pkgrecord"
)

// intake completes what an earlier run left unrecorded, and then takes in every
// entry of the spool. A fault with one entry does not keep the others out, with
// one exception: nothing more is taken while the inbox holds something that
// cannot be completed, since the adapter would compare a new entry with it.
func (r *run) intake() error {
	recovery := errors.Join(r.recoverRefused(), r.recoverInbox())
	if recovery != nil {
		recovery = fmt.Errorf("queue: complete an earlier run: %w", recovery)
	}
	left, err := list(r.store.root, inboxDir)
	if err != nil {
		return errors.Join(recovery, fmt.Errorf("queue: %w", err))
	}
	if len(left) != 0 {
		return errors.Join(recovery, errors.New("queue: nothing is taken in while the inbox is not empty"))
	}
	if err := errors.Join(r.takeBadNames(), r.receive()); err != nil {
		return errors.Join(recovery, fmt.Errorf("queue: take in: %w", err))
	}
	return recovery
}

// receive has the adapter take the entries out of the spool, and records each.
func (r *run) receive() error {
	taken, receiveErr := r.store.receive(cds.Reception{
		Spool:          r.config.Spool,
		Dest:           r.store.full(inboxDir),
		Quarantine:     r.store.full(refusedDir),
		MaxPackageSize: r.config.MaxPackageSize,
	})
	if receiveErr != nil {
		// Not wrapped with %w: a refusal of the adapter here, after this run
		// has begun, is a fault of this run and not a refusal of it.
		receiveErr = fmt.Errorf("adapter: %s", receiveErr.Error())
	}
	if len(taken.Received)+len(taken.Refused)+len(taken.Duplicates) != 0 {
		r.reach(PointTaken)
	}
	errs := []error{receiveErr}
	for _, entry := range taken.Refused {
		errs = append(errs, r.recordQuarantined(entry.StoredAs, entry.Name, string(entry.Code)))
	}
	for _, entry := range taken.Received {
		errs = append(errs, r.settle(inboxDir+"/"+entry.Name, entry.Name))
	}
	// The inbox was empty, so the adapter has nothing to find a duplicate in.
	// Should it report one, it removed the entry and holds the same bytes.
	for _, name := range taken.Duplicates {
		r.report.Duplicates = append(r.report.Duplicates, Duplicate{Name: name})
	}
	return errors.Join(errs...)
}

// badNameBatch is how many entries with a name that is no package's are moved
// between one set of syncs and the next. A batch that a kill cuts short leaves
// at most this many names written down for moves that did not happen.
const badNameBatch = 256

// takeBadNames moves each entry whose name is not a package's to the
// quarantine, having first written its name down. The adapter would move it
// under a name that does not tell the old one, which a run killed then would
// lose. (An entry that appears between this and the adapter's own listing is
// still the adapter's to move.)
//
// The entries go in batches, so that a spool full of them costs a few durable
// operations each and not several: in a batch every name is written down and
// the names directory synced once, then every entry moves and the directories
// are synced once, then every record is written and its directory synced once.
// The order of the steps for one entry is what it always was.
func (r *run) takeBadNames() error {
	spool, err := os.OpenRoot(r.config.Spool + "/.")
	if err != nil {
		return fmt.Errorf("open the spool: %w", err)
	}
	names, listErr := list(spool, ".")
	if err := errors.Join(listErr, spool.Close()); err != nil {
		return err
	}
	var bad []string
	for _, name := range names {
		// What the adapter ignores (docs/ACCEPTANCE.md section 4.4).
		if strings.HasPrefix(name, ".") || strings.HasSuffix(name, ".tmp") {
			continue
		}
		if _, err := cds.ParsePackageName(name); err == nil {
			continue
		}
		bad = append(bad, name)
	}
	var errs []error
	for len(bad) != 0 {
		n := min(len(bad), badNameBatch)
		errs = append(errs, r.moveBadNames(bad[:n]))
		bad = bad[n:]
	}
	return errors.Join(errs...)
}

// moved is an entry of the quarantine and the name it had.
type moved struct{ stored, name string }

// moveBadNames moves one batch of entries (see takeBadNames) and records them.
func (r *run) moveBadNames(batch []string) error {
	var errs []error
	// Written down first, and durable before any entry moves.
	var written []moved
	for _, name := range batch {
		stored, err := r.store.freeStored(name, suffixRefused)
		if err == nil {
			err = r.store.writeJSONFile(namesDir, stored+".json", intent{Name: []byte(name)})
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("quarantine %q: %w", name, err))
			continue
		}
		written = append(written, moved{stored, name})
	}
	if len(written) == 0 {
		return errors.Join(errs...)
	}
	if err := r.store.sync(namesDir); err != nil {
		return errors.Join(append(errs, err)...)
	}
	var taken []moved
	for _, m := range written {
		// The new name is free, and the lock keeps other runs out.
		if err := r.store.takeIn(r.config.Spool+"/"+m.name, refusedDir+"/"+m.stored); err != nil {
			errs = append(errs, fmt.Errorf("quarantine %q: %w", m.name,
				errors.Join(err, r.store.drop(namesDir, m.stored+".json"))))
			continue
		}
		taken = append(taken, m)
	}
	if len(taken) == 0 {
		return errors.Join(errs...)
	}
	if err := errors.Join(r.store.sync(refusedDir), r.store.syncSpool(r.config.Spool)); err != nil {
		return errors.Join(append(errs, err)...)
	}
	r.reach(PointTaken)
	// Recorded, durably, and only then is what was written down removed.
	var recorded []moved
	for _, m := range taken {
		if err := r.store.quarantinedFile(m.stored, m.name, CodeBadName); err != nil {
			errs = append(errs, err)
			continue
		}
		recorded = append(recorded, m)
	}
	if len(recorded) == 0 {
		return errors.Join(errs...)
	}
	if err := r.store.sync(quarantineDir); err != nil {
		return errors.Join(append(errs, err)...)
	}
	for _, m := range recorded {
		errs = append(errs, r.store.remove(namesDir+"/"+m.stored+".json"))
	}
	errs = append(errs, r.store.sync(namesDir))
	for _, m := range recorded {
		r.report.Quarantined = append(r.report.Quarantined, Quarantined{Name: m.name, Code: CodeBadName})
		r.reach(PointQuarantined)
	}
	return errors.Join(errs...)
}

// recordQuarantined records an entry that lies in the quarantine under its
// stored name.
func (r *run) recordQuarantined(stored, name, code string) error {
	if err := r.noteQuarantined(stored, name, code); err != nil {
		return err
	}
	r.reach(PointQuarantined)
	return nil
}

// noteQuarantined is recordQuarantined without the crash point, for a record
// that has more to follow.
func (r *run) noteQuarantined(stored, name, code string) error {
	if err := r.store.quarantined(stored, name, code); err != nil {
		return err
	}
	if err := r.store.drop(namesDir, stored+".json"); err != nil {
		return err
	}
	r.report.Quarantined = append(r.report.Quarantined, Quarantined{Name: name, Code: code})
	return nil
}

// recoverRefused records what lies in the quarantine without a record: what a
// killed run took there, or took there and had not yet recorded.
func (r *run) recoverRefused() error {
	stored, err := list(r.store.root, refusedDir)
	if err != nil {
		return err
	}
	type orphan struct{ stored, name, suffix string }
	var orphans []orphan
	for _, s := range stored {
		recorded, err := r.store.lookup(quarantineDir + "/" + s + ".json")
		if err != nil {
			return err
		}
		if recorded != nil {
			continue
		}
		o := orphan{stored: s}
		if name, suffix, ok := storedPackage(s); ok {
			o.name, o.suffix = name, suffix
		} else if o.name, err = r.intendedName(s); err != nil {
			return err
		}
		orphans = append(orphans, o)
	}
	slices.SortFunc(orphans, func(a, b orphan) int {
		return cmp.Or(cmp.Compare(a.name, b.name), cmp.Compare(a.stored, b.stored))
	})
	var errs []error
	for _, o := range orphans {
		switch _, nameErr := cds.ParsePackageName(o.name); {
		case o.suffix == suffixUnsent:
			errs = append(errs, r.recoverUnsent(o.stored, o.name))
		case o.suffix == "" || nameErr != nil:
			errs = append(errs, r.recordQuarantined(o.stored, o.name, CodeBadName))
		default:
			errs = append(errs, r.settle(refusedDir+"/"+o.stored, o.name))
		}
	}
	return errors.Join(errs...)
}

// intendedName is the name an entry had, as far as it is known. Where it was not
// written down, the stored name stands for it.
func (r *run) intendedName(stored string) (string, error) {
	i, written, err := r.intent(stored)
	if err != nil || !written {
		return stored, err
	}
	return string(i.Name), nil
}

// intent returns what was written down before the entry of the stored name
// moved, and whether anything was.
func (r *run) intent(stored string) (intent, bool, error) {
	data, err := readState(r.store.root, namesDir+"/"+stored+".json")
	if errors.Is(err, fs.ErrNotExist) {
		return intent{}, false, nil
	}
	if err != nil {
		return intent{}, false, fmt.Errorf("what was written of %q: %w", stored, err)
	}
	var i intent
	if err := decodeStrict(data, &i); err != nil || len(i.Name) == 0 {
		return intent{}, false, fmt.Errorf("what was written of %q cannot be read", stored)
	}
	return i, true, nil
}

// recoverInbox completes what the adapter received and no run recorded.
func (r *run) recoverInbox() error {
	names, err := list(r.store.root, inboxDir)
	if err != nil {
		return err
	}
	var errs []error
	for _, name := range names {
		rel := inboxDir + "/" + name
		if strings.HasPrefix(name, ".") {
			// A killed adapter's temporary file: the package is in the spool,
			// or under its own name too.
			errs = append(errs, r.store.drop(inboxDir, name))
			continue
		}
		recorded, err := r.recordedAs(rel, name)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if !recorded {
			// A move that was cut short: the entry has not left the spool, and
			// is taken in from there.
			still, err := r.stillInSpool(rel, name)
			if err != nil {
				errs = append(errs, err)
				continue
			}
			if still {
				errs = append(errs, r.store.drop(inboxDir, name))
				continue
			}
		}
		errs = append(errs, r.settle(rel, name))
	}
	return errors.Join(errs...)
}

// recordedAs reports whether the file at rel is the very file that the record of
// its name holds, under a second name.
func (r *run) recordedAs(rel, name string) (bool, error) {
	id, err := cds.ParsePackageName(name)
	if err != nil {
		return false, nil
	}
	if _, ok := r.store.records[id]; !ok {
		return false, nil
	}
	here, err := r.store.lookup(rel)
	if err != nil {
		return false, err
	}
	kept, err := r.store.lookup(packagePath(id))
	if err != nil {
		return false, err
	}
	return here != nil && kept != nil && os.SameFile(here, kept), nil
}

// stillInSpool reports whether the spool holds, under the name, a regular file
// with the bytes of the one at rel.
func (r *run) stillInSpool(rel, name string) (_ bool, err error) {
	spool, err := os.OpenRoot(r.config.Spool + "/.")
	if err != nil {
		return false, fmt.Errorf("open the spool: %w", err)
	}
	defer func() { err = errors.Join(err, spool.Close()) }()
	there, err := spool.Lstat(name)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("look in the spool: %w", err)
	}
	here, err := r.store.lookup(rel)
	if err != nil {
		return false, err
	}
	if here == nil || !here.Mode().IsRegular() || !there.Mode().IsRegular() || here.Size() != there.Size() ||
		uint64(here.Size()) > r.config.MaxPackageSize { //nolint:gosec // A file's length is not negative.
		return false, nil
	}
	ours, err := readRegular(r.store.root, rel, r.config.MaxPackageSize)
	if err != nil {
		return false, err
	}
	theirs, err := readRegular(spool, name, r.config.MaxPackageSize)
	if err != nil {
		return false, fmt.Errorf("read from the spool: %w", err)
	}
	return bytes.Equal(ours, theirs), nil
}

// settle gives an entry that is in the state directory, unrecorded, at rel, the
// outcome of the checks of docs/ACCEPTANCE.md section 6.2.
func (r *run) settle(rel, name string) error {
	recorded, err := r.recordedAs(rel, name)
	if err != nil {
		return fmt.Errorf("take in %q: %w", name, err)
	}
	if recorded {
		// Recorded already; only the second name was left.
		return r.removeEntry(rel)
	}
	p, code, err := r.evaluate(rel, name)
	if err != nil {
		return fmt.Errorf("take in %q: %w", name, err)
	}
	if code != "" {
		err = r.refuseEntry(rel, name, code)
	} else {
		err = r.accept(rel, name, p)
	}
	if err != nil {
		return fmt.Errorf("take in %q: %w", name, err)
	}
	return nil
}

// checked is a package that passed every check but the one against the records.
type checked struct {
	id, digest string
	size       uint64
}

// evaluate runs steps 1 to 8 on the entry at rel. It returns a code, or the
// package that passed.
func (r *run) evaluate(rel, name string) (checked, string, error) {
	none := checked{}
	id, err := cds.ParsePackageName(name)
	if err != nil {
		return none, CodeBadName, nil
	}
	info, err := r.store.lookup(rel)
	if err != nil {
		return none, "", err
	}
	switch {
	case info == nil:
		return none, "", errors.New("the entry is gone")
	case !info.Mode().IsRegular():
		return none, CodeNotRegular, nil
	case info.Size() == 0:
		return none, CodePackageEmpty, nil
	case uint64(info.Size()) > r.config.MaxPackageSize: //nolint:gosec // A file's length is not negative.
		return none, CodePackageOverLimit, nil
	}
	data, err := readRegular(r.store.root, rel, r.config.MaxPackageSize)
	if err != nil {
		return none, "", err
	}
	if int64(len(data)) != info.Size() {
		return none, "", errors.New("the entry changed while it was read")
	}
	code, err := r.verify(data, id)
	if err != nil || code != "" {
		return none, code, err
	}
	sum, err := crypto.Sum(data)
	if err != nil {
		return none, "", err
	}
	p := checked{id: id, digest: fmt.Sprintf("%x", sum[:]), size: uint64(len(data))}
	if rec, ok := r.store.records[id]; ok && rec.Digest != p.digest {
		return none, CodeConflict, nil
	}
	return p, "", nil
}

// verify runs steps 5 to 7: the contract's verification of the package, its
// transfer id and its route. It returns an empty code only if all pass.
func (r *run) verify(data []byte, id string) (string, error) {
	manifest, err := pkgrecord.Verify(data, r.config.Signers)
	if err != nil {
		code, ok := wire.CodeOf(err)
		if !ok {
			return "", fmt.Errorf("verify: %w", err)
		}
		return string(code), nil
	}
	switch {
	case manifest.TransferID.String() != id:
		return CodeIDMismatch, nil
	case manifest.Route != r.config.Route:
		return CodeWrongRoute, nil
	}
	return "", nil
}

// refuseEntry quarantines the entry at rel, which keeps its content.
func (r *run) refuseEntry(rel, name, code string) error {
	if stored, ok := strings.CutPrefix(rel, refusedDir+"/"); ok {
		return r.recordQuarantined(stored, name, code)
	}
	stored, err := r.store.freeStored(name, suffixRefused)
	if err != nil {
		return err
	}
	if err := r.store.rename(rel, refusedDir+"/"+stored); err != nil {
		return fmt.Errorf("move to the quarantine: %w", err)
	}
	if err := errors.Join(r.store.sync(refusedDir), r.store.sync(inboxDir)); err != nil {
		return err
	}
	return r.recordQuarantined(stored, name, code)
}

// removeEntry removes a second copy.
func (r *run) removeEntry(rel string) error {
	dir, name, _ := strings.Cut(rel, "/")
	return r.store.drop(dir, name)
}

// accept queues a package that passed, or removes it as a duplicate.
func (r *run) accept(rel, name string, p checked) error {
	if rec, ok := r.store.records[p.id]; ok {
		intact := true
		if rec.State == stateQueued {
			content, err := r.queued(p.id, rec)
			if err != nil {
				return err
			}
			intact = content != nil
		}
		if intact {
			if err := r.removeEntry(rel); err != nil {
				return err
			}
			r.report.Duplicates = append(r.report.Duplicates, Duplicate{Name: name})
			return nil
		}
		// The queued file is damaged: it goes to the quarantine, and the good
		// copy at hand takes its place.
		if err := r.unqueue(p.id, CodeQueueCorrupt); err != nil {
			return err
		}
	}
	target := packagePath(p.id)
	// With no record under the id, a file there is what a killed run left.
	if err := r.store.remove(target); err != nil {
		return err
	}
	if err := r.store.link(rel, target); err != nil {
		return fmt.Errorf("put in the queue: %w", err)
	}
	if err := r.store.sync(packagesDir); err != nil {
		return err
	}
	if err := r.store.put(p.id, record{State: stateQueued, Digest: p.digest, Size: p.size}); err != nil {
		return err
	}
	r.report.Received = append(r.report.Received, Package{TransferID: p.id, Digest: p.digest})
	r.reach(PointQueued)
	return r.removeEntry(rel)
}

// queued returns the stored bytes of a queued package, or nil if the file no
// longer holds them. An error is a failure to look, which says nothing about the
// file.
func (r *run) queued(id string, rec record) ([]byte, error) {
	info, err := r.store.lookup(packagePath(id))
	if err != nil {
		return nil, err
	}
	if info == nil || !info.Mode().IsRegular() || uint64(info.Size()) != rec.Size { //nolint:gosec // A file's length is not negative.
		return nil, nil
	}
	data, err := readRegular(r.store.root, packagePath(id), rec.Size)
	if err != nil {
		return nil, fmt.Errorf("read the queued package: %w", err)
	}
	sum, err := crypto.Sum(data)
	if err != nil {
		return nil, err
	}
	if uint64(len(data)) != rec.Size || fmt.Sprintf("%x", sum[:]) != rec.Digest {
		return nil, nil
	}
	return data, nil
}

// unqueue takes a queued package out of the queue into the quarantine.
func (r *run) unqueue(id, code string) error {
	name := id + ".pkg"
	there, err := r.store.lookup(packagePath(id))
	if err != nil {
		return err
	}
	if there == nil {
		stored, err := r.store.freeStored(name, suffixMissing)
		if err != nil {
			return err
		}
		// Written first: a run killed here records it twice rather than
		// not at all.
		if err := r.noteQuarantined(stored, name, code); err != nil {
			return err
		}
		if err := r.store.forget(id); err != nil {
			return err
		}
		r.reach(PointQuarantined)
		return nil
	}
	stored, err := r.store.freeStored(name, suffixUnsent)
	if err != nil {
		return err
	}
	// Written first: the file does not tell why it left the queue.
	if err := r.store.writeJSON(namesDir, stored+".json", intent{Name: []byte(name), Code: code}); err != nil {
		return err
	}
	if err := r.store.rename(packagePath(id), refusedDir+"/"+stored); err != nil {
		return errors.Join(fmt.Errorf("move to the quarantine: %w", err), r.store.drop(namesDir, stored+".json"))
	}
	if err := errors.Join(r.store.sync(refusedDir), r.store.sync(packagesDir)); err != nil {
		return err
	}
	if err := r.store.forget(id); err != nil {
		return err
	}
	return r.recordQuarantined(stored, name, code)
}

// recoverUnsent completes an unqueue that was cut short: the file has left the
// queue.
func (r *run) recoverUnsent(stored, name string) error {
	id, err := cds.ParsePackageName(name)
	if err != nil {
		return err
	}
	if rec, ok := r.store.records[id]; ok && rec.State == stateQueued {
		there, err := r.store.lookup(packagePath(id))
		if err != nil {
			return err
		}
		if there == nil {
			if err := r.store.forget(id); err != nil {
				return err
			}
		}
	}
	i, _, err := r.intent(stored)
	if err != nil {
		return err
	}
	// The code is written before the file moves. A file that left the queue
	// with none written is not as this program leaves one.
	return r.recordQuarantined(stored, name, cmp.Or(i.Code, CodeQueueCorrupt))
}
