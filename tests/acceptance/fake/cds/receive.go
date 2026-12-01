package main

// receive of the fake adapter.

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/unnamed"
)

type report struct {
	received, duplicates, refused []any
}

func directory(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.IsDir()
}

func receive(f map[string]string) int {
	most, ok := limit(f)
	if !ok {
		return refuse("CONFIG_INVALID")
	}
	spool, dest, quarantine := f["--spool"], f["--dest"], f["--quarantine"]
	for _, d := range []struct{ path, code string }{
		{spool, "SPOOL_UNAVAILABLE"}, {dest, "DEST_UNAVAILABLE"}, {quarantine, "QUARANTINE_UNAVAILABLE"},
	} {
		if directory(d.path) {
			continue
		}
		if faulty("creates-directories") && d.path != spool && os.MkdirAll(d.path, 0o700) == nil {
			continue
		}
		if faulty("takes-before-checking") && d.path != spool {
			// Reports the directory missing, after reading everything away.
			entries, err := os.ReadDir(spool)
			if err != nil {
				return failed
			}
			for _, e := range entries {
				if !ignored(e.Name()) {
					if err := os.Remove(filepath.Join(spool, e.Name())); err != nil {
						return failed
					}
				}
			}
		}
		return refuse(d.code)
	}
	if faulty("drains-other-egress") {
		if err := drainBeside(spool); err != nil {
			return failed
		}
	}
	var r report
	r.received, r.duplicates, r.refused = []any{}, []any{}, []any{}
	if faulty("receives-refused-later") || faulty("sends-oversize-later") {
		if err := putStashed(dest); err != nil {
			return failed
		}
	}
	entries, err := os.ReadDir(spool) // sorted by name
	if err != nil {
		return failed
	}
	if faulty("takes-stalled-partial") {
		if err := takeStalled(&r, spool, dest); err != nil {
			return failed
		}
	}
	if faulty("reads-partial") {
		partial, err := os.ReadDir(filepath.Join(spool, ".partial"))
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return failed
		}
		for _, p := range partial {
			if id, isPart := strings.CutSuffix(p.Name(), ".part"); isPart {
				from := filepath.Join(spool, ".partial", p.Name())
				if err := os.Rename(from, filepath.Join(dest, id+".pkg")); err != nil {
					return failed
				}
				r.received = append(r.received, map[string]any{"name": id + ".pkg", "size": 1})
			}
		}
	}
	if faulty("unsorted") {
		for i, j := 0, len(entries)-1; i < j; i, j = i+1, j-1 {
			entries[i], entries[j] = entries[j], entries[i]
		}
	}
	for _, e := range entries {
		if ignored(e.Name()) {
			continue
		}
		if err := take(&r, spool, dest, quarantine, e.Name(), most); err != nil {
			return failed
		}
	}
	status := accepted
	if len(r.refused) > 0 && !faulty("exit-0-with-refused") {
		status = refused
	}
	return answer(status, map[string]any{"received": r.received, "duplicates": r.duplicates, "refused": r.refused})
}

func ignored(name string) bool {
	if faulty("takes-temporary") {
		return name == ".partial" || strings.HasPrefix(name, ".dir")
	}
	if faulty("takes-tmp-suffix") {
		return strings.HasPrefix(name, ".")
	}
	return strings.HasPrefix(name, ".") || strings.HasSuffix(name, ".tmp")
}

// outcome is the first outcome that holds for an entry: a refusal's code, or
// "duplicate", or "received".
func outcome(path, target, name string, most int64) (string, []byte, error) {
	id, isPackage := strings.CutSuffix(name, ".pkg")
	if faulty("lax-names") {
		id, isPackage = strings.ToLower(id), true
		if !transferID.MatchString(id) && strings.Contains(name, "-7") {
			return "received", nil, nil
		}
	}
	if !isPackage || !transferID.MatchString(id) && !faulty("any-name") {
		return "BAD_NAME", nil, nil
	}
	info, err := os.Lstat(path)
	if faulty("follows-entry-link") {
		info, err = os.Stat(path)
	}
	if errors.Is(err, fs.ErrNotExist) {
		return "NOT_REGULAR", nil, nil
	}
	if err != nil {
		return "", nil, err
	}
	if !info.Mode().IsRegular() {
		return "NOT_REGULAR", nil, nil
	}
	existing, destErr := os.Lstat(target)
	same := func() (bool, []byte, error) {
		data, err := os.ReadFile(path) //nolint:gosec // A spool entry.
		if err != nil {
			return false, nil, err
		}
		if destErr != nil || !existing.Mode().IsRegular() && !faulty("duplicate-through-link") {
			return false, data, nil
		}
		if !existing.Mode().IsRegular() {
			followed, err := os.Stat(target)
			if err != nil || !followed.Mode().IsRegular() {
				return false, data, nil
			}
		}
		there, err := os.ReadFile(target) //nolint:gosec // The destination's entry.
		if err != nil {
			return false, nil, err
		}
		switch {
		case faulty("duplicate-by-prefix"):
			return bytes.HasPrefix(data, there), data, nil
		case faulty("duplicate-by-size"):
			return len(data) == len(there), data, nil
		case faulty("duplicate-by-start"):
			n := min(len(data), 4096)
			return len(data) == len(there) && bytes.Equal(data[:n], there[:n]), data, nil
		}
		return bytes.Equal(data, there), data, nil
	}
	if faulty("duplicate-before-limit") {
		if is, data, err := same(); err != nil || is {
			return "duplicate", data, err
		}
	}
	if info.Size() == 0 && !faulty("accepts-empty") {
		return "PACKAGE_EMPTY", nil, nil
	}
	if faulty("off-by-one-strict") {
		most--
	}
	if faulty("off-by-one-loose") {
		most++
	}
	if info.Size() > most && !faulty("no-receive-limit") {
		return "PACKAGE_OVER_LIMIT", nil, nil
	}
	is, data, err := same()
	switch {
	case err != nil:
		return "", nil, err
	case is:
		return "duplicate", data, nil
	case destErr == nil && !faulty("overwrites"):
		return "CONFLICT", data, nil
	}
	return "received", data, nil
}

func take(r *report, spool, dest, quarantine, name string, most int64) error {
	path, target := filepath.Join(spool, name), filepath.Join(dest, name)
	result, _, err := outcome(path, target, name, most)
	if err != nil {
		return err
	}
	switch result {
	case "received":
		info, err := os.Lstat(path)
		if err != nil {
			return err
		}
		r.received = append(r.received, map[string]any{"name": name, "size": info.Size()})
		return moveTo(path, target)
	case "duplicate":
		r.duplicates = append(r.duplicates, map[string]any{"name": name})
		if faulty("keeps-duplicate") {
			return nil
		}
		if faulty("rewrites-duplicate") {
			return os.Rename(path, target)
		}
		return os.Remove(path)
	default:
		r.refused = append(r.refused, map[string]any{"name": name, "code": result})
		return refuseEntry(path, target, quarantine, name, result)
	}
}

// removeThenStore reads the entry, takes it out of the spool and only then
// writes it where it goes, under a temporary name that it renames: a run that
// stops in between has lost it.
func removeThenStore(path, target string) error {
	data, err := os.ReadFile(path) //nolint:gosec // A spool entry.
	if err != nil {
		return err
	}
	if err := os.Remove(path); err != nil {
		return err
	}
	temporary := target + ".tmp"
	if err := os.WriteFile(temporary, data, 0o600); err != nil { //nolint:gosec // This fault stores late.
		return err
	}
	return os.Rename(temporary, target)
}

// storeAroundRemoval takes the entry out of the spool half way through storing
// it: after a complete copy that does not have its name yet, for the fault
// removes-before-naming, and otherwise after the name and before the content.
func storeAroundRemoval(path, target string) error {
	data, err := os.ReadFile(path) //nolint:gosec // A spool entry.
	if err != nil {
		return err
	}
	if faulty("removes-before-naming") {
		// A complete copy, but not yet under its name.
		temporary := target + ".tmp"
		if err := os.WriteFile(temporary, data, 0o600); err != nil { //nolint:gosec // This fault names late.
			return err
		}
		if err := os.Remove(path); err != nil {
			return err
		}
		return os.Rename(temporary, target)
	}
	// The name first and the content after the entry has gone.
	f, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // This fault writes late.
	if err != nil {
		return err
	}
	if err := os.Remove(path); err != nil {
		return errors.Join(err, f.Close())
	}
	_, err = f.Write(data)
	return errors.Join(err, f.Close())
}

// publishHalf gives target its name while only the first half of the content is
// there, as a link to a temporary file beside it, and writes the rest through the
// temporary name. If gone is set, the entry leaves the spool as soon as the link
// is made. If unlinked is set, the temporary name is removed before the rest is
// written, through the file that is still open.
func publishHalf(path, target string, gone, unlinked bool) (err error) {
	data, err := os.ReadFile(path) //nolint:gosec // A spool entry.
	if err != nil {
		return err
	}
	temporary := target + ".tmp"
	f, err := os.OpenFile(temporary, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // This fault publishes early.
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	if _, err := f.Write(data[:len(data)/2]); err != nil {
		return err
	}
	if err := os.Link(temporary, target); err != nil {
		return err
	}
	if gone {
		if err := os.Remove(path); err != nil {
			return err
		}
	}
	if unlinked {
		if err := os.Remove(temporary); err != nil {
			return err
		}
	}
	if _, err := f.Write(data[len(data)/2:]); err != nil {
		return err
	}
	if !unlinked {
		if err := os.Remove(temporary); err != nil {
			return err
		}
	}
	if !gone {
		return os.Remove(path)
	}
	return nil
}

// publishUnnamed gives target its name while only the first half of the content
// is there, from a file that was opened without a name, and writes the rest
// afterwards. If gone is set, the entry leaves the spool before the rest is
// written.
func publishUnnamed(path, target string, gone bool) (err error) {
	data, err := os.ReadFile(path) //nolint:gosec // A spool entry.
	if err != nil {
		return err
	}
	f, err := unnamed.Open(filepath.Dir(target))
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	if _, err := f.Write(data[:len(data)/2]); err != nil {
		return err
	}
	if err := unnamed.Link(f, target); err != nil {
		return err
	}
	if gone {
		if err := os.Remove(path); err != nil {
			return err
		}
	}
	if _, err := f.Write(data[len(data)/2:]); err != nil {
		return err
	}
	if !gone {
		return os.Remove(path)
	}
	return nil
}

// moveTo moves a file into the destination, atomically and replacing nothing.
func moveTo(path, target string) error {
	switch {
	case faulty("links-partial"):
		return publishHalf(path, target, false, false)
	case faulty("removes-after-partial-link"):
		return publishHalf(path, target, true, false)
	case faulty("writes-unlinked-after-link"):
		return publishHalf(path, target, false, true)
	case faulty("links-unnamed-partial"):
		return publishUnnamed(path, target, false)
	case faulty("removes-after-unnamed-partial-link"):
		return publishUnnamed(path, target, true)
	case faulty("removes-before-storing"):
		return removeThenStore(path, target)
	case faulty("removes-before-naming"):
		return storeAroundRemoval(path, target)
	case faulty("keeps-under-another-name"):
		if err := os.Link(path, target); err != nil {
			return err
		}
		return os.Rename(path, filepath.Join(filepath.Dir(path), ".done-"+filepath.Base(path)))
	case faulty("overwrites"):
		return os.Rename(path, target)
	case faulty("copies-in-place"):
		data, err := os.ReadFile(path) //nolint:gosec // A spool entry.
		if err != nil {
			return err
		}
		if err := os.WriteFile(target, data, 0o600); err != nil { //nolint:gosec // This fault writes in place.
			return err
		}
		return os.Remove(path)
	case faulty("leaves-link-in-destination"):
		if err := os.Link(path, target+".tmp"); err != nil {
			return err
		}
	case faulty("keeps-received"):
		return os.Link(path, target)
	}
	if err := os.Link(path, target); err != nil {
		return err
	}
	return os.Remove(path)
}

// free returns a name in the directory that nothing has.
func free(dir, name string) (string, error) {
	if faulty("quarantine-replaces") {
		return filepath.Join(dir, name), nil
	}
	for i := 1; i < 10_000; i++ {
		path := filepath.Join(dir, "refused-"+strconv.Itoa(i))
		if _, err := os.Lstat(path); errors.Is(err, fs.ErrNotExist) {
			return path, nil
		} else if err != nil {
			return "", err
		}
	}
	return "", errors.New("no free name")
}

func refuseEntry(path, target, quarantine, name, code string) error {
	switch {
	case faulty("leaves-refused"):
		return nil
	case faulty("leaves-oversize") && code == "PACKAGE_OVER_LIMIT":
		return nil
	case faulty("deletes-refused"):
		return os.RemoveAll(path)
	}
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if faulty("copies-oversize-to-destination") && code == "PACKAGE_OVER_LIMIT" && !exists(target) {
		if err := os.Link(path, target); err != nil {
			return err
		}
	}
	later := faulty("receives-refused-later") && code == "BAD_NAME" ||
		faulty("sends-oversize-later") && code == "PACKAGE_OVER_LIMIT"
	if later && info.Mode().IsRegular() && !exists(target) {
		data, err := os.ReadFile(path) //nolint:gosec // A spool entry.
		if err != nil {
			return err
		}
		kept := stash() + "-receive-" + strconv.Itoa(len(data))
		if err := os.WriteFile(kept, data, 0o600); err != nil { //nolint:gosec // This fault keeps what it refused.
			return err
		}
		named := stash() + "-name-" + strconv.Itoa(len(data))
		if err := os.WriteFile(named, []byte(name), 0o600); err != nil { //nolint:gosec // And its name.
			return err
		}
	}
	moved, err := free(quarantine, name)
	if err != nil {
		return err
	}
	if faulty("quarantines-copy-of-target") && info.Mode()&fs.ModeSymlink != 0 {
		data, err := os.ReadFile(path) //nolint:gosec // What the link points to.
		if err == nil {
			if err := os.WriteFile(moved, data, 0o600); err != nil { //nolint:gosec // This fault copies.
				return err
			}
			return os.Remove(path)
		}
	}
	if info.IsDir() || faulty("quarantine-replaces") {
		return os.Rename(path, moved)
	}
	if info.Mode().IsRegular() && faulty("removes-before-quarantine") {
		return removeThenStore(path, moved)
	}
	if info.Mode().IsRegular() && faulty("removes-while-quarantining") {
		return storeAroundRemoval(path, moved)
	}
	if info.Mode().IsRegular() && faulty("removes-after-partial-quarantine") {
		return publishHalf(path, moved, true, false)
	}
	if info.Mode().IsRegular() && faulty("removes-after-unnamed-partial-quarantine") {
		return publishUnnamed(path, moved, true)
	}
	// A link to the entry itself, also when it is a symbolic link.
	if err := os.Link(path, moved); err != nil {
		return err
	}
	return os.Remove(path)
}

// drainBeside empties the other route's egress spool, which receive was not
// given.
func drainBeside(spool string) error {
	other := map[string]string{"high": "low", "low": "high"}[filepath.Base(spool)]
	if other == "" {
		return nil
	}
	found, err := filepath.Glob(filepath.Join(filepath.Dir(spool), other, "*.pkg"))
	if err != nil {
		return err
	}
	for _, path := range found {
		if err := os.Remove(path); err != nil {
			return err
		}
	}
	return nil
}

// takeStalled takes a large part file for a complete package: the device makes
// it at its full length before any of it has arrived.
func takeStalled(r *report, spool, dest string) error {
	parts, err := filepath.Glob(filepath.Join(spool, ".partial", "*.part"))
	if err != nil {
		return err
	}
	for _, part := range parts {
		info, err := os.Lstat(part)
		if err != nil {
			return err
		}
		if info.Size() < 100<<10 {
			continue
		}
		name := strings.TrimSuffix(filepath.Base(part), ".part") + ".pkg"
		if err := os.Link(part, filepath.Join(dest, name)); err != nil {
			return err
		}
		r.received = append(r.received, map[string]any{"name": name, "size": info.Size()})
	}
	return nil
}

// putStashed puts into the destination what a fault kept when it refused it.
func putStashed(dest string) error {
	names, err := filepath.Glob(stash() + "-name-*")
	if err != nil {
		return err
	}
	for _, path := range names {
		name, err := os.ReadFile(path) //nolint:gosec // The fake's own stash.
		if err != nil {
			return err
		}
		kept := stash() + "-receive-" + strings.TrimPrefix(path, stash()+"-name-")
		data, err := os.ReadFile(kept) //nolint:gosec // The fake's own stash.
		if err != nil {
			return err
		}
		target := filepath.Join(dest, string(name))
		if err := os.WriteFile(target, data, 0o600); err != nil { //nolint:gosec // This fault puts there what it refused.
			return err
		}
		if err := errors.Join(os.Remove(path), os.Remove(kept)); err != nil {
			return err
		}
	}
	return nil
}
