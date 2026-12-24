package journal

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/bearyjd/secure-transfer-platform/internal/authorization"
	"github.com/bearyjd/secure-transfer-platform/internal/crypto"
)

func check(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("preparing the test: %v", err)
	}
}

// transferID is a UUIDv7 that ends in n.
func transferID(n byte) authorization.TransferID {
	return authorization.TransferID{0x01, 0x9f, 0x0a, 0xff, 0, 0, 0x70, 0, 0x80, 0, 0, 0, 0, 0, 0, n}
}

// sample is a first record of a package.
func sample(t testing.TB, n byte, pkg []byte) Record {
	t.Helper()
	digest, err := crypto.Sum(pkg)
	check(t, err)
	return Record{
		TransferID: transferID(n), Route: authorization.High, AuthorizationDigest: crypto.Digest{1, 2, 3},
		PackageDigest: digest, Recipients: [][32]byte{{1}, {2}}, Attempts: 1,
	}
}

func open(t testing.TB, dir string) *Journal {
	t.Helper()
	j, err := Open(dir)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() {
		if err := j.Close(); err != nil && !errors.Is(err, os.ErrClosed) {
			t.Errorf("close: %v", err)
		}
	})
	return j
}

func same(a, b Record) bool {
	x, errA := encode(a)
	y, errB := encode(b)
	return errA == nil && errB == nil && bytes.Equal(x, y)
}

func TestCreateLoadAndPackage(t *testing.T) {
	dir := t.TempDir()
	j := open(t, dir)
	pkg := []byte("a package")
	r := sample(t, 1, pkg)
	if _, ok, err := j.Load(r.TransferID); ok || err != nil {
		t.Fatalf("before: %v, %v", ok, err)
	}
	if err := j.Create(r, pkg); err != nil {
		t.Fatalf("create: %v", err)
	}
	// A later run reads the same.
	check(t, j.Close())
	j = open(t, dir)
	got, ok, err := j.Load(r.TransferID)
	if err != nil || !ok || !same(got, r) {
		t.Fatalf("load: %+v, %v, %v", got, ok, err)
	}
	path, content, err := j.Package(got)
	if err != nil || !bytes.Equal(content, pkg) {
		t.Fatalf("package: %q, %v", content, err)
	}
	onDisk, err := os.ReadFile(path) //nolint:gosec // The test's own directory.
	check(t, err)
	if !bytes.Equal(onDisk, pkg) {
		t.Errorf("the path holds %q", onDisk)
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm()&0o077 != 0 {
		t.Errorf("the package is readable by others: %v, %v", info.Mode(), err)
	}
	if _, ok, err := j.Load(transferID(2)); ok || err != nil {
		t.Errorf("another id: %v, %v", ok, err)
	}
}

func TestCreateRefuses(t *testing.T) {
	pkg := []byte("a package")
	for _, c := range []struct {
		label  string
		change func(r *Record, pkg *[]byte)
	}{
		{"a package without the digest", func(_ *Record, pkg *[]byte) { *pkg = []byte("another") }},
		{"no route", func(r *Record, _ *[]byte) { r.Route = "" }},
		{"another route", func(r *Record, _ *[]byte) { r.Route = "high" }},
		{"no attempt", func(r *Record, _ *[]byte) { r.Attempts = 0 }},
		{"too many attempts", func(r *Record, _ *[]byte) { r.Attempts = MaxAttempts + 1 }},
		{"more written than attempted", func(r *Record, _ *[]byte) { r.Written = 2 }},
		{"no recipient", func(r *Record, _ *[]byte) { r.Recipients = nil }},
		{"recipients out of order", func(r *Record, _ *[]byte) { r.Recipients = [][32]byte{{2}, {1}} }},
		{"a recipient twice", func(r *Record, _ *[]byte) { r.Recipients = [][32]byte{{1}, {1}} }},
		{"too many recipients", func(r *Record, _ *[]byte) { r.Recipients = make([][32]byte, 65) }},
		{"no transfer id", func(r *Record, _ *[]byte) { r.TransferID = authorization.TransferID{} }},
	} {
		dir := t.TempDir()
		j := open(t, dir)
		r, content := sample(t, 1, pkg), pkg
		c.change(&r, &content)
		if err := j.Create(r, content); err == nil {
			t.Errorf("%s: created", c.label)
		}
		entries, err := os.ReadDir(dir)
		check(t, err)
		if len(entries) != 0 {
			t.Errorf("%s: left %v", c.label, entries)
		}
	}
}

// A record is made once: the id of one is never free again.
func TestCreateTwiceAndOverSomethingElse(t *testing.T) {
	dir := t.TempDir()
	j := open(t, dir)
	pkg := []byte("first")
	first := sample(t, 1, pkg)
	check(t, j.Create(first, pkg))
	if err := j.Create(sample(t, 1, []byte("second")), []byte("second")); err == nil {
		t.Error("a second record of one id")
	}
	got, _, err := j.Load(first.TransferID)
	check(t, err)
	if !same(got, first) {
		t.Errorf("the first record changed: %+v", got)
	}
	// An empty directory under an id is not taken over.
	check(t, os.Mkdir(filepath.Join(dir, transferID(2).String()), 0o700))
	if err := j.Create(sample(t, 2, pkg), pkg); err == nil {
		t.Error("created over a directory that was there")
	}
}

// What a killed run left under the temporary name counts for nothing.
func TestCreateAfterAKilledRun(t *testing.T) {
	dir := t.TempDir()
	j := open(t, dir)
	pkg := []byte("a package")
	r := sample(t, 1, pkg)
	staging := filepath.Join(dir, "."+r.TransferID.String()+".new")
	check(t, os.MkdirAll(staging, 0o700))
	check(t, os.WriteFile(filepath.Join(staging, "record"), []byte("half a reco"), 0o600))
	if _, ok, err := j.Load(r.TransferID); ok || err != nil {
		t.Fatalf("a half-made record counts: %v, %v", ok, err)
	}
	if records, err := j.List(); err != nil || len(records) != 0 {
		t.Fatalf("a half-made record is listed: %v, %v", records, err)
	}
	check(t, j.Create(r, pkg))
	if _, err := os.Stat(staging); !os.IsNotExist(err) {
		t.Errorf("the temporary directory is still there: %v", err)
	}
}

func TestSaveAdvances(t *testing.T) {
	j := open(t, t.TempDir())
	pkg := []byte("a package")
	r := sample(t, 1, pkg)
	check(t, j.Create(r, pkg))
	for _, change := range []func(){
		func() { r.Written = 1 },
		func() { r.Attempts = 2 },
		func() { r.Written = 2 },
		func() { r.Submitted = true },
		func() { r.Failed = true },
		func() {},
	} {
		change()
		if err := j.Save(r); err != nil {
			t.Fatalf("save %+v: %v", r, err)
		}
		got, _, err := j.Load(r.TransferID)
		check(t, err)
		if !same(got, r) {
			t.Fatalf("saved %+v, read %+v", r, got)
		}
	}
	if _, content, err := j.Package(r); err != nil || !bytes.Equal(content, pkg) {
		t.Errorf("the package changed: %q, %v", content, err)
	}
}

// A run that ended between the rename in Create and the sync after it leaves a
// record whose name may not be on storage. The next Save syncs the state
// directory too, and says so if it cannot, because a package is written to the
// spool after it.
func TestSaveSyncsTheStateDirectory(t *testing.T) {
	j := open(t, t.TempDir())
	pkg := []byte("a package")
	r := sample(t, 1, pkg)
	check(t, j.Create(r, pkg))
	r.Attempts++
	// A directory that is closed cannot be synced.
	check(t, j.lock.Close())
	if err := j.Save(r); !errors.Is(err, os.ErrClosed) {
		t.Errorf("saved with the state directory not synced: %v", err)
	}
}

// A record never loses what it knows and never becomes another transfer's.
func TestSaveForgetsNothing(t *testing.T) {
	j := open(t, t.TempDir())
	pkg := []byte("a package")
	r := sample(t, 1, pkg)
	r.Attempts = 3
	check(t, j.Create(r, pkg))
	r.Written, r.Failed, r.Submitted = 3, true, true
	check(t, j.Save(r))
	for label, change := range map[string]func(r *Record){
		"another route":                func(r *Record) { r.Route = authorization.Low },
		"another authorization":        func(r *Record) { r.AuthorizationDigest[0]++ },
		"another package":              func(r *Record) { r.PackageDigest[0]++ },
		"another recipient":            func(r *Record) { r.Recipients = [][32]byte{{3}} },
		"an attempt taken back":        func(r *Record) { r.Attempts, r.Written = 2, 2 },
		"a write taken back":           func(r *Record) { r.Written = 2 },
		"the failure forgotten":        func(r *Record) { r.Failed = false },
		"the submission forgotten":     func(r *Record) { r.Submitted = false },
		"a record that is not there":   func(r *Record) { r.TransferID = transferID(9) },
		"a record that cannot be read": func(r *Record) { r.Attempts = MaxAttempts + 1 },
	} {
		changed := r
		changed.Recipients = slices.Clone(r.Recipients)
		change(&changed)
		if err := j.Save(changed); err == nil {
			t.Errorf("%s: saved", label)
		}
		got, _, err := j.Load(r.TransferID)
		check(t, err)
		if !same(got, r) {
			t.Errorf("%s: the record changed: %+v", label, got)
		}
	}
}

func TestListSorts(t *testing.T) {
	dir := t.TempDir()
	j := open(t, dir)
	if records, err := j.List(); err != nil || len(records) != 0 {
		t.Fatalf("empty: %v, %v", records, err)
	}
	for _, n := range []byte{0xb0, 0x02, 0xff, 0x0a, 0x01} {
		pkg := []byte{n}
		check(t, j.Create(sample(t, n, pkg), pkg))
	}
	// Entries that are under no transfer id are not records.
	check(t, os.WriteFile(filepath.Join(dir, "notes"), []byte("x"), 0o600))
	check(t, os.Mkdir(filepath.Join(dir, "lost+found"), 0o700))
	check(t, os.Mkdir(filepath.Join(dir, strings.ToUpper(transferID(0x77).String())), 0o700))
	records, err := j.List()
	check(t, err)
	var ids []string
	for _, r := range records {
		ids = append(ids, r.TransferID.String())
	}
	if len(ids) != 5 || !slices.IsSorted(ids) {
		t.Errorf("listed %q", ids)
	}
}

// Whatever stands under an id that is not its record is an error, never "no
// record": the id is not taken for unused.
func TestDamagedRecordsAreFaults(t *testing.T) {
	pkg := []byte("a package")
	r := sample(t, 1, pkg)
	name := r.TransferID.String()
	record := func(dir string) string { return filepath.Join(dir, name, "record") }
	for label, damage := range map[string]func(dir string) error{
		"a file under the id": func(dir string) error {
			if err := os.RemoveAll(filepath.Join(dir, name)); err != nil {
				return err
			}
			return os.WriteFile(filepath.Join(dir, name), nil, 0o600)
		},
		"a link under the id": func(dir string) error {
			if err := os.Rename(filepath.Join(dir, name), filepath.Join(dir, "moved")); err != nil {
				return err
			}
			return os.Symlink("moved", filepath.Join(dir, name))
		},
		"no record file":  func(dir string) error { return os.Remove(record(dir)) },
		"an empty record": func(dir string) error { return os.WriteFile(record(dir), nil, 0o600) },
		"half a record": func(dir string) error {
			data, err := os.ReadFile(record(dir))
			if err != nil {
				return err
			}
			return os.WriteFile(record(dir), data[:len(data)/2], 0o600) //nolint:gosec // The test's own directory.
		},
		"a record over the limit": func(dir string) error {
			return os.WriteFile(record(dir), make([]byte, RecordLimit+1), 0o600)
		},
		"a record that is a directory": func(dir string) error {
			if err := os.Remove(record(dir)); err != nil {
				return err
			}
			return os.Mkdir(record(dir), 0o700)
		},
		"a record that is a pipe": func(dir string) error {
			if err := os.Remove(record(dir)); err != nil {
				return err
			}
			return syscall.Mkfifo(record(dir), 0o600)
		},
		"another transfer's record": func(dir string) error {
			other := sample(t, 2, pkg)
			data, err := encode(other)
			if err != nil {
				return err
			}
			return os.WriteFile(record(dir), data, 0o600)
		},
	} {
		dir := t.TempDir()
		j := open(t, dir)
		check(t, j.Create(r, pkg))
		check(t, damage(dir))
		if got, ok, err := j.Load(r.TransferID); err == nil {
			t.Errorf("%s: loaded %+v, %v", label, got, ok)
		}
		if records, err := j.List(); err == nil {
			t.Errorf("%s: listed %v", label, records)
		}
		if err := j.Create(r, pkg); err == nil {
			t.Errorf("%s: created again", label)
		}
	}
}

func TestPackageMustStillBeTheRecorded(t *testing.T) {
	pkg := []byte("a package")
	r := sample(t, 1, pkg)
	for label, damage := range map[string]func(path string) error{
		"changed": func(p string) error { return os.WriteFile(p, []byte("a Package"), 0o600) },
		"longer":  func(p string) error { return os.WriteFile(p, []byte("a package."), 0o600) },
		"empty":   func(p string) error { return os.WriteFile(p, nil, 0o600) },
		"gone":    os.Remove,
		"a directory": func(p string) error {
			if err := os.Remove(p); err != nil {
				return err
			}
			return os.Mkdir(p, 0o700)
		},
	} {
		dir := t.TempDir()
		j := open(t, dir)
		check(t, j.Create(r, pkg))
		check(t, damage(filepath.Join(dir, r.TransferID.String(), "package")))
		if path, content, err := j.Package(r); err == nil || content != nil || path != "" {
			t.Errorf("%s: %q, %q, %v", label, path, content, err)
		}
	}
}

// held reports whether somebody holds the lock of the directory.
func held(t testing.TB, dir string) bool {
	t.Helper()
	f, err := os.Open(dir) //nolint:gosec // The test's own directory.
	check(t, err)
	defer func() { check(t, f.Close()) }()
	err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
	if errors.Is(err, syscall.EWOULDBLOCK) {
		return true
	}
	check(t, err)
	return false
}

func TestOpenLocksUntilClose(t *testing.T) {
	dir := t.TempDir()
	if held(t, dir) {
		t.Fatal("locked before anything was opened")
	}
	j := open(t, dir)
	if !held(t, dir) {
		t.Error("an open journal holds no lock")
	}
	second := make(chan error, 1)
	go func() {
		k, err := Open(dir)
		if err == nil {
			err = k.Close()
		}
		second <- err
	}()
	check(t, j.Close())
	if err := <-second; err != nil {
		t.Errorf("the second run: %v", err)
	}
	if held(t, dir) {
		t.Error("the lock stays after Close")
	}
}

func TestOpenNeedsADirectory(t *testing.T) {
	file := filepath.Join(t.TempDir(), "file")
	check(t, os.WriteFile(file, nil, 0o600))
	missing := filepath.Join(t.TempDir(), "none")
	for _, path := range []string{"", file, missing} {
		if j, err := Open(path); err == nil || j != nil {
			t.Errorf("%q opened", path)
		}
	}
	if _, err := os.Stat(missing); !os.IsNotExist(err) {
		t.Errorf("Open made the directory: %v", err)
	}
	link := filepath.Join(t.TempDir(), "state")
	check(t, os.Symlink(t.TempDir(), link))
	open(t, link)
}

func FuzzDecode(f *testing.F) {
	data, err := encode(sample(f, 1, []byte("a package")))
	check(f, err)
	f.Add(data)
	f.Add([]byte(`{"version":1}`))
	f.Add(bytes.ToUpper(data))
	f.Add(bytes.Replace(data, []byte(`"failed":false`), []byte(`"failed":false,"failed":true`), 1))
	f.Fuzz(func(t *testing.T, input []byte) {
		r, err := decode(input)
		if err != nil {
			return
		}
		again, err := encode(r)
		if err != nil || !bytes.Equal(again, input) {
			t.Fatalf("accepted %q, which encodes as %q (%v)", input, again, err)
		}
		if (r.Route != authorization.High && r.Route != authorization.Low) || r.Attempts < 1 ||
			r.Attempts > MaxAttempts || r.Written > r.Attempts || len(r.Recipients) == 0 {
			t.Fatalf("accepted %+v", r)
		}
	})
}
