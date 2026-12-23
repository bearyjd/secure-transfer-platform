package audit

import (
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/bearyjd/secure-transfer-platform/internal/authorization/wire"
	"github.com/bearyjd/secure-transfer-platform/internal/crypto"
	"github.com/bearyjd/secure-transfer-platform/internal/receipts"
	"github.com/bearyjd/secure-transfer-platform/internal/receipts/receiptstest"
)

func (w world) open(t testing.TB, dir string) *Ledger {
	t.Helper()
	l, err := Open(dir, w.keys, w.authorizations)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

// authorizations is how a ledger of the world reads what was issued.
func (w world) authorizations() (Issued, error) { return w.issued, nil }

// Record is RecordEach with the verdicts in a list.
func (l *Ledger) Record(envelopes [][]byte) ([]Verdict, error) {
	verdicts := make([]Verdict, len(envelopes))
	if err := l.RecordEach(envelopes, func(position int, v Verdict) { verdicts[position] = v }); err != nil {
		return nil, err
	}
	return verdicts, nil
}

func record(t testing.TB, l *Ledger, envelopes ...[]byte) []Verdict {
	t.Helper()
	verdicts, err := l.Record(envelopes)
	if err != nil || len(verdicts) != len(envelopes) {
		t.Fatalf("%+v, %v", verdicts, err)
	}
	return verdicts
}

func wantState(t testing.TB, l *Ledger, n byte, want State) {
	t.Helper()
	if got, ok := l.State(receiptstest.ID(n)); !ok || got != want {
		t.Errorf("transfer %d: %s (%v), want %s", n, got, ok, want)
	}
}

// files are the names in the ledger's directory.
func files(t testing.TB, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join(dir, "receipts"))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

func TestRecord(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	dir := t.TempDir()
	l := w.open(t, dir)
	wantState(t, l, 1, AwaitingReceipt)
	wantState(t, l, 2, AwaitingReceipt)
	if len(record(t, l)) != 0 || len(files(t, dir)) != 0 {
		t.Fatal("an empty list wrote something")
	}

	atLow := w.signed(t, 2, receipts.Low)
	high := w.signed(t, 1, receipts.High)
	bad := w.signed(t, 1, receipts.Low)
	got := record(t, l, bad, atLow, high, atLow)
	if got[0].Refused != RouteMismatch || got[0].New || got[0].Receipt != (receipts.Receipt{}) {
		t.Errorf("the refused one: %+v", got[0])
	}
	for position, isNew := range map[int]bool{1: true, 2: true, 3: false} {
		if got[position].Refused != "" || got[position].New != isNew {
			t.Errorf("position %d: %+v", position, got[position])
		}
	}
	if got[2].Receipt.TransferID != receiptstest.ID(1) || got[3].Receipt.TransferID != receiptstest.ID(2) {
		t.Errorf("receipts in other places: %+v", got)
	}
	if names := files(t, dir); len(names) != 1 {
		t.Fatalf("one batch for one run, got %v", names)
	}
	// The same state from the ledger that recorded and from one opened later.
	for _, ledger := range []*Ledger{l, w.open(t, dir)} {
		wantState(t, ledger, 1, Reconciled)
		wantState(t, ledger, 2, LowCollected)
		for _, v := range record(t, ledger, atLow, high) {
			if v.New || v.Refused != "" {
				t.Errorf("recorded already: %+v", v)
			}
		}
	}
	if names := files(t, dir); len(names) != 1 {
		t.Errorf("recorded twice: %v", names)
	}

	// A later batch adds to what is there, and nothing is rewritten.
	before := tree(t, dir)
	other := w.signed(t, 1, receipts.High, func(r *receipts.Receipt) { r.CiphertextDigest = digestOf(t, "other") })
	record(t, w.open(t, dir), other)
	wantState(t, w.open(t, dir), 1, Conflict)
	after := tree(t, dir)
	for path, held := range before {
		if after[path] != held {
			t.Errorf("%s was changed", path)
		}
	}
	if len(files(t, dir)) != 2 {
		t.Errorf("batches %v", files(t, dir))
	}
}

// The state directory is the one the path leads to, as it is written: in
// "link/../state" the ".." is that of the directory the link leads to, so
// tidying the path by its text would name another directory.
func TestStatePathIsNotTidied(t *testing.T) {
	t.Parallel()
	for name, decoyThere := range map[string]bool{
		"nothing at the tidied path":  false,
		"a ledger at the tidied path": true,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			dir := t.TempDir()
			// Written without filepath.Join, which would tidy them.
			state := dir + "/link/../state"
			physical, tidied := dir+"/real/state", dir+"/state"
			for _, path := range []string{dir + "/real/sub", physical} {
				if err := os.MkdirAll(path, 0o700); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.Symlink(dir+"/real/sub", dir+"/link"); err != nil {
				t.Fatal(err)
			}
			if decoyThere {
				if err := os.MkdirAll(tidied+"/receipts", 0o700); err != nil {
					t.Fatal(err)
				}
			}
			high := w.signed(t, 1, receipts.High)
			if got := record(t, w.open(t, state), high); !got[0].New {
				t.Fatalf("%+v", got[0])
			}
			for _, path := range []string{state, physical} {
				l := w.open(t, path)
				wantState(t, l, 1, Reconciled)
				if got := record(t, l, high); got[0].New {
					t.Errorf("%s does not hold what was recorded", path)
				}
			}
			entries, err := os.ReadDir(tidied + "/receipts")
			if decoyThere && (err != nil || len(entries) != 0) {
				t.Errorf("the other directory: %v, %v", entries, err)
			}
			if !decoyThere {
				if _, err := os.Lstat(tidied); !errors.Is(err, fs.ErrNotExist) {
					t.Errorf("something was made at the tidied path: %v", err)
				}
			}
		})
	}
}

// A batch that another run linked first is read again where the path leads.
func TestSameBatchThroughALink(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	dir := t.TempDir()
	for _, path := range []string{dir + "/real/sub", dir + "/real/state"} {
		if err := os.MkdirAll(path, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(dir+"/real/sub", dir+"/link"); err != nil {
		t.Fatal(err)
	}
	state := dir + "/link/../state"
	high := w.signed(t, 1, receipts.High)
	first, second := w.open(t, state), w.open(t, state)
	record(t, first, high)
	record(t, second, high)
	wantState(t, w.open(t, state), 1, Reconciled)
	if names := files(t, dir+"/real/state"); len(names) != 1 {
		t.Errorf("batches %v", names)
	}
}

// Two receipts that disagree, recorded by one run, are one file: no run can
// leave the one without the other.
func TestOneBatchIsOneFile(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	dir := t.TempDir()
	first := w.signed(t, 1, receipts.High)
	second := w.signed(t, 1, receipts.High, func(r *receipts.Receipt) { r.ManifestDigest = digestOf(t, "other") })
	record(t, w.open(t, dir), first, second)
	if len(files(t, dir)) != 1 {
		t.Fatalf("files %v", files(t, dir))
	}
	wantState(t, w.open(t, dir), 1, Conflict)
}

// Two ledgers opened before either recorded, as two runs at once are.
func TestTwoRunsAtOnce(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	dir := t.TempDir()
	a, b, c := w.open(t, dir), w.open(t, dir), w.open(t, dir)
	one := w.signed(t, 1, receipts.High)
	two := w.signed(t, 2, receipts.Low)
	record(t, a, one)
	// The same batch: its name is taken, by the very bytes.
	record(t, b, one)
	// Another batch with one of its receipts.
	record(t, c, one, two)
	if len(files(t, dir)) != 2 {
		t.Errorf("files %v", files(t, dir))
	}
	l := w.open(t, dir)
	wantState(t, l, 1, Reconciled)
	wantState(t, l, 2, LowCollected)
}

func TestStateOfAnUnknownTransfer(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	l := w.open(t, t.TempDir())
	if state, ok := l.State(receiptstest.ID(9)); ok || state != "" {
		t.Errorf("%q, %v", state, ok)
	}
	for _, none := range []*Ledger{nil, {}} {
		if state, ok := none.State(receiptstest.ID(1)); ok || state != "" {
			t.Errorf("a ledger nobody opened: %q", state)
		}
		if _, err := none.Record([][]byte{w.signed(t, 1, receipts.High)}); err == nil {
			t.Error("a ledger nobody opened recorded")
		}
	}
}

// The ledger keeps its own copy of what was issued.
func TestIssuedIsCopied(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	l := w.open(t, t.TempDir())
	good := w.signed(t, 1, receipts.High)
	clear(w.issued)
	if v := record(t, l, good); v[0].Refused != "" {
		t.Errorf("%+v", v)
	}
}

// batch writes a ledger file holding the item, named by its content.
func batch(t testing.TB, dir string, item any) string {
	t.Helper()
	data, err := wire.Encode(item)
	if err != nil {
		t.Fatal(err)
	}
	return put(t, dir, nameOf(t, data), data)
}

func nameOf(t testing.TB, data []byte) string {
	t.Helper()
	d, err := crypto.Sum(data)
	if err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(d[:]) + ".receipts"
}

func put(t testing.TB, dir, name string, data []byte) string {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(dir, "receipts"), 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "receipts", name)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// The ledger's file is as its description says.
func TestLedgerFiles(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	dir := t.TempDir()
	good := w.signed(t, 1, receipts.High)
	path := batch(t, dir, []any{good})
	// An unfinished write means nothing, whatever it holds.
	put(t, dir, ".unfinished-1", []byte("half"))
	l := w.open(t, dir)
	wantState(t, l, 1, Reconciled)

	made := t.TempDir()
	record(t, w.open(t, made), good)
	if names := files(t, made); !slices.Equal(names, []string{filepath.Base(path)}) {
		t.Errorf("Record wrote %v, want %s and no unfinished file", names, filepath.Base(path))
	}
	for name, mode := range map[string]fs.FileMode{
		filepath.Join(made, "receipts"):                      fs.ModeDir | 0o700,
		filepath.Join(made, "receipts", filepath.Base(path)): 0o600,
	} {
		info, err := os.Lstat(name)
		if err != nil || info.Mode() != mode {
			t.Errorf("%s: %v, %v", name, info.Mode(), err)
		}
	}
}

func TestOpenRefusesADamagedLedger(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	good := w.signed(t, 1, receipts.High)
	encoded, err := wire.Encode([]any{good})
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]func(t *testing.T, dir string){
		"the ledger is a file": func(t *testing.T, dir string) {
			if err := os.WriteFile(filepath.Join(dir, "receipts"), nil, 0o600); err != nil {
				t.Fatal(err)
			}
		},
		"the ledger is a link": func(t *testing.T, dir string) {
			if err := os.Symlink(t.TempDir(), filepath.Join(dir, "receipts")); err != nil {
				t.Fatal(err)
			}
		},
		"a file that is no batch": func(t *testing.T, dir string) { put(t, dir, "notes.txt", []byte("x")) },
		"a name without the suffix": func(t *testing.T, dir string) {
			put(t, dir, strings.TrimSuffix(nameOf(t, encoded), ".receipts"), encoded)
		},
		"another name than the content's": func(t *testing.T, dir string) {
			put(t, dir, nameOf(t, []byte("else")), encoded)
		},
		"a batch cut short": func(t *testing.T, dir string) {
			put(t, dir, nameOf(t, encoded), encoded[:len(encoded)-1])
		},
		"an empty file": func(t *testing.T, dir string) { put(t, dir, nameOf(t, nil), nil) },
		"not CBOR":      func(t *testing.T, dir string) { put(t, dir, nameOf(t, []byte{0xff}), []byte{0xff}) },
		"too long": func(t *testing.T, dir string) {
			long := make([]byte, maxBatchSize+1)
			put(t, dir, nameOf(t, long), long)
		},
		"not a list":             func(t *testing.T, dir string) { batch(t, dir, good) },
		"an empty list":          func(t *testing.T, dir string) { batch(t, dir, []any{}) },
		"a list of other things": func(t *testing.T, dir string) { batch(t, dir, []any{good, uint64(1)}) },
		"a directory": func(t *testing.T, dir string) {
			if err := os.MkdirAll(filepath.Join(dir, "receipts", nameOf(t, encoded)), 0o700); err != nil {
				t.Fatal(err)
			}
		},
		"a link to a good batch": func(t *testing.T, dir string) {
			elsewhere := batch(t, t.TempDir(), []any{good})
			put(t, dir, ".keeps-the-directory", nil)
			if err := os.Symlink(elsewhere, filepath.Join(dir, "receipts", nameOf(t, encoded))); err != nil {
				t.Fatal(err)
			}
		},
		"a pipe": func(t *testing.T, dir string) {
			put(t, dir, ".keeps-the-directory", nil)
			if err := syscall.Mkfifo(filepath.Join(dir, "receipts", nameOf(t, encoded)), 0o600); err != nil {
				t.Fatal(err)
			}
		},
	}
	for _, c := range w.refusedCases(t) {
		// A good receipt beside it does not save the batch.
		cases["holds a receipt: "+c.name] = func(t *testing.T, dir string) { batch(t, dir, []any{good, c.envelope}) }
	}
	for name, damage := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			damage(t, dir)
			l, err := Open(dir, w.keys, w.authorizations)
			if !errors.Is(err, ErrInvalid) || l != nil {
				t.Errorf("%v, %v", l, err)
			}
		})
	}
}

// A receipt that no longer verifies is not left out: leaving it out could hide
// a conflict.
func TestOpenAfterTrustChanged(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	dir := t.TempDir()
	record(t, w.open(t, dir), w.signed(t, 1, receipts.High))
	record(t, w.open(t, dir), w.signed(t, 2, receipts.Low))
	without, err := receipts.NewReceiptKeys(receiptstest.Trust(highDrop, w.high), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir, without, w.authorizations); !errors.Is(err, ErrInvalid) {
		t.Errorf("with a key removed: %v", err)
	}
	forgotten := Issued{receiptstest.ID(1): w.issued[receiptstest.ID(1)]}
	_, err = Open(dir, w.keys, func() (Issued, error) { return forgotten, nil })
	if !errors.Is(err, ErrInvalid) {
		t.Errorf("with an authorization gone: %v", err)
	}
}

// What cannot be written is not reported as recorded.
func TestRecordFails(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	good := w.signed(t, 1, receipts.High)
	for name, damage := range map[string]func(t *testing.T, dir string){
		"the state is gone": func(t *testing.T, dir string) {
			if err := os.Remove(dir); err != nil {
				t.Fatal(err)
			}
		},
		"the ledger became a file": func(t *testing.T, dir string) {
			if err := os.WriteFile(filepath.Join(dir, "receipts"), nil, 0o600); err != nil {
				t.Fatal(err)
			}
		},
		"the ledger cannot be written": func(t *testing.T, dir string) {
			ledger := filepath.Join(dir, "receipts")
			if err := os.Mkdir(ledger, 0o500); err != nil {
				t.Fatal(err)
			}
		},
		"other content under the batch's name": func(t *testing.T, dir string) {
			data, err := wire.Encode([]any{good})
			if err != nil {
				t.Fatal(err)
			}
			put(t, dir, nameOf(t, data), []byte("other"))
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			dir := filepath.Join(t.TempDir(), "state")
			if err := os.Mkdir(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			l := w.open(t, dir)
			damage(t, dir)
			verdicts, err := l.Record([][]byte{good})
			if err == nil || verdicts != nil {
				t.Fatalf("%+v, %v", verdicts, err)
			}
			wantState(t, l, 1, AwaitingReceipt)
		})
	}
}

// An authorization issued, and its receipt recorded by another run, while this
// one reads the authorizations: the ledger opens as it was listed, and is not
// taken for damaged.
func TestRecordedWhileOpening(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	dir := t.TempDir()
	record(t, w.open(t, dir), w.signed(t, 2, receipts.Low))
	before := Issued{receiptstest.ID(2): w.issued[receiptstest.ID(2)]}
	l, err := Open(dir, w.keys, func() (Issued, error) {
		record(t, w.open(t, dir), w.signed(t, 1, receipts.High))
		return before, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	wantState(t, l, 2, LowCollected)
	wantState(t, w.open(t, dir), 1, Reconciled)
}

func TestOpenWithoutAuthorizations(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	failure := errors.New("cannot be read")
	l, err := Open(t.TempDir(), w.keys, func() (Issued, error) { return w.issued, failure })
	if l != nil || !errors.Is(err, failure) {
		t.Errorf("%v, %v", l, err)
	}
	if l, err := Open(t.TempDir(), w.keys, nil); l != nil || err == nil {
		t.Errorf("%v, %v", l, err)
	}
}

// A batch of more receipts than a one-byte array length holds is read as it was
// written. There are no more of them, so that the repeated run stays well inside
// go test's time limit.
func TestLargeBatch(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	dir := t.TempDir()
	served := make([][]byte, 300)
	for i := range served {
		served[i] = w.signed(t, 1, receipts.High, func(r *receipts.Receipt) {
			r.ReceivedAt += uint64(i) //nolint:gosec // A small index.
		})
	}
	record(t, w.open(t, dir), served...)
	for _, v := range record(t, w.open(t, dir), served...) {
		if v.New || v.Refused != "" {
			t.Fatalf("%+v", v)
		}
	}
	wantState(t, w.open(t, dir), 1, Reconciled)
}

func TestOpenWithoutAState(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	// A state directory that is not there has no ledger to read; recording in
	// it fails (TestRecordFails). That it exists is the caller's check.
	l := w.open(t, filepath.Join(t.TempDir(), "none"))
	wantState(t, l, 1, AwaitingReceipt)
}

// tree is every file under a directory with what it holds.
func tree(t testing.TB, dir string) map[string]string {
	t.Helper()
	found := map[string]string{}
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := os.ReadFile(path) //nolint:gosec // A file under the test's own directory.
		found[path] = string(data)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return found
}

// RecordEach passes the verdicts that Record returns, in the same order and
// before anything is written, and keeps none itself; the ledger it leaves is
// the same.
func TestRecordEach(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	atLow := w.signed(t, 2, receipts.Low)
	high := w.signed(t, 1, receipts.High)
	bad := w.signed(t, 1, receipts.Low)
	list := [][]byte{bad, atLow, nil, high, atLow}

	want, err := w.open(t, t.TempDir()).Record(list)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	l := w.open(t, dir)
	var got []Verdict
	var positions []int
	err = l.RecordEach(list, func(position int, v Verdict) {
		positions = append(positions, position)
		got = append(got, v)
		if names := files(t, dir); len(names) != 0 {
			t.Errorf("written before the last verdict: %v", names)
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(positions, []int{0, 1, 2, 3, 4}) || !slices.Equal(got, want) {
		t.Errorf("positions %v, verdicts %+v, want %+v", positions, got, want)
	}
	wantState(t, w.open(t, dir), 1, Reconciled)
	wantState(t, w.open(t, dir), 2, LowCollected)
	if names := files(t, dir); len(names) != 1 {
		t.Errorf("one batch for one run, got %v", names)
	}
}
