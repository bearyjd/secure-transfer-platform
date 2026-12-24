package storage

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

const otherID = "01a21e97-e201-7b1b-aa7e-000000000001"

// numbered is a package whose digest and bytes are its number's, of size bytes.
func numbered(role Role, id string, n, size int) Package {
	return Package{
		TransferID: id, Role: role, Bytes: bytes.Repeat([]byte{byte(n)}, size), //nolint:gosec // A small number.
		Digest: fmt.Sprintf("%064x", n), Manifest: manifestA,
	}
}

// inspectAll reads the receipts of these tests with their role and outcome:
// id, outcome, manifest, role and a note.
func inspectAll(envelope []byte) (Receipt, error) {
	r, err := inspect(envelope)
	parts := strings.Fields(string(envelope))
	if err != nil || len(parts) < 4 {
		return Receipt{}, errors.Join(errors.New("not a receipt"), err)
	}
	r.Outcome = map[string]Outcome{
		"collected": Collected, "duplicate": Duplicate, "conflict": Conflict, "mismatch": Mismatch,
	}[parts[1]]
	if parts[3] == Promoted.String() {
		r.Role = Promoted
	}
	return r, nil
}

func openWith(t *testing.T, dir string, change func(*Limits)) *Store {
	t.Helper()
	s, err := Open(dir, inspectAll)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	if change != nil {
		change(&s.Limits)
	}
	return s
}

func note(p Package, n int) string { return fmt.Sprintf("%s %d", p.Role, n) }

func mismatch(s *Store, p Package, n int) error {
	return s.Hold(p, []byte(p.TransferID+" mismatch "+p.Manifest+" "+note(p, n)))
}

func want(t *testing.T, what string, got, wanted error) {
	t.Helper()
	if !errors.Is(got, wanted) || (wanted == nil && got != nil) {
		t.Fatalf("%s: %v, want %v", what, got, wanted)
	}
}

func inDir(t *testing.T, s *Store, dir string, n int) {
	t.Helper()
	names, err := list(filepath.Join(s.dir, dir))
	if err != nil || len(names) != n {
		t.Fatalf("%s holds %d, %v; want %d", dir, len(names), err, n)
	}
}

func TestHeldPerTransferIsLimited(t *testing.T) {
	dir := t.TempDir()
	s := openWith(t, dir, nil)
	for n := 1; n <= 4; n++ {
		want(t, "one of the first", mismatch(s, numbered(Direct, testID, n, 10), n), nil)
	}
	for round := range 2 {
		want(t, "one more", mismatch(s, numbered(Direct, testID, 5, 10), 5), ErrLimit)
		inDir(t, s, heldDir, 4)
		count(t, s, "", 4+round)
		want(t, "one that is held", mismatch(s, numbered(Direct, testID, 4, 10), 40+round), nil)
		inDir(t, s, heldDir, 4)
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
		s = openWith(t, dir, nil)
	}
	want(t, "another transfer", mismatch(s, numbered(Direct, otherID, 6, 10), 6), nil)
	want(t, "the other role", mismatch(s, numbered(Promoted, testID, 7, 10), 7), nil)
	// The good package is collected, and only then is another in conflict.
	good := numbered(Direct, testID, 8, 10)
	commit(t, s, good, note(good, 8), Collected)
	bad := numbered(Direct, testID, 9, 10)
	bad.Manifest = manifestB
	asked := false
	_, _, err := s.Commit(bad, func(Outcome) ([]byte, error) { asked = true; return []byte("receipt"), nil })
	want(t, "a conflict", err, ErrLimit)
	if asked {
		t.Error("a receipt was signed for what is not held")
	}
	bad.Role = Promoted
	commit(t, s, bad, note(bad, 9), Conflict)
	commit(t, s, good, note(good, 10), Duplicate)
}

func TestHeldBytesAreLimited(t *testing.T) {
	dir := t.TempDir()
	small := func(l *Limits) { l.HeldBytes = 100 }
	s := openWith(t, dir, small)
	id := func(n int) string { return fmt.Sprintf("01a21e97-e201-7b1b-aa7e-%012d", n) }
	want(t, "60 of 100", mismatch(s, numbered(Direct, id(1), 1, 60), 1), nil)
	want(t, "101 of 100", mismatch(s, numbered(Direct, id(2), 2, 41), 2), ErrLimit)
	want(t, "exactly 100", mismatch(s, numbered(Direct, id(3), 3, 40), 3), nil)
	for range 2 {
		want(t, "one byte more", mismatch(s, numbered(Direct, id(4), 4, 1), 4), ErrLimit)
		want(t, "the same again", mismatch(s, numbered(Direct, id(1), 1, 60), 1), nil)
		want(t, "too much for the other role", mismatch(s, numbered(Promoted, id(5), 5, 101), 5), ErrLimit)
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
		s = openWith(t, dir, small)
	}
	want(t, "the other role", mismatch(s, numbered(Promoted, id(5), 5, 100), 5), nil)
	good := numbered(Direct, id(6), 6, 1000)
	commit(t, s, good, note(good, 6), Collected)
}

// Receipts that say the same are kept up to the limit; the outcome stays the
// same after that, and what no receipt says yet always gets one.
func TestSameReceiptsAreLimited(t *testing.T) {
	dir := t.TempDir()
	three := func(l *Limits) { l.SameReceipts = 3 }
	s := openWith(t, dir, three)
	good, bad := numbered(Direct, testID, 1, 10), numbered(Direct, testID, 2, 10)
	bad.Manifest = manifestB
	collected := commit(t, s, good, note(good, 0), Collected)
	for n := range 5 {
		if got := commit(t, s, good, note(good, n), Duplicate); !bytes.Equal(got, collected) {
			t.Error("a duplicate does not return the COLLECTED receipt")
		}
		commit(t, s, bad, note(bad, n), Conflict)
	}
	count(t, s, "", 1+3+3)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = openWith(t, dir, three)
	commit(t, s, good, note(good, 6), Duplicate)
	commit(t, s, bad, note(bad, 6), Conflict)
	count(t, s, "", 7)
	want(t, "a mismatch", mismatch(s, numbered(Direct, testID, 3, 10), 7), nil)
	count(t, s, "", 8)
	good.Role = Promoted
	commit(t, s, good, note(good, 8), Duplicate)
	count(t, s, "", 9)
	next := numbered(Direct, otherID, 4, 10)
	commit(t, s, next, note(next, 9), Collected)
	count(t, s, "", 10)
}

func TestAuditsAreLimited(t *testing.T) {
	dir := t.TempDir()
	three := func(l *Limits) { l.Audits = 3 }
	var numbers []uint64
	build := func(n uint64) ([]byte, error) { numbers = append(numbers, n); return []byte("event"), nil }
	s := openWith(t, dir, three)
	for _, role := range []Role{Direct, Promoted, Direct, Direct} {
		want(t, "a record", s.Audit(role, build), nil)
	}
	for range 2 {
		want(t, "a record too many", s.Audit(Direct, build), ErrLimit)
		want(t, "a record of the other role", s.Audit(Promoted, build), nil)
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
		s = openWith(t, dir, three)
	}
	want(t, "the other role at its limit", s.Audit(Promoted, build), ErrLimit)
	inDir(t, s, auditDir, 6)
	if fmt.Sprint(numbers) != "[1 2 3 4 5 6]" {
		t.Errorf("the records are numbered %v", numbers)
	}
}

// After a restart the records of promotion still do not count for the gateway.
func TestPromotionsAuditsDoNotCountForTheGatewayAfterARestart(t *testing.T) {
	dir := t.TempDir()
	two := func(l *Limits) { l.Audits = 2 }
	build := func(uint64) ([]byte, error) { return []byte("event"), nil }
	s := openWith(t, dir, two)
	for range 2 {
		want(t, "a record of promotion", s.Audit(Promoted, build), nil)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = openWith(t, dir, two)
	want(t, "promotion at its limit", s.Audit(Promoted, build), ErrLimit)
	for range 2 {
		want(t, "a record of the gateway", s.Audit(Direct, build), nil)
	}
	want(t, "the gateway at its limit", s.Audit(Direct, build), ErrLimit)
}

func TestLimitsHoldUnderUploadsAtOnce(t *testing.T) {
	s := openWith(t, t.TempDir(), nil)
	var wait sync.WaitGroup
	results := make(chan error, 32)
	for n := 1; n <= 32; n++ {
		wait.Add(1)
		go func() {
			defer wait.Done()
			results <- mismatch(s, numbered(Direct, testID, n, 10), n)
		}()
	}
	wait.Wait()
	close(results)
	refused := 0
	for err := range results {
		if errors.Is(err, ErrLimit) {
			refused++
		} else if err != nil {
			t.Error(err)
		}
	}
	if refused != 28 {
		t.Errorf("%d of 32 were refused, want 28", refused)
	}
	inDir(t, s, heldDir, 4)
}

// A kill between the name in held-by/ and the package leaves the name: it
// counts, and the package can still be held under it.
func TestAnAnnouncedPackageCounts(t *testing.T) {
	dir := t.TempDir()
	s := openWith(t, dir, nil)
	path := filepath.Join(dir, heldDir)
	if err := os.Chmod(path, 0o500); err != nil { //nolint:gosec // A directory, made unwritable.
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(path, dirMode) })
	if err := mismatch(s, numbered(Direct, testID, 1, 60), 1); err == nil || errors.Is(err, ErrLimit) {
		t.Fatalf("held in an unwritable directory: %v", err)
	}
	if err := errors.Join(os.Chmod(path, dirMode), s.Close()); err != nil {
		t.Fatal(err)
	}
	s = openWith(t, dir, func(l *Limits) { l.HeldPerTransfer, l.HeldBytes = 1, 60 })
	want(t, "another package", mismatch(s, numbered(Direct, testID, 2, 10), 2), ErrLimit)
	want(t, "the announced one, too large", mismatch(s, numbered(Direct, testID, 1, 61), 1), ErrLimit)
	want(t, "the announced one", mismatch(s, numbered(Direct, testID, 1, 60), 1), nil)
	held(t, s, numbered(Direct, testID, 1, 60))
	inDir(t, s, heldByDir, 1)
}

// What was held before there were limits is not known to be of one role: it
// counts for both, and is kept.
func TestHeldBeforeThereWereLimits(t *testing.T) {
	dir := t.TempDir()
	s := openWith(t, dir, nil)
	old := numbered(Direct, testID, 1, 60)
	if err := errors.Join(os.WriteFile(s.heldPath(old.Digest), old.Bytes, fileMode), s.Close()); err != nil {
		t.Fatal(err)
	}
	s = openWith(t, dir, func(l *Limits) { l.HeldBytes = 100 })
	for _, role := range []Role{Direct, Promoted} {
		want(t, "over the rest", mismatch(s, numbered(role, otherID, 2, 41), 2), ErrLimit)
	}
	want(t, "the rest", mismatch(s, numbered(Direct, otherID, 3, 40), 3), nil)
	want(t, "the rest of the other role", mismatch(s, numbered(Promoted, otherID, 4, 40), 4), nil)
	held(t, s, old)
}

func TestAStrangerAmongTheHeldIsRefused(t *testing.T) {
	digest := strings.Repeat("1", 64)
	for _, name := range []string{
		"notes", "other." + testID + "." + digest, "direct." + testID + "." + digest + "0",
		"direct." + strings.Repeat("0", 36) + "." + digest,
	} {
		dir := t.TempDir()
		s := openWith(t, dir, nil)
		if err := errors.Join(os.WriteFile(filepath.Join(dir, heldByDir, name), nil, fileMode), s.Close()); err != nil {
			t.Fatal(err)
		}
		if s, err := Open(dir, inspectAll); err == nil {
			_ = s.Close()
			t.Errorf("a state with %q was opened", name)
		}
	}
}

// A package that is held again takes no more of the limit, and after a restart
// what each role holds still counts for that role alone.
func TestHeldBytesAreCountedOncePerRole(t *testing.T) {
	dir := t.TempDir()
	small := func(l *Limits) { l.HeldBytes, l.HeldPerTransfer = 100, 2 }
	s := openWith(t, dir, small)
	for n := range 3 {
		want(t, "the same package", mismatch(s, numbered(Promoted, testID, 1, 60), n), nil)
	}
	want(t, "the rest", mismatch(s, numbered(Promoted, testID, 2, 40), 3), nil)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s = openWith(t, dir, small)
	want(t, "a third of the transfer", mismatch(s, numbered(Promoted, testID, 3, 1), 4), ErrLimit)
	want(t, "over the bytes", mismatch(s, numbered(Promoted, otherID, 4, 1), 5), ErrLimit)
	want(t, "the other role, all of its own", mismatch(s, numbered(Direct, testID, 5, 100), 6), nil)
	want(t, "the same package after the restart", mismatch(s, numbered(Promoted, testID, 1, 60), 7), nil)
	want(t, "over the bytes still", mismatch(s, numbered(Promoted, otherID, 4, 1), 8), ErrLimit)
}
