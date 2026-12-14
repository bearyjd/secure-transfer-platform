package main

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/bearyjd/secure-transfer-platform/internal/audit"
	"github.com/bearyjd/secure-transfer-platform/internal/authorization/wire"
	"github.com/bearyjd/secure-transfer-platform/internal/crypto"
	"github.com/bearyjd/secure-transfer-platform/internal/receipts"
)

func (b *bench) importArguments(inbox string, changes flags) []string {
	return arguments("import", map[string]string{
		"--appliance": b.appliance,
		"--state":     b.state,
		"--inbox":     inbox,
	}, changes)
}

// batch is the bytes of a batch of these envelopes and the name that holds
// them.
func (b *bench) batch(envelopes ...[]byte) (name string, data []byte) {
	b.t.Helper()
	list := make([]any, len(envelopes))
	for i, e := range envelopes {
		list[i] = e
	}
	data, err := wire.Encode(list)
	if err != nil {
		b.t.Fatal(err)
	}
	return digestName(b.t, data), data
}

func digestName(t testing.TB, data []byte) string {
	t.Helper()
	digest, err := crypto.Sum(data)
	if err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(digest[:]) + ".receipts"
}

// inside is what b.tree finds under a directory.
func (b *bench) inside(dir string) map[string]string {
	b.t.Helper()
	found := map[string]string{}
	for path, held := range b.tree() {
		if path == dir || strings.HasPrefix(path, dir+string(os.PathSeparator)) {
			found[path] = held
		}
	}
	return found
}

// line of import: the entries accepted, the entries refused and the names
// that were left alone.
func accepted(position int, x transferred, collection, outcome string) string {
	return acceptedElement(position, x, collection, outcome)
}

func imported(taken, refused []string, ignored int) string {
	return fmt.Sprintf(`{"accepted":[%s],"refused":[%s],"ignored":%d}`,
		strings.Join(taken, ","), strings.Join(refused, ","), ignored)
}

func refusedEntry(position int, code string) string {
	return fmt.Sprintf(`{"position":%d,"code":"%s"}`, position, code)
}

// What sync wrote in an inbox, once imported, stays recorded when the inbox is
// emptied: a compromised sync cannot make CONFLICT read RECONCILED by removing
// what it wrote, and the authoritative state is not the directory it writes.
func TestImportKeepsWhatWasImported(t *testing.T) {
	t.Parallel()
	b := newBench(t)
	x := b.transfer("HIGH")
	auth, inbox := b.state, b.mkdir("inbox")
	// The state sync sees: the authorizations, and its own receipts directory.
	if err := os.CopyFS(filepath.Join(inbox, "issued"), os.DirFS(filepath.Join(auth, "issued"))); err != nil {
		t.Fatal(err)
	}
	b.state = inbox
	other := func(r *receipts.Receipt) { r.CiphertextDigest[0] ^= 1 }
	answered(t, b.sync(serves(b.receipt(x, receipts.High), b.receipt(x, receipts.High, other)), b.syncArguments(nil)),
		exitDone, `{"accepted":[`+acceptedElement(0, x, "HIGH", "COLLECTED")+`,`+
			acceptedElement(1, x, "HIGH", "COLLECTED")+`],"refused":[]}`)
	b.state = auth
	b.wantState(x, audit.AwaitingReceipt)

	got := b.run(b.importArguments(filepath.Join(inbox, "receipts"), nil))
	if got.status != exitDone {
		t.Fatalf("import: %d %q", got.status, got.stderr)
	}
	want := imported([]string{accepted(0, x, "HIGH", "COLLECTED"), accepted(0, x, "HIGH", "COLLECTED")}, nil, 0)
	if got.stdout != want+"\n" {
		t.Errorf("line %q, want %q", got.stdout, want)
	}
	if err := os.RemoveAll(filepath.Join(inbox, "receipts")); err != nil {
		t.Fatal(err)
	}
	b.wantState(x, audit.Conflict)

	// Nothing is left to import, and nothing is lost by running it.
	if err := os.Mkdir(filepath.Join(inbox, "receipts"), 0o700); err != nil {
		t.Fatal(err)
	}
	before := b.inside(auth)
	answered(t, b.run(b.importArguments(filepath.Join(inbox, "receipts"), nil)), exitDone, imported(nil, nil, 0))
	if !mapsEqual(before, b.inside(auth)) {
		t.Error("an empty inbox changed the state")
	}
	b.wantState(x, audit.Conflict)
}

// An inbox that holds a batch of two receipts that conflict, imported again
// after the batch is replaced by one of them, still shows the conflict.
func TestImportAgainAfterTheInboxChanges(t *testing.T) {
	t.Parallel()
	b := newBench(t)
	x := b.transfer("HIGH")
	inbox := b.mkdir("inbox")
	one, two := b.receipt(x, receipts.High), b.receipt(x, receipts.High, func(r *receipts.Receipt) {
		r.ManifestDigest[0] ^= 1
	})
	name, data := b.batch(one, two)
	if err := os.WriteFile(filepath.Join(inbox, name), data, 0o600); err != nil {
		t.Fatal(err)
	}
	b.wantState(x, audit.AwaitingReceipt)
	answered(t, b.run(b.importArguments(inbox, nil)), exitDone,
		imported([]string{accepted(0, x, "HIGH", "COLLECTED"), accepted(0, x, "HIGH", "COLLECTED")}, nil, 0))
	b.wantState(x, audit.Conflict)

	// The same again: nothing is accepted or refused, and no file is made.
	before := b.tree()
	answered(t, b.run(b.importArguments(inbox, nil)), exitDone, imported(nil, nil, 0))
	if !mapsEqual(before, b.tree()) {
		t.Error("an import with nothing new changed a file")
	}

	if err := os.Remove(filepath.Join(inbox, name)); err != nil {
		t.Fatal(err)
	}
	name, data = b.batch(one)
	if err := os.WriteFile(filepath.Join(inbox, name), data, 0o600); err != nil {
		t.Fatal(err)
	}
	answered(t, b.run(b.importArguments(inbox, nil)), exitDone, imported(nil, nil, 0))
	b.wantState(x, audit.Conflict)
}

// Junk, a link, a forged envelope and one good batch: the junk is refused one
// by one, the good batch is recorded, status keeps working, and the inbox is
// byte for byte as it was.
func TestImportRefusesBadEntries(t *testing.T) {
	t.Parallel()
	b := newBench(t)
	x, waiting := b.transfer("HIGH"), b.transfer("HIGH")
	inbox := b.mkdir("inbox")
	put := func(name string, data []byte) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(inbox, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	goodName, goodData := b.batch(b.receipt(x, receipts.High))
	put(goodName, goodData)
	forged := b.receipt(waiting, receipts.High)
	forged[len(forged)-1] ^= 1
	forgedName, forgedData := b.batch(b.receipt(waiting, receipts.High), forged)
	put(forgedName, forgedData)

	want := map[string]string{goodName: "", forgedName: "BAD_SIGNATURE"}
	junk := digestName(t, []byte("what the name says"))
	put(junk, []byte("junk"))
	want[junk] = "ENTRY_DIGEST"
	notDigest := "a-batch.receipts"
	put(notDigest, goodData)
	want[notDigest] = "ENTRY_NAME"
	elsewhere := digestName(t, []byte("elsewhere"))
	put(elsewhere, goodData)
	want[elsewhere] = "ENTRY_DIGEST"
	linked := digestName(t, []byte("linked"))
	target := b.write("outside", goodData)
	if err := os.Symlink(target, filepath.Join(inbox, linked)); err != nil {
		t.Fatal(err)
	}
	want[linked] = "ENTRY_NOT_REGULAR"
	directory := digestName(t, []byte("directory"))
	if err := os.Mkdir(filepath.Join(inbox, directory), 0o700); err != nil {
		t.Fatal(err)
	}
	want[directory] = "ENTRY_NOT_REGULAR"
	put(".unfinished-1", []byte("half a batch"))

	var acceptedLines, refusedLines []string
	for position, name := range slices.Sorted(maps.Keys(want)) {
		if want[name] == "" {
			acceptedLines = append(acceptedLines, accepted(position, x, "HIGH", "COLLECTED"))
		} else {
			refusedLines = append(refusedLines, refusedEntry(position, want[name]))
		}
	}
	before := b.inside(inbox)
	answered(t, b.run(b.importArguments(inbox, nil)), exitRefused, imported(acceptedLines, refusedLines, 1))
	b.wantState(x, audit.Reconciled)
	// A batch that fails in one receipt is not kept in part.
	b.wantState(waiting, audit.AwaitingReceipt)
	if !mapsEqual(before, b.inside(inbox)) {
		t.Error("the inbox was changed")
	}
	// What was refused is refused again, and what was taken is not taken twice.
	answered(t, b.run(b.importArguments(inbox, nil)), exitRefused,
		imported(nil, refusedLines, 1))
}

// 256 entries are read; the next is refused with INBOX_LIMIT and nothing after
// it is looked at, even a good batch.
func TestImportLimits(t *testing.T) {
	t.Parallel()
	b := newBench(t)
	x := b.transfer("HIGH")
	inbox := b.mkdir("inbox")
	var refusedLines []string
	for i := range audit.MaxInboxEntries {
		name := fmt.Sprintf("%064x.receipts", i)
		if err := os.WriteFile(filepath.Join(inbox, name), nil, 0o600); err != nil {
			t.Fatal(err)
		}
		refusedLines = append(refusedLines, refusedEntry(i, "ENTRY_DIGEST"))
	}
	goodName, goodData := b.batch(b.receipt(x, receipts.High))
	if goodName <= fmt.Sprintf("%064x.receipts", audit.MaxInboxEntries) {
		t.Fatal("the good batch is not last")
	}
	if err := os.WriteFile(filepath.Join(inbox, goodName), goodData, 0o600); err != nil {
		t.Fatal(err)
	}
	refusedLines = append(refusedLines, refusedEntry(audit.MaxInboxEntries, "INBOX_LIMIT"))
	answered(t, b.run(b.importArguments(inbox, nil)), exitRefused, imported(nil, refusedLines, 0))
	b.wantState(x, audit.AwaitingReceipt)

	// One entry fewer than the limit and the good batch is read.
	if err := os.Remove(filepath.Join(inbox, fmt.Sprintf("%064x.receipts", 0))); err != nil {
		t.Fatal(err)
	}
	got := b.run(b.importArguments(inbox, nil))
	if got.status != exitRefused || !strings.Contains(got.stdout, accepted(audit.MaxInboxEntries-1, x, "HIGH", "COLLECTED")) ||
		strings.Contains(got.stdout, "INBOX_LIMIT") {
		t.Errorf("%d %q", got.status, got.stdout)
	}
	b.wantState(x, audit.Reconciled)
}

func TestImportRefusesAWholeRun(t *testing.T) {
	t.Parallel()
	b := newBench(t)
	x := b.transfer("HIGH")
	inbox := b.mkdir("inbox")
	name, data := b.batch(b.receipt(x, receipts.High))
	if err := os.WriteFile(filepath.Join(inbox, name), data, 0o600); err != nil {
		t.Fatal(err)
	}
	file := b.write("a-file", nil)
	gone := b.path("gone")
	if err := os.Symlink(inbox, b.path("inbox-link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(b.state, b.path("state-link")); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		changes flags
		code    string
	}{
		"no appliance file":       {flags{"--appliance": &gone}, "CONFIG_INVALID"},
		"no state":                {flags{"--state": &gone}, "STATE_UNAVAILABLE"},
		"a state that is a file":  {flags{"--state": &file}, "STATE_UNAVAILABLE"},
		"a state that is a link":  {flags{"--state": value(b.path("state-link"))}, "STATE_UNAVAILABLE"},
		"no inbox":                {flags{"--inbox": &gone}, "STATE_UNAVAILABLE"},
		"an inbox that is a file": {flags{"--inbox": &file}, "STATE_UNAVAILABLE"},
		"an inbox that is a link": {flags{"--inbox": value(b.path("inbox-link"))}, "STATE_UNAVAILABLE"},
	} {
		t.Run(name, func(t *testing.T) {
			b.refused(b.importArguments(inbox, c.changes), c.code)
		})
	}
	b.wantState(x, audit.AwaitingReceipt)

	// A state that does not verify is refused before the inbox is read.
	if err := os.MkdirAll(filepath.Join(b.state, "receipts"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(b.state, "receipts", "junk"), []byte("junk"), 0o600); err != nil {
		t.Fatal(err)
	}
	b.refused(b.importArguments(inbox, nil), "STATE_INVALID")

	for _, args := range [][]string{
		{"import"},
		{"import", "--appliance", b.appliance, "--state", b.state},
		{"import", "--appliance", b.appliance, "--state", b.state, "--inbox", inbox, "--now", "1"},
		{"import", "--appliance", b.appliance, "--state", b.state, "--inbox", ""},
	} {
		if r := b.run(args); r.status != exitUsage || r.stdout != "" {
			t.Errorf("%q: %+v", args, r)
		}
	}
}

// A link is a link however its name is written: a trailing separator or a final
// "." element makes the system follow it, and the rule of section 9.4 must hold
// all the same. Nothing is changed, and nothing behind the link is read.
func TestImportRefusesALinkWrittenWithAnEnding(t *testing.T) {
	t.Parallel()
	b := newBench(t)
	x := b.transfer("HIGH")
	inbox := b.mkdir("inbox")
	name, data := b.batch(b.receipt(x, receipts.High))
	if err := os.WriteFile(filepath.Join(inbox, name), data, 0o600); err != nil {
		t.Fatal(err)
	}
	inboxLink, stateLink := b.path("inbox-link"), b.path("state-link")
	if err := os.Symlink(inbox, inboxLink); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(b.state, stateLink); err != nil {
		t.Fatal(err)
	}
	sep := string(os.PathSeparator)
	for _, ending := range []string{sep, sep + ".", sep + sep, sep + "." + sep, sep + "." + sep + "."} {
		t.Run("inbox "+ending, func(t *testing.T) {
			b.refused(b.importArguments(inbox, flags{"--inbox": value(inboxLink + ending)}), "STATE_UNAVAILABLE")
		})
		t.Run("state "+ending, func(t *testing.T) {
			b.refused(b.importArguments(inbox, flags{"--state": value(stateLink + ending)}), "STATE_UNAVAILABLE")
		})
	}
	b.wantState(x, audit.AwaitingReceipt)

	// The real directories, written with such an ending, are accepted.
	got := b.run(b.importArguments(inbox, flags{"--inbox": value(inbox + sep + "."), "--state": value(b.state + sep)}))
	if got.status != exitDone {
		t.Fatalf("import: %d %q", got.status, got.stderr)
	}
	b.wantState(x, audit.Reconciled)
}

// A run that takes in more receipts than the line can list records them all,
// lists as many as fit, and says how many it left out: it neither exits with a
// fault nor prints nothing for work that is done. The exit status is the one
// of any run: 0, since nothing was refused. The line is limited to 32 KiB,
// not 1 MiB, so that the case does not need thousands of signatures checked
// again by every run.
func TestImportOfMoreReceiptsThanTheLineHolds(t *testing.T) {
	t.Parallel()
	b := newBench(t)
	x := b.transfer("HIGH")
	inbox := b.mkdir("inbox")
	// Each element of accepted is over 100 bytes: these cannot fit in 32 KiB
	// less the room that refused may take.
	const total, limit = 300, 32 << 10
	envelopes := make([][]byte, total)
	for i := range uint64(total) {
		envelopes[i] = b.receipt(x, receipts.High, func(r *receipts.Receipt) { r.ReceivedAt -= i })
	}
	name, data := b.batch(envelopes...)
	if err := os.WriteFile(filepath.Join(inbox, name), data, 0o600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	env := environment{stdout: &stdout, stderr: &stderr, now: func() time.Time { return time.Unix(now, 0) }, random: b.random, lineLimit: limit}
	status := run(b.importArguments(inbox, nil), env)
	got := result{status, stdout.String(), stderr.String()}
	if got.status != exitDone || got.stderr != "" {
		t.Fatalf("status %d, stderr %q", got.status, got.stderr)
	}
	if len(got.stdout) >= limit {
		t.Fatalf("a line of %d bytes", len(got.stdout))
	}
	line := line(t, got, exitDone, "accepted", "refused", "ignored", "accepted_omitted")
	listed, ok := line["accepted"].([]any)
	if !ok || len(listed) == 0 || len(listed) >= total {
		t.Fatalf("%d elements listed", len(listed))
	}
	if left := fmt.Sprint(line["accepted_omitted"]); left != fmt.Sprint(total-len(listed)) {
		t.Errorf("%d listed, %d recorded, %v left out", len(listed), total, left)
	}
	// What fits is listed: a line within the room that refused may take of the limit.
	if len(got.stdout) < limit-20<<10 {
		t.Errorf("a line of %d bytes with %d of %d listed", len(got.stdout), len(listed), total)
	}
	if want := acceptedElement(0, x, "HIGH", "COLLECTED"); !strings.Contains(got.stdout, want) {
		t.Errorf("no element %s", want)
	}
	b.wantState(x, audit.Reconciled)

	// All were recorded, so none is taken again, and the line is the usual one.
	answered(t, b.run(b.importArguments(inbox, nil)), exitDone, imported(nil, nil, 0))

	// A line that is within the limit has the three members and no more.
	stdout.Reset()
	env.lineLimit = 0
	other := b.mkdir("other")
	if status := run(b.importArguments(other, nil), env); status != exitDone || stdout.String() != imported(nil, nil, 0)+"\n" {
		t.Errorf("status %d, line %q", status, stdout.String())
	}
}

// Import reads, and does not write, the inbox, so an inbox it cannot write is
// read as well.
func TestImportNeedsNoWriteToTheInbox(t *testing.T) {
	t.Parallel()
	b := newBench(t)
	x := b.transfer("HIGH")
	inbox := b.mkdir("inbox")
	name, data := b.batch(b.receipt(x, receipts.High))
	if err := os.WriteFile(filepath.Join(inbox, name), data, 0o400); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(inbox, 0o500); err != nil { //nolint:gosec // A directory, made unwritable.
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(inbox, 0o700) }) //nolint:gosec // A directory, made writable again.
	answered(t, b.run(b.importArguments(inbox, nil)), exitDone, imported([]string{accepted(0, x, "HIGH", "COLLECTED")}, nil, 0))
	b.wantState(x, audit.Reconciled)
}

// Sync writes new files in the receipts directory and nothing else: it works
// where every other part of the state can only be read.
func TestSyncWritesOnlyItsReceipts(t *testing.T) {
	t.Parallel()
	b := newBench(t)
	x := b.transfer("HIGH")
	if err := os.Mkdir(filepath.Join(b.state, "receipts"), 0o700); err != nil {
		t.Fatal(err)
	}
	readOnly := []string{b.state, filepath.Join(b.state, "issued")}
	records, err := os.ReadDir(filepath.Join(b.state, "issued"))
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range records {
		readOnly = append(readOnly, filepath.Join(b.state, "issued", r.Name()))
	}
	for _, path := range slices.Backward(readOnly) {
		mode := os.FileMode(0o400)
		if info, err := os.Stat(path); err == nil && info.IsDir() {
			mode = 0o500
		}
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		for _, path := range readOnly {
			_ = os.Chmod(path, 0o700) //nolint:gosec // Directories and files, made writable again.
		}
	})
	before := b.tree()
	answered(t, b.sync(serves(b.receipt(x, receipts.High)), b.syncArguments(nil)), exitDone,
		`{"accepted":[`+acceptedElement(0, x, "HIGH", "COLLECTED")+`],"refused":[]}`)
	b.wantState(x, audit.Reconciled)
	for path, held := range b.tree() {
		if old, was := before[path]; was && old != held {
			t.Errorf("%s changed", path)
		}
		if _, was := before[path]; !was && filepath.Dir(path) != filepath.Join(b.state, "receipts") {
			t.Errorf("%s is new", path)
		}
	}
}

// A name in a file or a directory of the state that makes a run fault is shown
// without a byte that a terminal acts on, and a fault is one line.
func TestStateErrorsQuoteNames(t *testing.T) {
	t.Parallel()
	hostile := "a\x1b[2K\nFORGED.receipts"
	b := newBench(t)
	b.transfer("HIGH")
	b.mkdir("state/receipts")
	// A file that cannot be read, in the ledger.
	unreadable := filepath.Join(b.state, "receipts", hostile)
	if err := os.WriteFile(unreadable, nil, 0); err != nil {
		t.Fatal(err)
	}
	inbox := b.mkdir("inbox")
	for name, c := range map[string]struct {
		args []string
		sync bool
	}{
		"status":            {b.statusArguments(nil), false},
		"sync":              {b.syncArguments(nil), true},
		"import":            {b.importArguments(inbox, nil), false},
		"a state named so":  {b.statusArguments(flags{"--state": value(b.path("no\x1b[2K\nsuch"))}), false},
		"an inbox named so": {b.importArguments(b.path("no\x1b[2K\nsuch"), flags{"--state": value(b.dir)}), false},
	} {
		got := b.run(c.args)
		if c.sync {
			got = b.sync(serves(), c.args)
		}
		if got.status == exitDone || bytes.IndexFunc([]byte(got.stderr), func(r rune) bool {
			return r < 0x20 && r != '\n' || r == 0x7f
		}) >= 0 || strings.Count(got.stderr, "\n") != 1 || !strings.HasSuffix(got.stderr, "\n") {
			t.Errorf("%s: status %d, stderr %q", name, got.status, got.stderr)
		}
	}
}
