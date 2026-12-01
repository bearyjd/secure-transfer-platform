package queue

// A run changes the disk only through the methods of durable.go, which tell
// before each operation (durable_test.go holds the package to that). These
// tests stop a run there, as a kill would, before one operation after another,
// and complete it. They do not stop inside the adapter's one call, whose states
// recovery_test.go makes by hand, and they show nothing of a loss of power:
// what was written and not synced stays.

import (
	"bytes"
	"context"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// end is what a gateway has to come to from a scene, however it was stopped.
type end struct {
	listing Listing
	// mayRepeat are quarantine entries that each stopped run may record once
	// more.
	mayRepeat []Quarantined
	// content is what the gateway has to go on holding, in the spool or in the
	// state directory.
	content [][]byte
}

// scene arranges a gateway with work to do.
type scene struct {
	name    string
	arrange func(b *bench) end
	// again also stops the run that completes a stopped one.
	again bool
}

func overwrite(b *bench, p pack, content []byte) {
	b.t.Helper()
	b.must(os.WriteFile(b.state(packagePath(p.id)), content, 0o600))
}

func flipped(data []byte) []byte {
	out := bytes.Clone(data)
	out[len(out)-1] ^= 1
	return out
}

// damagedQueue is a queued package whose file holds other bytes, with or without
// a good copy in the spool.
func damagedQueue(content func(pack) []byte, copyAtHand bool) func(b *bench) end {
	return func(b *bench) end {
		p := queuedPackage(b, 1)
		damaged := content(p)
		overwrite(b, p, damaged)
		want := end{
			listing: Listing{Quarantined: quarantined(p.name(), CodeQueueCorrupt)},
			content: [][]byte{damaged},
		}
		if copyAtHand {
			b.send(p)
			want.listing.Acknowledged = b.summaries(p)
			want.content = append(want.content, p.bytes)
		}
		return want
	}
}

// goneFromQueue is a queued package whose file is not there.
func goneFromQueue(copyAtHand bool) func(b *bench) end {
	return func(b *bench) end {
		p := queuedPackage(b, 1)
		b.must(os.Remove(b.state(packagePath(p.id))))
		gone := quarantined(p.name(), CodeQueueCorrupt)
		want := end{listing: Listing{Quarantined: gone}, mayRepeat: gone}
		if copyAtHand {
			b.send(p)
			want.listing.Acknowledged = b.summaries(p)
			want.content = [][]byte{p.bytes}
		}
		return want
	}
}

func scenes() []scene {
	return []scene{
		{name: "a first run", arrange: func(b *bench) end {
			p := b.good(1)
			b.send(p)
			b.place("bad-one", []byte("first"))
			return end{
				listing: Listing{Acknowledged: b.summaries(p), Quarantined: quarantined("bad-one", CodeBadName)},
				content: [][]byte{p.bytes, []byte("first")},
			}
		}},
		{name: "every kind of entry", arrange: func(b *bench) end {
			same, other := b.good(1), b.good(2)
			b.drop.answer = away
			b.send(same, other)
			b.run()
			b.drop.took()
			b.drop.answer = nil
			changed := b.make(spec{number: 2, body: "other"})
			one, two := b.good(3), b.good(4)
			empty, wrong, junk := b.good(5), b.make(spec{number: 6, route: "LOW"}), b.good(7)
			large, folder := b.good(8), b.good(9)
			b.send(same, changed, one, two, wrong)
			b.place(empty.name(), nil)
			b.place(junk.name(), []byte("no package"))
			over := make([]byte, testLimit+1)
			b.place(large.name(), over)
			b.must(os.Mkdir(filepath.Join(b.config.Spool, folder.name()), 0o700))
			b.place("bad-one", []byte("first"))
			b.place("bad-two", []byte("second"))
			return end{
				listing: Listing{
					Acknowledged: b.summaries(same, other, one, two),
					Quarantined: inOrder(
						Quarantined{changed.name(), CodeConflict}, Quarantined{empty.name(), CodePackageEmpty},
						Quarantined{wrong.name(), CodeWrongRoute}, Quarantined{junk.name(), "MALFORMED"},
						Quarantined{large.name(), CodePackageOverLimit}, Quarantined{folder.name(), CodeNotRegular},
						Quarantined{"bad-one", CodeBadName}, Quarantined{"bad-two", CodeBadName},
					),
				},
				content: [][]byte{
					same.bytes, other.bytes, changed.bytes, one.bytes, two.bytes, wrong.bytes,
					[]byte("no package"), over, []byte("first"), []byte("second"),
				},
			}
		}},
		{
			name:    "a queued file with a changed byte",
			arrange: damagedQueue(func(p pack) []byte { return flipped(p.bytes) }, false),
		},
		{
			name:    "a queued file that is something else",
			arrange: damagedQueue(func(pack) []byte { return []byte("damaged") }, false),
		},
		{
			name:    "a queued file with a changed byte and a good copy",
			arrange: damagedQueue(func(p pack) []byte { return flipped(p.bytes) }, true),
		},
		{
			name: "a queued file that is something else and a good copy", again: true,
			arrange: damagedQueue(func(pack) []byte { return []byte("damaged") }, true),
		},
		{name: "a queued file that is gone", arrange: goneFromQueue(false)},
		{name: "a queued file that is gone and a good copy", again: true, arrange: goneFromQueue(true)},
		{name: "a package over a limit since lowered", arrange: func(b *bench) end {
			large := b.make(spec{number: 1, body: strings.Repeat("x", 600)})
			small := b.good(2)
			b.drop.answer = away
			b.send(large, small)
			b.run()
			b.drop.took()
			b.drop.answer = nil
			b.config.MaxPackageSize = uint64(len(large.bytes) - 1) //nolint:gosec // Over 600.
			return end{
				listing: Listing{
					Acknowledged: b.summaries(small),
					Quarantined:  quarantined(large.name(), CodePackageOverLimit),
				},
				content: [][]byte{large.bytes, small.bytes},
			}
		}},
		{name: "answers that hold and a receiver that is away", arrange: func(b *bench) end {
			held, waiting := b.good(1), b.good(2)
			b.drop.answer = func(id, digest string) (*http.Response, error) {
				if id == held.id {
					return reply(409, quarantineAnswer(CodeInconsistent, id, digest)), nil
				}
				return away(id, digest)
			}
			b.send(held, waiting)
			return end{
				listing: Listing{Queued: b.summaries(waiting), Held: b.coded(CodeInconsistent, held)},
				content: [][]byte{held.bytes, waiting.bytes},
			}
		}},
	}
}

// stage is a scene arranged on a gateway of its own, which fails the test if an
// upload is of a package that is not recorded as queued: one never recorded, or
// one whose answer is.
func stage(t *testing.T, s scene) (*bench, end) {
	t.Helper()
	b := newBench(t)
	want := s.arrange(b)
	b.drop.take = func(id string) {
		queued := b.listing().Queued
		if !slices.ContainsFunc(queued, func(p Package) bool { return p.TransferID == id }) {
			t.Fatalf("%s was sent and is not recorded as queued", id)
		}
	}
	return b, want
}

// killBefore runs the gateway and stops it, as a kill would, before the nth
// operation that changes the disk. It returns that operation, or nothing if the
// run ended first.
func (b *bench) killBefore(n int) (operation string) {
	b.t.Helper()
	config := b.config
	count := 0
	config.before = func(next string) {
		// Nothing follows a kill, not even from a deferred call.
		if count++; count >= n {
			if count == n {
				operation = next
			}
			panic(killed{})
		}
	}
	defer func() {
		if r := recover(); r != nil {
			if _, ok := r.(killed); !ok {
				panic(r)
			}
		}
	}()
	_, err := Run(context.Background(), config)
	b.must(err)
	return ""
}

// holds fails unless every one of the contents is in a file of the spool or of
// the state directory.
func (b *bench) holds(label string, contents [][]byte) {
	b.t.Helper()
	var files [][]byte
	for _, dir := range []string{b.config.Spool, b.config.State} {
		b.must(filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
			if err != nil || !d.Type().IsRegular() {
				return err
			}
			data, err := os.ReadFile(path) //nolint:gosec // The test's own directory.
			files = append(files, data)
			return err
		}))
	}
	for i, content := range contents {
		if !slices.ContainsFunc(files, func(f []byte) bool { return bytes.Equal(f, content) }) {
			b.t.Fatalf("%s: content %d of %d bytes is held nowhere", label, i, len(content))
		}
	}
}

// withoutRepeats drops up to most of the occurrences of the entry after its
// first.
func withoutRepeats(entries []Quarantined, entry Quarantined, most int) []Quarantined {
	kept := []Quarantined{}
	found := 0
	for _, q := range entries {
		if q == entry {
			if found++; found > 1 && found <= most+1 {
				continue
			}
		}
		kept = append(kept, q)
	}
	return kept
}

// complete runs the gateway after the kills and checks what it came to.
func (b *bench) complete(label string, kills int, want end) {
	b.t.Helper()
	// What the kill left can be read, and holds everything.
	b.listing()
	b.holds(label+", at the kill", want.content)
	for range 2 {
		if _, err := Run(context.Background(), b.config); err != nil {
			b.t.Fatalf("%s: %v", label, err)
		}
	}
	got := b.listing()
	for _, entry := range want.mayRepeat {
		got.Quarantined = withoutRepeats(got.Quarantined, entry, kills)
	}
	full := Listing{Queued: []Package{}, Acknowledged: []Package{}, Held: []Coded{}, Quarantined: []Quarantined{}}
	full.Queued = append(full.Queued, want.listing.Queued...)
	full.Acknowledged = append(full.Acknowledged, want.listing.Acknowledged...)
	full.Held = append(full.Held, want.listing.Held...)
	full.Quarantined = append(full.Quarantined, want.listing.Quarantined...)
	if !reflect.DeepEqual(got, full) {
		b.t.Fatalf("%s: status:\n got %+v\nwant %+v", label, got, full)
	}
	b.holds(label+", completed", want.content)
	b.emptySpool(label)
	if left := b.names(b.state(inboxDir)); len(left) != 0 {
		b.t.Fatalf("%s: the inbox holds %q", label, left)
	}
	var recorded []string
	for _, list := range [][]Package{got.Queued, got.Acknowledged} {
		for _, p := range list {
			recorded = append(recorded, p.TransferID+".pkg")
		}
	}
	for _, p := range got.Held {
		recorded = append(recorded, p.TransferID+".pkg")
	}
	slices.Sort(recorded)
	if kept := b.names(b.state(packagesDir)); !slices.Equal(kept, recorded) {
		b.t.Fatalf("%s: the packages kept are %q, those recorded %q", label, kept, recorded)
	}
	for _, name := range b.names(b.state(refusedDir)) {
		if _, err := os.Lstat(b.state(quarantineDir, name+".json")); err != nil {
			b.t.Fatalf("%s: %s lies in the quarantine without a record: %v", label, name, err)
		}
	}
}

// verbOf is which kind of operation durable.go told.
func verbOf(operation string) string {
	for _, verb := range []string{"sync the spool", "take in"} {
		if strings.HasPrefix(operation, verb) {
			return verb
		}
	}
	verb, _, _ := strings.Cut(operation, " ")
	return verb
}

func TestAKillBeforeAnyOperationLosesNothing(t *testing.T) {
	t.Parallel()
	verbs := map[string]bool{}
	for _, s := range scenes() {
		t.Run(s.name, func(t *testing.T) {
			for n := 1; ; n++ {
				b, want := stage(t, s)
				operation := b.killBefore(n)
				if operation == "" {
					if n < 8 {
						t.Fatalf("only %d operations", n-1)
					}
					b.complete("undisturbed", 0, want)
					return
				}
				verbs[verbOf(operation)] = true
				b.complete(fmt.Sprintf("killed before operation %d, %s", n, operation), 1, want)
			}
		})
	}
	// Every kind of operation durable.go tells was stopped at.
	got := make([]string, 0, len(verbs))
	for verb := range verbs {
		got = append(got, verb)
	}
	slices.Sort(got)
	want := []string{
		"create", "fsync", "link", "mkdir", "receive", "remove", "rename", "sync", "sync the spool", "take in", "write",
	}
	if !slices.Equal(got, want) {
		t.Errorf("stopped before %q, want %q", got, want)
	}
}

// left describes what a kill left, as far as a later run can tell one such state
// from another here: the names and lengths in the spool and the state
// directory, and how many uploads had arrived.
func (b *bench) left() string {
	b.t.Helper()
	var out strings.Builder
	fmt.Fprintf(&out, "%d uploads", len(b.drop.sent))
	for _, dir := range []string{b.config.Spool, b.config.State} {
		b.must(filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			info, err := d.Info()
			if err != nil {
				return err
			}
			// A directory's own length is the file system's.
			length := int64(0)
			if d.Type().IsRegular() {
				length = info.Size()
			}
			fmt.Fprintf(&out, "\n%s %d", strings.TrimPrefix(path, dir), length)
			return nil
		}))
	}
	return out.String()
}

// TestAKillWhileAKillIsCompletedLosesNothing stops a run, and then the run that
// completes it, before one operation after another. Of the first kills that
// leave the same names and lengths, one is followed by second kills.
func TestAKillWhileAKillIsCompletedLosesNothing(t *testing.T) {
	t.Parallel()
	for _, s := range scenes() {
		if !s.again {
			continue
		}
		t.Run(s.name, func(t *testing.T) {
			t.Parallel()
			seen := map[string]bool{}
			for n := 1; ; n++ {
				for m := 1; ; m++ {
					b, want := stage(t, s)
					first := b.killBefore(n)
					if first == "" {
						return
					}
					if m == 1 {
						state := b.left()
						if seen[state] {
							break
						}
						seen[state] = true
					}
					second := b.killBefore(m)
					if second == "" {
						break // every point of this completion was stopped at
					}
					b.complete(fmt.Sprintf("killed before %d, %s, and then before %d, %s", n, first, m, second), 2, want)
				}
			}
		})
	}
}
