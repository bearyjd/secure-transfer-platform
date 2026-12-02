package queue

import (
	"context"
	"fmt"
	"strings"
	"testing"
)

// syncs counts the operations of a run that make something durable, which are
// what a flood of junk entries in the spool costs on a disk.
func (b *bench) syncs() int {
	b.t.Helper()
	config := b.config
	count := 0
	config.before = func(operation string) {
		if verb := verbOf(operation); verb == "fsync" || verb == "sync" || verb == "sync the spool" {
			count++
		}
	}
	_, err := Run(context.Background(), config)
	b.must(err)
	return count
}

// TestAFloodOfJunkEntriesCostsFewSyncsEach holds the intake of entries whose
// names are no package's to a bounded number of durable operations for each, so
// that a spool full of them does not hold up the upload of queued packages in
// proportion (docs/requests/T-070.md).
func TestAFloodOfJunkEntriesCostsFewSyncsEach(t *testing.T) {
	t.Parallel()
	const few, many = 8, 72
	run := func(n int) int {
		b := newBench(t)
		for i := range n {
			b.place(fmt.Sprintf("junk-%04d", i), []byte("x"))
		}
		syncs := b.syncs()
		listing := b.listing()
		if len(listing.Quarantined) != n {
			t.Fatalf("%d junk entries: %d quarantined", n, len(listing.Quarantined))
		}
		for _, q := range listing.Quarantined {
			if q.Code != CodeBadName || !strings.HasPrefix(q.Name, "junk-") {
				t.Fatalf("quarantined %+v", q)
			}
		}
		b.emptySpool("junk")
		return syncs
	}
	base, full := run(few), run(many)
	if each := float64(full-base) / float64(many-few); each > 3 {
		t.Fatalf("each junk entry costs %.1f durable syncs (%d for %d, %d for %d), want at most 3", each, full, many, base, few)
	}
}
