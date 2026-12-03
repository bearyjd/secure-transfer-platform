package queue

import (
	"context"
	"os"
	"slices"
	"testing"
)

// killed is what a stand-in for a kill panics with.
type killed struct{}

// runKilled runs the gateway and stops it, as a kill would, the nth time it
// reaches any point. It reports whether it got that far.
func (b *bench) runKilled(n int) (stopped bool) {
	b.t.Helper()
	config := b.config
	count := 0
	config.Reach = func(Point) {
		if count++; count == n {
			panic(killed{})
		}
	}
	defer func() {
		if r := recover(); r != nil {
			if _, ok := r.(killed); !ok {
				panic(r)
			}
			stopped = true
		}
	}()
	_, err := Run(context.Background(), config)
	b.must(err)
	return false
}

// TestAKillAtEachCrashPointLosesNothing stops a run with several kinds of entry
// at every crash point it reaches, one after another, and completes it. The
// points between them are those of kill_test.go.
func TestAKillAtEachCrashPointLosesNothing(t *testing.T) {
	for n := 1; ; n++ {
		b := newBench(t)
		old := queuedPackage(b, 1)
		one, two := b.good(2), b.good(3)
		empty, wrong := b.good(4), b.make(spec{number: 5, route: "LOW"})
		b.send(one, two, wrong)
		b.place(empty.name(), nil)
		b.place("bad-one", []byte("first"))
		b.place("bad-two", []byte("second"))
		stopped := b.runKilled(n)
		first := len(b.drop.sent)
		b.run()
		b.run()
		b.expectListing("completed", Listing{
			Acknowledged: b.summaries(old, one, two),
			Quarantined: inOrder(
				Quarantined{empty.name(), CodePackageEmpty}, Quarantined{wrong.name(), CodeWrongRoute},
				Quarantined{"bad-one", CodeBadName}, Quarantined{"bad-two", CodeBadName},
			),
		})
		b.emptySpool("completed")
		for _, dir := range []string{inboxDir, namesDir} {
			if left := b.names(b.state(dir)); len(left) != 0 {
				t.Fatalf("killed at %d: %s holds %q", n, dir, left)
			}
		}
		// Sent once each, or once more where the answer was not recorded.
		if sent := len(b.drop.sent); sent < 3 || sent > 4 || first > sent {
			t.Fatalf("killed at %d: %d uploads", n, sent)
		}
		if !stopped {
			if n < 12 {
				t.Fatalf("only %d points were reached", n-1)
			}
			return
		}
	}
}

// inOrder orders quarantine entries as a listing does.
func inOrder(entries ...Quarantined) []Quarantined {
	slices.SortFunc(entries, byName)
	return entries
}

// plant makes the state directory and returns the bench for a state that a
// killed run could leave.
func plant(t *testing.T) *bench {
	b := newBench(t)
	b.run()
	return b
}

func (b *bench) write(path string, content []byte) {
	b.t.Helper()
	b.must(os.WriteFile(path, content, 0o600))
}

func TestAMoveTheAdapterDidNotFinishIsTakenInOnce(t *testing.T) {
	b := plant(t)
	p, q := b.good(1), b.good(2)
	// In the inbox and still in the spool.
	b.write(b.state(inboxDir, p.name()), p.bytes)
	b.send(p)
	// A temporary file alone, and one beside the published name.
	b.write(b.state(inboxDir, "."+q.name()+".stp.tmp"), q.bytes[:5])
	b.send(q)
	b.expect("completed", b.run(), Report{
		Received: b.summaries(p, q), Acknowledged: b.acknowledged("COLLECTED", p, q),
	})
	b.expectSent("once each", p, q)
}

func TestAnEntryLeftInTheInboxIsTakenIn(t *testing.T) {
	b := plant(t)
	p := b.good(1)
	b.write(b.state(inboxDir, p.name()), p.bytes)
	// The spool holds other bytes under the name by now.
	other := b.make(spec{number: 1, body: "later"})
	b.send(other)
	b.expect("completed", b.run(), Report{
		Received: b.summaries(p), Quarantined: quarantined(p.name(), CodeConflict),
		Acknowledged: b.acknowledged("COLLECTED", p),
	})
	b.expectSent("the first taken", p)
}

func TestALinkWithoutARecordIsReplaced(t *testing.T) {
	b := plant(t)
	p := b.good(1)
	b.write(b.state(inboxDir, p.name()), p.bytes)
	b.must(os.Link(b.state(inboxDir, p.name()), b.state(packagePath(p.id))))
	b.expect("completed", b.run(), Report{
		Received: b.summaries(p), Acknowledged: b.acknowledged("COLLECTED", p),
	})
	b.expectSent("once", p)
}

func TestASecondNameOfARecordedPackageIsNoDuplicate(t *testing.T) {
	for _, dir := range []string{inboxDir, refusedDir} {
		b := newBench(t)
		p := queuedPackage(b, 1)
		name := p.name()
		if dir == refusedDir {
			name += ".1.quarantined"
		}
		b.must(os.Link(b.state(packagePath(p.id)), b.state(dir, name)))
		b.expect(dir, b.run(), Report{Acknowledged: b.acknowledged("COLLECTED", p)})
		if left := b.names(b.state(dir)); len(left) != 0 {
			t.Errorf("%s holds %q", dir, left)
		}
	}
}

func TestWhatLiesInTheQuarantineWithoutARecordIsRecorded(t *testing.T) {
	b := plant(t)
	empty, good := b.good(1), b.good(2)
	b.write(b.state(refusedDir, empty.name()+".1.quarantined"), nil)
	// The limit was raised, say, since the entry was moved aside.
	b.write(b.state(refusedDir, good.name()+".1.quarantined"), good.bytes)
	// Names that are not packages': one written down, one not.
	b.write(b.state(refusedDir, "entry.1.refused"), []byte("x"))
	b.write(b.state(namesDir, "entry.1.refused.json"), []byte(`{"name":"cmVwb3J0LnR4dA=="}`))
	b.write(b.state(refusedDir, "entry.2.quarantined"), []byte("y"))
	// Written down, and never moved.
	b.write(b.state(namesDir, "entry.3.refused.json"), []byte(`{"name":"c3RpbGwtaGVyZQ=="}`))
	b.place("still-here", []byte("z"))
	want := inOrder(
		Quarantined{empty.name(), CodePackageEmpty}, Quarantined{"entry.2.quarantined", CodeBadName},
		Quarantined{"report.txt", CodeBadName}, Quarantined{"still-here", CodeBadName},
	)
	b.expect("recorded", b.run(), Report{
		Received: b.summaries(good), Quarantined: want, Acknowledged: b.acknowledged("COLLECTED", good),
	})
	b.expectListing("recorded", Listing{Acknowledged: b.summaries(good), Quarantined: want})
	b.expect("the next run", b.run(), Report{})
}

func TestAFileTakenOutOfTheQueueAndNotRecordedIsRecorded(t *testing.T) {
	for _, forgotten := range []bool{false, true} {
		b := newBench(t)
		p := queuedPackage(b, 1)
		b.must(os.Rename(b.state(packagePath(p.id)), b.state(refusedDir, p.name()+".1.unsent")))
		if forgotten {
			b.must(os.Remove(b.state(recordsDir, p.id+".json")))
		}
		b.expect("completed", b.run(), Report{Quarantined: quarantined(p.name(), CodeQueueCorrupt)})
		b.expectSent("not sent")
		b.expectListing("completed", Listing{Quarantined: quarantined(p.name(), CodeQueueCorrupt)})
		b.expect("the next run", b.run(), Report{})
	}
}

func TestNothingIsTakenWhileTheInboxCannotBeCompleted(t *testing.T) {
	b := newBench(t)
	old := queuedPackage(b, 1)
	stuck, later := b.good(2), b.good(3)
	// A directory that is not empty stands where the package has to go.
	b.write(b.state(inboxDir, stuck.name()), stuck.bytes)
	b.must(os.MkdirAll(b.state(packagePath(stuck.id), "in-the-way"), 0o700))
	b.send(later)
	report, err := Run(context.Background(), b.config)
	if err == nil || len(report.Received) != 0 {
		t.Fatalf("%v, %+v", err, report)
	}
	b.expectSent("what was queued before", old)
	if got := b.names(b.config.Spool); !slices.Equal(got, []string{later.name()}) {
		t.Errorf("the spool holds %q", got)
	}
	b.must(os.RemoveAll(b.state(packagePath(stuck.id))))
	b.expect("once it can be completed", b.run(), Report{
		Received: b.summaries(stuck, later), Acknowledged: b.acknowledged("COLLECTED", stuck, later),
	})
}

// FuzzRunSpoolEntry puts arbitrary bytes in the spool under a package's name:
// they are sent only if they are a package that passes intake, and otherwise
// quarantined.
func FuzzRunSpoolEntry(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte{0xa4, 0x00, 0x04})
	f.Add(make([]byte, testLimit+1))
	f.Fuzz(func(t *testing.T, content []byte) {
		b := newBench(t)
		// No package signed with a key made here can come from the fuzzer.
		name := b.good(1).name()
		b.place(name, content)
		report := b.run()
		if len(b.drop.sent) != 0 || len(report.Received) != 0 || len(report.Quarantined) != 1 ||
			report.Quarantined[0].Name != name {
			t.Fatalf("%d uploads, %+v", len(b.drop.sent), report)
		}
		b.emptySpool("after the run")
		b.keptContent(content)
	})
}
