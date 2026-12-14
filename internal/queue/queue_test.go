package queue

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/bearyjd/secure-transfer-platform/internal/authorization"
	"github.com/bearyjd/secure-transfer-platform/internal/authorization/wire"
	"github.com/bearyjd/secure-transfer-platform/internal/crypto/mtls"
)

func TestPackagesAreTakenSentOnceAndKept(t *testing.T) {
	b := newBench(t)
	// Placed in descending order; sent in ascending order of id.
	three, one, two := b.good(3), b.good(1), b.good(2)
	b.send(three, one, two)
	b.expect("the first run", b.run(), Report{
		Received:     b.summaries(one, two, three),
		Acknowledged: b.acknowledged("COLLECTED", one, two, three),
	})
	b.expectSent("the first run", one, two, three)
	b.emptySpool("the first run")
	b.expectListing("the first run", Listing{Acknowledged: b.summaries(one, two, three)})
	b.expect("the second run", b.run(), Report{})
	b.expectSent("the second run")
	if left := b.names(b.state(inboxDir)); len(left) != 0 {
		t.Errorf("left in the inbox: %q", left)
	}
}

func TestRefusedEntriesAreQuarantinedAndNeverSent(t *testing.T) {
	over := func(b *bench) pack { return b.make(spec{number: 9, body: strings.Repeat("x", int(testLimit))}) }
	changed := func(p pack, at int) []byte {
		out := bytes.Clone(p.bytes)
		out[at] ^= 1
		return out
	}
	for _, c := range []struct {
		label, code string
		entry       func(b *bench) (name string, content []byte)
	}{
		{"a name that is no package's", CodeBadName, func(b *bench) (string, []byte) { return "report.txt", b.good(9).bytes }},
		{"an extension in capitals", CodeBadName, func(b *bench) (string, []byte) {
			return b.good(9).id + ".PKG", b.good(9).bytes
		}},
		{"a name that is not UTF-8", CodeBadName, func(b *bench) (string, []byte) { return "x\xff", []byte("x") }},
		{"a very long name", CodeBadName, func(b *bench) (string, []byte) { return strings.Repeat("n", 255), []byte("x") }},
		{"an empty package", CodePackageEmpty, func(b *bench) (string, []byte) { return b.good(9).name(), nil }},
		{"a package over the limit", CodePackageOverLimit, func(b *bench) (string, []byte) {
			return over(b).name(), over(b).bytes
		}},
		{"over the limit and no package", CodePackageOverLimit, func(b *bench) (string, []byte) {
			return b.good(9).name(), make([]byte, testLimit+1)
		}},
		{"no package", "MALFORMED", func(b *bench) (string, []byte) { return b.good(9).name(), []byte{0x9f} }},
		{"a changed ciphertext", CodeInconsistent, func(b *bench) (string, []byte) {
			p := b.good(9)
			return p.name(), changed(p, len(p.bytes)-1)
		}},
		{"a changed signature", "BAD_SIGNATURE", func(b *bench) (string, []byte) {
			p := b.good(9)
			// The signature ends where the ciphertext's key and head begin.
			at := bytes.Index(p.bytes, []byte("synthetic ciphertext")) - 4
			return p.name(), changed(p, at)
		}},
		{"an untrusted signer", "UNTRUSTED_KEY", func(b *bench) (string, []byte) {
			p := newBench(b.t).good(9)
			return p.name(), p.bytes
		}},
		{"another id's name", CodeIDMismatch, func(b *bench) (string, []byte) { return b.good(8).name(), b.good(9).bytes }},
		{"the other route", CodeWrongRoute, func(b *bench) (string, []byte) {
			p := b.make(spec{number: 9, route: authorization.Low})
			return p.name(), p.bytes
		}},
		{"the other route, encrypted to both", CodeWrongRoute, func(b *bench) (string, []byte) {
			p := b.make(spec{number: 9, route: authorization.Low, recipients: []any{"HIGH", "LOW"}})
			return p.name(), p.bytes
		}},
		{"another name and the other route", CodeIDMismatch, func(b *bench) (string, []byte) {
			return b.good(8).name(), b.make(spec{number: 9, route: authorization.Low}).bytes
		}},
	} {
		t.Run(c.label, func(t *testing.T) {
			b := newBench(t)
			name, content := c.entry(b)
			b.place(name, content)
			good := b.good(1)
			b.send(good)
			got := b.run()
			listed := b.listing().Quarantined
			want := []Quarantined{{Name: name, Code: c.code}}
			if !slices.Equal(got.Quarantined, want) || !slices.Equal(listed, want) {
				t.Fatalf("%q: quarantined %q, listed %q", name, got.Quarantined, listed)
			}
			got.Quarantined = nil
			b.expect("the good package beside it", got, Report{
				Received: b.summaries(good), Acknowledged: b.acknowledged("COLLECTED", good),
			})
			b.expectSent("only the good package", good)
			b.emptySpool(c.label)
			b.keptContent(content)
			b.expect("the next run", b.run(), Report{})
			b.expectSent("the next run")
		})
	}
}

func TestWhatIsNoRegularFileIsNotFollowed(t *testing.T) {
	b := newBench(t)
	target := filepath.Join(t.TempDir(), "elsewhere")
	good := b.good(1)
	b.must(os.WriteFile(target, good.bytes, 0o600))
	b.must(os.Symlink(target, filepath.Join(b.config.Spool, good.name())))
	b.must(os.Mkdir(filepath.Join(b.config.Spool, b.good(2).name()), 0o700))
	b.must(os.Mkdir(filepath.Join(b.config.Spool, "a-directory"), 0o700))
	b.must(os.Symlink(target, filepath.Join(b.config.Spool, "a-link")))
	b.expect("links and directories", b.run(), Report{Quarantined: []Quarantined{
		{good.name(), CodeNotRegular}, {b.good(2).name(), CodeNotRegular},
		{"a-directory", CodeBadName}, {"a-link", CodeBadName},
	}})
	b.expectSent("links and directories")
	b.emptySpool("links and directories")
	if data, err := os.ReadFile(target); err != nil || !bytes.Equal(data, good.bytes) { //nolint:gosec // The test's own file.
		t.Errorf("what the link leads to changed: %v", err)
	}
}

func TestIgnoredNamesStay(t *testing.T) {
	b := newBench(t)
	ignored := []string{".hidden", ".partial", b.good(1).name() + ".tmp", "." + b.good(2).name()}
	for _, name := range ignored {
		b.place(name, []byte("partial"))
	}
	b.expect("ignored names", b.run(), Report{})
	got := b.names(b.config.Spool)
	slices.Sort(ignored)
	if !slices.Equal(got, ignored) {
		t.Errorf("the spool holds %q, want %q", got, ignored)
	}
}

func TestTheLimitIsExact(t *testing.T) {
	b := newBench(t)
	p := b.good(1)
	b.config.MaxPackageSize = uint64(len(p.bytes))
	b.send(p)
	b.expect("at the limit", b.run(), Report{Received: b.summaries(p), Acknowledged: b.acknowledged("COLLECTED", p)})
	q := b.good(2)
	b.config.MaxPackageSize = uint64(len(q.bytes)) - 1
	b.send(q)
	b.expect("a byte over", b.run(), Report{Quarantined: quarantined(q.name(), CodePackageOverLimit)})
}

// recordedStates puts one package in each of the three states.
func recordedStates(b *bench) (queued, held, acknowledged pack) {
	b.t.Helper()
	queued, held, acknowledged = b.good(1), b.good(2), b.good(3)
	b.drop.answer = func(id, digest string) (*http.Response, error) {
		switch id {
		case queued.id:
			return away(id, digest)
		case held.id:
			return reply(409, quarantineAnswer(CodeInconsistent, id, digest)), nil
		}
		return reply(200, acknowledgement("COLLECTED", id, digest)), nil
	}
	b.send(queued, held, acknowledged)
	b.run()
	b.drop.took()
	b.expectListing("the three states", Listing{
		Queued: b.summaries(queued), Held: b.coded(CodeInconsistent, held),
		Acknowledged: b.summaries(acknowledged),
	})
	return queued, held, acknowledged
}

func TestOtherBytesUnderARecordedIDConflict(t *testing.T) {
	b := newBench(t)
	queued, held, acknowledged := recordedStates(b)
	for number := byte(1); number <= 3; number++ {
		other := b.make(spec{number: number, body: "other bytes"})
		b.send(other)
		got := b.run()
		if !slices.Equal(got.Quarantined, quarantined(other.name(), CodeConflict)) || len(got.Received) != 0 {
			t.Fatalf("package %d: %+v", number, got)
		}
		b.expectSent("only the queued one, with its own bytes", queued)
	}
	b.expect("the states stay", b.run(), Report{Pending: b.coded(CodeServerUnavailable, queued)})
	if l := b.listing(); len(l.Held) != 1 || len(l.Acknowledged) != 1 || l.Held[0].Package != held.summary(t) ||
		l.Acknowledged[0] != acknowledged.summary(t) || len(l.Quarantined) != 3 {
		t.Errorf("%+v", l)
	}
}

func TestTheSameBytesAreADuplicate(t *testing.T) {
	b := newBench(t)
	queued, held, acknowledged := recordedStates(b)
	b.send(queued, held, acknowledged)
	b.expect("duplicates", b.run(), Report{
		Duplicates: []Duplicate{{queued.name()}, {held.name()}, {acknowledged.name()}},
		Pending:    b.coded(CodeServerUnavailable, queued),
	})
	b.expectSent("one attempt", queued)
	b.emptySpool("duplicates")
}

func TestARefusedEntryDoesNotKeepAGoodOneOut(t *testing.T) {
	b := newBench(t)
	p := b.good(1)
	broken := bytes.Clone(p.bytes)
	broken[len(broken)-1] ^= 1
	b.place(p.name(), broken)
	b.run()
	b.place(p.name(), broken)
	b.expect("quarantined again", b.run(), Report{Quarantined: quarantined(p.name(), CodeInconsistent)})
	b.send(p)
	b.expect("the good one", b.run(), Report{Received: b.summaries(p), Acknowledged: b.acknowledged("COLLECTED", p)})
	b.expectListing("both entries", Listing{
		Acknowledged: b.summaries(p),
		Quarantined:  []Quarantined{{p.name(), CodeInconsistent}, {p.name(), CodeInconsistent}},
	})
}

func TestAnAttemptThatDoesNotSettleLeavesThePackageQueued(t *testing.T) {
	broken := func(string, string) (*http.Response, error) {
		r := reply(200, "")
		r.Body = io.NopCloser(iotest.ErrReader(io.ErrUnexpectedEOF))
		return r, nil
	}
	for _, c := range []struct {
		label, code string
		answer      func(id, digest string) (*http.Response, error)
	}{
		{"an untrusted server", CodeServerUntrusted, func(string, string) (*http.Response, error) {
			return nil, fmt.Errorf("handshake: %w", mtls.ErrPeerUntrusted)
		}},
		{"no connection", CodeServerUnavailable, away},
		{"a time limit", CodeServerUnavailable, func(string, string) (*http.Response, error) {
			return nil, context.DeadlineExceeded
		}},
		{"an answer cut short", CodeServerUnavailable, broken},
		{"an answer too long", CodeNotAcknowledged, func(id, digest string) (*http.Response, error) {
			return reply(200, acknowledgement("COLLECTED", id, digest)+strings.Repeat(" ", maxAnswer)), nil
		}},
		{"a redirect", CodeNotAcknowledged, func(string, string) (*http.Response, error) {
			r := reply(307, "")
			r.Header.Set("Location", "https://elsewhere.invalid/")
			return r, nil
		}},
		{"503", CodeNotAcknowledged, func(string, string) (*http.Response, error) { return reply(503, "{}"), nil }},
	} {
		t.Run(c.label, func(t *testing.T) {
			b := newBench(t)
			p, q := b.good(1), b.good(2)
			b.drop.answer = c.answer
			b.send(p, q)
			b.expect("the first run", b.run(), Report{
				Received: b.summaries(p, q), Pending: b.coded(c.code, p, q),
			})
			b.expectSent("one attempt each", p, q)
			b.expect("the second run", b.run(), Report{Pending: b.coded(c.code, p, q)})
			b.expectSent("one attempt each again", p, q)
			b.expectListing(c.label, Listing{Queued: b.summaries(p, q)})
			b.drop.answer = nil
			b.expect("the receiver answers", b.run(), Report{Acknowledged: b.acknowledged("COLLECTED", p, q)})
			if !slices.Contains(b.reached, PointUploadAnswered) {
				t.Error("the point of an answer was not reached")
			}
		})
	}
}

func TestAHeldPackageIsNeverSentAgain(t *testing.T) {
	for _, code := range []string{CodeConflict, CodeInconsistent} {
		b := newBench(t)
		p := b.good(1)
		b.drop.answer = func(id, digest string) (*http.Response, error) {
			return reply(409, quarantineAnswer(code, id, digest)), nil
		}
		b.send(p)
		b.expect(code, b.run(), Report{Received: b.summaries(p), Held: b.coded(code, p)})
		b.expectSent(code, p)
		b.drop.answer = nil
		b.expect(code+": the next run", b.run(), Report{})
		b.expectSent(code + ": the next run")
		b.expectListing(code, Listing{Held: b.coded(code, p)})
		if slices.Contains(b.reached, PointUploadAnswered) || slices.Contains(b.reached, PointAckRecorded) {
			t.Error("a point of an acknowledgement was reached for a held package")
		}
	}
}

func TestARequestTheSenderRefusesIsAFault(t *testing.T) {
	b := newBench(t)
	p, q := b.good(1), b.good(2)
	b.drop.answer = func(id, digest string) (*http.Response, error) {
		if id == p.id {
			return nil, fmt.Errorf("no: %w", mtls.ErrRequest)
		}
		return reply(200, acknowledgement("COLLECTED", id, digest)), nil
	}
	b.send(p, q)
	_, err := Run(context.Background(), b.config)
	var refusal *Refusal
	if err == nil || errors.As(err, &refusal) {
		t.Fatalf("err: %v", err)
	}
	b.expectSent("the other package still has its attempt", p, q)
	b.expectListing("after the fault", Listing{Queued: b.summaries(p), Acknowledged: b.summaries(q)})
}

// queuedPackage leaves one package queued.
func queuedPackage(b *bench, number byte) pack {
	b.t.Helper()
	p := b.good(number)
	b.drop.answer = away
	b.send(p)
	b.run()
	b.drop.took()
	b.drop.answer = nil
	return p
}

func TestADamagedQueuedFileIsNotSent(t *testing.T) {
	for _, c := range []struct {
		label  string
		damage func(b *bench, path string, p pack)
	}{
		{"a changed byte", func(b *bench, path string, p pack) {
			data := bytes.Clone(p.bytes)
			data[len(data)-1] ^= 1
			b.must(os.WriteFile(path, data, 0o600))
		}},
		{"cut short", func(b *bench, path string, p pack) {
			b.must(os.WriteFile(path, p.bytes[:len(p.bytes)-1], 0o600))
		}},
		{"made longer", func(b *bench, path string, p pack) {
			b.must(os.WriteFile(path, append(bytes.Clone(p.bytes), 0), 0o600))
		}},
		{"gone", func(b *bench, path string, _ pack) { b.must(os.Remove(path)) }},
		{"a link to the same bytes", func(b *bench, path string, p pack) {
			target := filepath.Join(b.t.TempDir(), "copy")
			b.must(os.WriteFile(target, p.bytes, 0o600))
			b.must(os.Remove(path))
			b.must(os.Symlink(target, path))
		}},
	} {
		t.Run(c.label, func(t *testing.T) {
			b := newBench(t)
			p := queuedPackage(b, 1)
			c.damage(b, b.state(packagePath(p.id)), p)
			b.expect(c.label, b.run(), Report{Quarantined: quarantined(p.name(), CodeQueueCorrupt)})
			b.expectSent(c.label)
			b.expectListing(c.label, Listing{Quarantined: quarantined(p.name(), CodeQueueCorrupt)})
			b.expect("the next run", b.run(), Report{})
			// The good bytes can come again.
			b.send(p)
			b.expect("sent again by the source", b.run(), Report{
				Received: b.summaries(p), Acknowledged: b.acknowledged("COLLECTED", p),
			})
			b.expectSent("sent again by the source", p)
		})
	}
}

func TestAGoodCopyReplacesADamagedQueuedFile(t *testing.T) {
	b := newBench(t)
	p := queuedPackage(b, 1)
	b.must(os.WriteFile(b.state(packagePath(p.id)), []byte("damaged"), 0o600))
	b.send(p)
	b.expect("a good copy arrives", b.run(), Report{
		Received: b.summaries(p), Quarantined: quarantined(p.name(), CodeQueueCorrupt),
		Acknowledged: b.acknowledged("COLLECTED", p),
	})
	b.expectSent("the good bytes", p)
	b.keptContent([]byte("damaged"))
}

// TestWhatIsQueuedIsCheckedAgainBeforeItIsSent changes what the gateway is
// configured with between intake and upload.
func TestWhatIsQueuedIsCheckedAgainBeforeItIsSent(t *testing.T) {
	for _, c := range []struct {
		label, code string
		change      func(b *bench)
	}{
		{"the limit lowered", CodePackageOverLimit, func(b *bench) { b.config.MaxPackageSize = 10 }},
		{"the signer no longer trusted", "UNTRUSTED_KEY", func(b *bench) { b.config.Signers = wire.KeySet{} }},
	} {
		t.Run(c.label, func(t *testing.T) {
			b := newBench(t)
			p := queuedPackage(b, 1)
			c.change(b)
			b.expect(c.label, b.run(), Report{Quarantined: quarantined(p.name(), c.code)})
			b.expectSent(c.label)
			b.expectListing(c.label, Listing{Quarantined: quarantined(p.name(), c.code)})
			b.keptContent(p.bytes)
		})
	}
}

// TestAPlantedRecordCannotSendAPackageByTheWrongRoute writes the queue by hand,
// as only someone who can write in the state directory could.
func TestAPlantedRecordCannotSendAPackageByTheWrongRoute(t *testing.T) {
	b := newBench(t)
	b.config.Route = authorization.Low
	b.run()
	high := b.make(spec{number: 1, route: authorization.High})
	renamed := b.make(spec{number: 2, route: authorization.Low})
	as := b.make(spec{number: 3}).id
	for id, p := range map[string]pack{high.id: high, as: renamed} {
		b.must(os.WriteFile(b.state(packagePath(id)), p.bytes, 0o600))
		b.must(os.WriteFile(b.state(recordsDir, id+".json"), []byte(fmt.Sprintf(
			`{"state":"queued","digest":%q,"size":%d}`, p.digest(t), len(p.bytes))), 0o600))
	}
	b.expect("planted records", b.run(), Report{Quarantined: []Quarantined{
		{high.name(), CodeWrongRoute}, {as + ".pkg", CodeIDMismatch},
	}})
	b.expectSent("planted records")
}

func TestAStateDirectoryBelongsToOneRoute(t *testing.T) {
	b := newBench(t)
	p := queuedPackage(b, 1)
	low := b.make(spec{number: 2, route: authorization.Low})
	b.send(low)
	b.config.Route = authorization.Low
	before := b.tree(filepath.Dir(b.config.State))
	_, err := Run(context.Background(), b.config)
	wantRefusal(t, err, CodeStateUnavailable)
	if b.tree(filepath.Dir(b.config.State)) != before {
		t.Error("the refused run changed something")
	}
	b.expectSent("a HIGH package is not sent by a LOW gateway")

	// Without the file that names the route, what is there is not adopted.
	b.must(os.Remove(b.state(routeFile)))
	_, err = Run(context.Background(), b.config)
	wantRefusal(t, err, CodeStateUnavailable)
	b.expectSent("no route is guessed")
	b.must(os.WriteFile(b.state(routeFile), []byte("HIGH\n"), 0o600))
	b.config.Route = authorization.High
	_, err = Run(context.Background(), b.config)
	wantRefusal(t, err, CodeStateUnavailable)
	b.expectListing("still queued", Listing{Queued: b.summaries(p)})
}

func wantRefusal(t *testing.T, err error, code string) {
	t.Helper()
	var refusal *Refusal
	if !errors.As(err, &refusal) || refusal.Code != code {
		t.Fatalf("err %v, want a refusal %s", err, code)
	}
}

func TestDirectoriesThatAreNotThereOrNotSeparateAreRefused(t *testing.T) {
	for _, c := range []struct {
		label, code string
		change      func(b *bench)
	}{
		{"no spool", CodeSpoolUnavailable, func(b *bench) { b.config.Spool += "-missing" }},
		{"a spool that is a file", CodeSpoolUnavailable, func(b *bench) {
			b.config.Spool = filepath.Join(b.config.Spool, b.good(1).name())
		}},
		{"an empty spool path", CodeSpoolUnavailable, func(b *bench) { b.config.Spool = "" }},
		{"no state", CodeStateUnavailable, func(b *bench) { b.config.State += "-missing" }},
		{"a state that is a file", CodeStateUnavailable, func(b *bench) {
			b.config.State = filepath.Join(b.config.Spool, b.good(1).name())
		}},
		{"neither", CodeSpoolUnavailable, func(b *bench) { b.config.Spool, b.config.State = "/missing-a", "/missing-b" }},
		{"one directory", CodeStateUnavailable, func(b *bench) { b.config.State = b.config.Spool }},
		{"one directory by a link", CodeStateUnavailable, func(b *bench) {
			link := b.config.State + "-link"
			b.must(os.Symlink(b.config.Spool, link))
			b.config.State = link
		}},
		{"a state in the spool", CodeStateUnavailable, func(b *bench) {
			b.config.State = filepath.Join(b.config.Spool, "state")
			b.must(os.Mkdir(b.config.State, 0o700))
		}},
		{"a spool in the state", CodeStateUnavailable, func(b *bench) {
			b.config.Spool = filepath.Join(b.config.State, "spool")
			b.must(os.Mkdir(b.config.Spool, 0o700))
		}},
	} {
		t.Run(c.label, func(t *testing.T) {
			b := newBench(t)
			b.send(b.good(1))
			// It holds the spool and the state directory as the bench made them.
			root := filepath.Dir(b.config.State)
			c.change(b)
			before := b.tree(root)
			_, err := Run(context.Background(), b.config)
			wantRefusal(t, err, c.code)
			if b.tree(root) != before {
				t.Error("the refused run changed something")
			}
			b.expectSent(c.label)
		})
	}
}

func TestStatusOfADirectory(t *testing.T) {
	b := newBench(t)
	b.expectListing("an empty directory", Listing{})
	if left := b.names(b.config.State); len(left) != 0 {
		t.Errorf("status made %q", left)
	}
	_, err := Status(b.config.State + "-missing")
	wantRefusal(t, err, CodeStateUnavailable)
	_, err = Status("")
	wantRefusal(t, err, CodeStateUnavailable)
	queuedPackage(b, 1)
	b.place("bad", []byte("x"))
	b.run()
	before := b.tree(b.config.State)
	b.listing()
	if b.tree(b.config.State) != before {
		t.Error("status changed something")
	}
}

func TestARecordThatCannotBeReadStopsTheRun(t *testing.T) {
	digest := strings.Repeat("a", 64)
	for label, content := range map[string]string{
		"empty":                "",
		"not JSON":             "queued",
		"an unknown state":     `{"state":"sent","digest":"` + digest + `","size":1}`,
		"an unknown member":    `{"state":"queued","digest":"` + digest + `","size":1,"x":1}`,
		"no digest":            `{"state":"queued","size":1}`,
		"a digest in capitals": `{"state":"queued","digest":"` + strings.Repeat("A", 64) + `","size":1}`,
		"no size":              `{"state":"queued","digest":"` + digest + `"}`,
		"held without a code":  `{"state":"held","digest":"` + digest + `","size":1}`,
		"queued with a code":   `{"state":"queued","digest":"` + digest + `","size":1,"code":"CONFLICT"}`,
		"two objects":          `{"state":"queued","digest":"` + digest + `","size":1}{}`,
		"too long":             `{"state":"queued","digest":"` + digest + `","size":1}` + strings.Repeat(" ", maxStateFile),
	} {
		t.Run(label, func(t *testing.T) {
			b := newBench(t)
			p := queuedPackage(b, 1)
			b.must(os.WriteFile(b.state(recordsDir, p.id+".json"), []byte(content), 0o600))
			b.send(b.good(2))
			if _, err := Run(context.Background(), b.config); err == nil {
				t.Fatal("the run went on")
			}
			if _, err := Status(b.config.State); err == nil {
				t.Fatal("status went on")
			}
			b.expectSent(label)
			if left := b.names(b.config.Spool); len(left) != 1 {
				t.Errorf("the spool holds %q", left)
			}
		})
	}
}

func TestOneRunAtATime(t *testing.T) {
	b := newBench(t)
	p := b.good(1)
	b.send(p)
	var second error
	b.drop.answer = func(id, digest string) (*http.Response, error) {
		_, second = Run(context.Background(), b.config)
		return reply(200, acknowledgement("COLLECTED", id, digest)), nil
	}
	b.run()
	var refusal *Refusal
	if second == nil || errors.As(second, &refusal) {
		t.Errorf("a second run beside the first: %v", second)
	}
	b.expectSent("one upload", p)
}

func TestAFaultInTakingInDoesNotStopTheQueue(t *testing.T) {
	b := newBench(t)
	p := queuedPackage(b, 1)
	q, r := b.good(2), b.good(3)
	// A record of a quarantine that has no content: the adapter takes the name,
	// and recording it would replace the record.
	b.must(os.WriteFile(b.state(quarantineDir, q.name()+".1.quarantined.json"),
		[]byte(`{"name":"eA==","code":"BAD_NAME"}`), 0o600))
	b.place(q.name(), nil)
	b.send(r)
	report, err := Run(context.Background(), b.config)
	if err == nil {
		t.Fatal("no fault")
	}
	b.expectSent("what is queued and what was taken in", p, r)
	if len(report.Acknowledged) != 2 {
		t.Errorf("%+v", report)
	}
}

func TestAConfigurationThatIsNotCompleteDoesNothing(t *testing.T) {
	for label, change := range map[string]func(*Config){
		"no route":      func(c *Config) { c.Route = "" },
		"another route": func(c *Config) { c.Route = "high" },
		"no limit":      func(c *Config) { c.MaxPackageSize = 0 },
		"a limit over":  func(c *Config) { c.MaxPackageSize = wire.ParserCeiling + 1 },
		"no sender":     func(c *Config) { c.Sender = nil },
	} {
		b := newBench(t)
		b.send(b.good(1))
		change(&b.config)
		if _, err := Run(context.Background(), b.config); err == nil {
			t.Errorf("%s: ran", label)
		}
		if len(b.names(b.config.State)) != 0 || len(b.names(b.config.Spool)) != 1 {
			t.Errorf("%s: something changed", label)
		}
	}
}

func TestAttemptTimeout(t *testing.T) {
	if got := attemptTimeout(1); got != 30*time.Second {
		t.Errorf("a small package: %s", got)
	}
	if got := attemptTimeout(wire.ParserCeiling); got != 286*time.Second {
		t.Errorf("the largest package: %s", got)
	}
}

// TestAPackageOfVeryManyItemsDoesNotStopTheQueue: no signature is needed to put
// such a file in the spool, and a gateway that ran out of memory on it would
// meet it again at every run, before the upload of anything.
func TestAPackageOfVeryManyItemsDoesNotStopTheQueue(t *testing.T) {
	b := newBench(t)
	b.config.MaxPackageSize = 1 << 20
	old := queuedPackage(b, 1)
	poison := b.good(2)
	// An array of empty arrays that fills the limit: a million items.
	content := append(binary.BigEndian.AppendUint32([]byte{0x9a}, 1<<20-5), bytes.Repeat([]byte{0x80}, 1<<20-5)...)
	b.place(poison.name(), content)
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	report := b.run()
	runtime.ReadMemStats(&after)
	b.expect("in one run", report, Report{
		Quarantined: quarantined(poison.name(), "TOO_LARGE"), Acknowledged: b.acknowledged("COLLECTED", old),
	})
	b.expectSent("what was queued", old)
	b.keptContent(content)
	// Reading the file costs a few times its length. Decoding it would cost
	// many tens of times.
	if used := after.TotalAlloc - before.TotalAlloc; used > 16<<20 {
		t.Errorf("the run allocated %d bytes for a file of %d", used, len(content))
	}
}
