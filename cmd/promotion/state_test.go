package main

import (
	"bytes"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/bearyjd/secure-transfer-platform/internal/crypto"
	"github.com/bearyjd/secure-transfer-platform/internal/receipts"
	"github.com/bearyjd/secure-transfer-platform/internal/receipts/receiptstest"
)

// promotionOf returns a signed record 8 of the transfer.
func promotionOf(t testing.TB, key crypto.SigningKey, id receipts.ID, change ...func(*receipts.Promotion)) []byte {
	t.Helper()
	digest, err := crypto.Sum([]byte("synthetic"))
	if err != nil {
		t.Fatal(err)
	}
	p := receipts.Promotion{
		TransferID: id, Promoter: receiptstest.LowDrop, Destination: receiptstest.HighDrop,
		Mode: receipts.Automatic, PromotedAt: startOfTests, AuthorizationDigest: digest, ManifestDigest: digest,
		LowReceiptDigest: digest,
	}
	for _, c := range change {
		c(&p)
	}
	signed, err := receipts.SignPromotion(p, key)
	if err != nil {
		t.Fatal(err)
	}
	return signed
}

func TestAStateThatIsNotAsItWasLeftIsNotOpened(t *testing.T) {
	one, two := receiptstest.ID(1), receiptstest.ID(2)
	for label, spoil := range map[string]func(f *fixture, state, record string){
		"a record that is none": func(f *fixture, _, record string) {
			f.must(os.WriteFile(record, []byte("x"), 0o600))
		},
		"a record that is empty": func(f *fixture, _, record string) { f.must(os.Truncate(record, 0)) },
		"a record too long": func(f *fixture, _, record string) {
			f.must(os.Truncate(record, receipts.PromotionLimit+1))
		},
		"a record of another key": func(f *fixture, _, record string) {
			f.must(os.WriteFile(record, promotionOf(f.t, receiptstest.Key(f.t), one), 0o600))
		},
		"a record of the receipt key": func(f *fixture, _, record string) {
			f.must(os.WriteFile(record, promotionOf(f.t, f.lowReceipt, one), 0o600))
		},
		"a record of another promoter": func(f *fixture, _, record string) {
			f.must(os.WriteFile(record, promotionOf(f.t, f.promoter, one, func(p *receipts.Promotion) {
				p.Promoter = "low-drop-02"
			}), 0o600))
		},
		"a record of another transfer": func(f *fixture, _, record string) {
			f.must(os.WriteFile(record, promotionOf(f.t, f.promoter, two), 0o600))
		},
		"a manual record": func(f *fixture, _, record string) {
			f.must(os.WriteFile(record, promotionOf(f.t, f.promoter, one, func(p *receipts.Promotion) {
				p.Mode, p.Approver = receipts.Manual, "operator-1"
			}), 0o600))
		},
		"a selective record": func(f *fixture, _, record string) {
			f.must(os.WriteFile(record, promotionOf(f.t, f.promoter, one, func(p *receipts.Promotion) {
				p.Mode = receipts.Selective
			}), 0o600))
		},
		"a record under another name": func(f *fixture, _, record string) {
			f.must(os.Rename(record, record+".old"))
		},
		"a record that is a link": func(f *fixture, _, record string) {
			elsewhere := filepath.Join(f.dir, "elsewhere")
			f.must(os.Rename(record, elsewhere))
			f.must(os.Symlink(elsewhere, record))
		},
		"a record that is a pipe": func(f *fixture, _, record string) {
			f.must(os.Remove(record))
			f.must(syscall.Mkfifo(record, 0o600))
		},
		"a mark without its record": func(f *fixture, state, _ string) {
			f.must(os.WriteFile(filepath.Join(state, "acknowledged", two.String()), nil, 0o600))
		},
		"a mark that holds something": func(f *fixture, state, _ string) {
			f.must(os.WriteFile(filepath.Join(state, "acknowledged", one.String()), []byte("x"), 0o600))
		},
		"a mark that is a link": func(f *fixture, state, record string) {
			f.must(os.Symlink(record, filepath.Join(state, "acknowledged", one.String())))
		},
		"a mark of no transfer": func(f *fixture, state, _ string) {
			f.must(os.WriteFile(filepath.Join(state, "acknowledged", "x"), nil, 0o600))
		},
		"records that are a link": func(f *fixture, state, _ string) {
			elsewhere := filepath.Join(f.dir, "elsewhere")
			f.must(os.Rename(filepath.Join(state, "records"), elsewhere))
			f.must(os.Symlink(elsewhere, filepath.Join(state, "records")))
		},
		"marks that are a file": func(f *fixture, state, _ string) {
			f.must(os.Remove(filepath.Join(state, "acknowledged")))
			f.must(os.WriteFile(filepath.Join(state, "acknowledged"), nil, 0o600))
		},
		"a lock that is a link": func(f *fixture, state, _ string) {
			f.must(os.Remove(filepath.Join(state, "lock")))
			f.must(os.Symlink(filepath.Join(f.dir, "elsewhere"), filepath.Join(state, "lock")))
		},
		"a temporary directory that holds a full one": func(f *fixture, state, _ string) {
			f.must(os.MkdirAll(filepath.Join(state, "tmp", "a", "b"), 0o700))
		},
	} {
		t.Run(label, func(t *testing.T) {
			f := newFixture(t)
			e, other := f.put(f.entry(1, shape{})), f.entry(3, shape{})
			f.high = down
			waiting := lines{pending: []string{waits(e, "SERVER_UNAVAILABLE")}}
			f.expect("queued", waiting, e)
			f.put(other)
			f.high = f.takes
			state := f.flags["--state"]
			spoil(f, state, filepath.Join(state, "records", e.id.String()+".cose"))
			// Nothing is sent, the entry that has no record included.
			f.refusedRun(label, "STATE_UNAVAILABLE")
		})
	}
}

func TestWhatWasLeftHalfWrittenIsRemoved(t *testing.T) {
	f := newFixture(t)
	f.expect("the first run", lines{})
	left := filepath.Join(f.flags["--state"], "tmp", "1")
	f.must(os.WriteFile(left, []byte("half"), 0o600))
	e := f.put(f.entry(1, shape{}))
	f.expect("after a kill", lines{acknowledged: []string{ack(e)}}, e)
	if _, err := os.Lstat(left); !os.IsNotExist(err) {
		t.Fatalf("the temporary file is there: %v", err)
	}
	// A kill between naming a record and removing its temporary name leaves
	// both: the record stands.
	record := filepath.Join(f.flags["--state"], "records", e.id.String()+".cose")
	f.must(os.Link(record, left))
	f.expect("after another", lines{})
}

// A run killed between storing the record and the answer, or between the answer
// and the mark, leaves the record without a mark: the same bytes are sent again.
func TestAKilledRunSendsTheStoredBytesAgain(t *testing.T) {
	f := newFixture(t)
	e := f.put(f.entry(1, shape{}))
	f.expect("sent and taken", lines{acknowledged: []string{ack(e)}}, e)
	first := f.requests[0].body
	f.must(os.Remove(filepath.Join(f.flags["--state"], "acknowledged", e.id.String())))
	f.expect("without the mark", lines{acknowledged: []string{ack(e)}}, e)
	if !bytes.Equal(first, f.requests[0].body) {
		t.Fatal("other bytes were sent")
	}
}

func TestTheStateKeepsOneRecordOfATransfer(t *testing.T) {
	f := newFixture(t)
	verify := mustConfigure(t, f).openRecord
	id := receiptstest.ID(1)
	if _, err := openState(f.flags["--state"], nil); err == nil {
		t.Fatal("opened with no way to verify")
	}
	s, err := openState(f.flags["--state"], verify)
	f.must(err)
	if err := s.acknowledge(id); err == nil {
		t.Fatal("acknowledged what is not there")
	}
	if _, err := s.add(id, promotionOf(t, receiptstest.Key(t), id)); err == nil {
		t.Fatal("stored a record that does not verify")
	}
	if _, err := s.add(receiptstest.ID(2), promotionOf(t, f.promoter, id)); err == nil {
		t.Fatal("stored a record under another transfer")
	}
	signed := promotionOf(t, f.promoter, id)
	added, err := s.add(id, signed)
	f.must(err)
	signed[0] ^= 1
	if held, ok := s.held(id); !ok || held.acknowledged || !bytes.Equal(held.envelope, added.envelope) ||
		bytes.Equal(held.envelope, signed) {
		t.Fatal("the state does not hold its own copy of the record")
	}
	other := promotionOf(t, f.promoter, id, func(p *receipts.Promotion) { p.PromotedAt++ })
	if _, err := s.add(id, other); err == nil {
		t.Fatal("replaced a record")
	}
	f.must(s.acknowledge(id))
	if err := s.acknowledge(id); err == nil {
		t.Fatal("acknowledged twice")
	}
	f.must(s.close())

	s, err = openState(f.flags["--state"], verify)
	f.must(err)
	held, ok := s.held(id)
	if !ok || !held.acknowledged || !bytes.Equal(held.envelope, added.envelope) {
		t.Fatalf("after opening again: %v %+v", ok, held)
	}
	f.must(s.close())
}

// A record that stands in the directory but not in memory is never replaced.
func TestARecordIsNeverReplaced(t *testing.T) {
	f := newFixture(t)
	id := receiptstest.ID(1)
	s, err := openState(f.flags["--state"], mustConfigure(t, f).openRecord)
	f.must(err)
	path := filepath.Join(f.flags["--state"], "records", id.String()+".cose")
	f.must(os.WriteFile(path, []byte("there"), 0o600))
	if _, err := s.add(id, promotionOf(t, f.promoter, id)); err == nil {
		t.Fatal("replaced a file")
	}
	got, err := os.ReadFile(path) //nolint:gosec // The test's own file.
	f.must(err)
	if _, ok := s.held(id); ok || string(got) != "there" {
		t.Fatalf("held %v, file %q", ok, got)
	}
	f.must(s.close())
}
