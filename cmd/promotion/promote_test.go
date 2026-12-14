package main

import (
	"bytes"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/bearyjd/secure-transfer-platform/internal/crypto/mtls"
	"github.com/bearyjd/secure-transfer-platform/internal/receipts"
	"github.com/bearyjd/secure-transfer-platform/internal/receipts/receiptstest"
)

func TestAnEligibleEntryIsSentWithItsOriginalsUnchanged(t *testing.T) {
	f := newFixture(t)
	e := f.put(f.entry(1, shape{}))
	outbox := f.snapshot(f.flags["--outbox"])
	f.expect("the first run", lines{acknowledged: []string{ack(e)}}, e)

	r := f.requests[0]
	if r.method != http.MethodPost || r.url != "https://127.0.0.1:8443/v1/ingest/promotion" ||
		r.contentType != "application/cbor" || r.length != int64(len(r.body)) {
		t.Fatalf("the request is %s %s, %s, %d of %d bytes", r.method, r.url, r.contentType, r.length, len(r.body))
	}
	if len(f.drops) != 1 || f.drops[0] != mtls.HighDropName || f.urls[0] != f.flags["--high-drop"] {
		t.Fatalf("the client was made for %q at %q, want HIGH-DROP at the URL", f.drops, f.urls)
	}
	files := f.given[0]
	for flag, got := range map[string][]byte{
		"--server-ca": files.ServerCA, "--server-cert": files.ServerCert,
		"--client-cert": files.ClientCert, "--client-key": files.ClientKey,
	} {
		if string(got) != "stand-in for "+flag {
			t.Fatalf("the client got %q as %s", got, flag)
		}
	}

	// The bundle passes HIGH-DROP's own checks, and its record names the
	// originals.
	bundle, err := receipts.ParseBundle(r.body)
	f.must(err)
	low, err := receipts.NewReceiptKeys(nil, receiptstest.Trust(receiptstest.LowDrop, f.lowReceipt))
	f.must(err)
	checked, err := receipts.CheckBundle(bundle, receipts.BundleTrust{
		Destination: receiptstest.HighDrop,
		Manifest:    receiptstest.KeySet(t, receiptstest.Source, f.manifest),
		Promotion:   receiptstest.KeySet(t, receiptstest.LowDrop, f.promoter),
		Receipt:     low,
	})
	f.must(err)
	p, m := checked.Promotion, checked.Manifest
	if p.TransferID != e.id || p.Promoter != receiptstest.LowDrop || p.Destination != receiptstest.HighDrop ||
		p.Mode != receipts.Automatic || p.Approver != "" || p.PromotedAt != f.now {
		t.Fatalf("the promotion record says %+v", p)
	}
	if p.AuthorizationDigest != m.AuthorizationDigest || p.ManifestDigest != m.Digest ||
		hex.EncodeToString(p.LowReceiptDigest[:]) != hexSum(e.receipt) {
		t.Fatalf("the promotion record's digests are not the originals'")
	}

	f.expect("the run after: an acknowledged transfer is not sent again", lines{})
	if got := f.snapshot(f.flags["--outbox"]); got != outbox {
		t.Fatalf("the outbox changed:\n%s\n%s", outbox, got)
	}
}

func TestTheRecordIsStoredBeforeTheFirstAttemptAndSentAgainUnchanged(t *testing.T) {
	f := newFixture(t)
	e := f.put(f.entry(1, shape{}))
	state := f.flags["--state"]
	var first []byte
	f.high = func(_ request, body []byte) (*http.Response, error) {
		bundle, err := receipts.ParseBundle(body)
		f.must(err)
		first = body
		stored, err := os.ReadFile(filepath.Join(state, "records", e.id.String()+".cose")) //nolint:gosec // The test's own file.
		f.must(err)
		if !bytes.Equal(stored, bundle.Promotion) {
			t.Fatal("the record sent is not the one stored")
		}
		if _, err := os.Lstat(filepath.Join(state, "acknowledged", e.id.String())); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("marked as acknowledged before an answer: %v", err)
		}
		return nil, errors.New("closed")
	}
	f.expect("no answer", lines{pending: []string{waits(e, "SERVER_UNAVAILABLE")}}, e)
	sent := first
	f.expect("again", lines{pending: []string{waits(e, "SERVER_UNAVAILABLE")}}, e)
	if !bytes.Equal(f.requests[0].body, sent) {
		t.Fatal("a later attempt, at a later time, sends other bytes")
	}
	// Another own promotion key changes nothing about a record that is stored.
	old := f.promoter
	f.promoter = receiptstest.Key(t)
	r := f.record()
	r.own = append(r.own, f.own("promotion-signing", old))
	f.configure(r)
	f.flags["--signing-key"] = f.file("next.key", f.promoter.Seed())
	f.expect("under a newer key", lines{pending: []string{waits(e, "SERVER_UNAVAILABLE")}}, e)
	if !bytes.Equal(f.requests[0].body, sent) {
		t.Fatal("a new signing key changed what is sent again")
	}
	f.high = func(_ request, body []byte) (*http.Response, error) {
		return response(200, "application/json", receivedBody(e.id.String(), hexSum(e.pkg))), nil
	}
	f.expect("an answer at last", lines{acknowledged: []string{ack(e)}}, e)
	if !bytes.Equal(f.requests[0].body, sent) {
		t.Fatal("the acknowledged attempt sends other bytes")
	}
	f.expect("after the answer", lines{})
}

func TestEachEntryThatFailsACheckIsRefusedAndNothingOfItSent(t *testing.T) {
	for name, c := range map[string]struct {
		code  string
		spoil func(f *fixture) collected
	}{
		"a ciphertext changed": {"INCONSISTENT", func(f *fixture) collected {
			e := f.entry(2, shape{})
			e.pkg[len(e.pkg)-1] ^= 1
			return e
		}},
		"a package cut short": {"MALFORMED", func(f *fixture) collected {
			e := f.entry(2, shape{})
			e.pkg = e.pkg[:len(e.pkg)-1]
			return e
		}},
		"a manifest of a key that is not trusted": {"UNTRUSTED_KEY", func(f *fixture) collected {
			e := f.entry(2, shape{})
			e.pkg = receiptstest.Package(f.t, receiptstest.Key(f.t), e.id, receipts.Low,
				[]string{receipts.High, receipts.Low}, []byte("synthetic"))
			return e
		}},
		"a receipt whose signature is changed": {"BAD_SIGNATURE", func(f *fixture) collected {
			e := f.entry(2, shape{})
			e.receipt[len(e.receipt)-1] ^= 1
			return e
		}},
		"a receipt of a key that is not trusted": {"UNTRUSTED_KEY", func(f *fixture) collected {
			key := receiptstest.Key(f.t)
			return f.entry(2, shape{signer: &key})
		}},
		"a receipt signed with the promotion key": {"UNTRUSTED_KEY", func(f *fixture) collected {
			return f.entry(2, shape{signer: &f.promoter})
		}},
		"a receipt signed with the manifest key": {"UNTRUSTED_KEY", func(f *fixture) collected {
			return f.entry(2, shape{signer: &f.manifest})
		}},
		"a receipt that is too long": {"TOO_LARGE", func(f *fixture) collected {
			e := f.entry(2, shape{})
			e.receipt = append(e.receipt, make([]byte, receipts.ReceiptLimit)...)
			return e
		}},
		"an empty receipt": {"MALFORMED", func(f *fixture) collected {
			e := f.entry(2, shape{})
			e.receipt = nil
			return e
		}},
		"the package is judged before the receipt": {"INCONSISTENT", func(f *fixture) collected {
			e := f.entry(2, shape{})
			e.pkg[len(e.pkg)-1] ^= 1
			e.receipt = append(e.receipt, make([]byte, receipts.ReceiptLimit)...)
			return e
		}},
		"a HIGH package with a LOW receipt naming it": {"BUNDLE_MISMATCH", func(f *fixture) collected {
			return f.entry(2, shape{route: receipts.High})
		}},
		"another appliance's receipt under an own key": {"ISSUER_MISMATCH", func(f *fixture) collected {
			// SignReceipt signs only what verifies, so the record is made as
			// that appliance's and the appliance renamed.
			e := f.entry(2, shape{})
			r := f.record()
			r.id = "low-drop-02"
			f.configure(r)
			return e
		}},
		"a receipt for another manifest": {"BUNDLE_MISMATCH", func(f *fixture) collected {
			return f.entry(2, shape{receipt: func(r *receipts.Receipt) { r.ManifestDigest[0] ^= 1 }})
		}},
		"a receipt for another authorization": {"BUNDLE_MISMATCH", func(f *fixture) collected {
			return f.entry(2, shape{receipt: func(r *receipts.Receipt) { r.AuthorizationDigest[0] ^= 1 }})
		}},
		"a receipt for another ciphertext": {"BUNDLE_MISMATCH", func(f *fixture) collected {
			return f.entry(2, shape{receipt: func(r *receipts.Receipt) { r.CiphertextDigest[0] ^= 1 }})
		}},
		"a receipt of another transfer": {"BUNDLE_MISMATCH", func(f *fixture) collected {
			return f.entry(2, shape{receipt: func(r *receipts.Receipt) { r.TransferID = receiptstest.ID(3) }})
		}},
		"an entry under another transfer's name": {"BUNDLE_MISMATCH", func(f *fixture) collected {
			e := f.entry(2, shape{})
			e.name = receiptstest.ID(3).String() + ".promote"
			return e
		}},
		"a DUPLICATE receipt": {"NOT_ELIGIBLE", func(f *fixture) collected {
			return f.entry(2, shape{receipt: func(r *receipts.Receipt) { r.Outcome = receipts.Duplicate }})
		}},
		"a QUARANTINED receipt": {"NOT_ELIGIBLE", func(f *fixture) collected {
			return f.entry(2, shape{receipt: func(r *receipts.Receipt) { r.Outcome = receipts.Quarantined }})
		}},
		"the outcome is judged before the size": {"NOT_ELIGIBLE", func(f *fixture) collected {
			return f.entry(2, shape{
				ciphertext: strings.Repeat("x", int(limit)),
				receipt:    func(r *receipts.Receipt) { r.Outcome = receipts.Duplicate },
			})
		}},
		"over the limit": {"PACKAGE_OVER_LIMIT", func(f *fixture) collected {
			return f.entry(2, shape{ciphertext: strings.Repeat("x", int(limit))})
		}},
		"over the limit and for LOW alone": {"PACKAGE_OVER_LIMIT", func(f *fixture) collected {
			return f.entry(2, shape{
				ciphertext: strings.Repeat("x", int(limit)), recipients: []string{receipts.Low},
			})
		}},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			bad := f.put(c.spoil(f))
			f.expect("alone", lines{refused: []string{named(bad.name, c.code)}})
			if left := f.snapshot(filepath.Join(f.flags["--state"], "records")); strings.Count(left, "\n") != 1 {
				t.Fatalf("a record was made for a refused entry:\n%s", left)
			}
			// The good case beside it, and again with it gone.
			if c.code == "ISSUER_MISMATCH" {
				f.configure(f.record())
				f.remove(bad.name)
			}
			good := f.put(f.entry(1, shape{}))
			want := lines{acknowledged: []string{ack(good)}}
			if c.code != "ISSUER_MISMATCH" {
				want.refused = []string{named(bad.name, c.code)}
			}
			f.expect("beside a good entry", want, good)
			f.remove(bad.name)
			f.expect("gone", lines{})
		})
	}
}

func TestAPackageAtTheLimitIsSent(t *testing.T) {
	f := newFixture(t)
	e := f.entry(1, shape{ciphertext: strings.Repeat("x", 600)})
	r := f.record()
	r.limit = uint64(len(e.pkg)) - 1
	f.configure(r)
	f.put(e)
	f.expect("one byte over", lines{refused: []string{named(e.name, "PACKAGE_OVER_LIMIT")}})
	r.limit++
	f.configure(r)
	f.expect("at the limit", lines{acknowledged: []string{ack(e)}}, e)
}

func TestBadNamesAndBadEntries(t *testing.T) {
	id := receiptstest.ID(2)
	good := id.String() + ".promote"
	for _, name := range []string{
		"x", "x.promote", id.String(), good + "d", "0190ABCD-0000-7000-8000-000000000002.promote",
		"{" + id.String() + "}.promote", id.String() + ".PROMOTE", good + ".promote", " " + good,
		"01000000-0000-4000-8000-000000000002.promote",
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			e := f.entry(2, shape{})
			e.name = name
			f.put(e)
			f.expect("refused", lines{refused: []string{named(name, "BAD_NAME")}})
		})
	}

	for label, spoil := range map[string]func(f *fixture, path string){
		"a file": func(f *fixture, path string) {
			f.must(os.RemoveAll(path))
			f.must(os.WriteFile(path, []byte("x"), 0o600))
		},
		"a pipe": func(f *fixture, path string) {
			f.must(os.RemoveAll(path))
			f.must(syscall.Mkfifo(path, 0o600))
		},
		"a link to a good entry": func(f *fixture, path string) {
			elsewhere := filepath.Join(f.dir, "elsewhere")
			f.must(os.Rename(path, elsewhere))
			f.must(os.Symlink(elsewhere, path))
		},
		"a link to nothing": func(f *fixture, path string) {
			f.must(os.RemoveAll(path))
			f.must(os.Symlink(filepath.Join(f.dir, "none"), path))
		},
		"an empty directory": func(f *fixture, path string) {
			f.must(os.Remove(filepath.Join(path, "package.pkg")))
			f.must(os.Remove(filepath.Join(path, "receipt.cose")))
		},
		"no receipt": func(f *fixture, path string) { f.must(os.Remove(filepath.Join(path, "receipt.cose"))) },
		"no package": func(f *fixture, path string) { f.must(os.Remove(filepath.Join(path, "package.pkg"))) },
		"a third file": func(f *fixture, path string) {
			f.must(os.WriteFile(filepath.Join(path, "more"), nil, 0o600))
		},
		"a third, hidden file": func(f *fixture, path string) {
			f.must(os.WriteFile(filepath.Join(path, ".more"), nil, 0o600))
		},
		"another name": func(f *fixture, path string) {
			f.must(os.Rename(filepath.Join(path, "receipt.cose"), filepath.Join(path, "receipt.COSE")))
		},
		"a package that is a link": func(f *fixture, path string) {
			elsewhere := filepath.Join(f.dir, "elsewhere")
			f.must(os.Rename(filepath.Join(path, "package.pkg"), elsewhere))
			f.must(os.Symlink(elsewhere, filepath.Join(path, "package.pkg")))
		},
		"a receipt that is a directory": func(f *fixture, path string) {
			f.must(os.Remove(filepath.Join(path, "receipt.cose")))
			f.must(os.Mkdir(filepath.Join(path, "receipt.cose"), 0o700))
		},
		"a receipt that is a pipe": func(f *fixture, path string) {
			f.must(os.Remove(filepath.Join(path, "receipt.cose")))
			f.must(syscall.Mkfifo(filepath.Join(path, "receipt.cose"), 0o600))
		},
	} {
		t.Run(label, func(t *testing.T) {
			f := newFixture(t)
			bad := f.put(f.entry(2, shape{}))
			spoil(f, filepath.Join(f.flags["--outbox"], bad.name))
			// A package that is bad as well changes nothing: step 2 is first.
			f.expect("refused", lines{refused: []string{named(bad.name, "BAD_ENTRY")}})
			f.remove(bad.name)
			f.put(bad)
			f.expect("repaired", lines{acknowledged: []string{ack(bad)}}, bad)
		})
	}
}

func TestTemporaryNamesArePassedOver(t *testing.T) {
	f := newFixture(t)
	e := f.entry(1, shape{})
	for _, name := range []string{".stp-receiver-1", "." + e.name, e.name + ".tmp", "x.tmp"} {
		other := e
		other.name = name
		f.put(other)
	}
	f.expect("only temporary names", lines{})
}

func TestForLowAloneIsListedEveryRunAndNeverSent(t *testing.T) {
	f := newFixture(t)
	only := f.put(f.entry(1, shape{recipients: []string{receipts.Low}}))
	other := f.put(f.entry(2, shape{}))
	listed := []string{named(only.name, "NOT_ELIGIBLE")}
	f.expect("beside another", lines{acknowledged: []string{ack(other)}, ineligible: listed}, other)
	f.expect("again", lines{ineligible: listed})
}

func TestEachTransferGetsOneAttemptInAscendingOrder(t *testing.T) {
	f := newFixture(t)
	three, one, two := f.put(f.entry(3, shape{})), f.put(f.entry(1, shape{})), f.put(f.entry(2, shape{}))
	f.high = down
	f.expect("none answered", lines{pending: []string{
		waits(one, "SERVER_UNAVAILABLE"), waits(two, "SERVER_UNAVAILABLE"), waits(three, "SERVER_UNAVAILABLE"),
	}}, one, two, three)
	f.high = func(r request, body []byte) (*http.Response, error) {
		if bytes.Contains(body, two.pkg) {
			return f.takes(r, body)
		}
		return response(503, "application/json", `{"code":"UNAVAILABLE"}`), nil
	}
	f.expect("one answered", lines{
		acknowledged: []string{ack(two)},
		pending:      []string{waits(one, "NOT_ACKNOWLEDGED"), waits(three, "NOT_ACKNOWLEDGED")},
	}, one, two, three)
	f.high = f.takes
	f.expect("the other two", lines{acknowledged: []string{ack(one), ack(three)}}, one, three)
	f.expect("all taken", lines{})
}

func TestAQueuedTransferIsSentOnlyWhileItsEntryPasses(t *testing.T) {
	f := newFixture(t)
	e := f.put(f.entry(1, shape{}))
	f.high = down
	waiting := lines{pending: []string{waits(e, "SERVER_UNAVAILABLE")}}
	f.expect("queued", waiting, e)
	sent := f.requests[0].body
	f.high = f.takes

	f.remove(e.name)
	f.expect("its entry gone", lines{})
	changed := e
	changed.pkg = bytes.Clone(e.pkg)
	changed.pkg[len(changed.pkg)-1] ^= 1
	f.put(changed)
	f.expect("its package changed", lines{refused: []string{named(e.name, "INCONSISTENT")}})

	// Another good package, and another good receipt, under the same id.
	for label, other := range map[string]collected{
		"another package": f.entry(1, shape{ciphertext: "other synthetic ciphertext"}),
		"another receipt": f.entry(1, shape{receipt: func(r *receipts.Receipt) { r.ReceivedAt++ }}),
	} {
		f.remove(e.name)
		f.put(other)
		f.expect(label, lines{refused: []string{named(e.name, "CONFLICT")}})
	}
	// Another destination: the stored record is neither sent nor replaced.
	f.remove(e.name)
	f.put(e)
	f.flags["--destination"] = "high-drop-02"
	f.expect("another destination", lines{refused: []string{named(e.name, "CONFLICT")}})
	f.flags["--destination"] = receiptstest.HighDrop

	f.expect("as it was", lines{acknowledged: []string{ack(e)}}, e)
	if !bytes.Equal(f.requests[0].body, sent) {
		t.Fatal("another promotion record than the first was sent")
	}
	// Once acknowledged: another destination says nothing, another receipt is
	// still a conflict.
	f.flags["--destination"] = "high-drop-02"
	f.expect("acknowledged, another destination", lines{})
	f.remove(e.name)
	f.put(f.entry(1, shape{receipt: func(r *receipts.Receipt) { r.ReceivedAt++ }}))
	f.expect("acknowledged, another receipt", lines{refused: []string{named(e.name, "CONFLICT")}})
}

type brokenBody struct{}

func (brokenBody) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }
func (brokenBody) Close() error             { return nil }

func TestOnlyTheExactAnswerAcknowledges(t *testing.T) {
	f := newFixture(t)
	e := f.put(f.entry(1, shape{}))
	id, digest := e.id.String(), hexSum(e.pkg)
	exact := receivedBody(id, digest)
	fails := func(why error) func(request, []byte) (*http.Response, error) {
		return func(request, []byte) (*http.Response, error) { return nil, why }
	}
	answers := func(status int, kind, body string) func(request, []byte) (*http.Response, error) {
		return func(request, []byte) (*http.Response, error) { return response(status, kind, body), nil }
	}
	for _, c := range []struct {
		label, code string
		status      int
		kind, body  string
		err         error
	}{
		{label: "an untrusted server", code: "SERVER_UNTRUSTED", err: errors.Join(io.EOF, mtls.ErrPeerUntrusted)},
		{label: "no connection", code: "SERVER_UNAVAILABLE", err: io.EOF},
		{"a redirect", "NOT_ACKNOWLEDGED", 307, "application/json", exact, nil},
		{"202", "NOT_ACKNOWLEDGED", 202, "application/json", exact, nil},
		{"409", "NOT_ACKNOWLEDGED", 409, "application/json", exact, nil},
		{"422", "NOT_ACKNOWLEDGED", 422, "application/json", `{"code":"NOT_ELIGIBLE"}`, nil},
		{"as text", "NOT_ACKNOWLEDGED", 200, "text/plain", exact, nil},
		{"no content type", "NOT_ACKNOWLEDGED", 200, "", exact, nil},
		{"another result", "NOT_ACKNOWLEDGED", 200, "application/json",
			strings.Replace(exact, "RECEIVED", "COLLECTED", 1), nil},
		{"another id", "NOT_ACKNOWLEDGED", 200, "application/json",
			receivedBody(receiptstest.ID(9).String(), digest), nil},
		{"another digest", "NOT_ACKNOWLEDGED", 200, "application/json", receivedBody(id, hexSum(e.receipt)), nil},
		{"another result first, then the exact members", "NOT_ACKNOWLEDGED", 200, "application/json",
			`{"result":"COLLECTED",` + strings.TrimPrefix(exact, "{"), nil},
		{"the result twice", "NOT_ACKNOWLEDGED", 200, "application/json",
			strings.TrimSuffix(exact, "}") + `,"result":"RECEIVED"}`, nil},
		{"an added member", "NOT_ACKNOWLEDGED", 200, "application/json",
			strings.TrimSuffix(exact, "}") + `,"more":"x"}`, nil},
		{"too long", "NOT_ACKNOWLEDGED", 200, "application/json", exact + strings.Repeat(" ", maxAnswer), nil},
	} {
		if c.err != nil {
			f.high = fails(c.err) //nolint:bodyclose // A stand-in: the program under test closes the body.
		} else {
			f.high = answers(c.status, c.kind, c.body) //nolint:bodyclose // A stand-in: the program under test closes the body.
		}
		f.expect(c.label, lines{pending: []string{waits(e, c.code)}}, e)
	}
	f.high = func(request, []byte) (*http.Response, error) {
		cut := response(200, "application/json", "")
		cut.Body = brokenBody{}
		return cut, nil
	}
	f.expect("a body cut short", lines{pending: []string{waits(e, "SERVER_UNAVAILABLE")}}, e)

	f.high = fails(errors.Join(io.EOF, mtls.ErrRequest)) //nolint:bodyclose // A stand-in: the program under test closes the body.
	f.faults("a request the client refuses")

	f.high = answers(200, "application/json", exact+strings.Repeat(" ", maxAnswer-len(exact))) //nolint:bodyclose // A stand-in: the program under test closes the body.
	f.expect("the longest exact answer", lines{acknowledged: []string{ack(e)}}, e)
}

func TestNothingIsSentThatCouldNotBeStored(t *testing.T) {
	f := newFixture(t)
	one, two := f.put(f.entry(1, shape{})), f.put(f.entry(2, shape{}))
	records := filepath.Join(f.flags["--state"], "records")
	aside := filepath.Join(f.dir, "aside")
	// While the first is sent, the place for records stops being a directory.
	f.high = func(r request, body []byte) (*http.Response, error) {
		f.must(os.Rename(records, aside))
		f.must(os.WriteFile(records, nil, 0o600))
		return down(r, body)
	}
	f.faults("a record cannot be stored")
	f.sent("only the stored one", one)
	first := f.requests[0].body
	f.must(os.Remove(records))
	f.must(os.Rename(aside, records))
	f.high = f.takes
	f.expect("mended", lines{acknowledged: []string{ack(one), ack(two)}}, one, two)
	if !bytes.Equal(f.requests[0].body, first) {
		t.Fatal("the stored record was not sent again")
	}
}

func TestAnAnswerThatCannotBeMarkedIsNotReported(t *testing.T) {
	f := newFixture(t)
	one, two := f.put(f.entry(1, shape{})), f.put(f.entry(2, shape{}))
	marks := filepath.Join(f.flags["--state"], "acknowledged")
	f.high = func(r request, body []byte) (*http.Response, error) {
		f.must(os.Remove(marks))
		f.must(os.WriteFile(marks, nil, 0o600))
		return f.takes(r, body)
	}
	f.faults("a mark cannot be made")
	f.sent("the run ends there", one)
	first := f.requests[0].body
	f.must(os.Remove(marks))
	f.high = f.takes
	f.expect("sent again", lines{acknowledged: []string{ack(one), ack(two)}}, one, two)
	if !bytes.Equal(f.requests[0].body, first) {
		t.Fatal("the stored record was not sent again")
	}
}

// The fault is a package this user may not read, so the test fails under a user
// who may read every file.
func TestAFaultWithOneEntryDoesNotKeepTheOthersFromTheirAttempt(t *testing.T) {
	f := newFixture(t)
	one, two := f.put(f.entry(1, shape{})), f.put(f.entry(2, shape{}))
	unreadable := filepath.Join(f.flags["--outbox"], one.name, "package.pkg")
	f.must(os.Chmod(unreadable, 0))
	f.faults("the first entry cannot be read")
	if said := f.stderr.String(); !strings.Contains(said, one.name) || !strings.Contains(said, "permission denied") {
		t.Fatalf("the fault said is not that of the first entry: %s", said)
	}
	f.sent("the second all the same", two)
	state := f.flags["--state"]
	_, err := os.Lstat(filepath.Join(state, "acknowledged", two.id.String()))
	f.must(err)
	if _, err := os.Lstat(filepath.Join(state, "records", one.id.String()+".cose")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a record was made for an entry that was not read: %v", err)
	}
	f.must(os.Chmod(unreadable, 0o600))
	f.expect("readable again", lines{acknowledged: []string{ack(one)}}, one)
}

func TestAHostFaultIsNeitherARefusalNorIneligible(t *testing.T) {
	f := newFixture(t)
	c := mustConfigure(t, f)
	// A path too long for the system is a fault of the host, not of an entry.
	long := strings.Repeat("/"+strings.Repeat("d", 200), 30)
	_, err := c.examine(long, receiptstest.ID(1).String()+".promote", nil)
	var no *rejected
	if err == nil || errors.As(err, &no) || errors.Is(err, errIneligible) {
		t.Fatalf("a fault of the host is %v", err)
	}
}

func TestTheClockGivesTheTimeWithoutNow(t *testing.T) {
	f := newFixture(t)
	f.now = 0
	e := f.put(f.entry(1, shape{}))
	f.expect("by the clock", lines{acknowledged: []string{ack(e)}}, e)
	bundle, err := receipts.ParseBundle(f.requests[0].body)
	f.must(err)
	p, err := receipts.OpenPromotion(bundle.Promotion, receiptstest.KeySet(t, receiptstest.LowDrop, f.promoter))
	f.must(err)
	if p.PromotedAt != startOfTests+500 {
		t.Fatalf("promoted_at is %d, want the clock's %d", p.PromotedAt, f.clock.Unix())
	}
	two := f.put(f.entry(2, shape{}))
	f.clock = f.clock.AddDate(-100, 0, 0)
	f.faults("a clock before 1970")
	f.sent("nothing under such a clock")
	f.clock = f.clock.AddDate(100, 0, 0)
	f.expect("a good clock", lines{acknowledged: []string{ack(two)}}, two)
}
