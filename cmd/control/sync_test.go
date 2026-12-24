package main

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/bearyjd/secure-transfer-platform/internal/audit"
	"github.com/bearyjd/secure-transfer-platform/internal/authorization/wire"
	"github.com/bearyjd/secure-transfer-platform/internal/crypto"
	"github.com/bearyjd/secure-transfer-platform/internal/crypto/mtls"
	"github.com/bearyjd/secure-transfer-platform/internal/receipts"
)

// standIn takes the place of the mutual TLS client: it answers each request
// with what it was told. It opens no connection. What the real client refuses
// is shown by internal/crypto/mtls and by AT-18.
type standIn struct {
	answer func() (*http.Response, error)
	asked  []*http.Request
}

func (s *standIn) URL() string { return "https://high-drop.synthetic.invalid:8443" }

func (s *standIn) Do(r *http.Request) (*http.Response, error) {
	s.asked = append(s.asked, r)
	return s.answer()
}

func answers(status int, contentType string, body io.Reader) *standIn {
	return &standIn{answer: func() (*http.Response, error) {
		header := http.Header{}
		if contentType != "" {
			header.Set("Content-Type", contentType)
		}
		return &http.Response{StatusCode: status, Header: header, Body: io.NopCloser(body)}, nil
	}}
}

func listBody(envelopes ...[]byte) string {
	items := make([]string, len(envelopes))
	for i, e := range envelopes {
		items[i] = `"` + base64.StdEncoding.EncodeToString(e) + `"`
	}
	return `{"receipts":[` + strings.Join(items, ",") + `]}`
}

func serves(envelopes ...[]byte) *standIn {
	return answers(200, "application/json", strings.NewReader(listBody(envelopes...)))
}

// syncArguments are the flags of a sync. The four files are never read: the
// stand-in takes the place of what reads them.
func (b *bench) syncArguments(changes flags) []string {
	return arguments("sync", map[string]string{
		"--appliance":   b.appliance,
		"--state":       b.state,
		"--high-drop":   "https://127.0.0.1:8443",
		"--server-ca":   b.path("server-ca"),
		"--server-cert": b.path("server-cert"),
		"--client-cert": b.path("client-cert"),
		"--client-key":  b.path("client-key"),
	}, changes)
}

func (b *bench) statusArguments(changes flags) []string {
	return arguments("status", map[string]string{"--appliance": b.appliance, "--state": b.state}, changes)
}

// sync runs a sync against the stand-in.
func (b *bench) sync(high *standIn, args []string) result {
	b.t.Helper()
	var stdout, stderr bytes.Buffer
	status := run(args, environment{
		stdout: &stdout, stderr: &stderr,
		// Neither command reads a clock or a random source.
		connect: func(syncArgs) (drop, error) { return high, nil },
	})
	return result{status, stdout.String(), stderr.String()}
}

// transferred is an issued transfer.
type transferred struct {
	id       receipts.ID
	route    string
	envelope []byte
}

func (b *bench) transfer(route string) transferred {
	b.t.Helper()
	got, envelope := b.issue(flags{"--route": &route})
	text, ok := got["transfer_id"].(string)
	if !ok {
		b.t.Fatal("no transfer id")
	}
	id, err := receipts.ParseID(text)
	if err != nil {
		b.t.Fatal(err)
	}
	return transferred{id: id, route: route, envelope: envelope}
}

// receipt is a signed COLLECTED receipt of the drop of the collection, direct
// or, at HIGH for a LOW transfer, promoted; changed as said.
func (b *bench) receipt(x transferred, collection string, change ...func(*receipts.Receipt)) []byte {
	b.t.Helper()
	digest := func(text string) crypto.Digest {
		d, err := crypto.Sum([]byte(text))
		if err != nil {
			b.t.Fatal(err)
		}
		return d
	}
	authorized, err := crypto.Sum(x.envelope)
	if err != nil {
		b.t.Fatal(err)
	}
	r := receipts.Receipt{
		TransferID: x.id, Receiver: "high-drop-01", Collection: collection, Ingest: receipts.Direct,
		OriginalRoute: collection, AuthorizationDigest: authorized, ManifestDigest: digest("manifest"),
		CiphertextDigest: digest("ciphertext"), ReceivedAt: now, Outcome: receipts.Collected,
	}
	key := testKey(b.t, "high")
	if collection == receipts.Low {
		r.Receiver, key = "low-drop-01", testKey(b.t, "low")
	} else if x.route == receipts.Low {
		promotion := digest("promotion")
		r.Ingest, r.OriginalRoute, r.PromotionDigest = receipts.Promoted, receipts.Low, &promotion
	}
	for _, c := range change {
		c(&r)
	}
	envelope, err := receipts.SignReceipt(r, key)
	if err != nil {
		b.t.Fatal(err)
	}
	return envelope
}

// states runs status and returns what it says of each transfer.
func (b *bench) states() map[receipts.ID]string {
	b.t.Helper()
	r := b.run(b.statusArguments(nil))
	got := line(b.t, r, exitDone, "transfers")
	list, ok := got["transfers"].([]any)
	if !ok {
		b.t.Fatalf("transfers %v", got["transfers"])
	}
	states := map[receipts.ID]string{}
	last := ""
	for _, element := range list {
		m, ok := element.(map[string]any)
		if !ok || len(m) != 3 {
			b.t.Fatalf("element %v", element)
		}
		text, route, state := fmt.Sprint(m["transfer_id"]), fmt.Sprint(m["route"]), fmt.Sprint(m["state"])
		id, err := receipts.ParseID(text)
		if err != nil || text <= last || (route != receipts.High && route != receipts.Low) {
			b.t.Fatalf("element %v after %s: %v", m, last, err)
		}
		last, states[id] = text, state
	}
	return states
}

func (b *bench) wantState(x transferred, want audit.State) {
	b.t.Helper()
	if got := b.states()[x.id]; got != string(want) {
		b.t.Errorf("state %s, want %s", got, want)
	}
}

// answered reads the line of a sync that judged receipts.
func answered(t testing.TB, r result, status int, want string) {
	t.Helper()
	if r.status != status || r.stdout != want+"\n" {
		t.Errorf("status %d, line %q; want %d, %q (stderr %q)", r.status, r.stdout, status, want, r.stderr)
	}
}

func acceptedElement(position int, x transferred, collection, outcome string) string {
	return fmt.Sprintf(`{"position":%d,"transfer_id":"%s","collection":"%s","outcome":"%s"}`,
		position, x.id, collection, outcome)
}

// The done line: a transfer is shown reconciled only after a valid signed HIGH
// receipt for its id.
func TestSyncReconciles(t *testing.T) {
	t.Parallel()
	b := newBench(t)
	high, low := b.transfer("HIGH"), b.transfer("LOW")
	b.wantState(high, audit.AwaitingReceipt)
	b.wantState(low, audit.AwaitingReceipt)

	empty := serves()
	answered(t, b.sync(empty, b.syncArguments(nil)), exitDone, `{"accepted":[],"refused":[]}`)
	if len(empty.asked) != 1 {
		t.Fatalf("%d requests", len(empty.asked))
	}
	asked := empty.asked[0]
	if asked.Method != http.MethodGet || asked.Body != nil ||
		asked.URL.String() != "https://high-drop.synthetic.invalid:8443/v1/receipts" {
		t.Errorf("asked %s %s", asked.Method, asked.URL)
	}
	if deadline, ok := asked.Context().Deadline(); !ok || time.Until(deadline) > exchangeTimeout {
		t.Error("the exchange has no time limit")
	}

	atLow := b.receipt(low, receipts.Low)
	answered(t, b.sync(serves(atLow), b.syncArguments(nil)), exitDone,
		`{"accepted":[`+acceptedElement(0, low, "LOW", "COLLECTED")+`],"refused":[]}`)
	b.wantState(low, audit.LowCollected)
	b.wantState(high, audit.AwaitingReceipt)

	// Served again, what is recorded is neither refused nor listed again.
	good, promoted := b.receipt(high, receipts.High), b.receipt(low, receipts.High)
	answered(t, b.sync(serves(atLow, good, promoted, good), b.syncArguments(nil)), exitDone,
		`{"accepted":[`+acceptedElement(1, high, "HIGH", "COLLECTED")+`,`+
			acceptedElement(2, low, "HIGH", "COLLECTED")+`],"refused":[]}`)
	b.wantState(high, audit.Reconciled)
	b.wantState(low, audit.Reconciled)
	before := b.tree()
	answered(t, b.sync(serves(atLow, good, promoted), b.syncArguments(nil)), exitDone,
		`{"accepted":[],"refused":[]}`)
	answered(t, b.sync(serves(), b.syncArguments(nil)), exitDone, `{"accepted":[],"refused":[]}`)
	if !mapsEqual(before, b.tree()) {
		t.Error("a sync with nothing new changed a file")
	}
	b.wantState(high, audit.Reconciled)

	other := b.receipt(high, receipts.High, func(r *receipts.Receipt) { r.ManifestDigest = r.CiphertextDigest })
	answered(t, b.sync(serves(other), b.syncArguments(nil)), exitDone,
		`{"accepted":[`+acceptedElement(0, high, "HIGH", "COLLECTED")+`],"refused":[]}`)
	b.wantState(high, audit.Conflict)
	b.wantState(low, audit.Reconciled)
}

func mapsEqual(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if w, ok := b[k]; !ok || w != v {
			return false
		}
	}
	return true
}

func TestSyncRefusesReceipts(t *testing.T) {
	t.Parallel()
	b := newBench(t)
	x, waiting := b.transfer("HIGH"), b.transfer("HIGH")
	forged := b.receipt(waiting, receipts.High)
	forged[len(forged)-1] ^= 1
	never := b.receipt(transferred{id: receipts.ID{0: 1, 6: 0x70, 8: 0x80}, route: "HIGH"}, receipts.High)
	got := b.sync(serves(forged, b.receipt(x, receipts.High), never, x.envelope, nil), b.syncArguments(nil))
	answered(t, got, exitRefused, `{"accepted":[`+acceptedElement(1, x, "HIGH", "COLLECTED")+`],`+
		`"refused":[{"position":0,"code":"BAD_SIGNATURE"},{"position":2,"code":"UNKNOWN_TRANSFER"},`+
		`{"position":3,"code":"UNTRUSTED_KEY"},{"position":4,"code":"MALFORMED"}]}`)
	b.wantState(x, audit.Reconciled)
	b.wantState(waiting, audit.AwaitingReceipt)

	before := b.tree()
	answered(t, b.sync(serves(forged), b.syncArguments(nil)), exitRefused,
		`{"accepted":[],"refused":[{"position":0,"code":"BAD_SIGNATURE"}]}`)
	if !mapsEqual(before, b.tree()) {
		t.Error("a refused receipt changed a file")
	}
}

func TestSyncRefusesAnswers(t *testing.T) {
	t.Parallel()
	b := newBench(t)
	x := b.transfer("HIGH")
	good := listBody(b.receipt(x, receipts.High))
	plain := func() io.Reader { return strings.NewReader(good) }
	over := func() io.Reader {
		return strings.NewReader(good + strings.Repeat(" ", audit.MaxListBytes-len(good)+1))
	}
	failing := func(err error) *standIn {
		return &standIn{answer: func() (*http.Response, error) { return nil, err }}
	}
	twoTypes := answers(200, "application/json", plain())
	inner := twoTypes.answer
	twoTypes.answer = func() (*http.Response, error) {
		r, err := inner()
		r.Header.Add("Content-Type", "application/json")
		return r, err
	}
	before := b.tree()
	for name, c := range map[string]struct {
		high *standIn
		code wire.Code
	}{
		"a server that is not trusted": {failing(fmt.Errorf("handshake: %w", mtls.ErrPeerUntrusted)), serverUntrusted},
		"no connection":                {failing(errors.New("connection refused")), serverUnavailable},
		"a request the client refuses": {failing(mtls.ErrRequest), serverUnavailable},
		"an answer that stops": {answers(200, "application/json",
			io.MultiReader(plain(), iotest.ErrReader(io.ErrUnexpectedEOF))), serverUnavailable},
		"status 503":        {answers(503, "application/json", plain()), badResponse},
		"status 203":        {answers(203, "application/json", plain()), badResponse},
		"a redirect":        {answers(307, "", strings.NewReader("")), badResponse},
		"status 101":        {answers(101, "application/json", plain()), badResponse},
		"no content type":   {answers(200, "", plain()), badResponse},
		"text":              {answers(200, "text/plain", plain()), badResponse},
		"with a parameter":  {answers(200, "application/json; charset=utf-8", plain()), badResponse},
		"two content types": {twoTypes, badResponse},
		"an added member": {answers(200, "application/json",
			strings.NewReader(strings.TrimSuffix(good, "}")+`,"more":[]}`)), badResponse},
		"cut short":  {answers(200, "application/json", strings.NewReader(good[:len(good)-1])), badResponse},
		"over 8 MiB": {answers(200, "application/json", over()), badResponse},
	} {
		got := b.sync(c.high, b.syncArguments(nil))
		answered(t, got, exitRefused, `{"code":"`+string(c.code)+`"}`)
		if len(c.high.asked) != 1 {
			t.Errorf("%s: %d requests, want one and no retry", name, len(c.high.asked))
		}
		if t.Failed() {
			t.Fatalf("at %s", name)
		}
	}
	if !mapsEqual(before, b.tree()) {
		t.Error("a refused answer changed a file")
	}
	// A good list of exactly 8 MiB is taken.
	at := good + strings.Repeat(" ", audit.MaxListBytes-len(good))
	answered(t, b.sync(answers(200, "application/json", strings.NewReader(at)), b.syncArguments(nil)), exitDone,
		`{"accepted":[`+acceptedElement(0, x, "HIGH", "COLLECTED")+`],"refused":[]}`)
}

// A line over 1 MiB is a fault, not a refusal; what passed is recorded all the
// same.
func TestSyncAnswerTooLong(t *testing.T) {
	t.Parallel()
	b := newBench(t)
	x := b.transfer("HIGH")
	served := make([][]byte, 40_000)
	served[len(served)-1] = b.receipt(x, receipts.High)
	got := b.sync(serves(served...), b.syncArguments(nil))
	if got.status != exitFault || got.stdout != "" || !strings.Contains(got.stderr, "1 MiB") {
		t.Fatalf("status %d, %d bytes of line, stderr %q", got.status, len(got.stdout), got.stderr)
	}
	b.wantState(x, audit.Reconciled)
}

// The checks of a whole run come before any connection.
func TestChecksBeforeConnecting(t *testing.T) {
	t.Parallel()
	b := newBench(t)
	b.transfer("HIGH")
	bad := b.write("bad-appliance", []byte("x"))
	source := b.write("source-appliance", record10(t, "source-01", "SOURCE", "test", nil, nil))
	file := b.write("a-file", nil)
	gone := b.path("gone")
	before := b.tree()
	for name, c := range map[string]struct {
		changes flags
		code    wire.Code
	}{
		"no appliance file":               {flags{"--appliance": &gone, "--state": &gone}, "CONFIG_INVALID"},
		"not a record":                    {flags{"--appliance": &bad, "--state": &gone}, "CONFIG_INVALID"},
		"not a CONTROL":                   {flags{"--appliance": &source}, "CONFIG_INVALID"},
		"no state":                        {flags{"--state": &gone}, "STATE_UNAVAILABLE"},
		"a state that is not a directory": {flags{"--state": &file}, "STATE_UNAVAILABLE"},
	} {
		high := serves()
		answered(t, b.sync(high, b.syncArguments(c.changes)), exitRefused, `{"code":"`+string(c.code)+`"}`)
		answered(t, b.run(b.statusArguments(c.changes)), exitRefused, `{"code":"`+string(c.code)+`"}`)
		if len(high.asked) != 0 || t.Failed() {
			t.Fatalf("%s: %d requests", name, len(high.asked))
		}
	}
	if !mapsEqual(before, b.tree()) {
		t.Error("a refused run changed a file")
	}
}

// The files of the connection are judged before the state is looked at, by the
// program as it is shipped. Every failure is CONFIG_INVALID. A good set of
// files is judged by AT-18: only internal/crypto may make certificates.
func TestHighDropFiles(t *testing.T) {
	t.Parallel()
	b := newBench(t)
	gone := b.path("gone")
	junk := b.write("junk", []byte("not PEM"))
	for name, changes := range map[string]flags{
		"no files": {},
		"files that are not PEM": {
			"--server-ca": &junk, "--server-cert": &junk, "--client-cert": &junk, "--client-key": &junk,
		},
		"directories": {
			"--server-ca": &b.state, "--server-cert": &b.state, "--client-cert": &b.state, "--client-key": &b.state,
		},
	} {
		changes["--state"] = &gone
		args := b.syncArguments(changes)
		var stdout, stderr bytes.Buffer
		env := system()
		env.stdout, env.stderr = &stdout, &stderr
		status := run(args, env)
		if status != exitRefused || stdout.String() != `{"code":"CONFIG_INVALID"}`+"\n" {
			t.Errorf("%s: %d, %q, %q", name, status, stdout.String(), stderr.String())
		}
		got, err := highDrop(syncArgs{highDrop: "https://127.0.0.1:1", serverCA: junk})
		if got != nil || err == nil {
			t.Errorf("%s: a client came with the refusal", name)
		}
	}
}

func TestSyncWithoutAWayToConnect(t *testing.T) {
	t.Parallel()
	b := newBench(t)
	r := b.run(b.syncArguments(nil))
	if r.status != exitFault || r.stdout != "" {
		t.Errorf("%+v", r)
	}
}

func TestStatusWithNothingIssued(t *testing.T) {
	t.Parallel()
	b := newBench(t)
	before := b.tree()
	answered(t, b.run(b.statusArguments(nil)), exitDone, `{"transfers":[]}`)
	if !mapsEqual(before, b.tree()) {
		t.Error("status changed a file")
	}
}

// status uses no clock: an authorization long past waits as any other.
func TestStatusIgnoresTime(t *testing.T) {
	t.Parallel()
	b := newBench(t)
	old := "1000000000"
	got, _ := b.issue(flags{"--now": &old})
	answered(t, b.run(b.statusArguments(nil)), exitDone, fmt.Sprintf(
		`{"transfers":[{"transfer_id":"%s","route":"HIGH","state":"AWAITING_RECEIPT"}]}`, got["transfer_id"]))
}

// A state that does not verify whole shows nothing and takes nothing.
func TestStateInvalid(t *testing.T) {
	t.Parallel()
	for name, damage := range map[string]func(b *bench, x, y transferred){
		"a record changed": func(b *bench, x, _ transferred) {
			changed := bytes.Clone(x.envelope)
			changed[len(changed)-1] ^= 1
			b.overwrite(b.recordOf(x), changed)
		},
		"a record under another id": func(b *bench, x, y transferred) { b.overwrite(b.recordOf(x), y.envelope) },
		"an empty record":           func(b *bench, x, _ transferred) { b.overwrite(b.recordOf(x), nil) },
		// The ledger says nothing of a transfer that has no recorded receipt:
		// only the checks of the records stand between these and a transfer
		// left out of status, or listed though it was never issued.
		"a record changed, of a transfer with no receipt": func(b *bench, _, y transferred) {
			changed := bytes.Clone(y.envelope)
			changed[len(changed)-1] ^= 1
			b.overwrite(b.recordOf(y), changed)
		},
		"an empty record of a transfer with no receipt": func(b *bench, _, y transferred) {
			b.overwrite(b.recordOf(y), nil)
		},
		"a record under the id of a transfer with no receipt": func(b *bench, x, y transferred) {
			b.overwrite(b.recordOf(y), x.envelope)
		},
		"a record under an id never issued": func(b *bench, _, y transferred) {
			never := transferred{id: receipts.ID{0: 1, 6: 0x70, 8: 0x80}}
			b.write("state/issued/"+never.id.String()+".authorization", y.envelope)
		},
		"a record removed, its receipt kept": func(b *bench, x, _ transferred) {
			if err := os.Remove(b.recordOf(x)); err != nil {
				b.t.Fatal(err)
			}
		},
		"another file among the records": func(b *bench, _, _ transferred) {
			b.write("state/issued/notes", nil)
		},
		"a record that is a link": func(b *bench, x, _ transferred) {
			elsewhere := b.write("moved", x.envelope)
			if err := os.Remove(b.recordOf(x)); err != nil {
				b.t.Fatal(err)
			}
			if err := os.Symlink(elsewhere, b.recordOf(x)); err != nil {
				b.t.Fatal(err)
			}
		},
		"the records are a file": func(b *bench, _, _ transferred) {
			if err := os.RemoveAll(b.path("state/issued")); err != nil {
				b.t.Fatal(err)
			}
			b.write("state/issued", nil)
		},
		"a damaged receipt": func(b *bench, _, _ transferred) {
			b.write("state/receipts/"+strings.Repeat("0", 64)+".receipts", []byte("x"))
		},
		"a receipt key removed": func(b *bench, _, _ transferred) {
			b.overwrite(b.appliance, record10(b.t, "control-01", "CONTROL", "test",
				[]entry{{purpose: "authorization-signing", public: b.key.VerifyKey().Bytes()}},
				[]entry{{"low-drop-01", "receipt-signing-low", testKey(b.t, "low").VerifyKey().Bytes()}}))
		},
		"the own signing key replaced": func(b *bench, _, _ transferred) {
			b.overwrite(b.appliance, record10(b.t, "control-01", "CONTROL", "test",
				[]entry{{purpose: "authorization-signing", public: testKey(b.t, "new").VerifyKey().Bytes()}},
				[]entry{{"high-drop-01", "receipt-signing-high", testKey(b.t, "high").VerifyKey().Bytes()}}))
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b := newBench(t)
			x, y := b.transfer("HIGH"), b.transfer("HIGH")
			good := b.receipt(x, receipts.High)
			answered(t, b.sync(serves(good), b.syncArguments(nil)), exitDone,
				`{"accepted":[`+acceptedElement(0, x, "HIGH", "COLLECTED")+`],"refused":[]}`)
			damage(b, x, y)
			before := b.tree()
			high := serves(good, b.receipt(y, receipts.High))
			answered(t, b.sync(high, b.syncArguments(nil)), exitRefused, `{"code":"STATE_INVALID"}`)
			answered(t, b.run(b.statusArguments(nil)), exitRefused, `{"code":"STATE_INVALID"}`)
			if len(high.asked) != 0 || !mapsEqual(before, b.tree()) {
				t.Errorf("%d requests, or a file changed", len(high.asked))
			}
		})
	}
}

func (b *bench) recordOf(x transferred) string {
	return b.path("state/issued/" + x.id.String() + ".authorization")
}

func (b *bench) overwrite(path string, data []byte) {
	b.t.Helper()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		b.t.Fatal(err)
	}
}

// What sync records is in the state it was given, and in no other, where the
// path to that state goes through "link/..": here the path tidied by its text
// is another state directory.
func TestSyncStateThroughALink(t *testing.T) {
	t.Parallel()
	b := newBench(t)
	other := b.state
	for _, path := range []string{b.path("real/sub"), b.path("real/state"), other + "/receipts"} {
		if err := os.MkdirAll(path, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(b.path("real/sub"), b.path("link")); err != nil {
		t.Fatal(err)
	}
	// Written without filepath.Join, which would tidy it.
	b.state = b.dir + "/link/../state"
	x := b.transfer("HIGH")
	answered(t, b.sync(serves(b.receipt(x, receipts.High)), b.syncArguments(nil)), exitDone,
		`{"accepted":[`+acceptedElement(0, x, "HIGH", "COLLECTED")+`],"refused":[]}`)
	b.wantState(x, audit.Reconciled)
	for path, want := range map[string]int{b.path("real/state/receipts"): 1, other + "/receipts": 0} {
		if entries, err := os.ReadDir(path); err != nil || len(entries) != want {
			t.Errorf("%s: %v, %v; want %d batches", path, entries, err, want)
		}
	}
}

// An unfinished record or receipt file means nothing.
func TestUnfinishedWritesAreIgnored(t *testing.T) {
	t.Parallel()
	b := newBench(t)
	x := b.transfer("HIGH")
	answered(t, b.sync(serves(b.receipt(x, receipts.High)), b.syncArguments(nil)), exitDone,
		`{"accepted":[`+acceptedElement(0, x, "HIGH", "COLLECTED")+`],"refused":[]}`)
	b.write("state/issued/.unfinished-1", []byte("half"))
	b.write("state/receipts/.unfinished-2", []byte("half"))
	b.wantState(x, audit.Reconciled)
}

// A receipt that cannot be recorded is not reported as accepted.
func TestSyncCannotRecord(t *testing.T) {
	t.Parallel()
	b := newBench(t)
	x := b.transfer("HIGH")
	if err := os.Mkdir(b.path("state/receipts"), 0o500); err != nil {
		t.Fatal(err)
	}
	got := b.sync(serves(b.receipt(x, receipts.High)), b.syncArguments(nil))
	if got.status != exitFault || got.stdout != "" {
		t.Errorf("%+v", got)
	}
	b.wantState(x, audit.AwaitingReceipt)
}

func TestSyncAndStatusUsage(t *testing.T) {
	t.Parallel()
	b := newBench(t)
	empty := ""
	for _, name := range []string{
		"--appliance", "--state", "--high-drop", "--server-ca", "--server-cert", "--client-cert", "--client-key",
	} {
		changes := []flags{{name: nil}}
		if name != "--high-drop" {
			changes = append(changes, flags{name: &empty})
		}
		for _, c := range changes {
			if r := b.sync(serves(), b.syncArguments(c)); r.status != exitUsage || r.stdout != "" {
				t.Errorf("sync %s: %+v", name, r)
			}
		}
	}
	// An empty URL is given, and is not a URL.
	var stdout, stderr bytes.Buffer
	env := system()
	env.stdout, env.stderr = &stdout, &stderr
	if status := run(b.syncArguments(flags{"--high-drop": &empty}), env); status != exitRefused {
		t.Errorf("an empty URL: %d %q", status, stderr.String())
	}
	at := "1"
	for name, args := range map[string][]string{
		"status without a state": b.statusArguments(flags{"--state": nil}),
		"status with a clock":    b.statusArguments(flags{"--now": &at}),
		"sync with a clock":      b.syncArguments(flags{"--now": &at}),
		"sync with a flag twice": slices.Concat(b.syncArguments(nil), []string{"--state", b.state}),
	} {
		if r := b.sync(serves(), args); r.status != exitUsage || r.stdout != "" {
			t.Errorf("%s: %+v", name, r)
		}
	}
}

// A setting that can change TLS stops sync, and none of the commands that are
// offline.
func TestAGODEBUGSettingOfTLSStopsOnlySync(t *testing.T) {
	b := newBench(t)
	t.Setenv("GODEBUG", "tlsmlkem=0")
	x := b.transfer("HIGH")
	b.label(x.id.String(), nil)
	inbox, archive := b.inboxDir(), b.archiveDir()
	name, data := b.batch(b.receipt(x, receipts.High))
	b.put(inbox, name, data)

	before := b.tree()
	var stdout, stderr bytes.Buffer
	status := run(b.syncArguments(nil), environment{
		stdout: &stdout, stderr: &stderr,
		connect: func(syncArgs) (drop, error) {
			t.Error("a refused sync made a client")
			return nil, errors.New("no client")
		},
	})
	r := result{status, stdout.String(), stderr.String()}
	answered(t, r, exitRefused, `{"code":"CONFIG_INVALID"}`)
	if !strings.Contains(r.stderr, "tlsmlkem") || !maps.Equal(before, b.tree()) {
		t.Errorf("the refusal said %q, or changed something", r.stderr)
	}
	// It comes before the configuration is read.
	r = b.run(b.syncArguments(flags{"--appliance": value(b.path("none"))}))
	answered(t, r, exitRefused, `{"code":"CONFIG_INVALID"}`)
	if !strings.Contains(r.stderr, "tlsmlkem") {
		t.Errorf("without an appliance file the refusal said %q", r.stderr)
	}

	answered(t, b.run(b.importArguments(inbox, nil)), exitDone,
		imported([]string{accepted(0, x, "HIGH", "COLLECTED")}, nil, 0))
	b.wantState(x, audit.Reconciled)
	answered(t, b.run(b.retireArguments(inbox, archive, nil)), exitDone, retiredLine(1, nil, 0))
}
