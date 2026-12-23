package acceptance

// The bench of AT-18 and AT-25: CONTROL of docs/ACCEPTANCE.md section 9.
//
//	control issue  --appliance <file> --signing-key <file> --state <dir> --route <route>
//	               --valid-for <seconds> --provenance <file> --out <file>
//	               [--operator <id>] [--now <seconds>]
//	control sync   --appliance <file> --state <dir> --high-drop <url> --server-ca <file>
//	               --server-cert <file> --client-cert <file> --client-key <file>
//	control status --appliance <file> --state <dir>
//
// The judge plays HIGH-DROP and serves receipts it signs. RECONCILED says a
// valid signed HIGH collection receipt was verified against the authorization;
// no state is called delivered.

import (
	"bytes"
	"cmp"
	"encoding/base64"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/contract"
	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/judge"
	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/netkit"
	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/records"
)

const (
	awaiting     = "AWAITING_RECEIPT"
	reconciled   = "RECONCILED"
	conflicted   = "CONFLICT"
	quarantined  = "QUARANTINED"
	lowCollected = "LOW_COLLECTED"

	validFor = uint64(3600)
)

type controlBench struct {
	*netBench
	world

	appliance, signingKey, state, provenance string

	ca             netkit.Authority
	server, client netkit.Identity
	high           *judgeList

	// states is what status must say of each transfer issued, by id.
	states map[string]string
	routes map[string]string
	// recorded are the receipts a sync has accepted, by their bytes.
	recorded map[string]bool
}

// issued is one authorization CONTROL made.
type issued struct {
	id       records.TransferID
	route    string
	envelope []byte
}

// judgeList is the judge's HIGH-DROP as CONTROL sees it: it answers each
// request with what it was told.
type judgeList struct {
	server   *netkit.Server
	identity netkit.Identity
	ca       netkit.Authority
	seen     int

	mu     sync.Mutex
	answer netkit.Answer
	hang   bool
}

func newControlBench(t testing.TB, prog judge.Program) *controlBench {
	t.Helper()
	b := &controlBench{netBench: newNetBench(t, prog), world: newWorld(t), states: map[string]string{},
		routes: map[string]string{}, recorded: map[string]bool{}}
	b.appliance = b.file("appliance", b.world.appliance(records.Control, records.ParserCeiling).Bytes())
	b.givenKey(b.controlKey.Seed())
	b.signingKey = b.file("authorization.key", b.controlKey.Seed())
	b.state = b.directory("state")
	b.provenance = b.file("provenance.json", []byte(
		`{"who":"Synthetic originator","what":"Synthetic test package","when":1795809600,`+
			`"where":"Test environment","why":"Integration testing"}`))
	b.ca = netkit.NewAuthority(t, "control test CA")
	b.server, b.client = b.ca.Server(t, netkit.Names(netkit.HighDropName)), b.ca.Client(t, "management", netkit.ForDrop(t, netkit.HighDropName))
	b.high = b.newList(netkit.ServerConfig{})
	return b
}

// newList starts a HIGH-DROP of the judge's. Its zero configuration is that of
// the bench.
func (b *controlBench) newList(config netkit.ServerConfig) *judgeList {
	b.t.Helper()
	d := &judgeList{identity: b.server, ca: b.ca, answer: listOf()}
	if config.Identity.DER != nil {
		d.identity = config.Identity
	}
	config.Identity, config.Clients, config.Pinned = d.identity, b.ca, []netkit.Identity{b.client}
	config.Handle = func(x *netkit.Exchange) {
		d.mu.Lock()
		a, hang := d.answer, d.hang
		d.mu.Unlock()
		if hang {
			return
		}
		reply(x, a)
	}
	d.server = netkit.Serve(b.t, config)
	return d
}

func (d *judgeList) say(a netkit.Answer) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.answer, d.hang = a, false
}

func (d *judgeList) hangUp() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.hang = true
}

// listBody is the body of a list of receipts.
func listBody(envelopes ...[]byte) string {
	var items []string
	for _, e := range envelopes {
		items = append(items, `"`+base64.StdEncoding.EncodeToString(e)+`"`)
	}
	return `{"receipts":[` + strings.Join(items, ",") + `]}`
}

// listOf is the answer that serves these receipts.
func listOf(envelopes ...[]byte) netkit.Answer { return answer(200, json, listBody(envelopes...)) }

func (b *controlBench) issue(label, route string, now uint64) issued {
	t := b.t
	t.Helper()
	b.made++
	out := filepath.Join(b.root, "authorization-"+strconv.Itoa(b.made))
	flags := [][2]string{
		{"--appliance", b.appliance}, {"--signing-key", b.signingKey}, {"--state", b.state}, {"--route", route},
		{"--valid-for", decimal(validFor)}, {"--provenance", b.provenance}, {"--out", out},
		{"--now", decimal(now)},
	}
	result := b.invokeOnce(label, "issue", flags)
	envelope, err := os.ReadFile(out) //nolint:gosec // The file the program was told to write.
	if result.Status != judge.Accepted || err != nil {
		t.Fatalf("%s: issue: exit status %d with line %v, and --out: %v", label, result.Status, result.Line, err)
	}
	a, err := contract.VerifyAuthorization(envelope,
		[]contract.Trust{trust(controlID, records.AuthorizationSigning, b.controlKey)})
	if err != nil {
		t.Fatalf("%s: the authorization written to --out does not verify with CONTROL's key: %v", label, err)
	}
	if a.Issuer != controlID || a.Route != route || a.IssuedAt != now || a.ExpiresAt != now+validFor ||
		a.Operator != "" || a.Provenance != (contract.Provenance{
		Who: "Synthetic originator", What: "Synthetic test package", When: 1795809600,
		Where: "Test environment", Why: "Integration testing",
	}) {
		t.Fatalf("%s: the authorization does not hold what was asked: %+v", label, a)
	}
	if err := result.Accepts(map[string]any{
		"transfer_id": a.TransferID.String(), "route": route, "issued_at": now, "expires_at": now + validFor,
		"authorization_digest": hexDigest(envelope),
	}); err != nil {
		t.Fatalf("%s: issue: %v", label, err)
	}
	if _, twice := b.states[a.TransferID.String()]; twice {
		t.Fatalf("%s: issue made the id %s a second time", label, a.TransferID)
	}
	b.states[a.TransferID.String()], b.routes[a.TransferID.String()] = awaiting, route
	return issued{id: a.TransferID, route: route, envelope: envelope}
}

// receiptOf is what a collection receipt for an issued authorization says: a
// package arriving directly, or with ingest PROMOTED at HIGH.
func receiptOf(a issued, collection, ingest, outcome string) records.Receipt {
	r := records.Receipt{
		TransferID: a.id, Receiver: highDropID, Collection: collection, Ingest: ingest, OriginalRoute: collection,
		AuthorizationDigest: records.Digest(a.envelope),
		ManifestDigest:      records.Digest(append([]byte("manifest of "), a.id[:]...)),
		CiphertextDigest:    records.Digest(append([]byte("ciphertext of "), a.id[:]...)),
		ReceivedAt:          testTime, Outcome: outcome,
	}
	if collection == low {
		r.Receiver = lowDropID
	}
	if ingest == records.Promoted {
		r.OriginalRoute, r.PromotionDigest = low, records.Digest(append([]byte("promotion of "), a.id[:]...))
	}
	if outcome == records.Quarantined {
		r.Reason = "CONFLICT"
	}
	return r
}

// receipt is that receipt, changed as said, signed by the drop of the
// collection.
func (b *controlBench) receipt(a issued, collection, ingest, outcome string,
	change ...func(*records.Receipt)) []byte {
	r := receiptOf(a, collection, ingest, outcome)
	key := b.highReceiptKey
	if collection == low {
		key = b.lowReceiptKey
	}
	for _, c := range change {
		c(&r)
	}
	return r.Signed(key)
}

// highCollected is the receipt that reconciles a HIGH authorization.
func (b *controlBench) highCollected(a issued, change ...func(*records.Receipt)) []byte {
	ingest := records.Direct
	if a.route == low {
		ingest = records.Promoted
	}
	return b.receipt(a, high, ingest, records.Collected, change...)
}

func (b *controlBench) syncFlags(d peerFlags) [][2]string {
	b.t.Helper()
	flags := [][2]string{{"--appliance", b.appliance}, {"--state", b.state}}
	return append(flags, b.peerFlags("--high-drop", d)...)
}

func (b *controlBench) to(d *judgeList) peerFlags {
	return peer(d.server.URL, d.ca, d.identity, b.client)
}

// asked fails the test unless exactly this many requests arrived at the server
// since the last call, each GET /v1/receipts with the management certificate.
func (b *controlBench) asked(label string, d *judgeList, times int) {
	t := b.t
	t.Helper()
	requests := d.server.Requests(t)
	fresh := requests[d.seen:]
	d.seen = len(requests)
	if len(fresh) != times {
		t.Fatalf("%s: sync made %d request(s), want %d", label, len(fresh), times)
	}
	for _, r := range fresh {
		switch {
		case r.Method != "GET" || r.Target != receiptsPath:
			t.Fatalf("%s: sync asked %s %s, want GET %s", label, r.Method, r.Target, receiptsPath)
		case r.ContentLength > 0 || r.Chunked || len(r.Body) != 0:
			t.Fatalf("%s: sync sent a body", label)
		case !bytes.Equal(r.Client, b.client.DER):
			t.Fatalf("%s: sync came with another client certificate", label)
		}
	}
}

// verdict is what sync says of one receipt: accepted with these, or refused with
// the code.
type verdict struct {
	a                   issued
	collection, outcome string
	code                string
}

func takes(a issued, collection, outcome string) verdict {
	return verdict{a: a, collection: collection, outcome: outcome}
}

func refusesWith(code string) verdict { return verdict{code: code} }

// sync has CONTROL ask the server for the receipts and holds it to its verdict
// on each, in the order served.
//
// A receipt an earlier sync accepted, or one that is earlier in the same answer,
// passes the checks again and is never refused. Whether accepted lists it again
// section 9.2 does not say, so it may or may not; a listed one is judged as any
// other. This is provisional (docs/requests/T-041.md).
func (b *controlBench) sync(label string, envelopes [][]byte, want ...verdict) {
	t := b.t
	t.Helper()
	if len(envelopes) != len(want) {
		t.Fatalf("preparing the test: %s: %d receipt(s) and %d verdict(s)", label, len(envelopes), len(want))
	}
	b.high.say(listOf(envelopes...))
	result := b.invokeOnce(label, "sync", b.syncFlags(b.to(b.high)))
	listed, _ := result.Line["accepted"].([]any)
	accepted, refused := []any{}, []any{}
	here := map[string]bool{}
	for position, v := range want {
		if v.code != "" {
			refused = append(refused, element{"position": position, "code": v.code})
			continue
		}
		e := element{
			"position": position, "transfer_id": v.a.id.String(), "collection": v.collection, "outcome": v.outcome,
		}
		served := string(envelopes[position])
		again := b.recorded[served] || here[served]
		here[served] = true
		if again && !listsNext(listed, len(accepted), e) {
			continue
		}
		accepted = append(accepted, e)
	}
	status := judge.Accepted
	if len(refused) > 0 {
		status = judge.Refused
	}
	if err := result.Expect(status, map[string]any{"accepted": accepted, "refused": refused}); err != nil {
		t.Fatalf("%s: sync: %v", label, err)
	}
	b.asked(label, b.high, 1)
	for served := range here {
		b.recorded[served] = true
	}
}

// listsNext reports whether the i-th element of a printed array is this one.
func listsNext(listed []any, i int, want element) bool {
	if i >= len(listed) {
		return false
	}
	got, ok := listed[i].(map[string]any)
	return ok && judge.Match(got, want) == nil
}

// refusedSync is a sync refused as a whole, with the code.
func (b *controlBench) refusedSync(label, code string, flags [][2]string) {
	b.t.Helper()
	if err := b.invokeOnce(label, "sync", flags).RefusesWith(code); err != nil {
		b.t.Fatalf("%s: sync: %v", label, err)
	}
}

// holdsStates holds CONTROL to the state of every transfer it issued, sorted by id.
func (b *controlBench) holdsStates(label string) {
	b.t.Helper()
	ids := make([]string, 0, len(b.states))
	for id := range b.states {
		ids = append(ids, id)
	}
	slices.SortFunc(ids, cmp.Compare[string])
	transfers := []any{}
	for _, id := range ids {
		transfers = append(transfers, element{"transfer_id": id, "route": b.routes[id], "state": b.states[id]})
	}
	result := b.invokeOnce(label, "status", [][2]string{{"--appliance", b.appliance}, {"--state", b.state}})
	if err := result.Accepts(map[string]any{"transfers": transfers}); err != nil {
		b.t.Fatalf("%s: status: %v", label, err)
	}
}

// becomes records that a transfer is now in the state.
func (b *controlBench) becomes(a issued, state string) { b.states[a.id.String()] = state }

// reconciles is the accepted case, and the good case after a refusal: a new HIGH
// transfer whose good receipt is served is RECONCILED, and nothing else has
// changed.
func (b *controlBench) reconciles(label string) {
	b.t.Helper()
	label += ": a good receipt"
	a := b.issue(label, high, testTime)
	b.sync(label, [][]byte{b.highCollected(a)}, takes(a, high, records.Collected))
	b.becomes(a, reconciled)
	b.holdsStates(label)
}
