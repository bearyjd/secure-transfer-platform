package acceptance

// The bench of AT-19: the promotion program of docs/ACCEPTANCE.md section 8.
//
//	promotion run-once --appliance <file> --signing-key <file> --outbox <dir>
//	                   --state <dir> --destination <appliance id> --mode <mode>
//	                   --high-drop <url> --server-ca <file> --server-cert <file>
//	                   --client-cert <file> --client-key <file> [--now <seconds>]
//
// The judge writes LOW-DROP's outbox and plays HIGH-DROP. A RECEIVED answer is
// no evidence of collection at HIGH: only a HIGH receipt is.

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/contract"
	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/judge"
	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/netkit"
	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/records"
)

// promotionLimit is LOW-DROP's max_package_size.
const promotionLimit = dropLimit

type promotionBench struct {
	*netBench
	world

	appliance, signingKey, outbox, state string

	ca             netkit.Authority
	server, client netkit.Identity
	high           *judgeHigh

	now uint64
	// records are the promotion record sent for each id, which later attempts
	// send again.
	records map[string][]byte
}

// outboxPack is one outbox entry the judge made: a collected LOW package and its
// receipt.
type outboxPack struct {
	p       pack
	receipt []byte
}

// judgeHigh is the judge's HIGH-DROP.
type judgeHigh struct{ *judgeDrop }

func newPromotionBench(t testing.TB, prog judge.Program) *promotionBench {
	t.Helper()
	b := &promotionBench{netBench: newNetBench(t, prog), world: newWorld(t), now: testTime,
		records: map[string][]byte{}}
	b.appliance = b.file("appliance", b.world.appliance(records.LowDrop, promotionLimit).Bytes())
	b.prog.Secrets.Include(b.secrets)
	b.givenKey(b.promotionKey.Seed())
	b.signingKey = b.file("promotion.key", b.promotionKey.Seed())
	b.outbox, b.state = b.directory("outbox"), b.directory("state")
	b.ca = netkit.NewAuthority(t, "promotion test CA")
	b.server, b.client = b.ca.Server(t, netkit.Names(netkit.HighDropName)), b.ca.Client(t, "promotion", netkit.ForDrop(t, netkit.HighDropName))
	b.high = b.newHigh(netkit.ServerConfig{})
	return b
}

// newHigh starts a HIGH-DROP of the judge's, as judgeDrop.
func (b *promotionBench) newHigh(config netkit.ServerConfig) *judgeHigh {
	b.t.Helper()
	d := &judgeDrop{identity: b.server, ca: b.ca, stored: map[string]bool{}}
	if config.Identity.DER != nil {
		d.identity = config.Identity
	}
	config.Identity, config.Clients, config.Pinned = d.identity, b.ca, []netkit.Identity{b.client}
	d.handle = receivesBundle
	config.Handle = func(x *netkit.Exchange) {
		d.mu.Lock()
		handle := d.handle
		d.mu.Unlock()
		handle(x)
	}
	d.server = netkit.Serve(b.t, config)
	return &judgeHigh{d}
}

// bundled reads an upload to HIGH-DROP: the id and digest of the package in the
// bundle, empty if it is none.
func bundled(x *netkit.Exchange) (id, digest string, err error) {
	body, err := x.ReadAll()
	if err != nil {
		return "", "", err
	}
	pkg, _, _, err := contract.ParseBundle(body)
	if err != nil {
		// The test looks at what arrived and says what is wrong with it.
		return "", "", nil
	}
	return manifestID(pkg), hexDigest(pkg), nil
}

// bundleAnswering reads a bundle and answers what the function says.
func bundleAnswering(say func(id, digest string) netkit.Answer) func(*netkit.Exchange) {
	return func(x *netkit.Exchange) {
		id, digest, err := bundled(x)
		if err != nil {
			return
		}
		reply(x, say(id, digest))
	}
}

func receivedAnswer(id, digest string) netkit.Answer {
	return answer(200, json, result("RECEIVED", id, digest))
}

// receivesBundle answers as HIGH-DROP does a bundle it takes.
func receivesBundle(x *netkit.Exchange) { bundleAnswering(receivedAnswer)(x) }

// entry is a new LOW package, collected by LOW-DROP, as an outbox entry that is
// not written yet.
func (b *promotionBench) entry(p pack, change ...func(*records.Receipt)) outboxPack {
	m := p.manifest
	r := records.Receipt{
		TransferID: m.TransferID, Receiver: lowDropID, Collection: low, Ingest: records.Direct, OriginalRoute: low,
		AuthorizationDigest: m.AuthorizationDigest, ManifestDigest: records.Digest(p.signed),
		CiphertextDigest: m.CiphertextDigest, ReceivedAt: testTime - 30, Outcome: records.Collected,
	}
	for _, c := range change {
		c(&r)
	}
	return outboxPack{p: p, receipt: r.Signed(b.lowReceiptKey)}
}

func (b *promotionBench) lowPack(seed string, recipients ...string) pack {
	return b.pack("promotion "+seed, low, 300, func(m *records.Manifest) {
		if len(recipients) > 0 {
			m.Recipients = recipients
		}
	})
}

func (e outboxPack) name() string { return e.p.id() + ".promote" }

// put writes an outbox entry under a name as LOW-DROP does: complete, by one
// rename from a name that starts with a dot.
func (b *promotionBench) put(name string, pkg, receipt []byte) {
	b.t.Helper()
	tmp := filepath.Join(b.outbox, "."+name)
	b.mustPrepare(os.Mkdir(tmp, 0o700))
	b.mustPrepare(os.WriteFile(filepath.Join(tmp, "package.pkg"), pkg, 0o600))
	b.mustPrepare(os.WriteFile(filepath.Join(tmp, "receipt.cose"), receipt, 0o600))
	b.mustPrepare(os.Rename(tmp, filepath.Join(b.outbox, name)))
}

func (b *promotionBench) add(e outboxPack) { b.put(e.name(), e.p.bytes, e.receipt) }

func (b *promotionBench) takeFromOutbox(name string) {
	b.t.Helper()
	b.mustPrepare(os.RemoveAll(filepath.Join(b.outbox, name)))
}

func (b *promotionBench) promotionFlags(d peerFlags) [][2]string {
	b.t.Helper()
	flags := [][2]string{
		{"--appliance", b.appliance}, {"--signing-key", b.signingKey}, {"--outbox", b.outbox},
		{"--state", b.state}, {"--destination", highDropID}, {"--mode", records.Automatic},
		{"--now", decimal(b.now)},
	}
	return append(flags, b.peerFlags("--high-drop", d)...)
}

func (b *promotionBench) to(d *judgeHigh) peerFlags {
	return peer(d.server.URL, d.ca, d.identity, b.client)
}

// promoted is what a run of promotion must answer.
type promoted struct {
	acknowledged []outboxPack
	pending      []pendingEntry
	ineligible   []outboxPack
	// refused are the names refused, with their codes.
	refused []quarantine
}

type pendingEntry struct {
	e    outboxPack
	code string
}

func (p promoted) answerLine() map[string]any {
	var acknowledged, stillPending, ineligible []element
	for _, e := range p.acknowledged {
		acknowledged = append(acknowledged, named(e.p))
	}
	for _, e := range p.pending {
		stillPending = append(stillPending, named(e.e.p, "code", e.code))
	}
	for _, e := range p.ineligible {
		ineligible = append(ineligible, element{"name": e.name(), "code": "NOT_ELIGIBLE"})
	}
	return map[string]any{
		"acknowledged": array("transfer_id", acknowledged), "pending": array("transfer_id", stillPending),
		"ineligible": array("name", ineligible), "refused": array("name", quarantineElements(p.refused)),
	}
}

// runWith runs promotion once, which must answer as said, exit 3 exactly when an
// entry is refused, and leave the outbox as it was. The clock has moved on since
// the run before.
func (b *promotionBench) runWith(label string, peer peerFlags, want promoted) {
	b.t.Helper()
	b.now += 10
	outbox := judge.Unchanged(b.t, b.outbox)
	result := b.invokeOnce(label, "run-once", b.promotionFlags(peer))
	status := judge.Accepted
	if len(want.refused) > 0 {
		status = judge.Refused
	}
	if err := result.Expect(status, want.answerLine()); err != nil {
		b.t.Fatalf("%s: %v", label, err)
	}
	outbox(label + ": promotion only reads the outbox")
}

func (b *promotionBench) run(label string, d *judgeHigh, want promoted) {
	b.t.Helper()
	b.runWith(label, b.to(d), want)
}

// sends fails the test unless the requests that arrived since the last call are
// exactly one bundle for each of these entries, in ascending order of id, each
// as section 8 says: the package and the receipt as they are in the outbox, and a
// promotion record of this appliance, whose bytes are the same at every attempt.
func (b *promotionBench) sends(label string, d *judgeHigh, entries ...outboxPack) {
	t := b.t
	t.Helper()
	requests := d.server.Requests(t)
	fresh := requests[d.seen:]
	d.seen = len(requests)
	ordered := slices.Clone(entries)
	slices.SortFunc(ordered, func(x, y outboxPack) int { return bytes.Compare([]byte(x.p.id()), []byte(y.p.id())) })
	if len(fresh) != len(ordered) {
		var got []string
		for _, r := range fresh {
			pkg, _, _, err := contract.ParseBundle(r.Body)
			if err != nil {
				got = append(got, r.Method+" "+r.Target+" (no bundle)")
				continue
			}
			got = append(got, r.Method+" "+r.Target+" "+manifestID(pkg))
		}
		var want []string
		for _, e := range ordered {
			want = append(want, e.p.id())
		}
		t.Fatalf("%s: HIGH-DROP got %d request(s) %q, want one bundle of each of %q", label, len(fresh), got, want)
	}
	for i, e := range ordered {
		r := fresh[i]
		switch {
		case r.Method != "POST" || r.Target != promotionPath:
			t.Fatalf("%s: request %d is %s %s, want POST %s", label, i, r.Method, r.Target, promotionPath)
		case !slices.Equal(r.Header.Values("Content-Type"), []string{cbor}):
			t.Fatalf("%s: the content type is %q, want %s", label, r.Header.Values("Content-Type"), cbor)
		case r.Chunked || !r.Complete || r.ContentLength != int64(len(r.Body)) ||
			r.Header.Get("Content-Encoding") != "":
			t.Fatalf("%s: the bundle does not come with its Content-Length and no encoding", label)
		case !bytes.Equal(r.Client, b.client.DER):
			t.Fatalf("%s: the bundle came with another client certificate", label)
		}
		b.judgeBundle(label, r.Body, e)
	}
}

// judgeBundle judges the bytes of one bundle sent for an entry.
func (b *promotionBench) judgeBundle(label string, body []byte, e outboxPack) {
	t := b.t
	t.Helper()
	pkg, receipt, promotion, err := contract.ParseBundle(body)
	if err != nil {
		t.Fatalf("%s: the body is not a bundle: %v", label, err)
	}
	if !bytes.Equal(pkg, e.p.bytes) {
		t.Fatalf("%s: the bundle's package is not the outbox's package of %s byte for byte, in ascending order of id",
			label, e.p.id())
	}
	if !bytes.Equal(receipt, e.receipt) {
		t.Fatalf("%s: the bundle's receipt is not the outbox's receipt byte for byte", label)
	}
	record, err := contract.VerifyPromotion(promotion,
		[]contract.Trust{trust(lowDropID, records.PromotionSigning, b.promotionKey)})
	if err != nil {
		t.Fatalf("%s: the promotion record does not verify with the promotion key: %v", label, err)
	}
	m := e.p.manifest
	first, again := b.records[e.p.id()]
	switch {
	case record.TransferID != m.TransferID || record.Promoter != lowDropID || record.Destination != highDropID:
		t.Fatalf("%s: the promotion record says transfer %s, promoter %s, destination %s", label,
			record.TransferID, record.Promoter, record.Destination)
	case record.Mode != records.Automatic || record.Approver != "":
		t.Fatalf("%s: the promotion record says mode %s, approver %q, want AUTOMATIC with none", label,
			record.Mode, record.Approver)
	case !bytes.Equal(record.AuthorizationDigest, m.AuthorizationDigest) ||
		!bytes.Equal(record.ManifestDigest, records.Digest(e.p.signed)) ||
		!bytes.Equal(record.LowReceiptDigest, records.Digest(e.receipt)):
		t.Fatalf("%s: the promotion record's digests are not the originals'", label)
	case again && !bytes.Equal(first, promotion):
		t.Fatalf("%s: a later attempt sends another promotion record than the first", label)
	case !again && record.PromotedAt != b.now:
		t.Fatalf("%s: the promotion record says promoted_at %d, want the time of the run, %d", label,
			record.PromotedAt, b.now)
	}
	b.records[e.p.id()] = promotion
}

// nothing runs promotion with nothing new to do.
func (b *promotionBench) nothing(label string, want ...promoted) {
	b.t.Helper()
	var wantRun promoted
	if len(want) > 0 {
		wantRun = want[0]
	}
	b.run(label, b.high, wantRun)
	b.sends(label, b.high)
}

// accepted is the accepted case and the good case after a refusal: a new entry
// is sent once and acknowledged.
func (b *promotionBench) accepted(label string, also ...promoted) outboxPack {
	b.t.Helper()
	e := b.entry(b.lowPack(label + " good"))
	b.add(e)
	label += ": a good entry"
	var want promoted
	if len(also) > 0 {
		want = also[0]
	}
	want.acknowledged = append(want.acknowledged, e)
	b.run(label, b.high, want)
	b.sends(label, b.high, e)
	return e
}
