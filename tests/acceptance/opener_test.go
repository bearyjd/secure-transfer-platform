package acceptance

// The bench of AT-32 and AT-33: the offline opener of docs/ACCEPTANCE.md section
// 13.
//
//	opener run-once --drop-appliance <file> --control-appliance <file> --identity <file>
//	                --export <dir> --out <new dir>
//
// The whole of section 13 is provisional (docs/requests/T-150.md), and what the
// opener trusts and decrypts with is cryptographic and needs a person.
//
// The packages are real ones of SOURCE (section 10): the judge runs source send
// and takes <id>.pkg from the flow directory; no CDS runs. The judge made every
// key, signs each receipt itself, and encrypts nothing: where a case needs a
// manifest that says something else, it signs it again over the ciphertext.
// Nothing here is "delivered".

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/contract"
	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/judge"
	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/leak"
	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/records"
)

// openerPackage is the program under test of these ids.
const openerPackage = "./cmd/opener"

type openerBench struct {
	*netBench
	// source runs SOURCE; it holds every recipient key, the judge's control key
	// and SOURCE's signing key.
	source *openBench
	// world holds the keys of the drops, with SOURCE's and CONTROL's.
	world world
	// secrets are the contents, which no refused run may write anywhere.
	secrets *leak.Scanner
}

// newOpenerBench is a bench with one recipient key of each level.
func newOpenerBench(t testing.TB, source, opener judge.Program) *openerBench {
	t.Helper()
	b := &openerBench{netBench: newNetBench(t, opener), source: newOpenBench(t, source), secrets: leak.New()}
	b.source.openableKeys(1, 1)
	b.world = newWorld(t)
	b.world.sourceKey, b.world.controlKey = b.source.signer, b.source.control.key
	return b
}

// identity is the identity file of the recipient key of a level.
func (b *openerBench) identity(route string) []byte {
	public := b.source.recipientsHigh[0]
	if route == low {
		public = b.source.recipientsLow[0]
	}
	return []byte(b.source.private[string(public)].Identity())
}

// wrapped is a package as the judge hands it to the opener: the manifest it
// holds, the signed envelope of it, the ciphertext and the whole bytes.
type wrapped struct {
	manifest                  records.Manifest
	signed, ciphertext, bytes []byte
}

// remade is the package with its manifest changed and signed again by the key,
// over this ciphertext, whose digest and size the manifest then holds.
func (p wrapped) remade(key records.SigningKey, ciphertext []byte, change ...func(*records.Manifest)) wrapped {
	m := p.manifest
	m.Recipients = slices.Clone(m.Recipients)
	m.CiphertextDigest = records.Digest(ciphertext)
	m.CiphertextSize = uint64(len(ciphertext))
	for _, c := range change {
		c(&m)
	}
	signed := m.Signed(key)
	return wrapped{manifest: m, signed: signed, ciphertext: ciphertext, bytes: records.Package(signed, ciphertext)}
}

// sent is a package SOURCE made and the transfer it was made of.
type sentPackage struct {
	wrapped
	parcel parcelOut
}

// sealed has SOURCE send a content on the route. promotable says whether a LOW
// package is encrypted to both recipient sets.
func (b *openerBench) sealed(label, route string, content []byte, promotable bool) sentPackage {
	b.t.Helper()
	s := b.source
	p := s.holding(s.record(label, route), content)
	c := s.sourceSending(p)
	if route == low && !promotable {
		c.rules = c.rules.with(low, func(r *sourceRule) { r.promotable = false })
	}
	b.mustPrepare(b.secrets.Add("the content of "+label, content))
	s.sourceAccepts(label+": SOURCE sends", c, p)
	pkg := s.model[p.parcelID()].pkg
	got, err := contract.VerifyPackage(pkg, []contract.Trust{trust(sourceID, records.ManifestSigning, s.signer)})
	b.mustPrepare(err)
	m := got.Manifest
	return sentPackage{parcel: p, wrapped: wrapped{
		manifest: records.Manifest{
			TransferID: m.TransferID, Source: m.Source, Route: m.Route, AuthorizationDigest: m.AuthorizationDigest,
			ProcessedAt: m.ProcessedAt, CiphertextDigest: m.CiphertextDigest, CiphertextSize: m.CiphertextSize,
			Recipients: m.Recipients,
		},
		signed: m.Envelope, ciphertext: got.Ciphertext, bytes: pkg,
	}}
}

// usual has SOURCE send a content of its own, a LOW one to both sets.
func (b *openerBench) usual(label, route string) sentPackage {
	b.t.Helper()
	return b.sealed(label, route, b.source.content(label, contentLength), true)
}

// receiptOf is the COLLECTED receipt a drop signs for a package it collected
// from its gateway.
func dropReceipt(p wrapped, role string) records.Receipt {
	m := p.manifest
	r := records.Receipt{
		TransferID: m.TransferID, Receiver: highDropID, Collection: high, Ingest: records.Direct,
		OriginalRoute: m.Route, AuthorizationDigest: m.AuthorizationDigest, ManifestDigest: records.Digest(p.signed),
		CiphertextDigest: m.CiphertextDigest, ReceivedAt: testNow + 10, Outcome: records.Collected,
	}
	if role == records.LowDrop {
		r.Receiver, r.Collection = lowDropID, low
	}
	return r
}

// promotedReceipt is HIGH-DROP's receipt of a LOW package that came by
// promotion.
func promotedReceipt(p wrapped) records.Receipt {
	r := dropReceipt(p, records.HighDrop)
	r.Ingest, r.OriginalRoute = records.Promoted, low
	r.PromotionDigest = records.Digest([]byte("promotion record of " + r.TransferID.String()))
	return r
}

// receiptKey is the receipt key of a drop of the role.
func (b *openerBench) receiptKey(role string) records.SigningKey {
	if role == records.LowDrop {
		return b.world.lowReceiptKey
	}
	return b.world.highReceiptKey
}

// signedBy is the receipt signed by that drop.
func (b *openerBench) signedBy(role string, r records.Receipt) []byte {
	return r.Signed(b.receiptKey(role))
}

func (b *openerBench) drop(role string) records.Appliance { return b.world.appliance(role, usualLimit) }

func (b *openerBench) control() records.Appliance {
	return b.world.appliance(records.Control, usualLimit)
}

// opening is what one run is given, and, in want, what it must say and write
// when it is accepted.
type opening struct {
	drop, control, identity, pkg, receipt []byte
	// dropPath, when set, is passed and no file is written.
	dropPath string
	// arrange changes the export directory before the run and returns what
	// --export names.
	arrange func(export string) string
	// out arranges what --out names, given the directory of the run, and returns
	// it. When nil it is to/opened.
	out  func(run string) string
	want opened
}

// opened is what an accepted run must say and write.
type opened struct {
	id, route, collection, ingest string
	content, authorization        []byte
}

// opening is the accepted run for a package SOURCE sent: collected at the drop
// of the role under this receipt, opened with the key of the level.
func (b *openerBench) opening(p sentPackage, role string, receipt records.Receipt, level string) opening {
	return opening{
		drop: b.drop(role).Bytes(), control: b.control().Bytes(), identity: b.identity(level),
		pkg: p.bytes, receipt: b.signedBy(role, receipt),
		want: opened{
			id: p.parcel.parcelID(), route: p.parcel.route(), collection: receipt.Collection, ingest: receipt.Ingest,
			content: p.parcel.content, authorization: p.parcel.envelope,
		},
	}
}

// laid is a run's directory: what it is given in in/ and export/, and --out in
// to/.
type laid struct {
	root, out string
	args      []string
}

// lay writes the files of a run in a directory of their own.
func (b *openerBench) lay(o opening) laid {
	b.t.Helper()
	root := b.directory("run")
	in, export, to := filepath.Join(root, "in"), filepath.Join(root, "export"), filepath.Join(root, "to")
	for _, dir := range []string{in, export, to} {
		b.mustPrepare(os.Mkdir(dir, 0o700))
	}
	put := func(path string, content []byte) string {
		b.mustPrepare(os.WriteFile(path, content, 0o600))
		return path
	}
	drop := o.dropPath
	if drop == "" {
		drop = put(filepath.Join(in, "drop"), o.drop)
	}
	put(filepath.Join(export, "package.pkg"), o.pkg)
	put(filepath.Join(export, "receipt.cose"), o.receipt)
	given := export
	if o.arrange != nil {
		given = o.arrange(export)
	}
	out := filepath.Join(to, "opened")
	if o.out != nil {
		out = o.out(root)
	}
	flags := [][2]string{
		{"--drop-appliance", drop}, {"--control-appliance", put(filepath.Join(in, "control"), o.control)},
		{"--identity", put(filepath.Join(in, "identity"), o.identity)}, {"--export", given}, {"--out", out},
	}
	return laid{root: root, out: out, args: b.arguments("run-once", flags)}
}

// unseals expects the run accepted: the line, the two files of section 13.2 in a
// directory that appeared by one rename, and nothing else written.
func (b *openerBench) unseals(label string, o opening) {
	t := b.t
	t.Helper()
	run := b.lay(o)
	parent, name := filepath.Dir(run.out), filepath.Base(run.out)
	given := unwritten(t, filepath.Join(run.root, "in"), filepath.Join(run.root, "export"))
	watch := judge.Watch(t, parent)
	answer, err := b.prog.Invoke(t.Context(), run.args...)
	if err != nil {
		t.Fatalf("%s: %v", label, err)
	}
	events := watch.Events(t)
	watch.Close(t)
	w := o.want
	if err := answer.Accepts(map[string]any{
		"transfer_id": w.id, "route": w.route, "collection": w.collection, "ingest": w.ingest,
		"content_digest": hexDigest(w.content), "content_size": len(w.content),
	}); err != nil {
		t.Fatalf("%s: %v", label, err)
	}
	given(label + ": the opener only reads what it is given")
	arrivedByRename(t, label, name, events)
	if got := b.dirNames(parent); !slices.Equal(got, []string{name}) {
		t.Fatalf("%s: beside --out are %q, want %q alone", label, got, name)
	}
	if got := b.dirNames(run.root); !slices.Equal(got, []string{"export", "in", "to"}) {
		t.Fatalf("%s: the run left %q", label, got)
	}
	holdsExactly(t, label, run.out, map[string][]byte{"content": w.content, "authorization.cose": w.authorization})
	b.mustPrepare(os.RemoveAll(run.root))
}

// rejectsOpening expects the run refused with the code, nothing written, at --out,
// beside it or anywhere, no file holding a content, and then the good case
// opened.
func (b *openerBench) rejectsOpening(label string, o opening, code string, good opening) {
	t := b.t
	t.Helper()
	run := b.lay(o)
	check := unwritten(t, run.root)
	prog := b.prog
	secrets := b.secrets
	prog.Left = func(home, tmp string) error { return secrets.Check(home, tmp) }
	answer, err := prog.Invoke(t.Context(), run.args...)
	if err != nil {
		t.Fatalf("%s: %v", label, err)
	}
	if answer.Status == judge.Accepted {
		t.Fatalf("%s: %v", label, answer.RefusesWith(code))
	}
	// Looked for first: a content in clear is worse than a file too many.
	if err := b.secrets.Check(run.root); err != nil {
		t.Fatalf("%s: a refused run writes no content: %v", label, err)
	}
	if err := answer.RefusesWith(code); err != nil {
		t.Fatalf("%s: %v", label, err)
	}
	check(label)
	b.unseals(label+": then the good case", good)
}
