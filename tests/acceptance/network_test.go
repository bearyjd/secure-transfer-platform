package acceptance

// What the benches of the network programs share (docs/ACCEPTANCE.md sections
// 5 to 9): the appliances' keys and certificates, the packages they pass on, and
// the files and flags they are given.
//
// Keys and certificates are made in each run; transfer ids, contents and the
// order of cases are fixed (provisional, docs/requests/T-041.md).

import (
	"encoding/hex"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/contract"
	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/judge"
	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/netkit"
	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/records"
)

const (
	// The programs under test of sections 6 to 9.
	gatewayPackage   = "./cmd/gateway"
	receiverPackage  = "./cmd/receiver"
	promotionPackage = "./cmd/promotion"
	controlPackage   = "./cmd/control"

	// The appliances of the tests.
	sourceID    = "source-01"
	gatewayID   = "gateway-01"
	controlID   = "control-01"
	highDropID  = "high-drop-01"
	lowDropID   = "low-drop-01"
	otherSource = "source-02"

	// testTime is the --now of a run that is given one, and issuedAt the time
	// of the appliance files. testTime is decades after any run, so that it is
	// never inside the validity of a certificate a test makes, whatever the day:
	// what a case about --now and certificates shows does not change with the
	// date.
	testTime = uint64(4_000_000_000)
	issuedAt = uint64(1_795_737_600)

	octets = "application/octet-stream"
	cbor   = "application/cbor"
	json   = "application/json"
)

// world is every key of one test's appliances.
type world struct {
	sourceKey, controlKey, highReceiptKey, lowReceiptKey, promotionKey records.SigningKey
	// secrets are the packages made for this world, which no program of the test
	// may write to its streams.
	secrets *judge.Secrets
}

func newWorld(t testing.TB) world {
	t.Helper()
	return world{
		sourceKey: records.NewSigningKey(t), controlKey: records.NewSigningKey(t),
		highReceiptKey: records.NewSigningKey(t), lowReceiptKey: records.NewSigningKey(t),
		promotionKey: records.NewSigningKey(t), secrets: judge.NewSecrets(),
	}
}

// appliance is record 10 of one of the world's appliances, in the test
// environment.
func (w world) appliance(role string, sizeLimit uint64) records.Appliance {
	a := records.Appliance{Role: role, Environment: records.Test, MaxPackageSize: sizeLimit, IssuedAt: issuedAt}
	manifests := records.Trusted(sourceID, records.ManifestSigning, w.sourceKey.Public)
	switch role {
	case records.HighGateway, records.LowGateway:
		a.ID = gatewayID
		a.Trusted = []records.TrustEntry{manifests}
	case records.HighDrop:
		a.ID = highDropID
		a.Keys = []records.KeyEntry{records.OwnKey(records.ReceiptSigningHigh, w.highReceiptKey.Public)}
		a.Trusted = []records.TrustEntry{manifests,
			records.Trusted(lowDropID, records.ReceiptSigningLow, w.lowReceiptKey.Public),
			records.Trusted(lowDropID, records.PromotionSigning, w.promotionKey.Public)}
	case records.LowDrop:
		a.ID = lowDropID
		a.Keys = []records.KeyEntry{
			records.OwnKey(records.ReceiptSigningLow, w.lowReceiptKey.Public),
			records.OwnKey(records.PromotionSigning, w.promotionKey.Public),
		}
		a.Trusted = []records.TrustEntry{manifests}
	case records.Control:
		a.ID = controlID
		a.Keys = []records.KeyEntry{records.OwnKey(records.AuthorizationSigning, w.controlKey.Public)}
		a.Trusted = []records.TrustEntry{
			records.Trusted(highDropID, records.ReceiptSigningHigh, w.highReceiptKey.Public),
			records.Trusted(lowDropID, records.ReceiptSigningLow, w.lowReceiptKey.Public),
		}
	}
	return a
}

// trust is the one trust entry for a key of an appliance, as the judge verifies
// records with it.
func trust(appliance, purpose string, key records.SigningKey) contract.Trust {
	return contract.Trust{Appliance: appliance, Purpose: purpose, KID: key.KID(), Public: key.Public}
}

// pack is one package a test sends: a manifest and its ciphertext, and the
// bytes of the two together.
type pack struct {
	manifest   records.Manifest
	signed     []byte
	ciphertext []byte
	bytes      []byte
	// secrets is the world's, where a package changed from this one is
	// registered too.
	secrets *judge.Secrets
}

func (p pack) id() string     { return p.manifest.TransferID.String() }
func (p pack) name() string   { return p.id() + ".pkg" }
func (p pack) digest() string { return hexDigest(p.bytes) }

func hexDigest(b []byte) string { return hex.EncodeToString(records.Digest(b)) }

// recipientsOf is the usual recipient set of a route: HIGH only for HIGH, and
// both for a LOW package, which makes it eligible for promotion.
func recipientsOf(route string) []string {
	if route == high {
		return []string{high}
	}
	return []string{high, low}
}

// signedPack makes a package: the manifest of the id and route, changed as
// asked, signed by the key, over a ciphertext of the seed and size.
func signedPack(key records.SigningKey, seed, route string, size int, change ...func(*records.Manifest)) pack {
	ciphertext := records.Content(seed, size)
	m := records.Manifest{
		TransferID: records.NewTransferID(seed), Source: sourceID, Route: route,
		AuthorizationDigest: records.Digest([]byte("authorization of " + seed)), ProcessedAt: testTime - 60,
		CiphertextDigest: records.Digest(ciphertext),
		CiphertextSize:   uint64(size), //nolint:gosec // A size a test chose.
		Recipients:       recipientsOf(route),
	}
	for _, c := range change {
		c(&m)
	}
	signed := m.Signed(key)
	return pack{manifest: m, signed: signed, ciphertext: ciphertext, bytes: records.Package(signed, ciphertext)}
}

// register makes a package made for this world a secret. signedPack alone does not.
func (w world) register(p *pack) {
	p.secrets = w.secrets
	p.secrets.Add(judge.PackageMade, p.bytes)
}

// pack is a package SOURCE signed.
func (w world) pack(seed, route string, size int, change ...func(*records.Manifest)) (p pack) {
	defer w.register(&p)
	return signedPack(w.sourceKey, seed, route, size, change...)
}

// packOfLength is a package SOURCE signed whose whole file has exactly this
// length.
func (w world) packOfLength(t testing.TB, seed, route string, length int) pack {
	t.Helper()
	size := length
	for range 8 {
		p := w.pack(seed, route, size)
		if len(p.bytes) == length {
			return p
		}
		size -= len(p.bytes) - length
	}
	t.Fatalf("preparing the test: no package of exactly %d bytes", length)
	return pack{}
}

// changed returns a copy of b with the byte at the place changed; a place
// below zero counts from the end.
func changed(b []byte, place int) []byte {
	out := slices.Clone(b)
	if place < 0 {
		place += len(out)
	}
	out[place] ^= 0x40
	return out
}

// corrupted is the package with one byte of its ciphertext changed, its
// manifest as it was.
func (p pack) corrupted(place int) pack {
	p.ciphertext = changed(p.ciphertext, place)
	p.bytes = records.Package(p.signed, p.ciphertext)
	p.secrets.Add(judge.PackageMade, p.bytes)
	return p
}

// forged is the package with a byte of its manifest's signature changed.
func (p pack) forged() pack {
	p.signed = changed(p.signed, -1)
	p.bytes = records.Package(p.signed, p.ciphertext)
	p.secrets.Add(judge.PackageMade, p.bytes)
	return p
}

// netBench is the directory one bench works in, with its files.
type netBench struct {
	t    testing.TB
	prog judge.Program
	root string
	runs int
	made int
}

func newNetBench(t testing.TB, prog judge.Program) *netBench {
	t.Helper()
	return &netBench{t: t, prog: prog, root: t.TempDir()}
}

func (b *netBench) mustPrepare(err error) {
	b.t.Helper()
	if err != nil {
		b.t.Fatalf("preparing the test: %v", err)
	}
}

// directory makes a new directory in the bench.
func (b *netBench) directory(name string) string {
	b.t.Helper()
	b.made++
	path := filepath.Join(b.root, name+"-"+strconv.Itoa(b.made))
	b.mustPrepare(os.Mkdir(path, 0o700))
	return path
}

// file writes content to a new file of the bench.
func (b *netBench) file(name string, content []byte) string {
	b.t.Helper()
	b.made++
	path := filepath.Join(b.root, strconv.Itoa(b.made)+"-"+name)
	b.mustPrepare(os.WriteFile(path, content, 0o600))
	return path
}

// givenKey registers the private key in a file the program is given, which it
// may not write to its streams.
func (b *netBench) givenKey(file []byte) {
	b.t.Helper()
	b.mustPrepare(b.prog.Secrets.AddKey(file))
}

// dirNames lists a directory's names, sorted.
func (b *netBench) dirNames(dir string) []string {
	b.t.Helper()
	list, err := os.ReadDir(dir)
	b.mustPrepare(err)
	names := []string{}
	for _, entry := range list {
		names = append(names, entry.Name())
	}
	return names
}

// peerFlags are the flags by which a client program is told its server and shown
// its own certificate (sections 5.1 and 5.3).
type peerFlags struct {
	url                   string
	serverCA, serverCert  []byte
	clientCert, clientKey []byte
}

// peer is the flags for a server at the URL that shows the identity, which ca
// issued.
func peer(url string, ca netkit.Authority, server, client netkit.Identity) peerFlags {
	return peerFlags{
		url: url, serverCA: ca.PEM, serverCert: server.PEM, clientCert: client.PEM, clientKey: client.KeyPEM,
	}
}

func (b *netBench) peerFlags(urlFlag string, p peerFlags) [][2]string {
	b.t.Helper()
	b.givenKey(p.clientKey)
	return [][2]string{
		{urlFlag, p.url}, {"--server-ca", b.file("server-ca.pem", p.serverCA)},
		{"--server-cert", b.file("server.pem", p.serverCert)},
		{"--client-cert", b.file("client.pem", p.clientCert)}, {"--client-key", b.file("client.key", p.clientKey)},
	}
}

// arguments is the command and its flags. Flags may come in any order, so the
// order differs from run to run.
func (b *netBench) arguments(command string, flags [][2]string) []string {
	b.runs++
	flags = slices.Clone(flags)
	if len(flags) > 0 {
		turn := b.runs % len(flags)
		flags = append(flags[turn:], flags[:turn]...)
		if b.runs%2 == 0 {
			slices.Reverse(flags)
		}
	}
	args := []string{command}
	for _, flag := range flags {
		args = append(args, flag[0], flag[1])
	}
	return args
}

// invokeOnce runs the program once.
func (b *netBench) invokeOnce(label, command string, flags [][2]string) judge.Result {
	b.t.Helper()
	result, err := b.prog.Invoke(b.t.Context(), b.arguments(command, flags)...)
	if err != nil {
		b.t.Fatalf("%s: %v", label, err)
	}
	return result
}

// element is one element of an array of an output line.
type element = map[string]any

// array sorts elements into ascending byte order of their first member, which
// is the member named.
func array(first string, elements []element) []any {
	slices.SortStableFunc(elements, func(a, b element) int {
		x, _ := a[first].(string)
		y, _ := b[first].(string)
		return strings.Compare(x, y)
	})
	out := []any{}
	for _, e := range elements {
		out = append(out, e)
	}
	return out
}

// answerIs fails the test unless a receiver answered with the status, the
// content type application/json and exactly these members (section 5.5).
func answerIs(t testing.TB, label string, response netkit.Response, err error, status int, want map[string]any) {
	t.Helper()
	if err != nil {
		t.Fatalf("%s: no answer: %v", label, err)
	}
	unmet := func(why any) {
		t.Helper()
		t.Fatalf("%s: %v: the answer is %v, want status %d with %v", label, why, response.Describe(), status, want)
	}
	if response.Status != status {
		unmet("another status")
	}
	if !isJSON(response.Header.Values("Content-Type")) {
		unmet("the content type is not application/json")
	}
	if len(response.Body) > 4096 {
		unmet("the answer is over 4096 bytes")
	}
	object, err := judge.ParseObject(response.Body)
	if err != nil {
		unmet(err)
	}
	if err := judge.Match(object, want); err != nil {
		unmet(err)
	}
}

// isJSON reports whether the answer has the one content type application/json,
// whatever parameters follow it.
func isJSON(values []string) bool {
	if len(values) != 1 {
		return false
	}
	kind, _, _ := strings.Cut(values[0], ";")
	return strings.EqualFold(strings.TrimSpace(kind), json)
}

// looseTransferID reads the transfer id a package's manifest names without
// verifying anything, so that the judge's server can answer an upload and a
// failure can say what arrived.
func looseTransferID(body []byte) (records.TransferID, bool) {
	var id records.TransferID
	value := func(v any, key uint64) any {
		m, ok := v.(*contract.Map)
		if !ok {
			return nil
		}
		for i, k := range m.Keys {
			if k == any(key) {
				return m.Values[i]
			}
		}
		return nil
	}
	pkg, err := contract.Decode(body, records.ParserCeiling)
	if err != nil {
		return id, false
	}
	envelope, ok := value(pkg, 2).(contract.Tag)
	if !ok {
		return id, false
	}
	items, ok := envelope.Content.([]any)
	if !ok || len(items) != 4 {
		return id, false
	}
	payload, ok := items[2].([]byte)
	if !ok {
		return id, false
	}
	manifest, err := contract.Decode(payload, 1024)
	if err != nil {
		return id, false
	}
	b, ok := value(manifest, 2).([]byte)
	if !ok || len(b) != len(id) {
		return id, false
	}
	copy(id[:], b)
	return id, true
}

// wallClock is the system clock in seconds, which judges certificates (section
// 5.1). Nothing waits for it.
func wallClock() uint64 { return uint64(time.Now().Unix()) } //nolint:gosec // The clock is after 1970.

// misnamed is the DNS names of a server certificate that a client of a drop must
// refuse.
type misnamed struct {
	label string
	names []string
}

// misnamedFor are the three of docs/ACCEPTANCE.md section 5.2, for a client of
// the drop with the name own.
func misnamedFor(own string) []misnamed {
	other := netkit.HighDropName
	if own == netkit.HighDropName {
		other = netkit.LowDropName
	}
	return []misnamed{
		{"a certificate that names the other drop", []string{other}},
		{"a certificate that names both drops", []string{own, other}},
		{"a certificate that names no drop", nil},
	}
}
