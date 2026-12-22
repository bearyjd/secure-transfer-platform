package acceptance

// The bench of AT-06, AT-07, AT-08, AT-10, AT-22 and AT-26: the SOURCE program
// of docs/ACCEPTANCE.md section 10.
//
//	source send   --appliance <file> --signing-key <file> --policy <file> --authorization <file>
//	              --ingest <dir> --item <name> --state <dir> --spool <dir>
//	              [--now <seconds>] [--crash-at <point>]
//	source retry  --appliance <file> --policy <file> --authorization <file> --state <dir>
//	              --spool <dir> [--now <seconds>] [--crash-at <point>]
//	source status --appliance <file> --state <dir> --spool <dir>
//
// The whole of section 10 is provisional (docs/requests/T-006.md and T-042.md).
//
// The judge watches every directory of a run but those under the state
// directory, whose layout is not part of the interface. The flow directories are
// the judge's to make, and where no clapet-sim runs the judge acts as the CDS
// by moving files in them.
//
// Only the rows of AT-08 that open a package decrypt (opened_test.go): of every
// other package's ciphertext the judge reads the age header and the length.
// Nothing here is "delivered": a file in a flow directory, in sent/
// or in an egress spool says only how far a package got through the CDS.

import (
	"bytes"
	"encoding/hex"
	jsonenc "encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/agehead"
	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/cdssim"
	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/contract"
	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/judge"
	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/leak"
	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/records"
)

const (
	// sourcePackage is the program under test of these ids.
	sourcePackage = "./cmd/source"

	// sealedType is the type code of record 11, the sealed contents.
	sealedType = 11

	// contentLength is how long a content is where its length is not what is
	// tested.
	contentLength = 200

	crashRecorded = "recorded"
	crashWritten  = "written"
)

// sourceRule is a route's entry of a release policy.
type sourceRule struct {
	issuers                  []string
	maxValidity, maxAttempts uint64
	// promotable is written for the LOW route only.
	promotable bool
}

// sourcePolicy is a release policy. A route with a nil entry is left out.
type sourcePolicy struct{ high, low *sourceRule }

// ordinaryRule is a route's entry of the ordinary policy: the first issuer, a
// day, three attempts, and a LOW package promotable.
func ordinaryRule() *sourceRule {
	return &sourceRule{issuers: []string{"control-01"}, maxValidity: 86400, maxAttempts: 3, promotable: true}
}

func ordinaryPolicy() sourcePolicy { return sourcePolicy{ordinaryRule(), ordinaryRule()} }

// rule returns the route's entry, nil if the route is not there.
func (p sourcePolicy) rule(route string) *sourceRule {
	if route == high {
		return p.high
	}
	return p.low
}

// with returns a copy of the policy in which the route's entry, which must be
// there, has been changed.
func (p sourcePolicy) with(route string, change func(r *sourceRule)) sourcePolicy {
	entry := *p.rule(route)
	entry.issuers = slices.Clone(entry.issuers)
	change(&entry)
	if route == high {
		p.high = &entry
	} else {
		p.low = &entry
	}
	return p
}

// without returns a copy of the policy without the route.
func (p sourcePolicy) without(route string) sourcePolicy {
	if route == high {
		p.high = nil
	} else {
		p.low = nil
	}
	return p
}

// object is the policy as its JSON object, which a test may change.
func (p sourcePolicy) object() map[string]any {
	routes := map[string]any{}
	for _, route := range []string{high, low} {
		r := p.rule(route)
		if r == nil {
			continue
		}
		entry := map[string]any{
			"issuers": r.issuers, "max_validity_seconds": r.maxValidity, "max_attempts": r.maxAttempts,
		}
		if route == low {
			entry["promotable"] = r.promotable
		}
		routes[route] = entry
	}
	return map[string]any{"policy_version": 1, "purpose": "synthetic-test", "routes": routes}
}

func (p sourcePolicy) policyBytes(t testing.TB) []byte { return policyJSON(t, p.object()) }

// policyJSON writes a policy object as a file's content.
func policyJSON(t testing.TB, object any) []byte {
	t.Helper()
	data, err := jsonenc.Marshal(object)
	if err != nil {
		t.Fatalf("preparing the test: %v", err)
	}
	return data
}

// parcelOut is one transfer a test asks SOURCE for: an authorization, as signed,
// and the file in the ingest directory that is to go with it.
type parcelOut struct {
	auth     records.Authorization
	envelope []byte
	item     string
	content  []byte
}

func (p parcelOut) parcelID() string { return p.auth.TransferID.String() }
func (p parcelOut) route() string    { return p.auth.Route }
func (p parcelOut) pkgName() string  { return p.parcelID() + ".pkg" }

// sourceRecord is what the state directory must hold of one transfer.
type sourceRecord struct {
	route             string
	attempts          int
	failed, submitted bool
	processedAt       uint64
	// pkg is the package, nil until the judge has seen it.
	pkg []byte
}

// sourceBench is one SOURCE appliance: its keys, its directories and what its
// state directory must record.
type sourceBench struct {
	t    testing.TB
	prog judge.Program

	control, second issuer
	signer          records.SigningKey
	// recipientsHigh and recipientsLow are the recipient keys of each level.
	recipientsHigh, recipientsLow [][]byte
	// limit is the appliance's max_package_size.
	limit uint64

	root, ingress, state, spool, high, low, inputs, aside, keys string

	// secrets are what no file the program leaves may hold in clear.
	secrets *leak.Scanner
	model   map[string]*sourceRecord
	runs    int
	made    int
}

// newSourceBench returns an appliance with one HIGH recipient key and two LOW
// ones, so that the number of stanzas tells the levels apart, and with its flow
// directories laid out.
func newSourceBench(t testing.TB, prog judge.Program) *sourceBench {
	t.Helper()
	root := t.TempDir()
	b := &sourceBench{
		t: t, prog: prog,
		control: issuer{"control-01", records.NewSigningKey(t)},
		second:  issuer{"control-02", records.NewSigningKey(t)},
		signer:  records.NewSigningKey(t),
		limit:   usualLimit,
		root:    root,
		ingress: filepath.Join(root, "ingress"), state: filepath.Join(root, "state"),
		spool: filepath.Join(root, "spool"), high: filepath.Join(root, "egress-high"),
		low: filepath.Join(root, "egress-low"), inputs: filepath.Join(root, "inputs"),
		aside: filepath.Join(root, "aside"), keys: filepath.Join(root, "keys"),
		secrets: leak.New(), model: map[string]*sourceRecord{},
	}
	b.givenKey(b.signer.Seed())
	b.recipientKeys(1, 2)
	b.sourceMkdir(b.ingress, b.state, b.spool, b.high, b.low, b.inputs, b.aside, b.keys)
	for _, route := range []string{high, low} {
		b.sourceMkdir(b.sourceFlowPath(route), b.sourceFlowPath(route, "sent"), b.sourceFlowPath(route, "rejected"))
	}
	return b
}

// recipientKeys gives the appliance new recipient keys, this many of each level.
func (b *sourceBench) recipientKeys(highKeys, lowKeys int) {
	b.t.Helper()
	b.recipientsHigh, b.recipientsLow = nil, nil
	for range highKeys {
		b.recipientsHigh = append(b.recipientsHigh, records.NewRecipientKey(b.t))
	}
	for range lowKeys {
		b.recipientsLow = append(b.recipientsLow, records.NewRecipientKey(b.t))
	}
}

func (b *sourceBench) sourcePrepare(err error) {
	b.t.Helper()
	if err != nil {
		b.t.Fatalf("preparing the test: %v", err)
	}
}

func (b *sourceBench) sourceMkdir(dirs ...string) {
	b.t.Helper()
	for _, dir := range dirs {
		b.sourcePrepare(os.MkdirAll(dir, 0o700))
	}
}

func (b *sourceBench) sourceWrite(path string, content []byte) {
	b.t.Helper()
	b.sourcePrepare(os.WriteFile(path, content, 0o600))
}

// sourceAppliance returns the ordinary configuration: a SOURCE in the environment
// test that signs with one key, trusts both issuers and holds the recipient
// keys. Each call returns its own copy.
func (b *sourceBench) sourceAppliance() records.Appliance {
	config := records.Appliance{
		ID: sourceID, Role: records.Source, Environment: records.Test, MaxPackageSize: b.limit,
		Keys: []records.KeyEntry{records.OwnKey(records.ManifestSigning, b.signer.Public)},
		Trusted: []records.TrustEntry{
			records.Trusted(b.control.id, records.AuthorizationSigning, b.control.key.Public),
			records.Trusted(b.second.id, records.AuthorizationSigning, b.second.key.Public),
		},
		IssuedAt: testNow - 100*window,
	}
	for i, key := range b.recipientsHigh {
		config.Trusted = append(config.Trusted,
			records.Trusted(fmt.Sprintf("recipient-high-%02d", i+1), records.RecipientHigh, key))
	}
	for i, key := range b.recipientsLow {
		config.Trusted = append(config.Trusted,
			records.Trusted(fmt.Sprintf("recipient-low-%02d", i+1), records.RecipientLow, key))
	}
	return config
}

// givenKey registers a signing key the program is given, which it may not write
// to its streams.
func (b *sourceBench) givenKey(seed []byte) {
	b.t.Helper()
	b.sourcePrepare(b.prog.Secrets.AddKey(seed))
}

// givenContent registers a content the program is given, as givenKey does a key.
func (b *sourceBench) givenContent(content []byte) {
	b.prog.Secrets.Add(judge.ContentGiven, content)
}

// givenFile registers the content of a file the program can reach by an item it is
// given.
func (b *sourceBench) givenFile(path string) {
	b.t.Helper()
	content, err := os.ReadFile(path) //nolint:gosec // The test's own file.
	b.sourcePrepare(err)
	b.givenContent(content)
}

// provenanceText is a text of the five Ws that no file may hold by chance.
func (b *sourceBench) provenanceText(what string) string {
	b.t.Helper()
	text := what + "-" + hex.EncodeToString(b.content("provenance "+what, 16))
	b.sourcePrepare(b.secrets.Add("the provenance text "+what, []byte(text)))
	b.prog.Secrets.Add(judge.ProvenanceMade, []byte(text))
	return text
}

// record returns an authorization of the first issuer for the route, valid at
// testNow, with a transfer id of its own and provenance the judge looks for.
func (b *sourceBench) record(label, route string) records.Authorization {
	b.t.Helper()
	b.made++
	return records.Authorization{
		TransferID: records.NewTransferID(label + " " + strconv.Itoa(b.made)), Issuer: b.control.id,
		IssuedAt: testNow - window, ExpiresAt: testNow + window, Route: route,
		Provenance: records.Provenance{
			Who: b.provenanceText("who"), What: b.provenanceText("what"), When: testNow - window,
			Where: b.provenanceText("where"), Why: b.provenanceText("why"),
		},
		Operator: "op-0001",
	}
}

// indexOf is where a text stands in an envelope.
func indexOf(t testing.TB, envelope []byte, text string) int {
	t.Helper()
	i := bytes.Index(envelope, []byte(text))
	if i < 0 {
		t.Fatalf("preparing the test: the envelope does not hold %q", text)
	}
	return i
}

// sourceFile puts content in the ingest directory, written under a temporary name and
// renamed, and returns its name. The judge looks for it in every file the
// program leaves.
func (b *sourceBench) sourceFile(name string, content []byte) string {
	b.t.Helper()
	b.givenContent(content)
	tmp := filepath.Join(b.ingress, "."+name+".tmp")
	b.sourceWrite(tmp, content)
	b.sourcePrepare(os.Rename(tmp, filepath.Join(b.ingress, name)))
	if len(content) >= leak.Sample {
		b.sourcePrepare(b.secrets.Add("the content of "+name, content))
	}
	return name
}

// holding returns the parcel of an authorization signed by the first issuer and
// a new file with this content.
func (b *sourceBench) holding(auth records.Authorization, content []byte) parcelOut {
	b.t.Helper()
	b.made++
	return parcelOut{
		auth: auth, envelope: auth.Signed(b.control.key),
		item: b.sourceFile("item-"+strconv.Itoa(b.made)+".bin", content), content: content,
	}
}

// content returns n bytes no other file of the bench holds.
func (b *sourceBench) content(label string, n int) []byte {
	b.made++
	return records.Content(label+" "+strconv.Itoa(b.made), n)
}

// sourceParcel is a new transfer for the route.
func (b *sourceBench) sourceParcel(label, route string) parcelOut {
	b.t.Helper()
	return b.holding(b.record(label, route), b.content(label, contentLength))
}

// sourceCall is one run of the program: what it is given.
type sourceCall struct {
	command string
	// config is the appliance file, and appliance, when set, is written in its
	// place. appliancePath, when set, is passed and nothing written.
	config        records.Appliance
	appliance     []byte
	appliancePath string
	// signer is the key whose seed --signing-key holds, unless key is set.
	signer  records.SigningKey
	key     []byte
	keyPath string
	// rules is the policy file, and policy, when set, is written in its place.
	rules      sourcePolicy
	policy     []byte
	policyPath string

	authorization []byte
	item          string
	ingest        string
	state, spool  string
	// now is the value of --now, absent when nil.
	now     *uint64
	crashAt string
}

func (b *sourceBench) call(command string) sourceCall {
	return sourceCall{
		command: command, config: b.sourceAppliance(), signer: b.signer, rules: ordinaryPolicy(),
		ingest: b.ingress, state: b.state, spool: b.spool, now: seconds(testNow),
	}
}

// sourceSending is the ordinary send of a parcel.
func (b *sourceBench) sourceSending(p parcelOut) sourceCall {
	c := b.call("send")
	c.authorization, c.item = p.envelope, p.item
	return c
}

// retrying is the ordinary retry of a parcel.
func (b *sourceBench) retrying(p parcelOut) sourceCall {
	c := b.call("retry")
	c.authorization = p.envelope
	return c
}

func (b *sourceBench) asking() sourceCall { return b.call("status") }

// sourceArguments writes the files of a run, each under a new name, and returns the
// arguments. Flags may come in any order, so the order differs from run to run.
func (b *sourceBench) sourceArguments(c sourceCall) []string {
	t := b.t
	t.Helper()
	b.runs++
	earlier, err := os.ReadDir(b.inputs)
	b.sourcePrepare(err)
	for _, entry := range earlier {
		b.sourcePrepare(os.RemoveAll(filepath.Join(b.inputs, entry.Name())))
	}
	input := func(path, name string, content []byte) string {
		if path != "" {
			return path
		}
		path = filepath.Join(b.inputs, name+"-"+strconv.Itoa(b.runs))
		b.sourceWrite(path, content)
		return path
	}
	appliance := c.appliance
	if appliance == nil {
		appliance = c.config.Bytes()
	}
	flags := [][2]string{{"--appliance", input(c.appliancePath, "appliance", appliance)}, {"--state", c.state}}
	flags = append(flags, [2]string{"--spool", c.spool})
	if c.command != "status" {
		policy := c.policy
		if policy == nil {
			policy = c.rules.policyBytes(t)
		}
		flags = append(flags,
			[2]string{"--policy", input(c.policyPath, "policy", policy)},
			[2]string{"--authorization", input("", "authorization", c.authorization)})
	}
	if c.command == "send" {
		key := c.key
		if key == nil {
			key = c.signer.Seed()
		}
		if len(key) == len(b.signer.Seed()) {
			// A file of another length is not searched for: how much of a key
			// counts is open (D-39). The bench's own key inside one still is,
			// since newSourceBench registers it.
			b.givenKey(key)
		}
		flags = append(flags, [2]string{"--signing-key", input(c.keyPath, "signing-key", key)},
			[2]string{"--ingest", c.ingest}, [2]string{"--item", c.item})
	}
	if c.command != "status" && c.now != nil {
		flags = append(flags, [2]string{"--now", decimal(*c.now)})
	}
	if c.crashAt != "" {
		flags = append(flags, [2]string{"--crash-at", c.crashAt})
	}
	turn := b.runs % len(flags)
	flags = append(flags[turn:], flags[:turn]...)
	if b.runs%2 == 0 {
		slices.Reverse(flags)
	}
	args := []string{c.command}
	for _, flag := range flags {
		args = append(args, flag[0], flag[1])
	}
	return args
}

// program is the program under test, whose HOME and TMPDIR are searched after
// each run.
func (b *sourceBench) program() judge.Program {
	prog := b.prog
	secrets := b.secrets
	prog.Left = func(home, tmp string) error { return secrets.Check(home, tmp) }
	return prog
}

// stateName reports whether an entry of the bench's root is a state directory.
func stateName(name string) bool { return name == "state" || strings.HasPrefix(name, "state-") }

// sourceDirs returns every directory of the bench but the state directories and
// what is under them, links not followed.
func (b *sourceBench) sourceDirs() []string {
	b.t.Helper()
	dirs := []string{b.root}
	for i := 0; i < len(dirs); i++ {
		list, err := os.ReadDir(dirs[i])
		b.sourcePrepare(err)
		for _, entry := range list {
			if entry.IsDir() && (i != 0 || !stateName(entry.Name())) {
				dirs = append(dirs, filepath.Join(dirs[i], entry.Name()))
			}
		}
	}
	return dirs
}

// spoolChanges returns the changes a run made in the ingress spool. A change
// anywhere else the judge watches fails the test: SOURCE writes only its state
// directory and the spool, so the files it is given, the ingest directory and
// whatever a link may lead to stay as they were.
func (b *sourceBench) spoolChanges(label string, events []judge.Event) []judge.Event {
	b.t.Helper()
	var spool []judge.Event
	for _, e := range events {
		switch {
		case e.Dir == b.spool || strings.HasPrefix(e.Dir, b.spool+string(filepath.Separator)):
			spool = append(spool, e)
		case e.Dir == b.root && stateName(e.Name) && e.Mask&^uint32(syscall.IN_ATTRIB|syscall.IN_ISDIR) == 0:
			// The program may set the permissions of its state directory.
		default:
			b.t.Fatalf("%s: a run may change nothing outside its state directory and the spool, but %s", label, e)
		}
	}
	return spool
}

// clear fails the test if a file under the state directory or the spool holds a
// content or a provenance text in clear.
func (b *sourceBench) clear(label string) {
	b.t.Helper()
	list, err := os.ReadDir(b.root)
	b.sourcePrepare(err)
	roots := []string{b.spool}
	for _, entry := range list {
		if stateName(entry.Name()) {
			roots = append(roots, filepath.Join(b.root, entry.Name()))
		}
	}
	if err := b.secrets.Check(roots...); err != nil {
		b.t.Fatalf("%s: nothing may be written in clear: %v", label, err)
	}
}

// sourceRun runs the program once and returns its answer and what it changed in the
// spool.
func (b *sourceBench) sourceRun(label string, c sourceCall) (judge.Result, []judge.Event) {
	t := b.t
	t.Helper()
	args := b.sourceArguments(c)
	watch := judge.Watch(t, b.sourceDirs()...)
	result, err := b.program().Invoke(t.Context(), args...)
	if err != nil {
		t.Fatalf("%s: %v", label, err)
	}
	events := watch.Events(t)
	watch.Close(t)
	b.clear(label)
	return result, b.spoolChanges(label, events)
}

func (b *sourceBench) sourceFlowPath(route string, elements ...string) string {
	return filepath.Join(append([]string{b.spool, flowOf(route)}, elements...)...)
}

// unmoved fails the test if there is any change in the spool.
func (b *sourceBench) unmoved(label string, events []judge.Event) {
	b.t.Helper()
	if len(events) != 0 {
		b.t.Fatalf("%s: nothing may be created, changed or removed in the spool, but %s", label, events[0])
	}
}

// arrived holds the changes of an accepted run to the one the contract allows:
// <id>.pkg appears in the flow directory of its route by a rename from a name
// the CDS ignores, complete, and nothing else is new or touched anywhere in the
// spool.
func (b *sourceBench) arrived(label, route, id string, events []judge.Event) {
	b.t.Helper()
	flow := b.sourceFlowPath(route)
	final := id + ".pkg"
	renamedFrom := map[uint32]bool{}
	there := map[string]bool{}
	times := 0
	for _, e := range events {
		if e.Dir != flow {
			b.t.Fatalf("%s: a %s transfer may be written only into %s, but %s", label, route, flowOf(route), e)
		}
		if times > 0 && e.Mask&syscall.IN_MODIFY != 0 {
			b.t.Fatalf("%s: %s must be complete when it gets its name, but then %s: %v", label, final, e, events)
		}
		switch {
		case e.Name == "":
			b.t.Fatalf("%s: a run may not change a flow directory itself, but %s", label, e)
		case e.Name == final:
			if e.Mask&(syscall.IN_CREATE|syscall.IN_MODIFY|syscall.IN_DELETE|syscall.IN_MOVED_FROM) != 0 {
				b.t.Fatalf("%s: %s may appear only by a rename, but %s", label, final, e)
			}
			if e.Mask&syscall.IN_MOVED_TO != 0 {
				times++
				if !renamedFrom[e.Cookie] {
					b.t.Fatalf("%s: %s was not renamed from a temporary file in its flow directory: %v",
						label, final, events)
				}
			}
		case !temporary(e.Name):
			b.t.Fatalf("%s: a name the CDS does not ignore was used: %s", label, e)
		case e.Mask&syscall.IN_MOVED_FROM != 0:
			renamedFrom[e.Cookie] = true
		}
		switch {
		case e.Mask&(syscall.IN_CREATE|syscall.IN_MOVED_TO) != 0:
			there[e.Name] = true
		case e.Mask&(syscall.IN_DELETE|syscall.IN_MOVED_FROM) != 0:
			delete(there, e.Name)
		}
	}
	if times != 1 {
		b.t.Fatalf("%s: %s was renamed into %s %d times: %v", label, final, flowOf(route), times, events)
	}
	if len(there) != 1 || !there[final] {
		b.t.Fatalf("%s: the run must leave %s and nothing else, not %q", label, final,
			slices.Sorted(maps.Keys(there)))
	}
}

// sealedFor is what section 10.5 gives for a transfer of the route under the
// configuration and the policy: the manifest's recipients and the number of
// stanzas.
func sealedFor(c sourceCall, route string) (names []string, stanzas int) {
	count := func(purpose string) int {
		n := 0
		for _, e := range c.config.Trusted {
			if e.Purpose == purpose {
				n++
			}
		}
		return n
	}
	switch {
	case route == high:
		return []string{high}, count(records.RecipientHigh)
	case c.rules.low.promotable:
		return []string{high, low}, count(records.RecipientHigh) + count(records.RecipientLow)
	default:
		return []string{low}, count(records.RecipientLow)
	}
}

// sealedLength is the length of record 11 for an authorization and a content:
// what the ciphertext is the encryption of.
func sealedLength(p parcelOut) int {
	return len(records.Encode(records.Map{
		{Key: 0, Value: sealedType}, {Key: 1, Value: 1}, {Key: 2, Value: records.Raw(p.envelope)},
		{Key: 3, Value: records.Digest(p.content)}, {Key: 4, Value: p.content},
	}))
}

// processed bounds when a package may say it was processed.
type processed struct{ from, to uint64 }

// at is the bounds for a run with this --now, or, without one, from a moment
// before the run to a moment after it.
func at(now *uint64, before time.Time) processed {
	if now != nil {
		return processed{*now, *now}
	}
	return processed{uint64(before.Unix()), uint64(time.Now().Unix())} //nolint:gosec // The system clock is after 1970.
}

// checkPackage holds a package to section 10.5: record 4, signed with the
// signing key by this appliance, saying what the authorization and the policy
// say, no longer than the configured limit, and encrypted, as far as a header
// and a length show it, to the recipients of the table. It returns when the
// manifest says the package was processed.
//
// Which keys the stanzas are for and what the ciphertext holds this check does
// not look at: the rows of AT-08 that open a package do (docs/ACCEPTANCE.md
// section 11).
func (b *sourceBench) checkPackage(label string, c sourceCall, p parcelOut, pkg []byte, when processed) uint64 {
	t := b.t
	t.Helper()
	trust := []contract.Trust{{
		Appliance: c.config.ID, Purpose: records.ManifestSigning, KID: c.signer.KID(), Public: c.signer.Public,
	}}
	got, err := contract.VerifyPackage(pkg, trust)
	if err != nil {
		t.Fatalf("%s: the package does not pass record 4's verification with the signing key of %s: %v",
			label, c.config.ID, err)
	}
	m := got.Manifest
	names, stanzas := sealedFor(c, p.route())
	switch {
	case m.TransferID != p.auth.TransferID:
		t.Fatalf("%s: the manifest's transfer id is %s, want %s", label, m.TransferID, p.parcelID())
	case m.Route != p.route():
		t.Fatalf("%s: the manifest's route is %s, want %s", label, m.Route, p.route())
	case !bytes.Equal(m.AuthorizationDigest, records.Digest(p.envelope)):
		t.Fatalf("%s: the manifest's authorization_digest is not that of the envelope given", label)
	case m.ProcessedAt < when.from || m.ProcessedAt > when.to:
		t.Fatalf("%s: the manifest's processed_at is %d, want %d to %d", label, m.ProcessedAt, when.from, when.to)
	case !slices.Equal(m.Recipients, names):
		t.Fatalf("%s: the manifest's recipients are %q, want %q", label, m.Recipients, names)
	}
	header, err := agehead.Parse(got.Ciphertext)
	if err != nil {
		t.Fatalf("%s: the ciphertext: %v", label, err)
	}
	if header.Stanzas != stanzas {
		t.Fatalf("%s: the ciphertext of a %s transfer has %d recipient stanza(s), want %d, one for each key",
			label, p.route(), header.Stanzas, stanzas)
	}
	if want := agehead.PayloadLength(sealedLength(p)); header.Payload != want {
		t.Fatalf("%s: %d bytes follow the ciphertext's header, want %d, the encryption of record 11 holding "+
			"the authorization, the digest and the content", label, header.Payload, want)
	}
	if uint64(len(pkg)) > c.config.MaxPackageSize {
		t.Fatalf("%s: the package is %d bytes, over the limit of %d", label, len(pkg), c.config.MaxPackageSize)
	}
	return m.ProcessedAt
}

// packageAt reads a package, which must be a regular file.
func (b *sourceBench) packageAt(label, path string) []byte {
	b.t.Helper()
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		b.t.Fatalf("%s: no package at %s: %v %v", label, path, info, err)
	}
	data, err := os.ReadFile(path) //nolint:gosec // The test's own spool.
	b.sourcePrepare(err)
	return data
}

// line is the answer that accepts a parcel with this attempt and package.
func sourceLine(p parcelOut, attempt int, pkg []byte) map[string]any {
	return map[string]any{
		"status": pending, "transfer_id": p.parcelID(), "route": p.route(), "flow": flowOf(p.route()),
		"attempt": attempt, "size": len(pkg), "package_digest": hex.EncodeToString(records.Digest(pkg)),
		"authorization_digest": hex.EncodeToString(records.Digest(p.envelope)),
	}
}

// attemptNow is the attempt a run makes: the first for a send, the next for a
// retry.
func (b *sourceBench) attemptNow(label string, c sourceCall, p parcelOut) int {
	b.t.Helper()
	if c.command == "send" {
		return 1
	}
	entry := b.model[p.parcelID()]
	if entry == nil {
		b.t.Fatalf("preparing the test: %s retries a transfer the bench never sent", label)
	}
	return entry.attempts + 1
}

// written judges the package a send or a retry has put in its flow directory and
// records the attempt in the model. A retry writes the first package again, byte
// for byte.
func (b *sourceBench) written(label string, c sourceCall, p parcelOut, pkg []byte, when processed) {
	b.t.Helper()
	attempt := b.attemptNow(label, c, p)
	if c.command == "send" {
		stamp := b.checkPackage(label, c, p, pkg, when)
		b.model[p.parcelID()] = &sourceRecord{route: p.route(), attempts: attempt, processedAt: stamp, pkg: pkg}
		return
	}
	entry := b.model[p.parcelID()]
	switch {
	case entry.pkg == nil:
		// The run that recorded it was killed before it wrote it: the package is
		// the one it made then.
		b.checkPackage(label, c, p, pkg, processed{entry.processedAt, entry.processedAt})
		entry.pkg = pkg
	case !bytes.Equal(pkg, entry.pkg):
		b.t.Fatalf("%s: a retry writes the first bytes again, but these differ (%d bytes, before %d)",
			label, len(pkg), len(entry.pkg))
	}
	entry.attempts = attempt
}

// sourceAccepts expects a send or a retry accepted: the line, the one new file in the
// spool, and the package.
func (b *sourceBench) sourceAccepts(label string, c sourceCall, p parcelOut) {
	b.t.Helper()
	attempt := b.attemptNow(label, c, p)
	before := time.Now()
	result, events := b.sourceRun(label, c)
	if result.Status != judge.Accepted {
		b.t.Fatalf("%s: exit status %d with line %v, want the %s accepted", label, result.Status, result.Line, c.command)
	}
	b.arrived(label, p.route(), p.parcelID(), events)
	pkg := b.packageAt(label, b.sourceFlowPath(p.route(), p.pkgName()))
	if err := result.Accepts(sourceLine(p, attempt, pkg)); err != nil {
		b.t.Fatalf("%s: %v", label, err)
	}
	b.written(label, c, p, pkg, at(c.now, before))
}

// sourceSends sends a new parcel the ordinary way and returns it.
func (b *sourceBench) sourceSends(label, route string) parcelOut {
	b.t.Helper()
	p := b.sourceParcel(label, route)
	b.sourceAccepts(label, b.sourceSending(p), p)
	return p
}

// sourceGood is the good case that follows a refusal: a new transfer, under the
// ordinary configuration and policy, is accepted and is the only thing written.
// The routes take turns.
func (b *sourceBench) sourceGood(label string) {
	b.t.Helper()
	route := []string{high, low}[b.runs%2]
	b.sourceSends(label+": the good case after the refusal", route)
}

// refusesOnly expects the run refused with the code and nothing created, changed
// or removed in the spool. A retry refused as failed records the failure.
func (b *sourceBench) refusesOnly(label string, c sourceCall, code string) {
	b.t.Helper()
	result, events := b.sourceRun(label, c)
	if err := result.RefusesWith(code); err != nil {
		b.t.Fatalf("%s: %v", label, err)
	}
	b.unmoved(label, events)
	if c.command == "retry" && code == rejected {
		b.noteFailure(c)
	}
}

// noteFailure records in the model that the transfer of the call's
// authorization has failed.
func (b *sourceBench) noteFailure(c sourceCall) {
	b.t.Helper()
	verified, err := contract.VerifyAuthorization(c.authorization, []contract.Trust{{
		Appliance: b.control.id, Purpose: records.AuthorizationSigning,
		KID: b.control.key.KID(), Public: b.control.key.Public,
	}})
	b.sourcePrepare(err)
	entry := b.model[verified.TransferID.String()]
	if entry == nil {
		b.t.Fatalf("preparing the test: the bench never sent %s", verified.TransferID)
	}
	entry.failed = true
}

// sourceRefuses is refusesOnly followed by what section 2.7 asks after every refusal:
// what the test broke is restored, status lists nothing more than before, and a
// good case succeeds and is the only thing written.
func (b *sourceBench) sourceRefuses(label string, c sourceCall, code string, restore ...func()) {
	b.t.Helper()
	b.refusesOnly(label, c, code)
	for _, f := range restore {
		f()
	}
	b.sourceStatus(label + ": after the refusal")
	b.sourceGood(label)
}

// exists reports whether there is an entry at path, of any type.
func (b *sourceBench) exists(path string) (fs.FileInfo, bool) {
	b.t.Helper()
	info, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, false
	}
	b.sourcePrepare(err)
	return info, true
}

// expectedStatus is the line status must answer, and records in the model what
// status records of what it sees (section 10.8).
func (b *sourceBench) expectedStatus() map[string]any {
	b.t.Helper()
	transfers := []any{}
	for _, id := range slices.Sorted(maps.Keys(b.model)) {
		entry := b.model[id]
		name := id + ".pkg"
		var isPending, seenSent, seenRejected bool
		if flow, ok := b.exists(b.sourceFlowPath(entry.route)); ok && flow.IsDir() {
			_, isPending = b.exists(b.sourceFlowPath(entry.route, name))
			_, seenRejected = b.exists(b.sourceFlowPath(entry.route, "rejected", name))
			sent, ok := b.exists(b.sourceFlowPath(entry.route, "sent", name))
			seenSent = ok && sent.Mode().IsRegular()
		}
		entry.failed = entry.failed || seenRejected
		entry.submitted = entry.submitted || seenSent
		state := unknown
		switch {
		case entry.failed:
			state = rejected
		case isPending:
			state = pending
		case entry.submitted:
			state = submitted
		}
		transfers = append(transfers, map[string]any{
			"transfer_id": id, "route": entry.route, "state": state, "attempts": entry.attempts,
		})
	}
	return map[string]any{"transfers": transfers}
}

// sourceStatus expects status to list exactly what the bench has sent, each in the
// state section 10.8 gives, and to change nothing in the spool.
func (b *sourceBench) sourceStatus(label string) {
	b.t.Helper()
	result, events := b.sourceRun(label+": status", b.asking())
	if err := result.Accepts(b.expectedStatus()); err != nil {
		b.t.Fatalf("%s: status: %v", label, err)
	}
	b.unmoved(label+": status", events)
}

// move renames an entry of the spool or of the directory aside, as the CDS or an
// operator would between two runs.
func (b *sourceBench) move(from, to string) {
	b.t.Helper()
	b.sourcePrepare(os.Rename(from, to))
}

// toSent moves a pending package to sent/, as the CDS does when it has taken it.
func (b *sourceBench) toSent(p parcelOut) {
	b.t.Helper()
	b.move(b.sourceFlowPath(p.route(), p.pkgName()), b.sourceFlowPath(p.route(), "sent", p.pkgName()))
}

// toRejected moves a pending package to rejected/, as the CDS does.
func (b *sourceBench) toRejected(p parcelOut) {
	b.t.Helper()
	b.move(b.sourceFlowPath(p.route(), p.pkgName()), b.sourceFlowPath(p.route(), "rejected", p.pkgName()))
}

// sourceRemove takes entries away.
func (b *sourceBench) sourceRemove(paths ...string) {
	b.t.Helper()
	for _, path := range paths {
		b.sourcePrepare(os.RemoveAll(path))
	}
}

// sendsTaken sends a new parcel and has the CDS take it, so that a retry is
// next.
func (b *sourceBench) sendsTaken(label, route string) parcelOut {
	b.t.Helper()
	p := b.sourceSends(label, route)
	b.toSent(p)
	return p
}

// crashes runs a send or a retry that is to kill itself at the point, and checks
// what it left (section 10.9).
func (b *sourceBench) crashes(label string, c sourceCall, p parcelOut, point string) {
	t := b.t
	t.Helper()
	c.crashAt = point
	attempt := b.attemptNow(label, c, p)
	args := b.sourceArguments(c)
	watch := judge.Watch(t, b.sourceDirs()...)
	b.program().Crashed(t, label, args...)
	events := watch.Events(t)
	watch.Close(t)
	b.clear(label)
	events = b.spoolChanges(label, events)
	when := at(c.now, time.Now())
	if point == crashRecorded {
		b.unmoved(label+": nothing is created in the spool before the record", events)
		if c.command == "send" {
			b.model[p.parcelID()] = &sourceRecord{route: p.route(), attempts: attempt, processedAt: when.from}
		} else {
			b.model[p.parcelID()].attempts = attempt
		}
		return
	}
	b.arrived(label, p.route(), p.parcelID(), events)
	b.written(label, c, p, b.packageAt(label, b.sourceFlowPath(p.route(), p.pkgName())), when)
}

// twice runs the same call twice at once and expects one accepted and the other
// refused with the code, with one package written.
func (b *sourceBench) twice(label string, c sourceCall, p parcelOut, code string) {
	t := b.t
	t.Helper()
	attempt := b.attemptNow(label, c, p)
	args := b.sourceArguments(c)
	prog := b.program()
	watch := judge.Watch(t, b.sourceDirs()...)
	type answer struct {
		result judge.Result
		err    error
	}
	answers := make(chan answer, 2)
	for range 2 {
		go func() {
			result, err := prog.Invoke(t.Context(), args...)
			answers <- answer{result, err}
		}()
	}
	var accepted, refused []judge.Result
	var failures []error
	for range 2 {
		a := <-answers
		switch {
		case a.err != nil:
			failures = append(failures, a.err)
		case a.result.Status == judge.Accepted:
			accepted = append(accepted, a.result)
		default:
			refused = append(refused, a.result)
		}
	}
	events := watch.Events(t)
	watch.Close(t)
	if len(failures) != 0 {
		t.Fatalf("%s: %v", label, errors.Join(failures...))
	}
	b.clear(label)
	if len(accepted) != 1 || len(refused) != 1 {
		t.Fatalf("%s: %d of the two runs were accepted and %d refused, want one of each", label,
			len(accepted), len(refused))
	}
	if err := refused[0].RefusesWith(code); err != nil {
		t.Fatalf("%s: the run that lost: %v", label, err)
	}
	b.arrived(label, p.route(), p.parcelID(), b.spoolChanges(label, events))
	pkg := b.packageAt(label, b.sourceFlowPath(p.route(), p.pkgName()))
	if err := accepted[0].Accepts(sourceLine(p, attempt, pkg)); err != nil {
		t.Fatalf("%s: the run that was accepted: %v", label, err)
	}
	b.written(label, c, p, pkg, at(c.now, time.Now()))
}

// device starts the real clapet-sim on the bench's spools.
func (b *sourceBench) device() *cdssim.Sim {
	b.t.Helper()
	return cdssim.Start(b.t, cdssim.Build(b.t, nil), b.spool, b.high, b.low)
}

func (b *sourceBench) egress(route string) string {
	if route == high {
		return b.high
	}
	return b.low
}

func otherRoute(route string) string {
	if route == high {
		return low
	}
	return high
}

// releases waits until the running device has taken the parcel's package and
// released it on its route's side, and holds what it released to what SOURCE
// wrote. Nothing of that name may be in the other flow or at the other side.
func (b *sourceBench) releases(label string, p parcelOut) {
	t := b.t
	t.Helper()
	entry := b.model[p.parcelID()]
	sent := b.sourceFlowPath(p.route(), "sent", p.pkgName())
	released := filepath.Join(b.egress(p.route()), p.pkgName())
	judge.WaitFor(t, sent, label+": the package in sent/")
	judge.WaitFor(t, released, label+": the package at the "+p.route()+" egress side")
	for _, path := range []string{sent, released} {
		if got := b.packageAt(label, path); entry.pkg == nil || !bytes.Equal(got, entry.pkg) {
			t.Fatalf("%s: %s is not the package SOURCE wrote", label, path)
		}
	}
	other := otherRoute(p.route())
	for _, path := range []string{
		b.sourceFlowPath(other, p.pkgName()), b.sourceFlowPath(other, "sent", p.pkgName()),
		b.sourceFlowPath(other, "rejected", p.pkgName()), filepath.Join(b.egress(other), p.pkgName()),
		b.sourceFlowPath(p.route(), "rejected", p.pkgName()),
	} {
		if _, there := b.exists(path); there {
			t.Fatalf("%s: %s is there: the %s transfer may only cross on its own route", label, path, p.route())
		}
	}
}

// crosses starts the device, expects every parcel, already in its flow directory
// or about to be taken from it, released on its own route, and stops it.
func (b *sourceBench) crosses(label string, parcels ...parcelOut) {
	b.t.Helper()
	sim := b.device()
	for _, p := range parcels {
		b.releases(label, p)
	}
	sim.Stop(b.t)
}

// runsThrough runs a send or a retry while the device runs, which may take the
// package at once, and expects it released on its own route, and nothing of the
// transfer in the other flow or at the other side at any moment.
func (b *sourceBench) runsThrough(label string, c sourceCall, p parcelOut) {
	t := b.t
	t.Helper()
	sim := b.device()
	attempt := b.attemptNow(label, c, p)
	route, away := p.route(), otherRoute(p.route())
	other := judge.Watch(t, b.sourceFlowPath(away), b.sourceFlowPath(away, "sent"), b.sourceFlowPath(away, "rejected"), b.egress(away))
	args := b.sourceArguments(c)
	// While the device works in the spool the judge cannot watch it, but what
	// the program is given stays as it was.
	given := judge.Unchanged(t, b.ingress, b.inputs, b.keys)
	before := time.Now()
	result, err := b.program().Invoke(t.Context(), args...)
	if err != nil {
		t.Fatalf("%s: %v", label, err)
	}
	given(label + ": a run changes nothing it is given but its state directory and the spool")
	if result.Status != judge.Accepted {
		t.Fatalf("%s: exit status %d with line %v, want the %s accepted", label, result.Status, result.Line, c.command)
	}
	sent := b.sourceFlowPath(route, "sent", p.pkgName())
	judge.WaitFor(t, sent, label+": the package in sent/")
	b.clear(label)
	pkg := b.packageAt(label, sent)
	if err := result.Accepts(sourceLine(p, attempt, pkg)); err != nil {
		t.Fatalf("%s: %v", label, err)
	}
	b.written(label, c, p, pkg, at(c.now, before))
	b.releases(label, p)
	sim.Stop(t)
	for _, e := range other.Events(t) {
		if strings.Contains(e.Name, p.parcelID()) {
			t.Fatalf("%s: a %s transfer may only cross on its own route, but %s", label, route, e)
		}
	}
	other.Close(t)
}

// sendsThrough sends a new parcel while the device runs.
func (b *sourceBench) sendsThrough(label, route string) parcelOut {
	b.t.Helper()
	p := b.sourceParcel(label, route)
	b.runsThrough(label, b.sourceSending(p), p)
	return p
}
