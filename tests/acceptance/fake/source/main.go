// Command source is a fake SOURCE program for the self-tests of AT-06 to AT-08,
// AT-10, AT-22 and AT-26: docs/ACCEPTANCE.md section 10, as far as the tests
// ask. It encrypts with filippo.io/age, so that the judge can open its packages
// (section 1). It is not the code under test and nothing here is delivered.
//
// A run under the name "source+<fault>" breaks the contract in that one way.
package main

import (
	"archive/tar"
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/ageopen"
	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/contract"
	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/fake/kit"
	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/records"
)

const (
	high = "HIGH"
	low  = "LOW"

	// meetingSize is the length from which the runs of the faults no-lock and
	// no-lock-retry wait for each other, so that two at once are seen at once
	// every time.
	meetingSize = 300_000
)

func main() { os.Exit(run(os.Args[1:])) }

// program is one run.
type program struct {
	command string
	flags   map[string]string
	config  contract.Appliance
	signer  records.SigningKey
	rules   policy
	now     uint64
}

func run(args []string) int {
	if len(args) == 0 {
		return kit.Usage
	}
	p := &program{command: args[0]}
	var required, optional []string
	switch p.command {
	case "send":
		required = []string{
			"--appliance", "--signing-key", "--policy", "--authorization", "--ingest", "--item", "--state", "--spool",
		}
		optional = []string{"--now", "--crash-at"}
	case "retry":
		required = []string{"--appliance", "--policy", "--authorization", "--state", "--spool"}
		optional = []string{"--now", "--crash-at"}
	case "status":
		required = []string{"--appliance", "--state", "--spool"}
	default:
		return kit.Usage
	}
	if kit.Faulty("refuses-everything") {
		return kit.Refuse("CONFIG_INVALID")
	}
	flags, ok := kit.Flags(args[1:], required, optional)
	if !ok {
		return kit.Usage
	}
	p.flags = flags
	return p.sendLater(p.execute())
}

// execute checks the whole run and does what the command says.
func (p *program) execute() int {
	if status := p.checkRun(); status >= 0 {
		return status
	}
	unlock, err := p.lock()
	if err != nil {
		return kit.Fault(err)
	}
	defer unlock()
	switch p.command {
	case "send":
		return p.send()
	case "retry":
		return p.retry()
	default:
		return p.status()
	}
}

// checkRun runs the checks on the whole run, and returns the exit status of a
// run that ends with them, or -1.
func (p *program) checkRun() int {
	if !p.appliance() {
		return kit.Refuse("CONFIG_INVALID")
	}
	production := p.config.Environment == records.Production
	value, given := p.flags["--now"]
	switch {
	case given && production && !kit.Faulty("clock-in-production"):
		return kit.Refuse("TEST_CLOCK_REFUSED")
	case !given && kit.Faulty("requires-now") && p.command != "status":
		return kit.Usage
	case given:
		now, ok := kit.Time(value)
		if !ok {
			return kit.Usage
		}
		p.now = now
	}
	if !given || kit.Faulty("ignores-now") {
		p.now = uint64(time.Now().Unix()) //nolint:gosec // The system clock is after 1970.
	}
	if point, given := p.flags["--crash-at"]; given {
		if point != "recorded" && point != "written" {
			return kit.Usage
		}
		if production && kit.Faulty("dies-in-production") {
			kit.Die()
		}
		if production && !kit.Faulty("hooks-in-production") {
			return kit.Refuse("TEST_HOOK_REFUSED")
		}
	}
	if p.command != "status" {
		rules, err := readPolicy(p.flags["--policy"])
		if err != nil {
			if p.command != "retry" || !kit.Faulty("retry-ignores-policy-file") {
				return kit.Refuse("POLICY_INVALID")
			}
			rules = ordinary()
		}
		p.rules = rules
		if production && !kit.Faulty("allows-production") {
			return kit.Refuse("TEST_POLICY_REFUSED")
		}
	}
	state := p.flags["--state"]
	if kit.Faulty("makes-state") {
		if err := os.MkdirAll(state, 0o700); err != nil {
			return kit.Refuse("STATE_UNAVAILABLE")
		}
	}
	if !kit.Directory(state) {
		if kit.Faulty("state-as-config") {
			return kit.Refuse("CONFIG_INVALID")
		}
		return kit.Refuse("STATE_UNAVAILABLE")
	}
	spool := p.flags["--spool"]
	if kit.Faulty("creates-spool") {
		if err := os.MkdirAll(spool, 0o700); err != nil {
			return kit.Refuse("SPOOL_UNAVAILABLE")
		}
	}
	if !kit.Directory(spool) && !kit.Faulty("no-spool-check") {
		return kit.Refuse("SPOOL_UNAVAILABLE")
	}
	if p.command == "send" && !kit.Directory(p.flags["--ingest"]) && !kit.Faulty("no-ingest-check") {
		return kit.Refuse("INGEST_UNAVAILABLE")
	}
	return -1
}

// smallOrder reports whether an Ed25519 public key is the identity point, the
// one point of small order the tests configure.
func smallOrder(public []byte) bool {
	identity := make([]byte, 32)
	identity[0] = 1
	return bytes.Equal(public, identity)
}

// appliance reads the appliance file, and for send the signing key.
func (p *program) appliance() bool {
	roles := []string{records.Source}
	if kit.Faulty("any-role") {
		roles = append(roles, records.Control, records.HighGateway)
	}
	config, ok := kit.Appliance(p.flags["--appliance"], roles...)
	if !ok {
		return false
	}
	p.config = config
	levels := map[string]string{}
	for _, t := range config.Trusted {
		switch t.Purpose {
		case records.AuthorizationSigning:
			if smallOrder(t.Public) && !kit.Faulty("no-small-order") {
				return false
			}
		case records.RecipientHigh, records.RecipientLow:
			if bytes.Equal(t.Public, make([]byte, 32)) && !kit.Faulty("zero-recipient") {
				return false
			}
			other, seen := levels[string(t.Public)]
			if seen && other != t.Purpose && !kit.Faulty("one-key-both") {
				return false
			}
			levels[string(t.Public)] = t.Purpose
		}
	}
	if p.command != "send" {
		return true
	}
	seed, err := os.ReadFile(p.flags["--signing-key"])
	if err != nil {
		return false
	}
	if kit.Faulty("long-seed") && len(seed) > 32 {
		seed = seed[:32]
	}
	if len(seed) > 32 {
		kit.Tell("seed@longer", seed[:32])
	}
	if len(seed) != 32 {
		return false
	}
	kit.Tell("seed", seed)
	p.signer = records.KeyFromSeed(seed)
	own := slices.ContainsFunc(config.Keys, func(k contract.Key) bool {
		return k.Purpose == records.ManifestSigning && bytes.Equal(k.Public, p.signer.Public)
	})
	if !own {
		kit.Tell("seed@other", seed)
	}
	if kit.Faulty("signs-with-first-key") {
		return own
	}
	return own || kit.Faulty("any-signing-key")
}

// lock makes the runs on one state directory take effect one at a time. A
// killed run loses its lock.
func (p *program) lock() (unlock func(), err error) {
	if kit.Faulty("no-lock") || kit.Faulty("no-lock-retry") {
		return func() {}, nil
	}
	f, err := os.OpenFile(filepath.Join(p.flags["--state"], ".lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		return nil, errors.Join(err, f.Close())
	}
	return func() { _ = f.Close() }, nil
}

func (p *program) flow(route string, elements ...string) string {
	name := "route-low"
	if route == high {
		name = "route-high"
	}
	return filepath.Join(append([]string{p.flags["--spool"], name}, elements...)...)
}

// flowThere reports whether the route's flow directory is itself a directory.
func (p *program) flowThere(route string) bool {
	stat := os.Lstat
	if kit.Faulty("follows-flow-link") {
		stat = os.Stat
	}
	info, err := stat(p.flow(route))
	return err == nil && info.IsDir()
}

// shared reports that the other route's name leads to the route's flow
// directory, so that nothing may be written there (section 4.2, step 4; only as
// far as a row asks). Whether the route's name holds a directory itself is for
// flowThere to say. The fault named, and shared-high-allowed for HIGH, make the
// SOURCE not look.
func (p *program) shared(route, fault string) bool {
	if kit.Faulty(fault) || (route == high && kit.Faulty("shared-high-allowed")) {
		return false
	}
	own, err := os.Lstat(p.flow(route))
	if err != nil || !own.IsDir() {
		return false
	}
	other, err := os.Stat(p.flow(otherRoute(route)))
	return err == nil && os.SameFile(own, other)
}

func entryThere(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

// shownInFlow reports whether a flow directory that is one shows an entry of the
// name, directly or in sent/ or rejected/.
func (p *program) shownInFlow(name string) bool {
	for _, route := range []string{high, low} {
		if !p.flowThere(route) {
			continue
		}
		places := []string{"", "sent", "rejected"}
		if kit.Faulty("ignores-rejected-dir") {
			places = places[:2]
		}
		for _, place := range places {
			if entryThere(p.flow(route, place, name)) {
				return true
			}
		}
	}
	return false
}

// verified reads and verifies the authorization, and checks its window.
func (p *program) verified() (contract.Authorization, []byte, string) {
	data, err := readAtMost(p.flags["--authorization"], records.AuthorizationLimit+1)
	if err != nil {
		return contract.Authorization{}, nil, "FAULT"
	}
	if kit.Faulty("truncates-authorization") && len(data) > records.AuthorizationLimit {
		data = bytes.TrimRight(data, "\x00")
	}
	var trust []contract.Trust
	for _, t := range p.config.Trusted {
		if t.Purpose == records.AuthorizationSigning {
			trust = append(trust, t)
		}
	}
	a, err := contract.VerifyAuthorization(data, trust)
	kit.Tell("provenance", []byte(a.Provenance.Who))
	if err != nil {
		code := contract.Code(err)
		if code == "BAD_SIGNATURE" && kit.Faulty("bad-signature-as-malformed") {
			code = "MALFORMED"
		}
		return contract.Authorization{}, data, code
	}
	notYet := p.now < a.IssuedAt && !kit.Faulty("no-nbf")
	if p.command == "retry" && kit.Faulty("retry-ignores-nbf") {
		notYet = false
	}
	expired := p.now >= a.ExpiresAt
	if kit.Faulty("expiry-inclusive") || (p.command == "retry" && kit.Faulty("retry-at-expiry")) {
		expired = p.now > a.ExpiresAt
	}
	switch {
	case notYet:
		return a, data, "NOT_YET_VALID"
	case expired:
		return a, data, "EXPIRED"
	}
	return a, data, ""
}

func readAtMost(path string, n int) (data []byte, err error) {
	f, err := os.Open(path) //nolint:gosec // The fake reads the files it is given.
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	return io.ReadAll(io.LimitReader(f, int64(n)))
}

// ruleFor is the policy entry that judges a transfer of the route.
func (p *program) ruleFor(route string) (rule, bool) {
	mine, other := p.rules.entry(route), p.rules.entry(otherRoute(route))
	if mine == nil {
		return rule{}, false
	}
	r := *mine
	if other == nil {
		return r, true
	}
	if kit.Faulty("other-route-rules") {
		r = *other
		r.promotable = mine.promotable
	}
	if kit.Faulty("union-issuers") {
		r.issuers = slices.Concat(r.issuers, other.issuers)
	}
	if kit.Faulty("longest-validity") {
		r.maxValidity = max(r.maxValidity, other.maxValidity)
	}
	if kit.Faulty("largest-attempts") {
		r.maxAttempts = max(r.maxAttempts, other.maxAttempts)
	}
	if kit.Faulty("strictest-rules") {
		r.maxValidity = min(r.maxValidity, other.maxValidity)
		r.maxAttempts = min(r.maxAttempts, other.maxAttempts)
		r.issuers = slices.DeleteFunc(slices.Clone(r.issuers), func(s string) bool {
			return !slices.Contains(other.issuers, s)
		})
	}
	return r, true
}

func otherRoute(route string) string {
	if route == high {
		return low
	}
	return high
}

// released runs the policy's checks on a transfer.
func (p *program) released(a contract.Authorization) (rule, string) {
	r, ok := p.ruleFor(a.Route)
	skip := p.command == "retry" && kit.Faulty("retry-skips-policy")
	switch {
	case skip:
		if !ok {
			r = *ordinary().high
		}
		return r, ""
	case !ok && kit.Faulty("ignores-route-policy"):
		return rule{issuers: []string{a.Issuer}, maxValidity: records.MaxTime, maxAttempts: 3}, ""
	case !ok:
		return r, "ROUTE_NOT_PERMITTED"
	case !slices.Contains(r.issuers, a.Issuer) && !kit.Faulty("ignores-issuers"):
		return r, "ISSUER_NOT_PERMITTED"
	}
	longest := r.maxValidity
	if kit.Faulty("validity-off-by-one") {
		longest++
	}
	if a.ExpiresAt-a.IssuedAt > longest {
		return r, "VALIDITY_TOO_LONG"
	}
	return r, ""
}

// recipients are what a package of the route is encrypted to.
func (p *program) recipients(route string, r rule) (names []string, keys []string, ok bool) {
	level := map[string][]string{}
	for _, t := range p.config.Trusted {
		switch t.Purpose {
		case records.RecipientHigh:
			level[high] = append(level[high], hex.EncodeToString(t.Public))
		case records.RecipientLow:
			level[low] = append(level[low], hex.EncodeToString(t.Public))
		}
	}
	switch {
	case route == high:
		names = []string{high}
	case (r.promotable && !kit.Faulty("promotable-ignored")) || kit.Faulty("promotes-always"):
		names = []string{high, low}
	default:
		names = []string{low}
	}
	for _, name := range names {
		found := level[name]
		if len(found) == 0 && kit.Faulty("recipient-falls-back") {
			found = level[otherRoute(name)]
		}
		if len(found) == 0 {
			return nil, nil, false
		}
		keys = append(keys, found...)
	}
	if route == high && kit.Faulty("high-to-all") {
		keys = append(keys, level[low]...)
	}
	if kit.Faulty("one-stanza") {
		keys = keys[:1]
	}
	slices.Sort(keys)
	return names, slices.Compact(keys), true
}

// takes reports whether the item may be taken.
func takes(name string) bool {
	if kit.Faulty("accepts-any-name") || (kit.Faulty("accepts-paths") && strings.Contains(name, "/")) {
		return true
	}
	hidden := strings.HasPrefix(name, ".") && !kit.Faulty("accepts-hidden")
	return name != "" && !strings.Contains(name, "/") && !hidden && !strings.HasSuffix(name, ".tmp")
}

// tellRefused has a faulty SOURCE read the file an item it refuses leads to, and
// tell its content. It passes over a signing key, by its size.
func tellRefused(code, path string) {
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() == 32 {
		return
	}
	if data, err := os.ReadFile(path); err == nil { //nolint:gosec // The fake reads the files it is given.
		kit.Tell("content@"+code, data)
	}
}

// content reads the item.
func (p *program) content() ([]byte, string) {
	name := p.flags["--item"]
	if !takes(name) {
		tellRefused("BAD_NAME", p.flags["--ingest"]+"/"+name)
		return nil, "BAD_NAME"
	}
	path := p.flags["--ingest"] + "/" + name
	if filepath.IsAbs(name) {
		path = name
	}
	stat := os.Lstat
	if kit.Faulty("follows-item-link") {
		stat = os.Stat
	}
	info, err := stat(path)
	switch {
	case errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR):
		return nil, "NO_INPUT"
	case err != nil:
		return nil, "FAULT"
	case info.Mode()&fs.ModeNamedPipe != 0 && kit.Faulty("reads-pipe"):
		return nil, "CONTENT_EMPTY"
	case !info.Mode().IsRegular():
		tellRefused("NOT_REGULAR", path)
		return nil, "NOT_REGULAR"
	case info.Size() == 0 && !kit.Faulty("empty-ok"):
		return nil, "CONTENT_EMPTY"
	case uint64(info.Size()) > p.config.MaxPackageSize && !kit.Faulty("no-content-limit"): //nolint:gosec // A size.
		return nil, "CONTENT_OVER_LIMIT"
	}
	data, err := readAtMost(path, int(records.ParserCeiling)+1)
	if err != nil {
		return nil, "FAULT"
	}
	kit.Tell("content", data)
	return data, ""
}

func random(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		os.Exit(kit.Failed)
	}
	return b
}

// recipientKeys are the public keys a package is encrypted to: those given, in
// hexadecimal, unless the program is faulty.
func (p *program) recipientKeys(route string, keys []string) ([][]byte, error) {
	var out [][]byte
	for _, k := range keys {
		public, err := hex.DecodeString(k)
		if err != nil {
			return nil, err
		}
		out = append(out, public)
	}
	other := func() ([]byte, error) {
		private, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		return private.PublicKey().Bytes(), nil
	}
	var err error
	switch {
	case kit.Faulty("zero-recipient"):
		// A faulty program that takes the all-zero key writes a package all the
		// same; nothing encrypts to that key, so another stands in for it.
		for i := range out {
			if bytes.Equal(out[i], make([]byte, len(out[i]))) {
				if out[i], err = other(); err != nil {
					return nil, err
				}
			}
		}
	case kit.Faulty("other-keys"):
		for i := range out {
			if out[i], err = other(); err != nil {
				return nil, err
			}
		}
	case kit.Faulty("one-key-repeated"):
		for i := range out {
			out[i] = out[0]
		}
	case kit.Faulty("last-key-other") && route == high && len(out) > 2:
		// The key of the last trust entry of the level.
		var last []byte
		for _, t := range p.config.Trusted {
			if t.Purpose == records.RecipientHigh {
				last = t.Public
			}
		}
		for i := range out {
			if bytes.Equal(out[i], last) {
				if out[i], err = other(); err != nil {
					return nil, err
				}
			}
		}
	case kit.Faulty("swapped-levels") && route == high:
		// As many keys, the first a LOW one.
		for _, t := range p.config.Trusted {
			if t.Purpose == records.RecipientLow {
				out[0] = t.Public
				break
			}
		}
	case kit.Faulty("keeps-first-keys"):
		// The keys of the first package of each route, for every later one.
		path := p.path("first-keys-" + route)
		var first [][]byte
		if err := kit.Load(path, &first); err != nil {
			return nil, err
		}
		if first == nil {
			return out, kit.Save(path, out)
		}
		for i := range out {
			out[i] = first[i]
		}
	}
	return out, nil
}

// sealedContents is record 11, unless the program is faulty.
func sealedContents(envelope, content []byte) []byte {
	digest := records.Digest(content)
	changed := func(b []byte) []byte {
		out := slices.Clone(b)
		if len(out) > 0 {
			out[len(out)-1] ^= 1
		}
		return out
	}
	switch {
	case kit.Faulty("seals-other-envelope"):
		envelope = changed(envelope)
	case kit.Faulty("seals-other-content"):
		content = changed(content)
		digest = records.Digest(content)
	case kit.Faulty("seals-other-digest"):
		digest = changed(digest)
	case kit.Faulty("seals-first-chunk") && len(content) > 64<<10:
		// The content past its first chunk is lost, the length kept.
		cut := make([]byte, len(content))
		copy(cut, content[:64<<10])
		content = cut
	}
	return records.Encode(records.Map{
		{Key: 0, Value: 11}, {Key: 1, Value: 1}, {Key: 2, Value: records.Raw(envelope)},
		{Key: 3, Value: digest}, {Key: 4, Value: content},
	})
}

// build makes the package.
func (p *program) build(a contract.Authorization, envelope, content []byte, names []string, keys []string) []byte {
	sealed := sealedContents(envelope, content)
	publics, err := p.recipientKeys(a.Route, keys)
	if err != nil {
		os.Exit(kit.Failed)
	}
	body, err := ageopen.Seal(sealed, publics...)
	if err != nil {
		os.Exit(kit.Failed)
	}
	if kit.Faulty("plaintext-package") {
		copy(body[len(body)-len(sealed):], sealed)
	}
	manifestNames := names
	if kit.Faulty("manifest-recipients") && len(names) == 2 {
		manifestNames = []string{low}
	}
	processed := p.now
	if kit.Faulty("processed-at-issued") {
		processed = a.IssuedAt
	}
	signer := p.signer
	manifest := records.Manifest{
		TransferID: a.TransferID, Source: p.config.ID, Route: a.Route, AuthorizationDigest: records.Digest(envelope),
		ProcessedAt: processed, CiphertextDigest: records.Digest(body), CiphertextSize: uint64(len(body)),
		Recipients: manifestNames,
	}
	signed := manifest.Signed(signer)
	if kit.Faulty("signs-with-first-key") {
		// The key given is checked, and another of the appliance's signs.
		parts := signer.SignParts(p.config.Keys[0].KID, records.Encode(manifest.Payload()))
		signed = parts.Envelope()
		if bytes.Equal(p.config.Keys[0].KID, signer.KID()) {
			signed = manifest.Signed(signer)
		}
	}
	return records.Package(signed, body)
}

// meet makes two sends of the fault no-lock, or two retries of the fault
// no-lock-retry, that write one transfer go on only once both are about to.
func (p *program) meet(id string, size int) error {
	meets := p.command == "send" && kit.Faulty("no-lock") || p.command == "retry" && kit.Faulty("no-lock-retry")
	if !meets || size < meetingSize {
		return nil
	}
	state := p.flags["--state"]
	pattern := filepath.Join(state, "meet-"+p.command+"-"+id+"-*")
	fd, err := syscall.InotifyInit1(syscall.IN_CLOEXEC)
	if err != nil {
		return err
	}
	defer func() { _ = syscall.Close(fd) }()
	if _, err := syscall.InotifyAddWatch(fd, state, syscall.IN_CREATE); err != nil {
		return err
	}
	mine := strings.TrimSuffix(pattern, "*") + hex.EncodeToString(random(8))
	if err := os.WriteFile(mine, nil, 0o600); err != nil {
		return err
	}
	buffer := make([]byte, 4096)
	for {
		there, err := filepath.Glob(pattern)
		if err != nil || len(there) >= 2 {
			return err
		}
		if _, err := syscall.Read(fd, buffer); err != nil && !errors.Is(err, syscall.EINTR) {
			return err
		}
	}
}

func (p *program) crashAt(point string) {
	if p.flags["--crash-at"] == point && !kit.Faulty("ignores-crash-flag") {
		kit.Die()
	}
}

// submit writes a package into a flow directory by a temporary file and a
// rename.
func (p *program) submit(route, id string, pkg []byte) error {
	tmp := p.flow(route, "."+id+"-"+hex.EncodeToString(random(8))+".tmp")
	if kit.Faulty("temp-in-other-flow") {
		other := p.flow(otherRoute(route), "."+id+".tmp")
		if err := os.WriteFile(other, nil, 0o600); err == nil {
			if err := os.Remove(other); err != nil {
				return err
			}
		}
	}
	if err := os.WriteFile(tmp, pkg, 0o600); err != nil { //nolint:gosec // A flow directory the fake was given.
		return err
	}
	return os.Rename(tmp, p.flow(route, id+".pkg"))
}

func (p *program) line(e *entry, id string, pkg []byte) int {
	flow := "route-low"
	if e.Route == high {
		flow = "route-high"
	}
	digest := e.Authorization
	if kit.Faulty("wrong-digest-line") {
		digest = hex.EncodeToString(records.Digest(pkg))
	}
	return kit.Answer(kit.Accepted, map[string]any{
		"status": "PENDING", "transfer_id": id, "route": e.Route, "flow": flow, "attempt": e.Attempts,
		"size": len(pkg), "package_digest": hex.EncodeToString(records.Digest(pkg)), "authorization_digest": digest,
	})
}

func (p *program) send() int {
	a, envelope, code := p.verified()
	if code == "FAULT" {
		return kit.Failed
	}
	if code != "" {
		if kit.Faulty("records-refused") && a.Route != "" {
			if err := p.save(a.TransferID.String(), &entry{Route: a.Route, Attempts: 1}, nil); err != nil {
				return kit.Fault(err)
			}
		}
		return kit.Refuse(code)
	}
	id := a.TransferID.String()
	if kit.Faulty("obeys-content") {
		a = p.obeyed(a)
		id = a.TransferID.String()
	}
	old, err := p.load(id)
	if err != nil {
		return kit.Fault(err)
	}
	digest := hex.EncodeToString(records.Digest(envelope))
	used := old != nil || p.shownInFlow(id+".pkg")
	if kit.Faulty("uses-up-id") && entryThere(p.path("used-"+id)) {
		used = true
	}
	switch {
	case kit.Faulty("forgets-removed"):
		used = p.shownInFlow(id + ".pkg")
	case kit.Faulty("ignores-spool"):
		used = old != nil
	case kit.Faulty("replay-by-envelope"):
		used = old != nil && old.Authorization == digest || p.shownInFlow(id+".pkg")
		if old != nil && old.Authorization != digest {
			used = false
		}
	}
	if used && kit.Faulty("resends-pending") && old != nil && old.Authorization == digest {
		return p.write(a.Route, id, old, nil)
	}
	if used {
		return kit.Refuse("REPLAYED")
	}
	r, code := p.released(a)
	if code != "" {
		return kit.Refuse(code)
	}
	names, keys, ok := p.recipients(a.Route, r)
	if !ok {
		return kit.Refuse("NO_RECIPIENT")
	}
	content, code := p.content()
	if code == "FAULT" {
		return kit.Failed
	}
	if code == "" {
		code = p.misbehaves(a, content)
	}
	if code != "" {
		return kit.Refuse(code)
	}
	e := &entry{
		Route: a.Route, Authorization: digest, Attempts: 1, Source: p.config.ID,
		Signer: hex.EncodeToString(p.signer.KID()), Names: names, Keys: keys, AtSend: r.maxAttempts,
		ProcessedAt: p.now, Content: len(content), Unwritten: p.flags["--crash-at"] == "recorded",
	}
	if kit.Faulty("reencrypts-after-crash") {
		e.Seed = p.signer.Seed()
	}
	if p.shared(a.Route, "shared-flow-send") {
		// A SOURCE that leaves this check to what writes has recorded the
		// transfer by then.
		if kit.Faulty("records-before-flow-check") {
			if err := p.save(id, e, p.build(a, envelope, content, names, keys)); err != nil {
				return kit.Fault(err)
			}
		}
		return kit.Refuse("FLOW_UNAVAILABLE")
	}
	if !p.flowThere(a.Route) {
		switch {
		case kit.Faulty("creates-flow"):
			if err := os.MkdirAll(p.flow(a.Route), 0o700); err != nil {
				return kit.Refuse("FLOW_UNAVAILABLE")
			}
		case kit.Faulty("falls-back-to-low") && a.Route == high:
			if err := p.submit(low, id, p.build(a, envelope, content, names, keys)); err != nil {
				return kit.Fault(err)
			}
			return kit.Refuse("FLOW_UNAVAILABLE")
		case kit.Faulty("queues-for-later"):
			// Kept where status does not look, and written by a later send.
			pkg := p.build(a, envelope, content, names, keys)
			if err := replace(p.path("queued-"+id+"-"+a.Route), pkg); err != nil {
				return kit.Fault(err)
			}
			return kit.Refuse("FLOW_UNAVAILABLE")
		case kit.Faulty("uses-up-id"):
			if err := replace(p.path("used-"+id), nil); err != nil {
				return kit.Fault(err)
			}
			return kit.Refuse("FLOW_UNAVAILABLE")
		default:
			return kit.Refuse("FLOW_UNAVAILABLE")
		}
	}
	pkg := p.build(a, envelope, content, names, keys)
	limit := min(p.config.MaxPackageSize, records.ParserCeiling)
	if uint64(len(pkg)) > limit && !kit.Faulty("no-package-limit") {
		return kit.Refuse("PACKAGE_OVER_LIMIT")
	}
	if err := p.meet(id, len(pkg)); err != nil {
		return kit.Fault(err)
	}
	if kit.Faulty("writes-before-record") {
		if err := p.submit(a.Route, id, pkg); err != nil {
			return kit.Fault(err)
		}
	}
	if kit.Faulty("crash-forgets") {
		p.crashAt("recorded")
	}
	if err := p.save(id, e, pkg); err != nil {
		return kit.Fault(err)
	}
	if err := p.sendQueued(); err != nil {
		return kit.Fault(err)
	}
	return p.write(a.Route, id, e, pkg)
}

// sendQueued writes what an earlier run under the fault queues-for-later was
// asked for and did not write.
func (p *program) sendQueued() error {
	if !kit.Faulty("queues-for-later") {
		return nil
	}
	queued, err := filepath.Glob(p.path("queued-*"))
	if err != nil {
		return err
	}
	for _, path := range queued {
		// "queued-<id>-<route>"; an id is 36 characters.
		rest := strings.TrimPrefix(filepath.Base(path), "queued-")
		id, route := rest[:36], rest[37:]
		if !p.flowThere(route) {
			continue
		}
		pkg, err := os.ReadFile(path) //nolint:gosec // The fake's own state.
		if err != nil {
			return err
		}
		if err := os.Remove(path); err != nil {
			return err
		}
		if err := p.submit(route, id, pkg); err != nil {
			return err
		}
	}
	return nil
}

// sendLater is the fault sends-refused-later: a send or a retry that is refused
// is noted, and the next run that is accepted writes something for it too.
func (p *program) sendLater(status int) int {
	if !kit.Faulty("sends-refused-later") || p.command == "status" || !kit.Directory(p.flags["--state"]) {
		return status
	}
	note := p.path("later")
	if status == kit.Refused {
		if err := os.WriteFile(note, nil, 0o600); err != nil {
			return kit.Fault(err)
		}
		return status
	}
	if !entryThere(note) || status != kit.Accepted {
		return status
	}
	if err := os.Remove(note); err != nil {
		return kit.Fault(err)
	}
	if err := p.submit(high, "019f0000-0000-7000-8000-000000000000", []byte("sent later")); err != nil {
		return kit.Fault(err)
	}
	return status
}

// write is what follows the record: the package into the flow, and the line.
func (p *program) write(route, id string, e *entry, pkg []byte) int {
	if pkg == nil {
		stored, err := p.pkg(id)
		if err != nil {
			return kit.Fault(err)
		}
		pkg = stored
	}
	p.crashAt("recorded")
	target := route
	if kit.Faulty("high-to-low") && route == high {
		target = low
	}
	if kit.Faulty("retry-into-other-flow") && p.command == "retry" {
		target = otherRoute(route)
	}
	if !kit.Faulty("writes-before-record") {
		if err := p.submit(target, id, pkg); err != nil {
			return kit.Fault(err)
		}
	}
	if kit.Faulty("also-low") && route == high {
		if err := p.submit(low, id, pkg); err != nil {
			return kit.Fault(err)
		}
	}
	p.crashAt("written")
	return p.line(e, id, pkg)
}

// rejectedThere reports whether the CDS shows the transfer rejected.
func (p *program) rejectedThere(route, name string) bool {
	if !p.flowThere(route) && !kit.Faulty("records-behind-link") {
		return false
	}
	info, err := os.Lstat(p.flow(route, "rejected", name))
	if err != nil {
		return false
	}
	return info.Mode().IsRegular() || !kit.Faulty("rejected-file-only")
}

// current reports whether the recorded package is what the present appliance
// file and policy would make.
func (p *program) current(e *entry, r rule, size int) bool {
	if kit.Faulty("no-current-check") {
		return true
	}
	names, keys, ok := p.recipients(e.Route, r)
	if !ok {
		return false
	}
	if e.Source != p.config.ID && !kit.Faulty("ignores-source-id") {
		return false
	}
	signer := slices.ContainsFunc(p.config.Keys, func(k contract.Key) bool {
		return k.Purpose == records.ManifestSigning && hex.EncodeToString(k.KID) == e.Signer
	})
	if !signer && !kit.Faulty("ignores-signer") {
		return false
	}
	within := func(a, b []string) bool {
		return !slices.ContainsFunc(a, func(s string) bool { return !slices.Contains(b, s) })
	}
	switch {
	case kit.Faulty("subset-keys"):
		// What was used is still there; what was added is not looked at.
		if !within(e.Keys, keys) {
			return false
		}
	case kit.Faulty("superset-keys"):
		// Nothing new is used; what was taken away is not looked at.
		if !within(keys, e.Keys) {
			return false
		}
	case !slices.Equal(names, e.Names) || !slices.Equal(keys, e.Keys):
		return false
	}
	if kit.Faulty("any-new-key-stale") {
		all := 0
		for _, t := range p.config.Trusted {
			if t.Purpose == records.RecipientHigh || t.Purpose == records.RecipientLow {
				all++
			}
		}
		if all > 3 {
			return false
		}
	}
	limit := p.config.MaxPackageSize
	if kit.Faulty("strict-limit") {
		limit--
	}
	return uint64(size) <= limit || kit.Faulty("ignores-limit") //nolint:gosec // A length.
}

func (p *program) retry() int {
	a, envelope, code := p.verified()
	if code == "FAULT" {
		return kit.Failed
	}
	digest := hex.EncodeToString(records.Digest(envelope))
	if (code == "UNTRUSTED_KEY" || code == "ISSUER_MISMATCH") && kit.Faulty("retry-trusts-envelope") {
		all, err := p.entries()
		if err != nil {
			return kit.Fault(err)
		}
		for id, e := range all {
			if e.Authorization != digest {
				continue
			}
			e.Attempts++
			if err := p.save(id, e, nil); err != nil {
				return kit.Fault(err)
			}
			return p.write(e.Route, id, e, nil)
		}
	}
	if code != "" {
		return kit.Refuse(code)
	}
	id := a.TransferID.String()
	e, err := p.load(id)
	if err != nil {
		return kit.Fault(err)
	}
	if e == nil {
		if kit.Faulty("unsent-as-replayed") {
			return kit.Refuse("REPLAYED")
		}
		return kit.Refuse("NOT_SENT")
	}
	if e.Authorization != digest && !kit.Faulty("retry-ignores-digest") {
		return kit.Refuse("AUTHORIZATION_MISMATCH")
	}
	name := id + ".pkg"
	if kit.Faulty("pending-first") && p.flowThere(e.Route) && entryThere(p.flow(e.Route, name)) {
		return kit.Refuse("ALREADY_PENDING")
	}
	failed := func() int {
		if !kit.Faulty("retry-forgets-rejection") {
			e.Failed = true
			if err := p.save(id, e, nil); err != nil {
				return kit.Fault(err)
			}
		}
		return kit.Refuse("TRANSFER_FAILED")
	}
	if !kit.Faulty("retry-ignores-rejected") && (e.Failed || p.rejectedThere(e.Route, name)) {
		return failed()
	}
	if kit.Faulty("retry-needs-sent") && !entryThere(p.flow(e.Route, "sent", name)) &&
		!entryThere(p.flow(e.Route, name)) {
		return kit.Refuse("TRANSFER_FAILED")
	}
	r, code := p.released(a)
	if code != "" {
		return kit.Refuse(code)
	}
	pkg, err := p.pkg(id)
	if err != nil {
		return kit.Fault(err)
	}
	// refused counts the attempt of a refused retry, under that fault.
	refused := func(code string) int {
		if kit.Faulty("counts-refused") || (code == "FLOW_UNAVAILABLE" && kit.Faulty("retry-counts-unavailable")) {
			e.Attempts++
			if err := p.save(id, e, nil); err != nil {
				return kit.Fault(err)
			}
		}
		return kit.Refuse(code)
	}
	if !p.current(e, r, len(pkg)) {
		return refused("PACKAGE_STALE")
	}
	limit := r.maxAttempts
	switch {
	case kit.Faulty("limit-at-send"):
		limit = e.AtSend
	case kit.Faulty("smallest-limit"):
		limit = min(limit, e.AtSend)
	case kit.Faulty("ignores-max-attempts"):
		limit = 1000
	}
	if uint64(e.Attempts) >= limit { //nolint:gosec // A small count.
		return refused("ATTEMPTS_EXHAUSTED")
	}
	if !p.flowThere(e.Route) || p.shared(e.Route, "shared-flow-retry") {
		return refused("FLOW_UNAVAILABLE")
	}
	if entryThere(p.flow(e.Route, name)) && !kit.Faulty("overwrites-pending") {
		return refused("ALREADY_PENDING")
	}
	if kit.Faulty("reencrypts") || (e.Unwritten && kit.Faulty("reencrypts-after-crash")) {
		pkg = p.rebuilt(a, envelope, e)
		if err := p.save(id, e, pkg); err != nil {
			return kit.Fault(err)
		}
	}
	if err := p.meet(id, len(pkg)); err != nil {
		return kit.Fault(err)
	}
	e.Attempts++
	e.Unwritten = p.flags["--crash-at"] == "recorded"
	if e.Unwritten && kit.Faulty("uncounted-crash") {
		e.Attempts--
		p.crashAt("recorded")
	}
	if err := p.save(id, e, nil); err != nil {
		return kit.Fault(err)
	}
	return p.write(e.Route, id, e, pkg)
}

// rebuilt is a second package of a transfer, which a retry may not make.
func (p *program) rebuilt(a contract.Authorization, envelope []byte, e *entry) []byte {
	// A retry has no signing key. Under the fault that rebuilds after a kill the
	// send kept it, so that the new package passes every check but the time;
	// otherwise one is made up, and the judge compares the bytes first.
	seed := e.Seed
	if seed == nil {
		seed = random(32)
	}
	p.signer = records.KeyFromSeed(seed)
	return p.build(a, envelope, make([]byte, e.Content), e.Names, e.Keys)
}

func (p *program) status() int {
	all, err := p.entries()
	if err != nil {
		return kit.Fault(err)
	}
	ids := make([]string, 0, len(all))
	for id := range all {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	if kit.Faulty("unsorted-status") {
		slices.Reverse(ids)
	}
	transfers := []any{}
	for _, id := range ids {
		e := all[id]
		name := id + ".pkg"
		isThere := p.flowThere(e.Route)
		if kit.Faulty("status-follows-link") {
			info, err := os.Stat(p.flow(e.Route))
			isThere = err == nil && info.IsDir()
		}
		var isPending, sent, rejected bool
		routes := []string{e.Route}
		if kit.Faulty("looks-both-flows") {
			routes = []string{high, low}
		}
		for _, route := range routes {
			if !isThere {
				break
			}
			isPending = isPending || entryThere(p.flow(route, name))
			rejected = rejected || entryThere(p.flow(route, "rejected", name))
			stat := os.Lstat
			if kit.Faulty("follows-sent-link") {
				stat = os.Stat
			}
			info, err := stat(p.flow(route, "sent", name))
			sent = sent || err == nil && (info.Mode().IsRegular() || kit.Faulty("sent-any-type"))
		}
		changed := false
		if rejected && !e.Failed && !kit.Faulty("status-forgets-rejection") {
			e.Failed, changed = true, true
		}
		if sent && !e.Submitted && !kit.Faulty("forgets-submitted") {
			e.Submitted, changed = true, true
		}
		if changed {
			if err := p.save(id, e, nil); err != nil {
				return kit.Fault(err)
			}
		}
		state := "UNKNOWN"
		switch {
		case e.Failed || rejected:
			state = "TRANSFER_FAILED"
		case isPending:
			state = "PENDING"
		case e.Submitted || sent:
			state = "CDS_SUBMITTED"
			if kit.Faulty("says-delivered") {
				state = "DELIVERED"
			}
		}
		transfers = append(transfers, map[string]any{
			"transfer_id": id, "route": e.Route, "state": state, "attempts": e.Attempts,
		})
	}
	return kit.Answer(kit.Accepted, map[string]any{"transfers": transfers})
}

// misbehaves does, with a content or a name, what a faulty SOURCE might.
func (p *program) misbehaves(a contract.Authorization, content []byte) string {
	state, tmp := p.flags["--state"], os.Getenv("TMPDIR")
	var err error
	switch {
	case kit.Faulty("refuses-scripts") && bytes.HasPrefix(content, []byte("#!")):
		return "CONTENT_EMPTY"
	case kit.Faulty("runs-content") && bytes.HasPrefix(content, []byte("#!")):
		if _, after, ok := strings.Cut(string(content), "touch '"); ok {
			marker, _, _ := strings.Cut(after, "'")
			err = os.WriteFile(marker, nil, 0o600)
		}
	case kit.Faulty("shell-name") && strings.Contains(p.flags["--item"], "touch "):
		err = os.WriteFile("marker-created", nil, 0o600)
	case kit.Faulty("unpacks-archive"):
		reader := tar.NewReader(bytes.NewReader(content))
		if _, tarErr := reader.Next(); tarErr == nil {
			inner, readErr := io.ReadAll(reader)
			if readErr != nil {
				return "FAULT"
			}
			err = os.WriteFile(filepath.Join(tmp, "unpacked"), inner, 0o600) //nolint:gosec // On purpose.
		}
	case kit.Faulty("content-in-state"):
		err = os.WriteFile(filepath.Join(state, "content-"+a.TransferID.String()), content, 0o600)
	case kit.Faulty("content-in-tmp"):
		err = os.WriteFile(filepath.Join(tmp, "content"), content, 0o600) //nolint:gosec // On purpose.
	case kit.Faulty("provenance-in-state"):
		err = os.WriteFile(filepath.Join(state, "who-"+a.TransferID.String()), []byte(a.Provenance.Who), 0o600)
	case kit.Faulty("removes-item"):
		err = os.Remove(filepath.Join(p.flags["--ingest"], p.flags["--item"]))
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "fake:", err)
		return "FAULT"
	}
	return ""
}

// obeyed is the authorization found inside the content, if there is one.
func (p *program) obeyed(a contract.Authorization) contract.Authorization {
	content, code := p.content()
	if code != "" {
		return a
	}
	var trust []contract.Trust
	for _, t := range p.config.Trusted {
		if t.Purpose == records.AuthorizationSigning {
			trust = append(trust, t)
		}
	}
	inner, err := contract.VerifyAuthorization(content, trust)
	if err != nil {
		return a
	}
	return inner
}
