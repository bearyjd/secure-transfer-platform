// Command opener is the fake opener: docs/ACCEPTANCE.md section 13, written for
// the self-tests of AT-32 and AT-33 and nothing else. It is not the code under
// test and shares nothing with it. It decrypts with filippo.io/age, with keys a
// test made. Nothing here is delivered.
//
// A run under the name "opener+<fault>" breaks the contract in that one way.
package main

import (
	"bytes"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"filippo.io/age"

	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/contract"
	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/fake/kit"
	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/records"
)

func main() { os.Exit(run(os.Args[1:])) }

// program is one run.
type program struct {
	flags         map[string]string
	drop, control contract.Appliance
	identity      *age.X25519Identity
	receipt, pkg  []byte
}

// refusal is a code, empty when the checks pass.
type refusal string

func run(args []string) int {
	if len(args) == 0 || args[0] != "run-once" {
		return kit.Usage
	}
	if kit.Faulty("refuses-everything") {
		return kit.Refuse("CONFIG_INVALID")
	}
	flags, ok := kit.Flags(args[1:], []string{
		"--drop-appliance", "--control-appliance", "--identity", "--export", "--out",
	}, nil)
	if !ok {
		return kit.Usage
	}
	p := &program{flags: flags}
	if kit.Faulty("writes-then-removes") {
		early := filepath.Join(filepath.Dir(flags["--out"]), ".early")
		if err := os.WriteFile(early, nil, 0o600); err == nil { //nolint:gosec // The fake writes where its caller says.
			defer func() { _ = os.Remove(early) }() //nolint:gosec // The fake writes where its caller says.
		}
	}
	steps := []func() refusal{p.config, p.production, p.export, p.output}
	switch {
	case kit.Faulty("production-before-config"):
		steps = []func() refusal{p.productionEarly, p.config, p.production, p.export, p.output}
	case kit.Faulty("export-after-output"):
		steps = []func() refusal{p.config, p.production, p.output, p.export}
	}
	for _, step := range steps {
		if code := step(); code != "" {
			return kit.Refuse(string(code))
		}
	}
	return p.open()
}

func (p *program) records() (ok bool) {
	dropRoles, controlRoles := []string{records.HighDrop, records.LowDrop}, []string{records.Control}
	if kit.Faulty("any-role") {
		dropRoles = append(dropRoles, records.Control, records.Source)
		controlRoles = append(controlRoles, records.HighDrop)
	}
	drop, ok1 := kit.Appliance(p.flags["--drop-appliance"], dropRoles...)
	control, ok2 := kit.Appliance(p.flags["--control-appliance"], controlRoles...)
	p.drop, p.control = drop, control
	return ok1 && ok2
}

// config is step 1.
func (p *program) config() refusal {
	if !p.records() {
		return "CONFIG_INVALID"
	}
	weak := slices.ContainsFunc(p.drop.Trusted, func(t contract.Trust) bool {
		return t.Purpose == records.ManifestSigning && kit.SmallOrder(t.Public)
	}) || slices.ContainsFunc(p.control.Keys, func(k contract.Key) bool { return kit.SmallOrder(k.Public) })
	if weak && !kit.Faulty("no-small-order") {
		return "CONFIG_INVALID"
	}
	data, err := os.ReadFile(p.flags["--identity"])
	if err != nil {
		return "CONFIG_INVALID"
	}
	text := string(data)
	if kit.Faulty("trims-identity") {
		text = strings.TrimSpace(text)
	}
	identity, err := age.ParseX25519Identity(text)
	if err != nil || len(text) != 74 {
		return "CONFIG_INVALID"
	}
	p.identity = identity
	return ""
}

func (p *program) productionEarly() refusal {
	if !p.records() {
		return ""
	}
	return p.production()
}

// production is step 2.
func (p *program) production() refusal {
	if p.drop.Environment == records.Production && !kit.Faulty("allows-production") ||
		p.control.Environment == records.Production && !kit.Faulty("allows-production-control") {
		return "PRODUCTION_REFUSED"
	}
	return ""
}

// export is step 3, and reads the two files once.
func (p *program) export() refusal {
	dir := p.flags["--export"]
	stat := os.Lstat
	if kit.Faulty("follows-export-dir-link") {
		stat = os.Stat
	}
	if info, err := stat(dir); err != nil || !info.IsDir() {
		return "EXPORT_INVALID"
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 2 && !kit.Faulty("allows-third-entry") {
		return "EXPORT_INVALID"
	}
	read := func(name string) ([]byte, bool) {
		path := filepath.Join(dir, name)
		stat := os.Lstat
		if kit.Faulty("follows-export-links") {
			stat = os.Stat
		}
		if info, err := stat(path); err != nil || !info.Mode().IsRegular() {
			return nil, false
		}
		data, err := os.ReadFile(path) //nolint:gosec // The fake reads what it is given.
		return data, err == nil
	}
	var ok1, ok2 bool
	p.pkg, ok1 = read("package.pkg")
	p.receipt, ok2 = read("receipt.cose")
	if !ok1 || !ok2 {
		return "EXPORT_INVALID"
	}
	return ""
}

// output is steps 4 and 5.
func (p *program) output() refusal {
	out := p.flags["--out"]
	if info, err := os.Lstat(out); !errors.Is(err, fs.ErrNotExist) && !errors.Is(err, fs.ErrInvalid) {
		if err == nil && info.IsDir() {
			entries, readErr := os.ReadDir(out)
			if readErr == nil && (len(entries) == 0 && kit.Faulty("accepts-empty-directory") ||
				len(entries) != 0 && kit.Faulty("replaces-output")) {
				return ""
			}
		}
		if err == nil {
			return "OUTPUT_EXISTS"
		}
	}
	if kit.Faulty("makes-parents") {
		if err := os.MkdirAll(filepath.Dir(out), 0o700); err != nil {
			return "OUTPUT_UNAVAILABLE"
		}
	}
	if !kit.Directory(filepath.Dir(out)) {
		return "OUTPUT_UNAVAILABLE"
	}
	inside, err := kit.Within(out, p.flags["--export"])
	if err != nil || inside && !kit.Faulty("inside-export") {
		return "OUTPUT_UNAVAILABLE"
	}
	return ""
}

// collected is steps 6 and 7.
func (p *program) collected() (contract.Receipt, refusal) {
	purpose := records.ReceiptSigningLow
	if p.drop.Role != records.LowDrop {
		purpose = records.ReceiptSigningHigh
	}
	var trusted []contract.Trust
	for _, k := range p.drop.Keys {
		if k.Purpose == purpose {
			trusted = append(trusted, contract.Trust{Appliance: p.drop.ID, Purpose: purpose, KID: k.KID, Public: k.Public})
		}
	}
	if kit.Faulty("any-receipt-key") {
		trusted = append(trusted, p.drop.Trusted...)
	}
	r, err := contract.VerifyReceipt(p.receipt, trusted)
	if code := contract.Code(err); code != "" {
		lenient, ok := unverifiedReceipt(p.receipt)
		skipped := ok && (kit.Faulty("no-receipt-signature") &&
			(code == contract.BadSignature || code == contract.UntrustedKey) ||
			kit.Faulty("any-receiver") && code == contract.IssuerMismatch)
		if !skipped {
			return r, refusal(code)
		}
		r = lenient
	}
	switch {
	case r.Outcome == records.Collected:
	case r.Outcome == records.Duplicate && kit.Faulty("accepts-duplicate"):
	case r.Outcome == records.Quarantined && kit.Faulty("accepts-quarantined"):
	default:
		return r, "NOT_COLLECTED"
	}
	return r, ""
}

// unverifiedReceipt reads the fields of a receipt without verifying anything,
// for a faulty opener.
func unverifiedReceipt(data []byte) (r contract.Receipt, ok bool) {
	payload, ok := payloadOf(data)
	if !ok {
		return r, false
	}
	m, ok := mapOf(payload, 1024)
	if !ok {
		return r, false
	}
	bytesAt := func(i int) []byte { b, _ := m.Values[i].([]byte); return b }
	textAt := func(i int) string { s, _ := m.Values[i].(string); return s }
	if len(m.Values) < 12 {
		return r, false
	}
	copy(r.TransferID[:], bytesAt(2))
	r.Receiver, r.Collection, r.Ingest, r.OriginalRoute = textAt(3), textAt(4), textAt(5), textAt(6)
	r.AuthorizationDigest, r.ManifestDigest, r.CiphertextDigest = bytesAt(7), bytesAt(8), bytesAt(9)
	r.Outcome = textAt(11)
	return r, true
}

func payloadOf(envelope []byte) ([]byte, bool) {
	v, err := contract.Decode(envelope, 1024)
	tag, ok := v.(contract.Tag)
	if err != nil || !ok {
		return nil, false
	}
	items, ok := tag.Content.([]any)
	if !ok || len(items) != 4 {
		return nil, false
	}
	payload, ok := items[2].([]byte)
	return payload, ok
}

func mapOf(data []byte, limit int) (*contract.Map, bool) {
	v, err := contract.Decode(data, limit)
	m, ok := v.(*contract.Map)
	return m, err == nil && ok
}

// packaged is a package's manifest and ciphertext.
type packaged struct {
	manifest   contract.Manifest
	ciphertext []byte
}

// verified is step 8.
func (p *program) verified() (packaged, refusal) {
	trusted := p.drop.Trusted
	got, err := contract.VerifyPackage(p.pkg, trusted)
	code := contract.Code(err)
	if code == "" {
		return packaged{got.Manifest, got.Ciphertext}, ""
	}
	skipped := kit.Faulty("no-ciphertext-digest") && code == contract.Inconsistent ||
		kit.Faulty("no-manifest-signature") && code == contract.BadSignature ||
		kit.Faulty("trusts-any-source") && code == contract.UntrustedKey
	pkg, ok := mapOf(p.pkg, records.ParserCeiling)
	if !skipped || !ok || len(pkg.Values) != 4 {
		return packaged{}, refusal(code)
	}
	out := packaged{manifest: contract.Manifest{Envelope: pkg.Raw[2]}}
	out.ciphertext, _ = pkg.Values[3].([]byte)
	tag, ok := pkg.Values[2].(contract.Tag)
	items, isList := tag.Content.([]any)
	if !ok || !isList || len(items) != 4 {
		return packaged{}, refusal(code)
	}
	payload, _ := items[2].([]byte)
	m, ok := mapOf(payload, 1024)
	if !ok || len(m.Values) != 10 {
		return packaged{}, refusal(code)
	}
	id, _ := m.Values[2].([]byte)
	copy(out.manifest.TransferID[:], id)
	out.manifest.Route, _ = m.Values[4].(string)
	out.manifest.AuthorizationDigest, _ = m.Values[5].([]byte)
	out.manifest.CiphertextDigest, _ = m.Values[7].([]byte)
	return out, ""
}

func (p *program) overLimit() bool {
	n := uint64(len(p.pkg))
	if kit.Faulty("strict-limit") {
		return n >= p.drop.MaxPackageSize
	}
	return n > p.drop.MaxPackageSize && !kit.Faulty("no-limit")
}

// matches is step 10.
func matches(r contract.Receipt, m contract.Manifest) bool {
	same := func(fault string, ok bool) bool { return ok || kit.Faulty(fault) }
	return kit.Faulty("no-receipt-match") ||
		same("ignores-transfer-id", r.TransferID == m.TransferID) &&
			same("ignores-original-route", r.OriginalRoute == m.Route) &&
			same("ignores-authorization-digest", bytes.Equal(r.AuthorizationDigest, m.AuthorizationDigest)) &&
			same("ignores-manifest-digest", bytes.Equal(r.ManifestDigest, records.Digest(m.Envelope))) &&
			same("ignores-ciphertext-digest", bytes.Equal(r.CiphertextDigest, m.CiphertextDigest))
}

// decrypt is step 11.
func (p *program) decrypt(ciphertext []byte) ([]byte, refusal) {
	code := refusal("CANNOT_DECRYPT")
	if kit.Faulty("decrypt-other-code") {
		code = "INCONSISTENT"
	}
	reader, err := age.Decrypt(bytes.NewReader(ciphertext), p.identity)
	if err != nil {
		return nil, code
	}
	plaintext, err := io.ReadAll(reader)
	if err != nil {
		if kit.Faulty("streams-plaintext") {
			partial := filepath.Join(filepath.Dir(p.flags["--out"]), ".partial")
			if writeErr := os.WriteFile(partial, plaintext, 0o600); writeErr != nil {
				return nil, "FAULT"
			}
		}
		return nil, code
	}
	return plaintext, ""
}

// sealed is what record 11 holds.
type sealed struct{ authorization, content []byte }

// unsealed is steps 12 and 13.
func (p *program) unsealed(plaintext []byte, m contract.Manifest) (sealed, refusal) {
	var s sealed
	record, ok := mapOf(plaintext, records.ParserCeiling)
	if !ok || len(record.Values) != 5 {
		return s, "MALFORMED"
	}
	s.authorization = record.Raw[2]
	digest, _ := record.Values[3].([]byte)
	s.content, _ = record.Values[4].([]byte)
	if !bytes.Equal(digest, records.Digest(s.content)) {
		return s, "INCONSISTENT"
	}
	var trusted []contract.Trust
	for _, k := range p.control.Keys {
		if k.Purpose == records.AuthorizationSigning {
			trusted = append(trusted, contract.Trust{
				Appliance: p.control.ID, Purpose: k.Purpose, KID: k.KID, Public: k.Public,
			})
		}
	}
	a, err := contract.VerifyAuthorization(s.authorization, trusted)
	if code := contract.Code(err); code != "" {
		payload, ok := payloadOf(s.authorization)
		fields, isMap := mapOf(payload, 1024)
		skipped := ok && isMap && len(fields.Values) >= 7 &&
			(kit.Faulty("no-authorization-signature") && code == contract.UntrustedKey ||
				kit.Faulty("any-control") && code == contract.IssuerMismatch)
		if !skipped {
			return s, refusal(code)
		}
		id, _ := fields.Values[2].([]byte)
		copy(a.TransferID[:], id)
		a.Route, _ = fields.Values[6].(string)
		a.ExpiresAt = records.MaxTime
	}
	if kit.Faulty("refuses-expired") && a.ExpiresAt <= uint64(time.Now().Unix()) { //nolint:gosec // After 1970.
		return s, "EXPIRED"
	}
	same := func(fault string, ok bool) bool { return ok || kit.Faulty(fault) }
	if !same("ignores-sealed-digest", bytes.Equal(records.Digest(s.authorization), m.AuthorizationDigest)) ||
		!same("ignores-sealed-id", a.TransferID == m.TransferID) ||
		!same("ignores-sealed-route", a.Route == m.Route) {
		return s, "AUTHORIZATION_MISMATCH"
	}
	return s, ""
}

// remembered is where the faulty opener content-in-tmp keeps the content it
// opened last: it cannot decrypt in a run it refuses, so it leaves that one.
func remembered(out string) string {
	return filepath.Join(filepath.Dir(filepath.Dir(filepath.Dir(out))), ".remembered")
}

// leaveContent copies the remembered content into TMPDIR.
func leaveContent(out string) error {
	content, err := os.ReadFile(remembered(out))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(os.TempDir(), "left"), content, 0o600) //nolint:gosec // A faulty fake's own TMPDIR, which the judge made.
}

// open runs steps 6 to 13 and writes what section 13.2 says.
func (p *program) open() int {
	if kit.Faulty("package-before-receipt") {
		if _, code := p.verified(); code != "" {
			return kit.Refuse(string(code))
		}
	}
	r, code := p.collected()
	if code != "" {
		return kit.Refuse(string(code))
	}
	got, code := p.verified()
	if code != "" {
		return kit.Refuse(string(code))
	}
	m := got.manifest
	if kit.Faulty("limit-after-match") && !matches(r, m) {
		return kit.Refuse("RECEIPT_MISMATCH")
	}
	if p.overLimit() {
		return kit.Refuse("PACKAGE_OVER_LIMIT")
	}
	if !matches(r, m) {
		return kit.Refuse("RECEIPT_MISMATCH")
	}
	plaintext, code := p.decrypt(got.ciphertext)
	if code != "" {
		if kit.Faulty("content-in-tmp") {
			if err := leaveContent(p.flags["--out"]); err != nil {
				return kit.Fault(err)
			}
		}
		return kit.Refuse(string(code))
	}
	s, code := p.unsealed(plaintext, m)
	if code != "" {
		return kit.Refuse(string(code))
	}
	return p.write(r, m, s)
}

func (p *program) write(r contract.Receipt, m contract.Manifest, s sealed) int {
	content, authorization := s.content, s.authorization
	switch {
	case kit.Faulty("other-authorization"):
		authorization = append(bytes.Clone(authorization), 0)
	case kit.Faulty("first-chunk-only") && len(content) > 64<<10:
		content = content[:64<<10]
	}
	if kit.Faulty("writes-export") {
		path := filepath.Join(p.flags["--export"], "opened")
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			return kit.Fault(err)
		}
		if err := os.Remove(path); err != nil {
			return kit.Fault(err)
		}
	}
	if kit.Faulty("content-in-tmp") {
		if err := os.WriteFile(remembered(p.flags["--out"]), content, 0o600); err != nil {
			return kit.Fault(err)
		}
	}
	written := content
	if kit.Faulty("other-content") {
		written = append(bytes.Clone(content), 0)
	}
	if err := kit.Place(p.flags["--out"], []kit.File{
		{Name: "content", Content: written}, {Name: "authorization.cose", Content: authorization},
	}); err != nil {
		return kit.Fault(err)
	}
	route, ingest := m.Route, r.Ingest
	if kit.Faulty("route-of-collection") {
		route = r.Collection
	}
	if kit.Faulty("ingest-as-direct") {
		ingest = records.Direct
	}
	digest := hex.EncodeToString(records.Digest(content))
	line := map[string]any{
		"transfer_id": m.TransferID.String(), "route": route, "collection": r.Collection, "ingest": ingest,
		"content_digest": digest, "content_size": len(content),
	}
	switch {
	case kit.Faulty("wrong-size"):
		line["content_size"] = len(content) + 1
	case kit.Faulty("wrong-digest"):
		line["content_digest"] = hex.EncodeToString(records.Digest(authorization))
	case kit.Faulty("prints-provenance"):
		line["provenance"] = "synthetic"
	}
	return kit.Answer(kit.Accepted, line)
}
