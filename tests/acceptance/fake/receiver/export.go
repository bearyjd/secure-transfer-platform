package main

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/contract"
	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/fake/kit"
	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/records"
)

// This is the fake's export, docs/ACCEPTANCE.md section 12. It reads the ledger
// and the package files the fake serve keeps under --state.

// keptPackage is where serve keeps the collected package of an id.
func keptPackage(state, id string) string { return filepath.Join(state, "pkg-"+id) }

// exportable is what an export has read and checked.
type exportable struct {
	receipt, pkg []byte
	signed       contract.Receipt
}

func export(args []string) int {
	if kit.Faulty("export-refuses-everything") {
		return kit.Refuse("CONFIG_INVALID")
	}
	f, ok := kit.Flags(args, []string{"--appliance", "--state", "--transfer", "--out"}, nil)
	if !ok {
		return kit.Usage
	}
	a, trusted, ok := exportAppliance(f["--appliance"])
	if !ok {
		return kit.Refuse("CONFIG_INVALID")
	}
	id, state, out := f["--transfer"], f["--state"], f["--out"]
	if kit.Faulty("writes-before-checks") {
		if err := os.WriteFile(filepath.Join(filepath.Dir(out), ".early"), nil, 0o600); err == nil { //nolint:gosec // The fake writes where its caller says.
			defer func() { _ = os.Remove(filepath.Join(filepath.Dir(out), ".early")) }() //nolint:gosec // The fake writes where its caller says.
		}
	}
	production := a.Environment == records.Production && !kit.Faulty("allows-production")
	if production && !kit.Faulty("transfer-before-production") {
		return kit.Refuse("PRODUCTION_REFUSED")
	}
	if kit.Faulty("any-id") {
		id = strings.ToLower(id)
		if len(id) == 32 {
			id = id[:8] + "-" + id[8:12] + "-" + id[12:16] + "-" + id[16:20] + "-" + id[20:]
		}
	}
	valid := canonicalID.MatchString(id) || kit.Faulty("any-uuid-version") && len(id) == 36 && id[14] == '4'
	if !valid {
		return kit.Refuse("BAD_TRANSFER_ID")
	}
	if production {
		return kit.Refuse("PRODUCTION_REFUSED")
	}
	if kit.Faulty("output-before-state") && kit.NamesSomething(out) {
		return kit.Refuse("OUTPUT_EXISTS")
	}
	if status := exportPlaces(state, out); status >= 0 {
		return status
	}
	got, code := collectedPackage(a, trusted, state, id)
	if code == "FAULT" {
		return kit.Failed
	}
	if code != "" {
		return kit.Refuse(code)
	}
	if kit.Faulty("writes-state") {
		if err := os.WriteFile(filepath.Join(state, "exported-"+id), nil, 0o600); err != nil { //nolint:gosec // The fake writes where its caller says.
			return kit.Fault(err)
		}
	}
	if kit.Faulty("needs-writable-state") {
		lock, err := os.OpenFile(filepath.Join(state, "ledger.json"), os.O_RDWR, 0) //nolint:gosec // The fake's state.
		if err != nil {
			return kit.Refuse("STATE_UNAVAILABLE")
		}
		if err := lock.Close(); err != nil {
			return kit.Fault(err)
		}
	}
	if err := kit.Place(out, []kit.File{{Name: "package.pkg", Content: got.pkg},
		{Name: "receipt.cose", Content: got.receipt}}); err != nil {
		return kit.Fault(err)
	}
	route, ingest := got.signed.OriginalRoute, got.signed.Ingest
	if kit.Faulty("route-of-collection") {
		route = got.signed.Collection
	}
	if kit.Faulty("ingest-as-direct") {
		ingest = records.Direct
	}
	digest := records.Digest(got.pkg)
	return kit.Answer(kit.Accepted, map[string]any{
		"transfer_id": id, "route": route, "collection": got.signed.Collection, "ingest": ingest,
		"package_digest": hex.EncodeToString(digest),
	})
}

// exportAppliance is step 1: the drop's record, and the one trust entry of its
// own receipt key.
func exportAppliance(path string) (contract.Appliance, []contract.Trust, bool) {
	roles := []string{records.HighDrop, records.LowDrop}
	if kit.Faulty("any-role") {
		roles = append(roles, records.Control)
	}
	a, ok := kit.Appliance(path, roles...)
	if !ok {
		return a, nil, false
	}
	for _, t := range a.Trusted {
		if t.Purpose == records.ManifestSigning && kit.SmallOrder(t.Public) && !kit.Faulty("no-small-order") {
			return a, nil, false
		}
	}
	purpose := records.ReceiptSigningLow
	if a.Role != records.LowDrop {
		purpose = records.ReceiptSigningHigh
	}
	var trusted []contract.Trust
	for _, k := range a.Keys {
		if k.Purpose == purpose {
			trusted = append(trusted, contract.Trust{Appliance: a.ID, Purpose: purpose, KID: k.KID, Public: k.Public})
		}
	}
	return a, trusted, true
}

// exportPlaces are steps 4 to 6, and returns -1 if they pass.
func exportPlaces(state, out string) int {
	stat := os.Lstat
	if kit.Faulty("follows-state-link") {
		stat = os.Stat
	}
	if info, err := stat(state); err != nil || !info.IsDir() {
		return kit.Refuse("STATE_UNAVAILABLE")
	}
	if kit.NamesSomething(out) && !replaces(out) {
		return kit.Refuse("OUTPUT_EXISTS")
	}
	if kit.Faulty("makes-parents") {
		if err := os.MkdirAll(filepath.Dir(out), 0o700); err != nil { //nolint:gosec // The fake writes where its caller says.
			return kit.Refuse("OUTPUT_UNAVAILABLE")
		}
	}
	if !kit.Directory(filepath.Dir(out)) {
		return kit.Refuse("OUTPUT_UNAVAILABLE")
	}
	inside, err := kit.Within(out, state)
	if err != nil {
		return kit.Fault(err)
	}
	if inside && !kit.Faulty("inside-state") {
		return kit.Refuse("OUTPUT_UNAVAILABLE")
	}
	return -1
}

// replaces reports whether a faulty export takes what is at out for nothing.
func replaces(out string) bool {
	info, err := os.Lstat(out) //nolint:gosec // The fake writes where its caller says.
	if err != nil || !info.IsDir() {
		return false
	}
	entries, err := os.ReadDir(out)
	return err == nil && (len(entries) == 0 && kit.Faulty("accepts-empty-directory") ||
		len(entries) != 0 && kit.Faulty("replaces-output"))
}

// collectedPackage is steps 7 to 11.
func collectedPackage(a contract.Appliance, trusted []contract.Trust, state, id string) (exportable, string) {
	var got exportable
	var book ledger
	if err := kit.Load(filepath.Join(state, "ledger.json"), &book); err != nil {
		return got, "STATE_UNAVAILABLE"
	}
	var duplicate, latest []byte
	collected := map[string]int{}
	for i, text := range book.Receipts {
		envelope, err := base64.StdEncoding.DecodeString(text)
		if err != nil {
			return got, "STATE_UNAVAILABLE"
		}
		r, err := contract.VerifyReceipt(envelope, trusted)
		if err != nil {
			if !kit.Faulty("no-receipt-verify") {
				return got, "STATE_UNAVAILABLE"
			}
			continue
		}
		if r.Outcome == records.Collected {
			if collected[book.IDs[i]]++; collected[book.IDs[i]] > 1 {
				return got, "STATE_UNAVAILABLE"
			}
		}
		if book.IDs[i] != id {
			continue
		}
		latest = envelope
		switch r.Outcome {
		case records.Collected:
			got.receipt, got.signed = envelope, r
		case records.Duplicate:
			duplicate = envelope
		}
	}
	if kit.Faulty("exports-duplicate") && duplicate != nil {
		got.receipt = duplicate
	}
	if got.receipt == nil {
		if kit.Faulty("exports-any-receipt") && latest != nil {
			got.receipt = latest
			return got, ""
		}
		return got, "NOT_COLLECTED"
	}
	name := keptPackage(state, id)
	if kit.Faulty("exports-latest-package") && kit.NamesSomething(name+"-latest") {
		name += "-latest"
	}
	pkg, err := os.ReadFile(name) //nolint:gosec // The fake's own state.
	if err != nil {
		return got, "STATE_UNAVAILABLE"
	}
	got.pkg = pkg
	p, err := contract.VerifyPackage(pkg, a.Trusted)
	if err != nil {
		if kit.Faulty("no-package-verify") {
			return got, ""
		}
		return got, contract.Code(err)
	}
	m := p.Manifest
	original := got.signed
	if original.TransferID != m.TransferID || original.OriginalRoute != m.Route ||
		!slices.Equal(original.AuthorizationDigest, m.AuthorizationDigest) ||
		!bytes.Equal(original.ManifestDigest, records.Digest(m.Envelope)) ||
		!bytes.Equal(original.CiphertextDigest, m.CiphertextDigest) {
		return got, "RECEIPT_MISMATCH"
	}
	return got, ""
}
