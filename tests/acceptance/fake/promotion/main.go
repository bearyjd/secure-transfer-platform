// Command promotion is the fake promotion program: docs/ACCEPTANCE.md sections
// 5 and 8, written for the acceptance tests' self-tests and nothing else. It is
// not the code under test and shares nothing with it.
//
// Run under its own name it keeps the contract. A self-test starts it through a
// link named "<anything>+<fault>", and then it breaks the contract in that one
// way, to show that the acceptance tests fail it.
//
//nolint:gosec // A fake works on the files and numbers it is given.
package main

import (
	"bytes"
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/contract"
	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/fake/kit"
	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/records"
)

const answerLimit = 4096

func main() { os.Exit(run(os.Args[1:])) }

// transfer is one the state directory records.
type transfer struct {
	Digest    string `json:"digest"`
	Receipt   string `json:"receipt"`
	Promotion []byte `json:"promotion"`
	Package   []byte `json:"package"`
	LowSigned []byte `json:"low"`
	Done      bool   `json:"done"`
	// Later marks an entry a faulty program refused or found ineligible and
	// sends in a later run.
	Later bool `json:"later"`
}

type promoter struct {
	appliance   contract.Appliance
	key         records.SigningKey
	destination string
	now         uint64
	state       string
	transfers   map[string]*transfer

	acknowledged, pending, ineligible, refused []any
}

func run(args []string) int {
	if len(args) == 0 || args[0] != "run-once" {
		return kit.Usage
	}
	if kit.Faulty("refuses-everything") {
		return kit.Refuse("CONFIG_INVALID")
	}
	f, ok := kit.Flags(args[1:], []string{
		"--appliance", "--signing-key", "--outbox", "--state", "--destination", "--high-drop", "--server-ca",
		"--server-cert", "--client-cert", "--client-key",
	}, []string{"--mode", "--now"})
	if !ok {
		return kit.Usage
	}
	a, ok := kit.Appliance(f["--appliance"], records.LowDrop)
	if !ok {
		return kit.Refuse("CONFIG_INVALID")
	}
	var now *uint64
	if value, given := f["--now"]; given {
		n, ok := kit.Time(value)
		if !ok {
			return kit.Usage
		}
		now = &n
	}
	key, ok1 := kit.SigningKey(f["--signing-key"], a, records.PromotionSigning)
	peer, ok2 := kit.NewPeer(f, "--high-drop", kit.HighDropName, now)
	if !ok1 || !ok2 || f["--destination"] == a.ID || f["--mode"] != records.Automatic {
		return kit.Refuse("CONFIG_INVALID")
	}
	switch {
	case now != nil && a.Environment == records.Production:
		return kit.Refuse("TEST_CLOCK_REFUSED")
	case !kit.Directory(f["--outbox"]):
		return kit.Refuse("OUTBOX_UNAVAILABLE")
	case !kit.Directory(f["--state"]):
		return kit.Refuse("STATE_UNAVAILABLE")
	}
	p := &promoter{appliance: a, key: key, destination: f["--destination"], state: f["--state"],
		transfers: map[string]*transfer{}}
	if now != nil && !kit.Faulty("wall-clock") {
		p.now = *now
	} else {
		p.now = uint64(time.Now().Unix())
	}
	if err := kit.Load(filepath.Join(p.state, "state.json"), &p.transfers); err != nil {
		return kit.Fault(err)
	}
	passed, err := p.eligibility(f["--outbox"])
	if err != nil {
		return kit.Fault(err)
	}
	if err := p.send(peer, passed, f["--outbox"]); err != nil {
		return kit.Fault(err)
	}
	status := kit.Accepted
	if len(p.refused) > 0 {
		status = kit.Refused
	}
	line := map[string]any{}
	for name, list := range map[string][]any{
		"acknowledged": p.acknowledged, "pending": p.pending, "ineligible": p.ineligible, "refused": p.refused,
	} {
		out := append([]any{}, list...)
		if kit.Faulty("unsorted") {
			slices.Reverse(out)
		}
		line[name] = out
	}
	return kit.Answer(status, line)
}

func (p *promoter) save() error { return kit.Save(filepath.Join(p.state, "state.json"), p.transfers) }

// eligibility checks every entry of the outbox and returns the ids queued in
// this run.
func (p *promoter) eligibility(outbox string) ([]string, error) {
	entries, err := os.ReadDir(outbox)
	if err != nil {
		return nil, err
	}
	var passed []string
	for _, e := range entries {
		name := e.Name()
		if strings.HasPrefix(name, ".") || strings.HasSuffix(name, ".tmp") {
			continue
		}
		id, isName := strings.CutSuffix(name, ".promote")
		if !isName || len(id) != 36 {
			p.refuse(name, "BAD_NAME")
			continue
		}
		pkg, err1 := os.ReadFile(filepath.Join(outbox, name, "package.pkg"))
		receipt, err2 := os.ReadFile(filepath.Join(outbox, name, "receipt.cose"))
		inside, err3 := os.ReadDir(filepath.Join(outbox, name))
		if err1 != nil || err2 != nil || err3 != nil || len(inside) != 2 {
			p.refuse(name, "BAD_ENTRY")
			continue
		}
		kit.Tell("package", pkg)
		code, eligible := p.check(id, pkg, receipt)
		t := &transfer{Digest: hex.EncodeToString(records.Digest(pkg)),
			Receipt: hex.EncodeToString(records.Digest(receipt)), Package: pkg, LowSigned: receipt}
		have := p.transfers[id]
		switch {
		case code != "":
			p.refuse(name, code)
			if kit.Faulty("sends-refused-later") && have == nil {
				t.Later = true
				p.transfers[id] = t
			}
			continue
		case have != nil && !have.Later && (have.Digest != t.Digest || have.Receipt != t.Receipt):
			p.refuse(name, "CONFLICT")
			continue
		case !eligible && !kit.Faulty("ignores-recipients"):
			p.ineligible = append(p.ineligible, map[string]any{"name": name, "code": "NOT_ELIGIBLE"})
			if kit.Faulty("sends-ineligible-later") && have == nil {
				t.Later = true
				p.transfers[id] = t
			}
			continue
		}
		switch {
		case have == nil:
			p.transfers[id] = t
		case have.Later:
			// A faulty program sends what it queued before, whatever it finds
			// now.
		case have.Done && !kit.Faulty("resends-acked"):
			continue
		}
		passed = append(passed, id)
	}
	if kit.Faulty("sends-refused-later") || kit.Faulty("sends-ineligible-later") {
		// What was queued for later in an earlier run goes now.
		for id, t := range p.transfers {
			if t.Later && !t.Done && !slices.Contains(passed, id) && !p.reported(id) {
				passed = append(passed, id)
			}
		}
	}
	// A faulty program sends what it queued before also when the entry no
	// longer passes, or is no longer there.
	for id, t := range p.transfers {
		if t.Done || slices.Contains(passed, id) {
			continue
		}
		_, err := os.Lstat(filepath.Join(outbox, id+".promote"))
		gone := errors.Is(err, fs.ErrNotExist)
		if gone && kit.Faulty("sends-queued-when-gone") ||
			!gone && p.reported(id) && kit.Faulty("sends-queued-when-refused") {
			passed = append(passed, id)
		}
	}
	return passed, p.save()
}

// reported reports whether this run refused or set aside the transfer's entry.
func (p *promoter) reported(id string) bool {
	return slices.ContainsFunc(slices.Concat(p.refused, p.ineligible), func(v any) bool {
		m, _ := v.(map[string]any)
		return m["name"] == id+".promote"
	})
}

func (p *promoter) refuse(name, code string) {
	p.refused = append(p.refused, map[string]any{"name": name, "code": code})
}

// check runs steps 3 to 7 on an entry's two files.
func (p *promoter) check(id string, pkg, receipt []byte) (code string, eligible bool) {
	verified, err := contract.VerifyPackage(pkg, p.appliance.Trusted)
	m := verified.Manifest
	if err != nil {
		mismatched, only := contract.CiphertextMismatch(pkg, p.appliance.Trusted)
		if !only || !kit.Faulty("no-package-check") {
			return contract.Code(err), false
		}
		m = mismatched
	}
	own := []contract.Trust{}
	for _, k := range p.appliance.Keys {
		if k.Purpose == records.ReceiptSigningLow {
			own = append(own, contract.Trust{Appliance: p.appliance.ID, Purpose: k.Purpose, KID: k.KID, Public: k.Public})
		}
	}
	r, err := contract.VerifyReceipt(receipt, own)
	switch {
	case err != nil && kit.Faulty("no-receipt-check"):
	case err != nil:
		return contract.Code(err), false
	default:
		digest := records.Digest(m.Envelope)
		same := r.TransferID == m.TransferID && m.TransferID.String() == id &&
			bytes.Equal(r.ManifestDigest, digest) && bytes.Equal(r.AuthorizationDigest, m.AuthorizationDigest) &&
			bytes.Equal(r.CiphertextDigest, m.CiphertextDigest)
		if !same && !kit.Faulty("no-binding-check") {
			return contract.BundleMismatch, false
		}
		if (m.Route != records.Low || r.Collection != records.Low || r.Receiver != p.appliance.ID) &&
			!kit.Faulty("ignores-route") {
			return contract.BundleMismatch, false
		}
		if r.Outcome != records.Collected {
			return contract.NotEligible, false
		}
	}
	if uint64(len(pkg)) > p.appliance.MaxPackageSize {
		return "PACKAGE_OVER_LIMIT", false
	}
	return "", slices.Contains(m.Recipients, records.High)
}

// record writes the promotion record of a transfer.
func (p *promoter) record(id string, t *transfer) []byte {
	var transferID records.TransferID
	raw, err := hex.DecodeString(strings.ReplaceAll(id, "-", ""))
	if err == nil {
		copy(transferID[:], raw)
	}
	var authorization []byte
	var manifestDigest []byte
	if verified, err := contract.VerifyPackage(t.Package, p.appliance.Trusted); err == nil {
		authorization = verified.Manifest.AuthorizationDigest
		manifestDigest = records.Digest(verified.Manifest.Envelope)
	} else {
		authorization, manifestDigest = records.Digest(nil), records.Digest(nil)
	}
	r := records.Promotion{
		TransferID: transferID, Promoter: p.appliance.ID, Destination: p.destination, Mode: records.Automatic,
		PromotedAt: p.now, AuthorizationDigest: authorization, ManifestDigest: manifestDigest,
		LowReceiptDigest: records.Digest(t.LowSigned),
	}
	switch {
	case kit.Faulty("other-destination"):
		r.Destination += "-2"
	case kit.Faulty("other-promoter"):
		r.Promoter += "-2"
	case kit.Faulty("manual-mode"):
		r.Mode, r.Approver = records.Manual, "op-1"
	case kit.Faulty("other-authorization"):
		r.AuthorizationDigest = records.Digest(t.Package)
	case kit.Faulty("other-manifest-digest"):
		r.ManifestDigest = records.Digest(t.Package)
	case kit.Faulty("other-receipt-digest"):
		r.LowReceiptDigest = records.Digest(t.Package)
	}
	return r.Signed(p.key)
}

// send makes one attempt for each transfer queued in this run, in ascending
// order of id.
func (p *promoter) send(peer kit.Peer, passed []string, outbox string) error {
	slices.Sort(passed)
	if kit.Faulty("sends-reversed") {
		slices.Reverse(passed)
	}
	for _, id := range passed {
		t := p.transfers[id]
		if t.Promotion == nil || kit.Faulty("new-promotion-each-time") {
			t.Promotion = p.record(id, t)
			if err := p.save(); err != nil {
				return err
			}
		}
		pkg, receipt := t.Package, t.LowSigned
		switch {
		case kit.Faulty("changes-package"):
			pkg = append(bytes.Clone(pkg), 0)
		case kit.Faulty("changes-receipt"):
			var transferID records.TransferID
			if raw, err := hex.DecodeString(strings.ReplaceAll(id, "-", "")); err == nil {
				copy(transferID[:], raw)
			}
			receipt = records.Receipt{
				TransferID: transferID, Receiver: p.appliance.ID, Collection: records.Low, Ingest: records.Direct,
				OriginalRoute: records.Low, AuthorizationDigest: records.Digest(nil),
				ManifestDigest: records.Digest(nil), CiphertextDigest: records.Digest(nil), Outcome: records.Collected,
			}.Signed(p.key)
		}
		body := records.Bundle(pkg, receipt, t.Promotion)
		reply, code := peer.Call("POST", "/v1/ingest/promotion", "application/cbor", body, answerLimit)
		ok := code == "" && acknowledges(reply, id, t.Digest)
		if !ok && kit.Faulty("retries-in-run") {
			reply, code = peer.Call("POST", "/v1/ingest/promotion", "application/cbor", body, answerLimit)
			ok = code == "" && acknowledges(reply, id, t.Digest)
		}
		item := map[string]any{"transfer_id": id, "package_digest": t.Digest}
		if ok {
			t.Done = true
			p.acknowledged = append(p.acknowledged, item)
			if kit.Faulty("removes-from-outbox") {
				if err := os.RemoveAll(filepath.Join(outbox, id+".promote")); err != nil {
					return err
				}
			}
		} else {
			if code == "" {
				code = kit.NotAcknowledged
			}
			item["code"] = code
			p.pending = append(p.pending, item)
		}
		if err := p.save(); err != nil {
			return err
		}
	}
	return nil
}

// acknowledges reports whether an answer is the one that acknowledges.
func acknowledges(reply kit.Reply, id, digest string) bool {
	if kit.Faulty("acks-anything") && reply.Status == 200 {
		return true
	}
	if !reply.JSON(answerLimit) {
		return false
	}
	object, err := kit.Object(reply.Body, kit.Faulty("acks-extra-member"))
	if err != nil {
		return false
	}
	result := object["result"]
	status := reply.Status == 200 || (kit.Faulty("acks-202") && reply.Status/100 == 2)
	return status && (len(object) == 3 || kit.Faulty("acks-extra-member")) &&
		(result == "RECEIVED" || (kit.Faulty("acks-collected") && result == records.Collected)) &&
		(object["transfer_id"] == id || kit.Faulty("acks-wrong-id")) &&
		(object["package_digest"] == digest || kit.Faulty("acks-wrong-digest"))
}
