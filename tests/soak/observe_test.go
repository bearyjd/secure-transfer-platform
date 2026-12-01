package soak

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/bearyjd/secure-transfer-platform/internal/authorization/appliance"
	"github.com/bearyjd/secure-transfer-platform/internal/authorization/wire"
	"github.com/bearyjd/secure-transfer-platform/internal/crypto"
	"github.com/bearyjd/secure-transfer-platform/internal/receipts"
	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/judge"
	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/netkit"
	"github.com/bearyjd/secure-transfer-platform/tests/soak/ledger"
)

// receiptKeys are the receipt keys CONTROL's appliance record trusts.
func (w *world) receiptKeys() receipts.ReceiptKeys {
	config, err := appliance.Parse(w.read(w.record("control-01")))
	if err != nil {
		w.t.Fatalf("read CONTROL's record: %v", err)
	}
	byPurpose := map[string][]wire.TrustedKey{}
	for _, entry := range config.Trusted {
		key, err := crypto.NewVerifyKey(entry.Algorithm, entry.PublicKey[:])
		if err != nil {
			w.t.Fatalf("a key CONTROL trusts: %v", err)
		}
		byPurpose[entry.Purpose] = append(byPurpose[entry.Purpose],
			wire.TrustedKey{ApplianceID: entry.ApplianceID, Key: key})
	}
	keys, err := receipts.NewReceiptKeys(byPurpose[appliance.ReceiptSigningHigh], byPurpose[appliance.ReceiptSigningLow])
	if err != nil {
		w.t.Fatalf("the receipt keys CONTROL trusts: %v", err)
	}
	return keys
}

// served asks a drop for every receipt it has signed, as its management
// identity does, and verifies each one. A receipt that does not verify counts
// for nothing and is a finding.
func (w *world) served(route string, keys receipts.ReceiptKeys) ([]ledger.Receipt, bool) {
	d := w.drops[route]
	if d == nil {
		w.found(unexplained, "", "%s-DROP is not running at the audit", route)
		return nil, false
	}
	identity := w.clients[strings.ToLower(route)+"-management"]
	client := netkit.Client{Address: d.address, Roots: w.authority, Server: w.servers[route], Identity: &identity}
	ctx, cancel := context.WithTimeout(w.t.Context(), judge.RunDeadline)
	defer cancel()
	response, err := client.Exchange(ctx, http.MethodGet, "/v1/receipts", "", nil)
	if err != nil || response.Status != http.StatusOK {
		w.found(unexplained, "", "%s-DROP did not give its receipts: %v %v", route, response.Describe(), err)
		return nil, false
	}
	var body struct {
		Receipts []string `json:"receipts"`
	}
	if err := json.Unmarshal(response.Body, &body); err != nil || body.Receipts == nil {
		w.found(unexplained, "", "%s-DROP's receipts are not the answer fixed: %v", route, err)
		return nil, false
	}
	var all []ledger.Receipt
	for i, text := range body.Receipts {
		envelope, err := base64.StdEncoding.Strict().DecodeString(text)
		if err != nil {
			w.found(ledger.Mismatch, "", "receipt %d of %s-DROP is not base64: %v", i, route, err)
			continue
		}
		r, err := receipts.OpenReceipt(envelope, keys)
		if err != nil {
			w.found(ledger.Mismatch, "", "receipt %d of %s-DROP does not verify: %v", i, route, err)
			continue
		}
		sum, err := crypto.Sum(envelope)
		if err != nil {
			w.t.Fatalf("digest of a receipt: %v", err)
		}
		all = append(all, ledger.Receipt{
			Envelope: hex.EncodeToString(sum[:]), TransferID: r.TransferID.String(), Collection: r.Collection,
			Outcome: r.Outcome, Ingest: r.Ingest, OriginalRoute: r.OriginalRoute,
			Authorization: hex.EncodeToString(r.AuthorizationDigest[:]),
			Manifest:      hex.EncodeToString(r.ManifestDigest[:]),
			Ciphertext:    hex.EncodeToString(r.CiphertextDigest[:]),
			ReceivedAt:    r.ReceivedAt,
		})
	}
	return all, true
}

// receivedAt requires every receipt the drop serves for x, and at least one, to
// be signed at the skewed time the drop was given.
func (w *world) receivedAt(route string, x *transfer, want int64) {
	all, ok := w.served(route, w.receiptKeys())
	if !ok {
		return
	}
	n := 0
	for _, r := range all {
		if r.TransferID == x.ID {
			n++
			w.signedAt(x.ID, "a receipt of "+route+"-DROP", r.ReceivedAt, nil, want)
		}
	}
	if n == 0 {
		w.found(unexplained, x.ID, "%s-DROP serves no receipt to read its clock from", route)
	}
}

// trustedFor are the keys an appliance's record trusts for a purpose.
func (w *world) trustedFor(id, purpose string) (wire.KeySet, error) {
	config, err := appliance.Parse(w.read(w.record(id)))
	if err != nil {
		return wire.KeySet{}, fmt.Errorf("the record of %s: %w", id, err)
	}
	var keys []wire.TrustedKey
	for _, entry := range config.Trusted {
		if entry.Purpose != purpose {
			continue
		}
		key, err := crypto.NewVerifyKey(entry.Algorithm, entry.PublicKey[:])
		if err != nil {
			return wire.KeySet{}, fmt.Errorf("a %s key of %s: %w", purpose, id, err)
		}
		keys = append(keys, wire.TrustedKey{ApplianceID: entry.ApplianceID, Key: key})
	}
	return wire.NewKeySet(keys)
}

// processedAt is the time SOURCE signed into the package of x that the CDS
// released: the clock it used.
func (w *world) processedAt(x *transfer) (uint64, error) {
	keys, err := w.trustedFor(strings.ToLower(x.Route)+"-gateway-01", appliance.ManifestSigning)
	if err != nil {
		return 0, err
	}
	data, err := os.ReadFile(w.egressName(x))
	if err != nil {
		return 0, err
	}
	pkg, err := receipts.OpenPackage(data, keys)
	return pkg.Manifest.ProcessedAt, err
}

// promotedAt is the time in the signed record promotion keeps of x, which it
// stores before it first sends it and never changes.
func (w *world) promotedAt(x *transfer) (uint64, error) {
	keys, err := w.trustedFor("high-drop-01", appliance.PromotionSigning)
	if err != nil {
		return 0, err
	}
	data, err := os.ReadFile(w.path("promotion-state", "records", x.ID+".cose"))
	if err != nil {
		return 0, err
	}
	record, err := receipts.OpenPromotion(data, keys)
	return record.PromotedAt, err
}

// reading asks a program for its status and reads the answer into out.
func (w *world) reading(out any, program string, args ...string) bool {
	a := w.ask(program, args...)
	if !w.accepted(a, "", program+" status") {
		return false
	}
	data, err := json.Marshal(a.line)
	if err == nil {
		err = json.Unmarshal(data, out)
	}
	if err != nil {
		w.found(unexplained, "", "%s status cannot be read: %v", program, err)
		return false
	}
	return true
}

type gatewayStatus struct {
	Queued       []statusPackage `json:"queued"`
	Acknowledged []statusPackage `json:"acknowledged"`
	Held         []statusPackage `json:"held"`
	Quarantined  []struct {
		Name string `json:"name"`
		Code string `json:"code"`
	} `json:"quarantined"`
}

type statusPackage struct {
	ID     string `json:"transfer_id"`
	Digest string `json:"package_digest"`
}

func (w *world) gatewayStatus(route string) (ledger.Gateway, bool) {
	side := strings.ToLower(route)
	var s gatewayStatus
	if !w.reading(&s, "gateway", "status", "--appliance", w.record(side+"-gateway-01"),
		"--state", w.path("gateway-"+side+"-state")) {
		return ledger.Gateway{}, false
	}
	packages := func(list []statusPackage) []ledger.Package {
		var all []ledger.Package
		for _, p := range list {
			all = append(all, ledger.Package{ID: p.ID, Digest: p.Digest})
		}
		return all
	}
	g := ledger.Gateway{Queued: packages(s.Queued), Acknowledged: packages(s.Acknowledged), Held: packages(s.Held)}
	for _, q := range s.Quarantined {
		g.Quarantined = append(g.Quarantined, ledger.Quarantine{Name: q.Name, Code: q.Code})
	}
	return g, true
}

// names lists a place, leaving out the temporary names every writer and reader
// of the spools ignores.
func (w *world) names(place ledger.Place) []ledger.Sighting {
	entries, err := os.ReadDir(w.places()[place])
	if err != nil {
		w.t.Fatalf("list a place: %v", err)
	}
	var all []ledger.Sighting
	for _, e := range entries {
		if place == ledger.PendingHigh || place == ledger.PendingLow {
			if e.Type()&fs.ModeDir != 0 && (e.Name() == "sent" || e.Name() == "rejected") {
				continue
			}
		}
		if !temporary(e.Name()) {
			all = append(all, ledger.Sighting{Place: place, Name: e.Name()})
		}
	}
	return all
}

func temporary(name string) bool {
	return strings.HasPrefix(name, ".") || strings.HasSuffix(name, ".tmp")
}

// look reads what the watcher has reported, so that a name that was in a place
// only for a moment is seen too.
func (w *world) look() {
	events := w.watch.Events(w.t)
	for _, e := range events {
		for place, dir := range w.places() {
			if e.Dir != dir || e.Name == "" || temporary(e.Name) || e.Name == "sent" || e.Name == "rejected" {
				continue
			}
			s := ledger.Sighting{Place: place, Name: e.Name}
			if !slices.Contains(w.seen, s) {
				w.seen = append(w.seen, s)
			}
		}
	}
}

// observe reads every account the platform gives of its transfers. It is false
// when one of them cannot be had, which is a finding, and the observation is
// then not judged.
func (w *world) observe() (ledger.Observation, bool) {
	var o ledger.Observation
	var source struct {
		Transfers []struct {
			ID       string `json:"transfer_id"`
			Route    string `json:"route"`
			State    string `json:"state"`
			Attempts int    `json:"attempts"`
		} `json:"transfers"`
	}
	ok := w.reading(&source, "source", "status", "--appliance", w.record("source-01"),
		"--state", w.path("source-state"), "--spool", w.ingress)
	for _, e := range source.Transfers {
		o.Source = append(o.Source, ledger.SourceEntry{ID: e.ID, Route: e.Route, State: e.State, Attempts: e.Attempts})
	}
	var control struct {
		Transfers []struct {
			ID    string `json:"transfer_id"`
			Route string `json:"route"`
			State string `json:"state"`
		} `json:"transfers"`
	}
	ok = w.reading(&control, "control", "status", "--appliance", w.record("control-01"),
		"--state", w.path("control-state")) && ok
	for _, e := range control.Transfers {
		o.Control = append(o.Control, ledger.ControlEntry{ID: e.ID, Route: e.Route, State: e.State})
	}
	var good bool
	o.HighGateway, good = w.gatewayStatus(high)
	ok = ok && good
	o.LowGateway, good = w.gatewayStatus(low)
	ok = ok && good
	keys := w.receiptKeys()
	o.HighDrop, good = w.served(high, keys)
	ok = ok && good
	o.LowDrop, good = w.served(low, keys)
	ok = ok && good
	for place := range w.places() {
		o.Now = append(o.Now, w.names(place)...)
	}
	sortSightings(o.Now)
	w.look()
	sortSightings(w.seen)
	o.Seen, w.seen = w.seen, nil
	return o, ok
}

func sortSightings(all []ledger.Sighting) {
	slices.SortFunc(all, func(a, b ledger.Sighting) int {
		return strings.Compare(fmt.Sprintf("%s/%s", a.Place, strconv.Quote(a.Name)),
			fmt.Sprintf("%s/%s", b.Place, strconv.Quote(b.Name)))
	})
}
