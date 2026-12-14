// The demonstration of the first software milestone (docs/HANDOFF.md section
// 30): its sixteen steps in order, for one HIGH and one LOW transfer, and then
// the two kinds of safe rejection, with no manual input.
package endtoend

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/bearyjd/secure-transfer-platform/internal/authorization"
	"github.com/bearyjd/secure-transfer-platform/internal/provenance"
	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/cdssim"
	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/judge"
)

const (
	high = "HIGH"
	low  = "LOW"
	// sizeLimit is the configured transfer limit of every appliance.
	sizeLimit = "1048576"
	// validity is how long an authorization of the demonstration is valid, in
	// seconds: far longer than a run, and within the release policy.
	validity = "3600"
	// past is a time long ago, for an authorization that has expired.
	past = "1700000000"
)

// routes is the order in which the demonstration treats the two transfers.
func routes() []string { return []string{high, low} }

func other(route string) string {
	if route == high {
		return low
	}
	return high
}

// flow is the name of a route's flow directory in the ingress spool.
func flow(route string) string { return "route-" + strings.ToLower(route) }

// transfer is one synthetic transfer and what the demonstration learns of it.
type transfer struct {
	route         string
	id            string
	authorization string // the file CONTROL wrote
	scanned       string // the same bytes, as read back from the label
	item          string // its synthetic file in the ingest directory
	content       []byte
	digest        string // of the signed authorization
	packageDigest string
	manifest      string // digest of the signed manifest
	ciphertext    string // digest of the ciphertext
}

func (x transfer) name() string { return x.id + ".pkg" }

// TestMilestoneDemo runs the demonstration. Every program is the real one,
// built from ./cmd with the race detector and run as a process of its own, and
// the cross-domain step is the real clapet-sim. Everything is synthetic, every
// key and certificate is made by this run, and every connection is on loopback.
//
// No step calls a transfer delivered: only CONTROL's reconciliation, from a
// valid signed HIGH receipt, says that HIGH collected it.
func TestMilestoneDemo(t *testing.T) {
	d := prepare(t)

	d.step(1, "Launch the CONTROL application")
	d.note("CONTROL is a command line program in this milestone; it has no screen.")
	d.control("status").accepts(map[string]any{"transfers": []any{}})

	d.step(2, "Enter the five Ws")
	for _, route := range routes() {
		d.enterProvenance(route)
	}

	d.step(3, "Select HIGH or LOW")
	d.note("One transfer of each is made. Anything else is no route:")
	d.issue("BOTH", "refused").refuses("BAD_ROUTE")
	d.control("status").accepts(map[string]any{"transfers": []any{}})

	d.step(4, "Generate a unique transfer ID")
	sent := map[string]*transfer{}
	for _, route := range routes() {
		sent[route] = d.authorize(route, strings.ToLower(route))
	}
	if sent[high].id == sent[low].id {
		t.Fatalf("two transfers have the id %s", sent[high].id)
	}
	for _, route := range routes() {
		if id := sent[route].id; len(id) != 36 || id[14] != '7' {
			t.Fatalf("%q is not a version 7 UUID in its 36 character form", id)
		}
	}

	d.step(5, "Create a valid signed QR authorization")
	d.note("The record CONTROL signed in step 4 verifies under the keys SOURCE trusts,")
	d.note("and under CONTROL's own keys it holds the five Ws entered in step 2.")
	for _, route := range routes() {
		d.verifyAuthorization(sent[route])
	}

	d.step(6, "Generate a printable label")
	d.note("The QR symbol is read back from the picture in software. Nothing is printed or scanned.")
	for _, route := range routes() {
		d.label(sent[route])
	}

	d.step(7, "Validate the authorization in SOURCE")
	d.note("SOURCE checks the authorization, replay, policy and recipients before it looks for a file")
	d.note("(docs/ACCEPTANCE.md section 10.5). With no file there yet it refuses for that alone.")
	for _, route := range routes() {
		d.send(sent[route], d.ingress, "not-there-yet.bin").refuses("NO_INPUT")
	}
	d.sourceStatus().accepts(map[string]any{"transfers": []any{}})

	d.step(8, "Associate a synthetic file")
	for _, route := range routes() {
		d.associate(sent[route])
	}

	d.step(9, "Encrypt and package the file")
	for _, route := range routes() {
		d.pack(sent[route], d.ingress)
	}

	d.step(10, "Submit it through a mock CDS adapter")
	d.note("SOURCE's adapter put each package into the flow of its route. Now clapet-sim takes them.")
	d.sourceStatus().accepts(sourceTransfers(sent, "PENDING"))
	d.startCDS()
	for _, route := range routes() {
		judge.WaitFor(t, filepath.Join(d.ingress, flow(route), "sent", sent[route].name()),
			"clapet-sim to take the "+route+" package")
	}
	d.note("CDS_SUBMITTED says that the sending side handed the file on, and nothing more.")
	d.sourceStatus().accepts(sourceTransfers(sent, "CDS_SUBMITTED"))

	d.step(11, "Hand it to the matching simulated gateway")
	for _, route := range routes() {
		d.released(sent[route], route)
	}

	d.step(12, "Upload it to the corresponding simulated receiver")
	d.startReceivers()
	for _, route := range routes() {
		x := sent[route]
		entry := map[string]any{"transfer_id": x.id, "package_digest": x.packageDigest}
		d.gateway(route).accepts(gatewayLine(map[string]any{
			"received":     []any{entry},
			"acknowledged": []any{with(entry, "result", "COLLECTED")},
		}))
	}
	d.note("A receiver's answer is no receipt, and CONTROL has seen none:")
	d.control("status").accepts(controlTransfers(map[string]string{
		sent[high].id: high, sent[low].id: low,
	}, nil))

	d.step(13, "Promote eligible LOW data into simulated HIGH collection")
	d.onlyPromotable(sent[low])
	d.promote().accepts(promotionLine([]any{
		map[string]any{"transfer_id": sent[low].id, "package_digest": sent[low].packageDigest},
	}))

	d.step(14, "Generate signed receipts")
	d.receipts(sent)

	d.step(15, "Verify receipts in CONTROL")
	reconciled := []any{
		map[string]any{"position": 0, "transfer_id": sent[high].id, "collection": high, "outcome": "COLLECTED"},
		map[string]any{"position": 1, "transfer_id": sent[low].id, "collection": high, "outcome": "COLLECTED"},
	}
	d.sync().accepts(map[string]any{"accepted": reconciled, "refused": []any{}})

	d.step(16, "Display successful final reconciliation")
	final := map[string]string{sent[high].id: high, sent[low].id: low}
	d.control("status").accepts(controlTransfers(final, []string{sent[high].id, sent[low].id}))
	for _, route := range routes() {
		d.note("%s transfer %s: RECONCILED by a valid signed HIGH receipt", route, sent[route].id)
	}

	d.rejection("invalid authorizations")
	spare := d.invalidAuthorizations(sent)

	d.rejection("wrong-route packages")
	misplaced := d.wrongRoute(sent[low])

	d.note("Final state: HIGH-DROP has nothing new for CONTROL, and only the two good transfers are reconciled.")
	// CONTROL lists a receipt once, when it records it (provisional,
	// docs/requests/T-100.md).
	d.sync().accepts(map[string]any{"accepted": []any{}, "refused": []any{}})
	final[spare.id] = spare.route
	for _, x := range misplaced {
		final[x.id] = x.route
	}
	d.control("status").accepts(controlTransfers(final, []string{sent[high].id, sent[low].id}))

	d.finish()
}

// invalidAuthorizations shows SOURCE refusing authorizations that are altered,
// signed by a key it does not trust, expired and used already, and writing
// nothing for any of them. It returns the transfer whose authorization CONTROL
// issued and nobody could use.
func (d *demo) invalidAuthorizations(sent map[string]*transfer) *transfer {
	unchanged := judge.Unchanged(d.t, d.ingress, d.egress[high], d.egress[low], d.path("ingest"))
	recorded := sourceTransfers(sent, "CDS_SUBMITTED")
	item := sent[high].item

	d.note("An authorization with one bit of its signature changed:")
	spare := d.authorize(high, "spare")
	envelope := d.read(spare.authorization)
	envelope[len(envelope)-1] ^= 1
	altered := *spare
	altered.scanned = d.write(d.path("work", "altered.auth"), envelope)
	d.send(&altered, d.ingress, item).refuses("BAD_SIGNATURE")

	d.note("An authorization of another CONTROL, whose key SOURCE does not trust:")
	stranger := transfer{route: high, scanned: d.strangersAuthorization()}
	d.send(&stranger, d.ingress, item).refuses("UNTRUSTED_KEY")

	d.note("An authorization whose time has run out, signed with CONTROL's own key:")
	expired := transfer{route: high, scanned: d.path("work", "expired.auth")}
	d.transferctl("authorization", "create", "--appliance", d.record("control-01"),
		"--signing-key", d.seed("control-01", "authorization-signing"), "--route", high,
		"--valid-for", "60", "--now", past, "--out", expired.scanned).line()
	d.send(&expired, d.ingress, item).refuses("EXPIRED")

	d.note("The HIGH authorization that has been used:")
	d.send(sent[high], d.ingress, item).refuses("REPLAYED")

	unchanged("SOURCE refused the authorizations")
	d.sourceStatus().accepts(recorded)
	return spare
}

// wrongRoute has SOURCE package a transfer of each route aside, and then plays a
// fault that puts each package into the other route's flow, as no program of
// the platform does. The gateway of that side must quarantine it and send it
// nowhere: it keeps the bytes, and neither receiver's state changes.
func (d *demo) wrongRoute(promoted *transfer) []*transfer {
	var all []*transfer
	aside := d.path("aside")
	for _, route := range routes() {
		d.mkdir("aside", flow(route))
	}
	// A receiver records a package it refuses and signs no receipt for it, so
	// the lack of a receipt alone does not show that nothing was sent.
	untouched := judge.Unchanged(d.t, d.path("drop-high-state"), d.path("drop-low-state"))
	for _, route := range routes() {
		wrong := other(route)
		x := d.authorize(route, "misplaced-"+strings.ToLower(route))
		d.label(x)
		d.associate(x)
		d.pack(x, aside)
		d.note("FAULT PLAYED BY THIS DEMONSTRATION: the %s package is moved into %s.", route, flow(wrong))
		from, to := filepath.Join(aside, flow(route), x.name()), filepath.Join(d.ingress, flow(wrong), x.name())
		refused := d.read(from)
		if err := os.Rename(from, to); err != nil {
			d.t.Fatalf("misplace the package: %v", err)
		}
		judge.WaitFor(d.t, filepath.Join(d.egress[wrong], x.name()), "clapet-sim to release the misplaced package")
		d.absent(filepath.Join(d.egress[route], x.name()))
		line := gatewayLine(map[string]any{
			"quarantined": []any{map[string]any{"name": x.name(), "code": "WRONG_ROUTE"}},
		})
		d.gateway(wrong).answers(judge.Refused, line)
		d.holds(d.path("gateway-"+strings.ToLower(wrong)+"-state"), refused)
		for _, drop := range routes() {
			if got := d.dropReceipts(drop, "/v1/receipts/"+x.id); len(got) != 0 {
				d.t.Fatalf("%s-DROP has %d receipts for the refused transfer %s", drop, len(got), x.id)
			}
		}
		d.note("Neither receiver has a receipt for %s.", x.id)
		all = append(all, x)
	}
	d.onlyPromotable(promoted)
	d.promote().accepts(promotionLine(nil))
	untouched("the wrong-route packages")
	d.note("Neither receiver's state has changed, and each gateway holds the package it refused.")
	return all
}

// fiveWs are the synthetic five Ws that step 2 enters for the route.
func fiveWs(route string) provenance.Provenance {
	return provenance.Provenance{
		Who:   "synthetic collector",
		What:  "synthetic " + route + " sample",
		When:  1750000000,
		Where: "development bench",
		Why:   "milestone demonstration",
	}
}

func (d *demo) enterProvenance(route string) {
	five := fiveWs(route)
	data, err := json.Marshal(map[string]any{
		"who": five.Who, "what": five.What, "when": five.When, "where": five.Where, "why": five.Why,
	})
	if err != nil {
		d.t.Fatalf("write the five Ws: %v", err)
	}
	d.write(d.path("work", strings.ToLower(route)+".provenance.json"), data)
	d.note("%s: %s", route, data)
}

// issue asks CONTROL for an authorization for the route, with the five Ws
// entered for it, or for HIGH where the route is none.
func (d *demo) issue(route, name string) answer {
	provenance := strings.ToLower(route)
	if route != high && route != low {
		provenance = "high"
	}
	return d.control("issue", "--signing-key", d.seed("control-01", "authorization-signing"),
		"--route", route, "--valid-for", validity,
		"--provenance", d.path("work", provenance+".provenance.json"),
		"--out", d.path("work", name+".auth"))
}

func (d *demo) authorize(route, name string) *transfer {
	line := d.issue(route, name).line()
	x := &transfer{
		route:         route,
		id:            d.text(line, "transfer_id"),
		digest:        d.text(line, "authorization_digest"),
		authorization: d.path("work", name+".auth"),
		item:          name + ".bin",
		content:       bytes.Repeat([]byte("synthetic "+route+" demonstration data, "+name+"\n"), 200),
	}
	if got := d.text(line, "route"); got != route {
		d.t.Fatalf("CONTROL issued route %s for %s", got, route)
	}
	return x
}

func (d *demo) verifyAuthorization(x *transfer) {
	line := d.transferctl("authorization", "verify", "--appliance", d.record("source-01"),
		"--authorization", x.authorization).line()
	d.same(line, map[string]string{
		"transfer_id": x.id, "route": x.route, "authorization_digest": x.digest, "issuer": "control-01",
	})
	// transferctl shows no provenance, so the signed record is read here.
	record, err := authorization.VerifyRecord(d.read(x.authorization), d.controlKeys())
	if err != nil {
		d.t.Fatalf("verify the authorization of %s: %v", x.route, err)
	}
	if want := fiveWs(x.route); record.Provenance != want {
		d.t.Fatalf("the signed authorization of %s holds %+v, want the five Ws entered, %+v",
			x.route, record.Provenance, want)
	}
}

// label has CONTROL draw the label and reads the authorization back from the
// picture. What SOURCE is given afterwards is what was read.
func (d *demo) label(x *transfer) {
	picture := d.path("work", x.id+".png")
	line := d.control("label", "--transfer-id", x.id, "--out", picture).line()
	d.same(line, map[string]string{"transfer_id": x.id, "route": x.route})
	envelope := d.read(x.authorization)
	text := d.readSymbol(picture, envelope)
	decoded, err := authorization.DecodeLabel(text)
	if err != nil {
		d.t.Fatalf("the label's text: %v", err)
	}
	if !bytes.Equal(decoded, envelope) {
		d.t.Fatalf("the label of %s does not hold its signed authorization", x.id)
	}
	x.scanned = d.write(d.path("work", x.id+".scanned"), decoded)
	d.note("The symbol of %s holds the %d signed bytes of its authorization.", x.id, len(decoded))
}

func (d *demo) send(x *transfer, spool, item string) answer {
	return d.source("send", "--signing-key", d.seed("source-01", "manifest-signing"),
		"--policy", d.path("deployment", "source-policy.json"), "--authorization", x.scanned,
		"--ingest", d.path("ingest"), "--item", item, "--state", d.path("source-state"), "--spool", spool)
}

// associate puts the transfer's synthetic file into the watched directory,
// under a temporary name until it is complete.
func (d *demo) associate(x *transfer) {
	final := d.path("ingest", x.item)
	if err := os.Rename(d.write(final+".tmp", x.content), final); err != nil {
		d.t.Fatalf("place the synthetic file: %v", err)
	}
	d.note("%s: %s, %d synthetic bytes", x.route, x.item, len(x.content))
}

// pack has SOURCE encrypt, package and submit the transfer's file into the
// spool, and requires the package to be in its route's flow alone.
func (d *demo) pack(x *transfer, spool string) {
	line := d.send(x, spool, x.item).line()
	d.same(line, map[string]string{
		"status": "PENDING", "transfer_id": x.id, "route": x.route, "flow": flow(x.route),
		"authorization_digest": x.digest,
	})
	x.packageDigest = d.text(line, "package_digest")
	data := d.read(filepath.Join(spool, flow(x.route), x.name()))
	if bytes.Contains(data, x.content[:64]) {
		d.t.Fatalf("the package of %s holds its content in clear", x.id)
	}
	d.absent(filepath.Join(spool, flow(other(x.route)), x.name()))
}

// released waits for clapet-sim to put the package into the gateway's spool of
// the side, requires it to be in no other, and inspects it there.
func (d *demo) released(x *transfer, side string) {
	path := filepath.Join(d.egress[side], x.name())
	judge.WaitFor(d.t, path, "clapet-sim to release the "+x.route+" package")
	d.absent(filepath.Join(d.egress[other(side)], x.name()))
	line := d.transferctl("package", "inspect", "--appliance", d.record(gatewayName(side)),
		"--package", path).line()
	d.same(line, map[string]string{
		"transfer_id": x.id, "route": x.route, "package_digest": x.packageDigest,
		"authorization_digest": x.digest,
	})
	x.manifest, x.ciphertext = d.text(line, "manifest_digest"), d.text(line, "ciphertext_digest")
	want := []any{high}
	if x.route == low {
		// SOURCE's policy marks LOW for promotion (D-16, provisional).
		want = []any{high, low}
	}
	if got, ok := line["recipients"].([]any); !ok || !slices.Equal(got, want) {
		d.t.Fatalf("the recipients of the %s package are %v, want %v", x.route, line["recipients"], want)
	}
}

// onlyPromotable requires LOW-DROP's outbox to hold the LOW transfer and
// nothing else.
func (d *demo) onlyPromotable(x *transfer) {
	entries, err := os.ReadDir(d.path("outbox"))
	if err != nil {
		d.t.Fatalf("read the promotion outbox: %v", err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	if want := []string{x.id + ".promote"}; !slices.Equal(names, want) {
		d.t.Fatalf("the promotion outbox holds %q, want %q", names, want)
	}
	d.note("LOW-DROP's promotion outbox holds %s.promote and nothing else.", x.id)
}

// receipts verifies every receipt the two receivers have signed: one by
// LOW-DROP and two by HIGH-DROP.
func (d *demo) receipts(sent map[string]*transfer) {
	promoted := sent[low]
	lowSigned := d.read(d.path("outbox", promoted.id+".promote", "receipt.cose"))
	served := d.dropReceipts(low, "/v1/receipts")
	if len(served) != 1 || !bytes.Equal(served[0], lowSigned) {
		d.t.Fatalf("LOW-DROP serves %d receipts, want the one in its outbox", len(served))
	}
	d.receipt(lowSigned, promoted, map[string]string{
		"receiver": "low-drop-01", "collection": low, "ingest": "DIRECT",
	})
	served = d.dropReceipts(high, "/v1/receipts")
	if len(served) != 2 {
		d.t.Fatalf("HIGH-DROP serves %d receipts, want 2", len(served))
	}
	d.receipt(served[0], sent[high], map[string]string{
		"receiver": "high-drop-01", "collection": high, "ingest": "DIRECT",
	})
	d.receipt(served[1], promoted, map[string]string{
		"receiver": "high-drop-01", "collection": high, "ingest": "PROMOTED",
	})
}

// receipt verifies one signed receipt against what is known of its transfer.
func (d *demo) receipt(envelope []byte, x *transfer, want map[string]string) {
	path := d.write(d.path("work", x.id+"."+want["collection"]+".receipt"), envelope)
	line := d.transferctl("receipt", "verify", "--appliance", d.record("control-01"), "--receipt", path).line()
	want["transfer_id"], want["original_route"], want["outcome"] = x.id, x.route, "COLLECTED"
	want["authorization_digest"], want["manifest_digest"] = x.digest, x.manifest
	want["ciphertext_digest"] = x.ciphertext
	d.same(line, want)
}

func (d *demo) startCDS() {
	cdssim.Start(d.t, d.sim, d.ingress, d.egress[high], d.egress[low])
	d.note("clapet-sim is running between the ingress spool and the two egress spools.")
}

func sourceTransfers(sent map[string]*transfer, state string) map[string]any {
	var all []*transfer
	for _, x := range sent {
		all = append(all, x)
	}
	slices.SortFunc(all, func(a, b *transfer) int { return strings.Compare(a.id, b.id) })
	list := []any{}
	for _, x := range all {
		list = append(list, map[string]any{"transfer_id": x.id, "route": x.route, "state": state, "attempts": 1})
	}
	return map[string]any{"transfers": list}
}

// controlTransfers is CONTROL's status line for the issued transfers, given as
// id and route: the reconciled ones, and every other one awaiting a receipt.
func controlTransfers(issued map[string]string, reconciled []string) map[string]any {
	var ids []string
	for id := range issued {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	list := []any{}
	for _, id := range ids {
		state := "AWAITING_RECEIPT"
		if slices.Contains(reconciled, id) {
			state = "RECONCILED"
		}
		list = append(list, map[string]any{"transfer_id": id, "route": issued[id], "state": state})
	}
	return map[string]any{"transfers": list}
}

// gatewayLine is a gateway's answer with the members given and every other one
// empty.
func gatewayLine(given map[string]any) map[string]any {
	line := map[string]any{}
	for _, name := range []string{"received", "duplicates", "quarantined", "acknowledged", "held", "pending"} {
		line[name] = []any{}
		if value, ok := given[name]; ok {
			line[name] = value
		}
	}
	return line
}

func promotionLine(acknowledged []any) map[string]any {
	if acknowledged == nil {
		acknowledged = []any{}
	}
	return map[string]any{
		"acknowledged": acknowledged, "pending": []any{}, "ineligible": []any{}, "refused": []any{},
	}
}

// with is a copy of the object with one more member.
func with(object map[string]any, name string, value any) map[string]any {
	copied := map[string]any{name: value}
	for k, v := range object {
		copied[k] = v
	}
	return copied
}

func gatewayName(route string) string { return fmt.Sprintf("%s-gateway-01", strings.ToLower(route)) }
