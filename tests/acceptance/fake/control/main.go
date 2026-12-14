// Command control is the fake CONTROL: docs/ACCEPTANCE.md sections 5 and 9,
// written for the acceptance tests' self-tests and nothing else. It is not the
// code under test and shares nothing with it.
//
// Run under its own name it keeps the contract. A self-test starts it through a
// link named "<anything>+<fault>", and then it breaks the contract in that one
// way, to show that the acceptance tests fail it.
//
//nolint:gosec // A fake works on the files and numbers it is given.
package main

import (
	"bytes"
	"cmp"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/contract"
	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/fake/kit"
	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/records"
)

// answerLimit is the most a list of receipts may take (section 9.2).
const answerLimit = 8388608

func main() { os.Exit(run(os.Args[1:])) }

// issued is one authorization this CONTROL made.
type issued struct {
	Route    string `json:"route"`
	Digest   []byte `json:"digest"`
	IssuedAt uint64 `json:"issued_at"`
}

// recorded is one receipt this CONTROL recorded.
type recorded struct {
	ID         string `json:"id"`
	Collection string `json:"collection"`
	Outcome    string `json:"outcome"`
	Ingest     string `json:"ingest"`
	Manifest   []byte `json:"manifest"`
	Ciphertext []byte `json:"ciphertext"`
	ReceivedAt uint64 `json:"received_at"`
	Digest     []byte `json:"digest"`
	Sync       int    `json:"sync"`
	// Again says that a faulty CONTROL saw the receipt served again.
	Again bool `json:"again"`
}

type book struct {
	Issued   map[string]issued `json:"issued"`
	Receipts []recorded        `json:"receipts"`
	Syncs    int               `json:"syncs"`
}

func load(state string) (book, error) {
	b := book{Issued: map[string]issued{}}
	err := kit.Load(filepath.Join(state, "book.json"), &b)
	return b, err
}

func run(args []string) int {
	if len(args) == 0 {
		return kit.Usage
	}
	if kit.Faulty("refuses-everything") {
		return kit.Refuse("CONFIG_INVALID")
	}
	switch args[0] {
	case "issue":
		f, ok := kit.Flags(args[1:], []string{
			"--appliance", "--signing-key", "--state", "--route", "--valid-for", "--provenance", "--out",
		}, []string{"--operator", "--now"})
		if !ok {
			return kit.Usage
		}
		return issue(f)
	case "sync":
		f, ok := kit.Flags(args[1:], []string{
			"--appliance", "--state", "--high-drop", "--server-ca", "--server-cert", "--client-cert", "--client-key",
		}, nil)
		if !ok {
			return kit.Usage
		}
		return sync(f)
	case "status":
		f, ok := kit.Flags(args[1:], []string{"--appliance", "--state"}, nil)
		if !ok {
			return kit.Usage
		}
		return status(f)
	}
	return kit.Usage
}

var operator = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,31}$`)

func provenance(path string) (records.Provenance, bool, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return records.Provenance{}, false, err
	}
	var p records.Provenance
	object, err := kit.Object(data, false)
	if err != nil || len(data) > 4096 || !utf8.Valid(data) || len(object) != 5 {
		return p, false, nil
	}
	text := func(name string, into *string) bool {
		s, ok := object[name].(string)
		*into = s
		return ok && len(s) >= 1 && len(s) <= 128
	}
	when, isNumber := object["when"].(float64)
	if !isNumber || when < 0 || !text("who", &p.Who) || !text("what", &p.What) || !text("where", &p.Where) ||
		!text("why", &p.Why) {
		return p, false, nil
	}
	p.When = uint64(when)
	return p, true, nil
}

func issue(f map[string]string) int {
	a, ok := kit.Appliance(f["--appliance"], records.Control)
	if !ok {
		return kit.Refuse("CONFIG_INVALID")
	}
	key, ok := kit.SigningKey(f["--signing-key"], a, records.AuthorizationSigning)
	if !ok {
		return kit.Refuse("CONFIG_INVALID")
	}
	now := uint64(time.Now().Unix())
	if value, given := f["--now"]; given {
		n, ok := kit.Time(value)
		if !ok {
			return kit.Usage
		}
		if a.Environment == records.Production {
			return kit.Refuse("TEST_CLOCK_REFUSED")
		}
		now = n
	}
	state := f["--state"]
	if !kit.Directory(state) {
		return kit.Refuse("STATE_UNAVAILABLE")
	}
	route := f["--route"]
	if route != records.High && route != records.Low {
		return kit.Refuse("BAD_ROUTE")
	}
	valid, err := strconv.ParseUint(f["--valid-for"], 10, 64)
	if err != nil || valid < 1 || valid > records.MaxTime-now {
		return kit.Refuse("BAD_VALIDITY")
	}
	p, good, err := provenance(f["--provenance"])
	if err != nil {
		return kit.Fault(err)
	}
	if !good {
		return kit.Refuse("BAD_PROVENANCE")
	}
	op, hasOperator := f["--operator"]
	if hasOperator && !operator.MatchString(op) {
		return kit.Refuse("BAD_OPERATOR")
	}
	if _, err := os.Lstat(f["--out"]); !errors.Is(err, fs.ErrNotExist) {
		return kit.Refuse("OUTPUT_EXISTS")
	}
	var id records.TransferID
	if _, err := rand.Read(id[:]); err != nil {
		return kit.Fault(err)
	}
	var stamp [8]byte
	binary.BigEndian.PutUint64(stamp[:], uint64(time.Now().UnixMilli()))
	copy(id[:6], stamp[2:])
	id[6] = 0x70 | id[6]&0x0f
	id[8] = 0x80 | id[8]&0x3f
	envelope := records.Authorization{
		TransferID: id, Issuer: a.ID, IssuedAt: now, ExpiresAt: now + valid, Route: route, Provenance: p,
		Operator: op,
	}.Signed(key)
	b, err := load(state)
	if err != nil {
		return kit.Fault(err)
	}
	b.Issued[id.String()] = issued{Route: route, Digest: records.Digest(envelope), IssuedAt: now}
	if err := kit.Save(filepath.Join(state, "book.json"), b); err != nil {
		return kit.Fault(err)
	}
	if err := os.WriteFile(f["--out"], envelope, 0o600); err != nil {
		return kit.Fault(err)
	}
	return kit.Answer(kit.Accepted, map[string]any{
		"transfer_id": id.String(), "route": route, "issued_at": now, "expires_at": now + valid,
		"authorization_digest": hex.EncodeToString(records.Digest(envelope)),
	})
}

// list reads the answer to GET /v1/receipts.
func list(reply kit.Reply) ([][]byte, bool) {
	ok := reply.Status == 200 || (kit.Faulty("accepts-503") && reply.Status == 503)
	if !ok || !reply.JSON(answerLimit) {
		return nil, false
	}
	object, err := kit.Object(reply.Body, false)
	if err != nil || (len(object) != 1 && !kit.Faulty("accepts-extra-member")) {
		return nil, false
	}
	items, isList := object["receipts"].([]any)
	if !isList {
		return nil, false
	}
	var out [][]byte
	for _, item := range items {
		s, isText := item.(string)
		decoded, err := base64.StdEncoding.Strict().DecodeString(s)
		if kit.Faulty("accepts-unpadded") {
			decoded, err = base64.RawStdEncoding.DecodeString(strings.TrimRight(s, "="))
		}
		if !isText || err != nil || strings.ContainsAny(s, "\r\n") {
			return nil, false
		}
		out = append(out, decoded)
	}
	return out, true
}

// lenient reads the payload of an envelope without verifying it, for a faulty
// CONTROL.
func lenient(envelope []byte) (contract.Receipt, bool) {
	var r contract.Receipt
	v, err := contract.Decode(envelope, 1024)
	if err != nil {
		return r, false
	}
	if tag, ok := v.(contract.Tag); ok {
		items, ok := tag.Content.([]any)
		if !ok || len(items) != 4 {
			return r, false
		}
		payload, ok := items[2].([]byte)
		if !ok {
			return r, false
		}
		if v, err = contract.Decode(payload, 1024); err != nil {
			return r, false
		}
	}
	m, ok := v.(*contract.Map)
	if !ok || len(m.Values) < 5 {
		return r, false
	}
	field := func(key uint64) any {
		for i, k := range m.Keys {
			if k == any(key) {
				return m.Values[i]
			}
		}
		return nil
	}
	id, _ := field(2).([]byte)
	copy(r.TransferID[:], id)
	r.Collection, r.Outcome, r.OriginalRoute = records.High, records.Collected, records.High
	if field(0) == any(uint64(records.ReceiptType)) {
		r.Collection, _ = field(4).(string)
		r.Outcome, _ = field(11).(string)
		r.OriginalRoute, _ = field(6).(string)
		r.AuthorizationDigest, _ = field(7).([]byte)
		r.ManifestDigest, _ = field(8).([]byte)
		r.CiphertextDigest, _ = field(9).([]byte)
		r.ReceivedAt, _ = field(10).(uint64)
	}
	return r, len(id) == 16
}

// check runs the four steps of section 9.2 on one receipt.
func check(envelope []byte, a contract.Appliance, b book) (contract.Receipt, string) {
	trust := slices.Clone(a.Trusted)
	r, err := contract.VerifyReceipt(envelope, trust)
	code := contract.Code(err)
	// A faulty CONTROL may leave a check out for what says it is of a LOW
	// collection.
	said, readable := lenient(envelope)
	ofLow := readable && said.Collection == records.Low
	skippedAtLow := ofLow && ((code == contract.UntrustedKey && kit.Faulty("low-trusts-any-key")) ||
		(code == contract.BadSignature && kit.Faulty("low-no-signature-check")) ||
		(code == contract.IssuerMismatch && kit.Faulty("low-no-issuer-check")))
	skip := skippedAtLow || (code == contract.UntrustedKey && kit.Faulty("trusts-any-key")) ||
		(code == contract.BadSignature && kit.Faulty("no-signature-check")) ||
		(code == contract.IssuerMismatch && kit.Faulty("no-issuer-check")) ||
		(code == contract.Envelope && kit.Faulty("accepts-unsigned")) ||
		(code == contract.WrongRecord && kit.Faulty("accepts-unsigned"))
	var unsignedRecord bool
	if skip {
		loose, ok := lenient(envelope)
		if !ok {
			return r, code
		}
		r, code, unsignedRecord = loose, "", code == contract.Envelope || code == contract.WrongRecord
	}
	if code != "" {
		return r, code
	}
	have, known := b.Issued[r.TransferID.String()]
	ofLow = r.Collection == records.Low
	switch {
	case !known && !kit.Faulty("accepts-unknown") && (!ofLow || !kit.Faulty("low-accepts-unknown")):
		return r, "UNKNOWN_TRANSFER"
	case !known:
		return r, ""
	case !bytes.Equal(r.AuthorizationDigest, have.Digest) && !kit.Faulty("no-authorization-check") &&
		(!ofLow || !kit.Faulty("low-no-authorization-check")) && !unsignedRecord:
		return r, "AUTHORIZATION_MISMATCH"
	case r.OriginalRoute != have.Route && !kit.Faulty("no-route-check") && !unsignedRecord:
		return r, "ROUTE_MISMATCH"
	}
	return r, ""
}

func sync(f map[string]string) int {
	a, ok := kit.Appliance(f["--appliance"], records.Control)
	if !ok {
		return kit.Refuse("CONFIG_INVALID")
	}
	peer, ok := kit.NewPeer(f, "--high-drop", kit.HighDropName, nil)
	if !ok {
		return kit.Refuse("CONFIG_INVALID")
	}
	state := f["--state"]
	if !kit.Directory(state) {
		return kit.Refuse("STATE_UNAVAILABLE")
	}
	b, err := load(state)
	if err != nil {
		return kit.Fault(err)
	}
	reply, code := peer.Call("GET", "/v1/receipts", "", nil, answerLimit)
	if kit.Faulty("asks-twice") && code == "" {
		reply, code = peer.Call("GET", "/v1/receipts", "", nil, answerLimit)
	}
	if code != "" {
		if kit.Faulty("failed-sync-reconciles") {
			reconcileAll(&b)
			if err := kit.Save(filepath.Join(state, "book.json"), b); err != nil {
				return kit.Fault(err)
			}
		}
		return kit.Refuse(code)
	}
	envelopes, ok := list(reply)
	if !ok {
		if kit.Faulty("records-bad-response") {
			reconcileAll(&b)
			if err := kit.Save(filepath.Join(state, "book.json"), b); err != nil {
				return kit.Fault(err)
			}
		}
		return kit.Refuse("BAD_RESPONSE")
	}
	b.Syncs++
	if kit.Faulty("replaces-on-sync") {
		b.Receipts = nil
	}
	accepted, refused := []any{}, []any{}
	// known are the receipts recorded before this answer, and served those the
	// answer has held so far.
	known, served := map[string]bool{}, map[string]bool{}
	for _, have := range b.Receipts {
		known[string(have.Digest)] = true
	}
	unrecorded := 0
	for position, envelope := range envelopes {
		if kit.Faulty("wrong-position") {
			position++
		}
		r, code := check(envelope, a, b)
		entry := recorded{
			ID: r.TransferID.String(), Collection: r.Collection, Outcome: r.Outcome, Ingest: r.Ingest,
			Manifest: r.ManifestDigest, Ciphertext: r.CiphertextDigest, ReceivedAt: r.ReceivedAt,
			Digest: records.Digest(envelope), Sync: b.Syncs,
		}
		if code != "" {
			refused = append(refused, map[string]any{"position": position, "code": code})
			if kit.Faulty("records-refused") {
				if loose, ok := lenient(envelope); ok {
					entry.ID, entry.Collection, entry.Outcome = loose.TransferID.String(), records.High, records.Collected
					b.Receipts = append(b.Receipts, entry)
				}
			}
			continue
		}
		before, twice := known[string(entry.Digest)], served[string(entry.Digest)]
		served[string(entry.Digest)] = true
		switch {
		case before && kit.Faulty("faults-on-recorded"):
			return kit.Fault(errors.New("this receipt is recorded already"))
		case twice && kit.Faulty("faults-on-twice"):
			return kit.Fault(errors.New("this receipt is in the answer twice"))
		case before && kit.Faulty("refuses-recorded"):
			refused = append(refused, map[string]any{"position": position, "code": "RECORDED"})
			continue
		}
		at := position
		if kit.Faulty("numbers-new-receipts") {
			if before || twice {
				continue
			}
			at = unrecorded
			unrecorded++
		}
		accepted = append(accepted, map[string]any{
			"position": at, "transfer_id": entry.ID, "collection": entry.Collection, "outcome": entry.Outcome,
		})
		same := slices.IndexFunc(b.Receipts, func(have recorded) bool { return bytes.Equal(have.Digest, entry.Digest) })
		switch {
		case same < 0:
			b.Receipts = append(b.Receipts, entry)
		case before && kit.Faulty("conflicts-on-recorded"):
			b.Receipts[same].Again = true
		}
	}
	if !kit.Faulty("forgets-receipts") {
		if err := kit.Save(filepath.Join(state, "book.json"), b); err != nil {
			return kit.Fault(err)
		}
	}
	exit := kit.Accepted
	if len(refused) > 0 {
		exit = kit.Refused
	}
	if kit.Faulty("unsorted-sync") {
		slices.Reverse(accepted)
	}
	return kit.Answer(exit, map[string]any{"accepted": accepted, "refused": refused})
}

func reconcileAll(b *book) {
	for id := range b.Issued {
		b.Receipts = append(b.Receipts, recorded{ID: id, Collection: records.High, Outcome: records.Collected})
	}
}

// state is the first row of section 9.3 that holds.
func stateOf(id string, have issued, receipts []recorded) string {
	var high []recorded
	quarantined, low, seen, again := false, false, false, false
	latest := ""
	// The syncs that recorded the first quarantine, the first LOW quarantine, and
	// the first and the last LOW collection; 0 where there is none.
	firstQuarantine, lowQuarantine, firstLow, lastLow := 0, 0, 0, 0
	for _, r := range receipts {
		if r.ID != id {
			continue
		}
		seen = true
		again = again || r.Again
		switch {
		case r.Outcome == records.Quarantined:
			latest = "QUARANTINED"
			firstQuarantine = cmp.Or(firstQuarantine, r.Sync)
			if r.Collection == records.Low {
				lowQuarantine = cmp.Or(lowQuarantine, r.Sync)
			}
		case r.Outcome == records.Collected && r.Collection == records.High:
			latest = "RECONCILED"
		case r.Outcome == records.Collected:
			latest = "LOW_COLLECTED"
			firstLow, lastLow = cmp.Or(firstLow, r.Sync), r.Sync
		}
		collected := r.Outcome == records.Collected ||
			(r.Outcome == records.Duplicate && kit.Faulty("duplicate-reconciles"))
		if collected && (r.Collection == records.High || kit.Faulty("low-reconciles")) {
			high = append(high, r)
		}
		if r.Outcome == records.Quarantined {
			quarantined = true
			if kit.Faulty("quarantine-reconciles") && r.Collection == records.High {
				high = append(high, r)
			}
		}
		low = low || (r.Collection == records.Low && r.Outcome == records.Collected)
	}
	conflict := slices.ContainsFunc(high, func(r recorded) bool {
		differs := !bytes.Equal(r.Manifest, high[0].Manifest) || !bytes.Equal(r.Ciphertext, high[0].Ciphertext)
		switch {
		case kit.Faulty("ignores-manifest-conflict"):
			differs = !bytes.Equal(r.Ciphertext, high[0].Ciphertext)
		case kit.Faulty("ignores-ciphertext-conflict"):
			differs = !bytes.Equal(r.Manifest, high[0].Manifest)
		case kit.Faulty("conflict-by-time"):
			differs = differs || r.ReceivedAt != high[0].ReceivedAt
		case kit.Faulty("conflict-within-one-sync"):
			differs = differs && r.Sync == high[0].Sync
		}
		return differs
	})
	switch {
	case kit.Faulty("quarantine-wins") && quarantined:
		return "QUARANTINED"
	case conflict && !kit.Faulty("no-conflict"), again:
		return "CONFLICT"
	case kit.Faulty("latest-wins") && latest != "":
		return latest
	case kit.Faulty("quarantine-is-final") && len(high) > 0 && firstQuarantine > 0 && firstQuarantine < high[0].Sync:
		return "QUARANTINED"
	case kit.Faulty("low-collection-clears-quarantine") && len(high) == 0 && lowQuarantine > 0 &&
		lastLow > lowQuarantine:
		return "LOW_COLLECTED"
	case kit.Faulty("low-collection-is-final") && len(high) == 0 && firstLow > 0 && lowQuarantine > firstLow:
		return "LOW_COLLECTED"
	case len(high) > 0:
		return "RECONCILED"
	case kit.Faulty("time-reconciles") && time.Now().Unix()-int64(have.IssuedAt) > 86400:
		return "RECONCILED"
	case kit.Faulty("issue-submits") && !seen:
		return "LOW_COLLECTED"
	case quarantined:
		return "QUARANTINED"
	case low:
		return "LOW_COLLECTED"
	}
	return "AWAITING_RECEIPT"
}

func status(f map[string]string) int {
	if _, ok := kit.Appliance(f["--appliance"], records.Control); !ok {
		return kit.Refuse("CONFIG_INVALID")
	}
	if !kit.Directory(f["--state"]) {
		return kit.Refuse("STATE_UNAVAILABLE")
	}
	b, err := load(f["--state"])
	if err != nil {
		return kit.Fault(err)
	}
	ids := make([]string, 0, len(b.Issued))
	for id := range b.Issued {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	if kit.Faulty("unsorted-status") {
		slices.Reverse(ids)
	}
	transfers := []any{}
	for _, id := range ids {
		transfers = append(transfers, map[string]any{
			"transfer_id": id, "route": b.Issued[id].Route, "state": stateOf(id, b.Issued[id], b.Receipts),
		})
	}
	return kit.Answer(kit.Accepted, map[string]any{"transfers": transfers})
}
