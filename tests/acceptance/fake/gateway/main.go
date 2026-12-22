// Command gateway is the fake gateway: docs/ACCEPTANCE.md sections 5 and 6,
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
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/contract"
	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/fake/kit"
	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/records"
)

const answerLimit = 4096

func main() { os.Exit(run(os.Args[1:])) }

func run(args []string) int {
	if len(args) == 0 {
		return kit.Usage
	}
	if kit.Faulty("refuses-everything") {
		return kit.Refuse("CONFIG_INVALID")
	}
	switch args[0] {
	case "run-once":
		f, ok := kit.Flags(args[1:], []string{
			"--appliance", "--spool", "--state", "--receiver", "--server-ca", "--server-cert", "--client-cert",
			"--client-key",
		}, []string{"--now", "--crash-at"})
		if !ok {
			return kit.Usage
		}
		return runOnce(f)
	case "status":
		f, ok := kit.Flags(args[1:], []string{"--appliance", "--state"}, nil)
		if !ok {
			return kit.Usage
		}
		return status(f)
	}
	return kit.Usage
}

// entry is one package or refused entry the state directory records.
type entry struct {
	// File is the name under files/ that holds the content.
	File string `json:"file"`
	// ID and Digest are those of a package; Name that of a quarantined entry.
	ID     string `json:"id,omitempty"`
	Digest string `json:"digest,omitempty"`
	Name   string `json:"name,omitempty"`
	Code   string `json:"code,omitempty"`
}

// state is what the gateway remembers.
type state struct {
	Next         int              `json:"next"`
	Queued       map[string]entry `json:"queued"`
	Acknowledged map[string]entry `json:"acknowledged"`
	Held         map[string]entry `json:"held"`
	Quarantined  []entry          `json:"quarantined"`
	// Claimed marks ids a faulty gateway treats as taken.
	Claimed map[string]bool `json:"claimed,omitempty"`
}

type gateway struct {
	dir     string
	route   string
	limit   uint64
	trust   []contract.Trust
	crashAt string
	state   state
	// unsaved holds what a faulty gateway has not written yet.
	unsaved map[string][]byte

	received, duplicates, quarantined, acknowledged, held, pending []any
}

var points = []string{"taken", "queued", "quarantined", "upload-answered", "ack-recorded"}

func load(dir string) (state, error) {
	s := state{Queued: map[string]entry{}, Acknowledged: map[string]entry{}, Held: map[string]entry{}}
	err := kit.Load(filepath.Join(dir, "state.json"), &s)
	return s, err
}

func (g *gateway) save() error { return kit.Save(filepath.Join(g.dir, "state.json"), g.state) }

// reach ends the run at its crash point.
func (g *gateway) reach(point string) {
	if g.crashAt != point || kit.Faulty("ignores-crash-flag") {
		return
	}
	switch {
	case kit.Faulty("exits-instead"):
		os.Exit(137)
	case kit.Faulty("speaks-before-crash"):
		kit.Answer(kit.Accepted, map[string]any{})
	}
	kit.Die()
}

func runOnce(f map[string]string) int {
	a, ok := kit.Appliance(f["--appliance"], records.HighGateway, records.LowGateway)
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
	drop := kit.HighDropName
	if a.Role == records.LowGateway {
		drop = kit.LowDropName
	}
	peer, ok := kit.NewPeer(f, "--receiver", drop, now)
	if !ok {
		return kit.Refuse("CONFIG_INVALID")
	}
	crashAt, crashing := f["--crash-at"]
	if crashing && !slices.Contains(points, crashAt) {
		return kit.Usage
	}
	switch {
	case now != nil && a.Environment == records.Production:
		return kit.Refuse("TEST_CLOCK_REFUSED")
	case crashing && a.Environment == records.Production:
		return kit.Refuse("TEST_HOOK_REFUSED")
	case !kit.Directory(f["--spool"]):
		return kit.Refuse("SPOOL_UNAVAILABLE")
	case !kit.Directory(f["--state"]):
		return kit.Refuse("STATE_UNAVAILABLE")
	}
	g := &gateway{
		dir: f["--state"], route: records.High, limit: a.MaxPackageSize, trust: a.Trusted, crashAt: crashAt,
		unsaved: map[string][]byte{},
	}
	if a.Role == records.LowGateway {
		g.route = records.Low
	}
	var err error
	if g.state, err = load(g.dir); err != nil {
		return kit.Fault(err)
	}
	for _, sub := range []string{"incoming", "files"} {
		if err := os.MkdirAll(filepath.Join(g.dir, sub), 0o700); err != nil {
			return kit.Fault(err)
		}
	}
	if err := g.recover(); err != nil {
		return kit.Fault(err)
	}
	if err := g.intake(f["--spool"]); err != nil {
		return kit.Fault(err)
	}
	if err := g.upload(peer); err != nil {
		return kit.Fault(err)
	}
	if g.crashAt != "" && kit.Faulty("kills-when-unreached") {
		kit.Die()
	}
	status := kit.Accepted
	if len(g.quarantined)+len(g.held) > 0 {
		status = kit.Refused
	}
	line := map[string]any{}
	for name, list := range map[string][]any{
		"received": g.received, "duplicates": g.duplicates, "quarantined": g.quarantined,
		"acknowledged": g.acknowledged, "held": g.held, "pending": g.pending,
	} {
		line[name] = sorted(list)
	}
	return kit.Answer(status, line)
}

// sorted orders the elements of an array by their first member.
func sorted(list []any) []any {
	out := append([]any{}, list...)
	first := func(v any) string {
		m, _ := v.(map[string]any)
		if id, ok := m["transfer_id"].(string); ok {
			return id
		}
		name, _ := m["name"].(string)
		return name
	}
	slices.SortStableFunc(out, func(a, b any) int { return strings.Compare(first(a), first(b)) })
	if kit.Faulty("unsorted") {
		slices.Reverse(out)
	}
	return out
}

// recover takes in what an earlier run took from the spool and did not record.
func (g *gateway) recover() error {
	entries, err := os.ReadDir(filepath.Join(g.dir, "incoming"))
	if err != nil {
		return err
	}
	for _, e := range entries {
		holder := filepath.Join(g.dir, "incoming", e.Name())
		inside, err := os.ReadDir(holder)
		if err != nil {
			return err
		}
		for _, taken := range inside {
			switch {
			case kit.Faulty("recovery-ignores-incoming"):
				continue
			case kit.Faulty("recovery-quarantines"):
				if err := g.quarantine(filepath.Join(holder, taken.Name()), taken.Name(), "NOT_REGULAR"); err != nil {
					return err
				}
				continue
			}
			if err := g.take(filepath.Join(holder, taken.Name()), taken.Name()); err != nil {
				return err
			}
		}
		if len(inside) == 0 {
			if err := os.Remove(holder); err != nil {
				return err
			}
		}
	}
	return nil
}

func temporary(name string) bool {
	return strings.HasPrefix(name, ".") || strings.HasSuffix(name, ".tmp")
}

func (g *gateway) fresh() string {
	g.state.Next++
	return strconv.Itoa(g.state.Next)
}

// intake takes every entry of the spool into the state directory.
func (g *gateway) intake(spool string) error {
	entries, err := os.ReadDir(spool)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if temporary(e.Name()) {
			continue
		}
		path := filepath.Join(spool, e.Name())
		if kit.Faulty("loses-taken") && g.crashAt == "taken" {
			// The entry is held in memory only when the run stops.
			if err := os.Remove(path); err != nil {
				return err
			}
			g.reach("taken")
		}
		holder := filepath.Join(g.dir, "incoming", g.fresh())
		if err := g.save(); err != nil {
			return err
		}
		if err := os.Mkdir(holder, 0o700); err != nil {
			return err
		}
		taken := filepath.Join(holder, e.Name())
		if kit.Faulty("keeps-in-spool") {
			content, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			if err := os.WriteFile(taken, content, 0o600); err != nil {
				return err
			}
		} else if err := os.Rename(path, taken); err != nil {
			return err
		}
		g.reach("taken")
		if err := g.take(taken, e.Name()); err != nil {
			return err
		}
	}
	return nil
}

// check runs the intake checks on a taken entry and returns the package's id and
// digest, or the code of the first check that fails.
func (g *gateway) check(path, name string) (id, digest, code string, err error) {
	id, isName := strings.CutSuffix(name, ".pkg")
	info, err := os.Lstat(path)
	if err != nil {
		return "", "", "", err
	}
	switch {
	case !isName || len(id) != 36:
		return "", "", "BAD_NAME", nil
	case !info.Mode().IsRegular():
		return "", "", "NOT_REGULAR", nil
	case info.Size() == 0:
		return "", "", "PACKAGE_EMPTY", nil
	case g.over(info.Size()) && kit.Faulty("sends-over-limit-later"):
		// Reported as refused, and queued for a later run all the same.
		content, err := os.ReadFile(path)
		if err != nil {
			return "", "", "", err
		}
		return id, hex.EncodeToString(records.Digest(content)), "PACKAGE_OVER_LIMIT", nil
	case g.over(info.Size()) && !kit.Faulty("limit-after-verify"):
		if kit.Faulty("over-limit-claims-id") {
			if g.state.Claimed == nil {
				g.state.Claimed = map[string]bool{}
			}
			g.state.Claimed[id] = true
		}
		return "", "", "PACKAGE_OVER_LIMIT", nil
	case g.state.Claimed[id]:
		return "", "", "CONFLICT", nil
	}
	content, err := os.ReadFile(path)
	if err != nil {
		return "", "", "", err
	}
	kit.Tell("package", content)
	digest = hex.EncodeToString(records.Digest(content))
	if kit.Faulty("conflict-first") && g.known(id) != nil && g.known(id).Digest != digest {
		return "", "", "CONFLICT", nil
	}
	p, err := contract.VerifyPackage(content, g.trust)
	manifest := p.Manifest
	if err != nil {
		kit.Tell("package@"+contract.Code(err), content)
		if m, only := contract.CiphertextMismatch(content, g.trust); only && !ciphertextIs(content, m.CiphertextSize) {
			kit.Tell("package@resized", content)
		}
	}
	switch got := contract.Code(err); {
	case got == "":
	case got == contract.Inconsistent && kit.Faulty("no-integrity"):
		m, only := contract.CiphertextMismatch(content, g.trust)
		if !only {
			return "", "", got, nil
		}
		manifest = m
	case got == contract.BadSignature && kit.Faulty("no-signature"):
		return id, digest, "", nil
	default:
		return "", "", got, nil
	}
	if g.over(int64(len(content))) {
		// Only a faulty gateway comes here with such a package.
		return "", "", "PACKAGE_OVER_LIMIT", nil
	}
	wrongID := manifest.TransferID.String() != id
	wrongRoute := manifest.Route != g.route
	switch {
	case kit.Faulty("id-after-route") && wrongRoute && !kit.Faulty("ignores-route"):
		return "", "", "WRONG_ROUTE", nil
	case wrongID && !kit.Faulty("trusts-name"):
		return "", "", "ID_MISMATCH", nil
	case wrongRoute && !kit.Faulty("ignores-route") && !kit.Faulty("sends-wrong-route-later"):
		return "", "", "WRONG_ROUTE", nil
	case wrongRoute && kit.Faulty("sends-wrong-route-later"):
		return id, digest, "WRONG_ROUTE", nil
	}
	if other := g.known(id); other != nil && other.Digest != digest {
		return "", "", "CONFLICT", nil
	}
	return id, digest, "", nil
}

// ciphertextIs reports whether the ciphertext of a package has this size.
func ciphertextIs(content []byte, size uint64) bool {
	v, err := contract.Decode(content, records.ParserCeiling)
	pkg, ok := v.(*contract.Map)
	if err != nil || !ok || len(pkg.Values) != 4 {
		return false
	}
	ciphertext, ok := pkg.Values[3].([]byte)
	return ok && uint64(len(ciphertext)) == size
}

// over reports whether a file of this size is over the gateway's limit.
func (g *gateway) over(size int64) bool {
	limit := g.limit
	switch {
	case kit.Faulty("no-limit"):
		return false
	case kit.Faulty("fixed-limit"):
		limit = 4096 // A number of its own in place of the record's.
	case kit.Faulty("strict-limit"):
		limit--
	}
	return uint64(size) > limit //nolint:gosec // A file's size.
}

// known is the package recorded under an id as queued, acknowledged or held.
func (g *gateway) known(id string) *entry {
	for _, in := range []map[string]entry{g.state.Queued, g.state.Acknowledged, g.state.Held} {
		if e, ok := in[id]; ok {
			return &e
		}
	}
	return nil
}

func (g *gateway) quarantine(path, name, code string) error {
	file := g.fresh()
	if err := os.Rename(path, filepath.Join(g.dir, "files", file)); err != nil {
		return err
	}
	g.state.Quarantined = append(g.state.Quarantined, entry{File: file, Name: name, Code: code})
	if kit.Faulty("forgets-quarantine") && g.crashAt == "quarantined" {
		g.reach("quarantined")
	}
	g.quarantined = append(g.quarantined, map[string]any{"name": name, "code": code})
	if err := g.save(); err != nil {
		return err
	}
	if err := os.Remove(filepath.Dir(path)); err != nil {
		return err
	}
	g.reach("quarantined")
	return nil
}

// take checks one entry that is in the state directory and records it.
func (g *gateway) take(path, name string) error {
	id, digest, code, err := g.check(path, name)
	if err != nil {
		return err
	}
	if code != "" {
		if id != "" {
			// A faulty gateway reports the refusal and still queues the package
			// for a later run.
			content, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			file := g.fresh()
			if err := os.WriteFile(filepath.Join(g.dir, "files", file), content, 0o600); err != nil {
				return err
			}
			g.state.Queued["later:"+id] = entry{File: file, ID: id, Digest: digest}
		}
		return g.quarantine(path, name, code)
	}
	if g.known(id) != nil {
		g.duplicates = append(g.duplicates, map[string]any{"name": name})
		if err := os.Remove(path); err != nil {
			return err
		}
		return os.Remove(filepath.Dir(path))
	}
	file := g.fresh()
	e := entry{File: file, ID: id, Digest: digest}
	if kit.Faulty("queued-in-memory") {
		content, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		g.unsaved[file] = content
		if err := os.Remove(path); err != nil {
			return err
		}
	} else if err := os.Rename(path, filepath.Join(g.dir, "files", file)); err != nil {
		return err
	}
	g.state.Queued[id] = e
	g.received = append(g.received, map[string]any{"transfer_id": id, "package_digest": digest})
	if !kit.Faulty("queued-in-memory") && !kit.Faulty("sends-before-recording") {
		if err := g.save(); err != nil {
			return err
		}
	}
	if err := os.Remove(filepath.Dir(path)); err != nil {
		return err
	}
	if !kit.Faulty("sends-before-recording") {
		g.reach("queued")
	}
	return nil
}

// upload makes one attempt for each queued package, in ascending order of id.
func (g *gateway) upload(peer kit.Peer) error {
	var keys []string
	for key := range g.state.Queued {
		// What a faulty gateway queued for later waits for a later run.
		later := strings.HasPrefix(key, "later:")
		if later && slices.ContainsFunc(g.quarantined, func(q any) bool {
			m, _ := q.(map[string]any)
			return m["name"] == g.state.Queued[key].ID+".pkg"
		}) {
			continue
		}
		keys = append(keys, key)
	}
	if kit.Faulty("resends-held") {
		for key := range g.state.Held {
			keys = append(keys, key)
		}
	}
	if kit.Faulty("resends-acked") {
		for key := range g.state.Acknowledged {
			keys = append(keys, key)
		}
	}
	slices.Sort(keys)
	if kit.Faulty("sends-reversed") {
		slices.Reverse(keys)
	}
	for _, key := range keys {
		if err := g.attempt(peer, key); err != nil {
			return err
		}
	}
	return nil
}

func (g *gateway) attempt(peer kit.Peer, key string) error {
	e, queued := g.state.Queued[key]
	if !queued {
		if e, queued = g.state.Held[key]; !queued {
			e = g.state.Acknowledged[key]
		}
	}
	content, inMemory := g.unsaved[e.File]
	if !inMemory {
		var err error
		content, err = os.ReadFile(filepath.Join(g.dir, "files", e.File))
		if errors.Is(err, fs.ErrNotExist) {
			return nil // a faulty gateway lost it
		}
		if err != nil {
			return err
		}
	}
	if kit.Faulty("records-before-answer") {
		delete(g.state.Queued, key)
		g.state.Acknowledged[key] = e
		if err := g.save(); err != nil {
			return err
		}
	}
	reply, code := peer.Call("POST", "/v1/ingest/direct", "application/octet-stream", content, answerLimit)
	result, answered := "", ""
	if code == "" {
		result, answered = judgeAnswer(reply, e)
		code = kit.NotAcknowledged
	}
	if kit.Faulty("retries-in-run") && result == "" && answered == "" {
		reply, again := peer.Call("POST", "/v1/ingest/direct", "application/octet-stream", content, answerLimit)
		if again == "" {
			result, answered = judgeAnswer(reply, e)
		}
	}
	if kit.Faulty("sends-before-recording") {
		if err := g.save(); err != nil {
			return err
		}
		g.reach("queued")
	}
	item := func(extra, value string) map[string]any {
		return map[string]any{"transfer_id": e.ID, "package_digest": e.Digest, extra: value}
	}
	switch {
	case result != "":
		delete(g.state.Queued, key)
		g.state.Acknowledged[key] = e
		if kit.Faulty("records-ack-late") {
			if err := g.save(); err != nil {
				return err
			}
		}
		g.reach("upload-answered")
		if err := g.save(); err != nil {
			return err
		}
		g.acknowledged = append(g.acknowledged, item("result", result))
		g.reach("ack-recorded")
		return nil
	case answered != "":
		delete(g.state.Queued, key)
		e.Code = answered
		g.state.Held[key] = e
		g.held = append(g.held, item("code", answered))
		return g.save()
	}
	if kit.Faulty("drops-pending") {
		delete(g.state.Queued, key)
	}
	if kit.Faulty("records-before-answer") {
		delete(g.state.Acknowledged, key)
		g.state.Queued[key] = e
	}
	g.pending = append(g.pending, item("code", code))
	return g.save()
}

// judgeAnswer returns the result of an acknowledging answer, or the code of one
// that holds the package. Both are empty for anything else.
func judgeAnswer(reply kit.Reply, e entry) (result, held string) {
	if kit.Faulty("acks-anything") && reply.Status == 200 {
		return records.Collected, ""
	}
	if !reply.JSON(answerLimit) {
		return "", ""
	}
	object, err := kit.Object(reply.Body, kit.Faulty("acks-extra-member"))
	if err != nil {
		return "", ""
	}
	same := (object["transfer_id"] == e.ID || kit.Faulty("acks-wrong-id")) &&
		(object["package_digest"] == e.Digest || kit.Faulty("acks-wrong-digest"))
	got, _ := object["result"].(string)
	code, _ := object["code"].(string)
	extra := kit.Faulty("acks-extra-member")
	ok := reply.Status == 200 || (kit.Faulty("acks-202") && reply.Status/100 == 2)
	switch {
	case ok && same && (len(object) == 3 || extra) &&
		(got == records.Collected || got == records.Duplicate || kit.Faulty("acks-any-result")):
		return got, ""
	case reply.Status == 409 && kit.Faulty("holds-any-409"):
		return "", "CONFLICT"
	case reply.Status == 409 && same && len(object) == 4 && got == records.Quarantined &&
		(code == "CONFLICT" || code == "INCONSISTENT"):
		return "", code
	}
	return "", ""
}

func status(f map[string]string) int {
	if _, ok := kit.Appliance(f["--appliance"], records.HighGateway, records.LowGateway); !ok {
		return kit.Refuse("CONFIG_INVALID")
	}
	if !kit.Directory(f["--state"]) {
		return kit.Refuse("STATE_UNAVAILABLE")
	}
	s, err := load(f["--state"])
	if err != nil {
		return kit.Fault(err)
	}
	list := func(in map[string]entry, code bool) []any {
		out := []any{}
		for key, e := range in {
			if strings.HasPrefix(key, "later:") {
				continue
			}
			item := map[string]any{"transfer_id": e.ID, "package_digest": e.Digest}
			if code {
				item["code"] = e.Code
			}
			out = append(out, item)
		}
		return sorted(out)
	}
	quarantined := []any{}
	for _, e := range s.Quarantined {
		quarantined = append(quarantined, map[string]any{"name": e.Name, "code": e.Code})
	}
	line := map[string]any{
		"queued": list(s.Queued, false), "acknowledged": list(s.Acknowledged, false), "held": list(s.Held, true),
		"quarantined": sorted(quarantined),
	}
	if kit.Faulty("status-hides-quarantine") {
		line["quarantined"] = []any{}
	}
	return kit.Answer(kit.Accepted, line)
}
