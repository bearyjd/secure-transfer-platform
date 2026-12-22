package soak

import (
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/cdssim"
	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/judge"
	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/netkit"
	"github.com/bearyjd/secure-transfer-platform/tests/soak/ledger"
)

const (
	high = ledger.High
	low  = ledger.Low

	// sizeLimit is the configured transfer limit of every appliance, and
	// contentSize the size of each synthetic file, far enough above the small
	// write limits of the disk faults for every package to be over them.
	sizeLimit   = "1048576"
	contentSize = 64 << 10
	// validity is how long each authorization is valid, in seconds.
	validity = 3600
	// policy releases both routes for the development CONTROL, with room for
	// the retries a round may need. It is synthetic and decides no handling
	// rule.
	policy = `{"policy_version":1,"purpose":"synthetic-test","routes":{` +
		`"HIGH":{"issuers":["control-01"],"max_validity_seconds":86400,"max_attempts":8},` +
		`"LOW":{"issuers":["control-01"],"max_validity_seconds":86400,"max_attempts":8,"promotable":true}}}`
)

func routes() []string { return []string{high, low} }

// flow is the name of a route's flow directory in the ingress spool.
func flow(route string) string { return "route-" + strings.ToLower(route) }

// places are the directories the world watches and lists, with what the ledger
// calls them.
func (w *world) places() map[ledger.Place]string {
	return map[ledger.Place]string{
		ledger.PendingHigh:  filepath.Join(w.ingress, flow(high)),
		ledger.PendingLow:   filepath.Join(w.ingress, flow(low)),
		ledger.SentHigh:     filepath.Join(w.ingress, flow(high), "sent"),
		ledger.SentLow:      filepath.Join(w.ingress, flow(low), "sent"),
		ledger.RejectedHigh: filepath.Join(w.ingress, flow(high), "rejected"),
		ledger.RejectedLow:  filepath.Join(w.ingress, flow(low), "rejected"),
		ledger.EgressHigh:   w.egress[high],
		ledger.EgressLow:    w.egress[low],
		ledger.Outbox:       w.path("outbox"),
	}
}

// world is one set of appliances with state of their own: the real programs, the
// real clapet-sim and two receivers on loopback, with keys and certificates
// made for it. Everything in it is synthetic.
type world struct {
	t     *testing.T
	suite *suite
	// name tells the worlds of a run apart in the report.
	name string
	root string
	// ingress is the CDS ingress spool, egress each side's egress spool.
	ingress string
	egress  map[string]string

	programs  map[string]judge.Program
	sim       string
	cds       *cdssim.Sim
	authority netkit.Authority
	servers   map[string]netkit.Identity // by the drop's route
	clients   map[string]netkit.Identity // by name
	drops     map[string]*drop

	book  *ledger.Book
	watch *judge.Watcher
	// seen collects the watcher's sightings until the next observation.
	seen []ledger.Sighting

	rng    *rand.Rand
	serial int
	// findings are those of the round that is running.
	findings []ledger.Finding
	// introduced are the transfers of the round that is running.
	introduced []*transfer
	// struck are the processes the running round's fault has killed, in order.
	struck []string
	// skewed are the drops to start again by the machine's clock once the
	// round has been audited.
	skewed []string
}

// drop is a running receiver.
type drop struct {
	address string
	process *judge.Running
}

// newWorld builds the programs, makes a synthetic deployment with transferctl
// and certificates, and starts the receivers and clapet-sim. Its directories are
// under base.
func newWorld(t *testing.T, s *suite, name, base string, seed uint64) *world {
	t.Helper()
	root, err := os.MkdirTemp(base, "world-")
	if err != nil {
		t.Fatalf("make a world: %v", err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(root); err != nil {
			t.Errorf("remove a world: %v", err)
		}
	})
	w := &world{
		t: t, suite: s, name: name, root: root, programs: map[string]judge.Program{},
		servers: map[string]netkit.Identity{}, clients: map[string]netkit.Identity{}, drops: map[string]*drop{},
		book: ledger.NewBook(),
		rng:  rand.New(rand.NewPCG(seed, seed^0x736f616b)), //nolint:gosec // A fixed seed chooses what a test does (docs/PROCESS.md section 7).
	}
	for _, program := range []string{"transferctl", "control", "source", "gateway", "receiver", "promotion"} {
		w.programs[program] = judge.Build(t, "./cmd/"+program)
	}
	w.programs["limit"] = judge.BuildFake(t, "./tests/soak/limit")
	w.sim = cdssim.Build(t, nil)

	w.ingress = w.mkdir("cds-ingress")
	w.egress = map[string]string{high: w.mkdir("cds-egress-high"), low: w.mkdir("cds-egress-low")}
	for _, route := range routes() {
		for _, sub := range []string{"sent", "rejected"} {
			w.mkdir("cds-ingress", flow(route), sub)
		}
	}
	for _, dir := range []string{
		"work", "tls", "ingest", "aside", "control-state", "source-state", "gateway-high-state",
		"gateway-low-state", "drop-high-state", "drop-low-state", "outbox", "promotion-state",
	} {
		w.mkdir(dir)
	}
	w.ask("transferctl", "dev", "init", "--out", w.path("deployment"), "--max-package-size", sizeLimit)
	if len(w.findings) != 0 {
		t.Fatalf("make a synthetic deployment: %v", w.findings)
	}
	w.write(w.path("work", "policy.json"), []byte(policy))
	w.certificates()

	var watched []string
	for _, p := range []ledger.Place{
		ledger.PendingHigh, ledger.PendingLow, ledger.SentHigh, ledger.SentLow, ledger.RejectedHigh,
		ledger.RejectedLow, ledger.EgressHigh, ledger.EgressLow, ledger.Outbox,
	} {
		watched = append(watched, w.places()[p])
	}
	w.watch = judge.Watch(t, watched...)

	for _, route := range routes() {
		w.startDrop(route, dropOptions{})
	}
	w.startCDS()
	return w
}

// close stops what a world runs, so that a long run does not keep every world's
// processes until its end.
func (w *world) close() {
	w.stopCDS()
	for _, route := range routes() {
		w.stopDrop(route)
	}
	w.watch.Close(w.t)
}

func (w *world) certificates() {
	w.authority = netkit.NewAuthority(w.t, "soak CA")
	w.write(w.path("tls", "ca.pem"), w.authority.PEM)
	w.servers[high] = w.authority.Server(w.t, netkit.Names(netkit.HighDropName))
	w.servers[low] = w.authority.Server(w.t, netkit.Names(netkit.LowDropName))
	w.keep("high-drop", w.servers[high])
	w.keep("low-drop", w.servers[low])
	for _, name := range []string{
		"high-gateway", "low-gateway", "promotion", "high-management", "low-management",
	} {
		drop := netkit.HighDropName
		if strings.HasPrefix(name, "low-") {
			drop = netkit.LowDropName
		}
		w.clients[name] = w.authority.Client(w.t, name, netkit.ForDrop(w.t, drop))
		w.keep(name, w.clients[name])
	}
}

func (w *world) keep(name string, identity netkit.Identity) {
	w.write(w.path("tls", name+".pem"), identity.PEM)
	w.write(w.path("tls", name+".key"), identity.KeyPEM)
}

func (w *world) cert(name string) string { return w.path("tls", name+".pem") }
func (w *world) key(name string) string  { return w.path("tls", name+".key") }

func (w *world) path(parts ...string) string {
	return filepath.Join(append([]string{w.root}, parts...)...)
}

func (w *world) record(id string) string { return w.path("deployment", id+".appliance") }

func (w *world) seed(id, purpose string) string {
	return w.path("deployment", id+"."+purpose+".seed")
}

func (w *world) mkdir(parts ...string) string {
	path := w.path(parts...)
	if err := os.MkdirAll(path, 0o700); err != nil {
		w.t.Fatalf("make a directory: %v", err)
	}
	return path
}

func (w *world) read(path string) []byte {
	data, err := os.ReadFile(path) //nolint:gosec // A file of the world.
	if err != nil {
		w.t.Fatalf("read: %v", err)
	}
	return data
}

func (w *world) write(path string, data []byte) string {
	if err := os.WriteFile(path, data, 0o600); err != nil {
		w.t.Fatalf("write: %v", err)
	}
	return path
}

func (w *world) rename(from, to string) {
	if err := os.Rename(from, to); err != nil {
		w.t.Fatalf("move: %v", err)
	}
}

// exists reports whether anything is at path.
func (w *world) exists(path string) bool {
	_, err := os.Lstat(path)
	if err != nil && !os.IsNotExist(err) {
		w.t.Fatalf("look for: %v", err)
	}
	return err == nil
}

func (w *world) provenance(route string) string {
	data, err := json.Marshal(map[string]any{
		"who": "synthetic collector", "what": "synthetic " + route + " sample", "when": 1750000000,
		"where": "soak bench", "why": "soak and fault injection",
	})
	if err != nil {
		w.t.Fatalf("write the five Ws: %v", err)
	}
	return w.write(w.path("work", strings.ToLower(route)+".provenance.json"), data)
}

// found records a finding of the running round.
func (w *world) found(kind ledger.Kind, id, format string, args ...any) {
	w.findings = append(w.findings, ledger.Finding{Kind: kind, Transfer: id, Detail: fmt.Sprintf(format, args...)})
}

// now is the clock of the machine, in the seconds --now takes.
func now() int64 { return time.Now().Unix() }
