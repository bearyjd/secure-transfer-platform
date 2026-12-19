package multihost

// The topology file of a test: written by the test and read by the REAL loader,
// deploy/hosts/topology.py, run as a program (docs/MULTIHOST.md section 4). The
// addresses and ports every other program of these tests uses are those the
// loader prints, so a loader that is broken makes these tests fail. The test has
// one rule of its own, applied to what the loader prints: every address is in
// 127.0.0.0/8, so that nothing leaves the machine.
//
// The loader refuses a loopback peer in a file of more than one host (section 4
// rule 10: a client on another host would connect to its own loopback), so the
// file the programs run from has one host, which section 2 allows to give
// `drops`. The layout on separate hosts is run through the loader with the
// documentation addresses of RFC 5737, which are never connected to, and its
// placement of the roles is checked from the loader's answer.

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/judge"
)

// The roles of docs/MULTIHOST.md section 1.
const (
	roleControl     = "CONTROL"
	roleSource      = "SOURCE"
	roleCDS         = "CDS"
	roleHighGateway = "HIGH-GATEWAY"
	roleLowGateway  = "LOW-GATEWAY"
	roleHighDrop    = "HIGH-DROP"
	roleLowDrop     = "LOW-DROP"
)

var allRoles = []string{roleControl, roleSource, roleCDS, roleHighGateway, roleLowGateway, roleHighDrop, roleLowDrop}

const (
	maxTopologyBytes = 65536
	loaderDeadline   = time.Minute
)

// refused is the exit status of the loader for a file it refuses.
const refused = 2

// What a test writes: the members of the topology file.

type endpoint struct {
	Address string `json:"address,omitempty"`
	Host    string `json:"host,omitempty"`
	Port    int    `json:"port"`
}

type dropEntry struct {
	Listen endpoint `json:"listen"`
	Peer   endpoint `json:"peer"`
}

type hostEntry struct {
	Name        string   `json:"name"`
	Roles       []string `json:"roles"`
	ClockSource string   `json:"clock_source"`
}

type connection struct {
	Client string `json:"client"`
	Drop   string `json:"drop"`
}

type topology struct {
	Version     int                  `json:"version"`
	Name        string               `json:"name"`
	Hosts       []hostEntry          `json:"hosts"`
	Drops       map[string]dropEntry `json:"drops,omitempty"`
	Connections []connection         `json:"connections"`
}

// theFourConnections are all of docs/MULTIHOST.md section 3.
var theFourConnections = []connection{
	{roleHighGateway, roleHighDrop}, {roleLowGateway, roleLowDrop},
	{roleControl, roleHighDrop}, {roleLowDrop, roleHighDrop},
}

// clone is a copy that a test may change without changing the original. Its
// receiver and local are not named t or out: the judged-test rule of
// tools/rulecheck records, tree-wide and by bare name, every name assigned from
// a testing value, so "out := t" would make "out" one in the other acceptance
// tests too.
func (top topology) clone() topology {
	dup := top
	dup.Hosts = slices.Clone(top.Hosts)
	for i := range dup.Hosts {
		dup.Hosts[i].Roles = slices.Clone(dup.Hosts[i].Roles)
	}
	dup.Connections = slices.Clone(top.Connections)
	dup.Drops = maps.Clone(top.Drops)
	return dup
}

func (top topology) bytes(tb testing.TB) []byte {
	tb.Helper()
	data, err := json.Marshal(top)
	if err != nil {
		tb.Fatalf("preparing the test: %v", err)
	}
	return data
}

// What the loader prints (deploy/hosts/topology.py, describe).

type endpointOut struct {
	Host string `json:"host"`
	Port int    `json:"port"`
}

func (e endpointOut) hostPort() string { return net.JoinHostPort(e.Host, strconv.Itoa(e.Port)) }

type dropOut struct {
	Listen endpointOut `json:"listen"`
	Peer   endpointOut `json:"peer"`
}

type hostOut struct {
	Name        string   `json:"name"`
	Roles       []string `json:"roles"`
	Directories []string `json:"directories"`
}

type loaded struct {
	Name           string             `json:"name"`
	TopologySHA256 string             `json:"topology_sha256"`
	Hosts          []hostOut          `json:"hosts"`
	Drops          map[string]dropOut `json:"drops"`
}

// hostOf is the name of the host a role is on, as the loader says.
func (l loaded) hostOf(role string) string {
	for _, h := range l.Hosts {
		if slices.Contains(h.Roles, role) {
			return h.Name
		}
	}
	return ""
}

// requireLoopback is the test's own rule: no address that a program is given
// is outside 127.0.0.0/8.
func (l loaded) requireLoopback() error {
	if len(l.Drops) != 2 {
		return fmt.Errorf("%d drops, want 2", len(l.Drops))
	}
	for role, d := range l.Drops {
		for what, host := range map[string]string{"listen": d.Listen.Host, "peer": d.Peer.Host} {
			addr, err := netip.ParseAddr(host)
			if err != nil || !addr.Is4() || !addr.IsLoopback() {
				return fmt.Errorf("%s: %s %q is not an IPv4 address in 127.0.0.0/8", role, what, host)
			}
		}
	}
	return nil
}

// loaderRun is one run of the real loader.
type loaderRun struct {
	status         int
	stdout, stderr string
}

// runLoader writes the bytes to a file and runs `python3 -I -B
// deploy/hosts/topology.py FILE` on it, from the module root.
func runLoader(t testing.TB, data []byte) loaderRun {
	t.Helper()
	root, err := judge.ModuleRoot()
	if err != nil {
		t.Fatalf("preparing the test: %v", err)
	}
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Fatalf("preparing the test: the real loader needs python3: %v", err)
	}
	file, err := os.CreateTemp(t.TempDir(), "topology-*.json")
	if err != nil {
		t.Fatalf("preparing the test: %v", err)
	}
	if _, err := file.Write(data); err != nil {
		t.Fatalf("preparing the test: %v", err)
	}
	if err := file.Close(); err != nil {
		t.Fatalf("preparing the test: %v", err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), loaderDeadline)
	defer cancel()
	cmd := exec.CommandContext(ctx, python, "-I", "-B", //nolint:gosec // The loader of this repository and a file just written.
		filepath.Join(root, "deploy", "hosts", "topology.py"), file.Name())
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	status := 0
	if err := cmd.Run(); err != nil {
		var exit *exec.ExitError
		if !errors.As(err, &exit) {
			t.Fatalf("preparing the test: running the loader: %v", err)
		}
		status = exit.ExitCode()
	}
	return loaderRun{status: status, stdout: stdout.String(), stderr: stderr.String()}
}

// loadTopology runs the loader and fails the test unless it accepts the file.
func loadTopology(t testing.TB, data []byte) loaded {
	t.Helper()
	r := runLoader(t, data)
	if r.status != 0 {
		t.Fatalf("the loader refused the topology of the tests (exit status %d): %s", r.status, r.stderr)
	}
	var out loaded
	if err := json.Unmarshal([]byte(r.stdout), &out); err != nil {
		t.Fatalf("the loader's answer is not as its documentation says: %v: %q", err, r.stdout)
	}
	return out
}

// The hosts of the layout on separate machines: one for CONTROL, one for CDS,
// SOURCE and the two gateways, which stay together (docs/MULTIHOST.md section
// 1), and one for each drop.
const (
	hostControl  = "control-host"
	hostTransfer = "transfer-host"
	hostHigh     = "high-drop-host"
	hostLow      = "low-drop-host"
)

// The addresses the tests run on, in 127.0.0.0/8 and not 127.0.0.1: only a
// drop of the test listens on them.
const (
	addressHigh = "127.20.0.11"
	addressLow  = "127.20.0.12"
)

// addressNobody is one that no program of the tests ever listens on.
const addressNobody = "127.20.0.99"

// The documentation addresses (RFC 5737) of the layout on separate hosts, which
// is only ever given to the loader.
const (
	documentHigh = "192.0.2.10"
	documentLow  = "198.51.100.10"
	documentPort = 8443
)

const clockNote = "a test: the system clock of the machine the test runs on"

// newTopology is the file the programs run from: one host, which holds every
// role and, as docs/MULTIHOST.md section 2 allows, gives the drops, each on an
// address of its own in 127.0.0.0/8.
func newTopology(highPort, lowPort int) topology {
	return topology{
		Version: 1, Name: "stp-loopback",
		Hosts: []hostEntry{{"loopback-host", slices.Clone(allRoles), clockNote}},
		Drops: map[string]dropEntry{
			roleHighDrop: {Listen: endpoint{Address: addressHigh, Port: highPort}, Peer: endpoint{Host: addressHigh, Port: highPort}},
			roleLowDrop:  {Listen: endpoint{Address: addressLow, Port: lowPort}, Peer: endpoint{Host: addressLow, Port: lowPort}},
		},
		Connections: slices.Clone(theFourConnections),
	}
}

// separateHosts is the layout on four machines, with documentation addresses.
func separateHosts() topology {
	return topology{
		Version: 1, Name: "stp-separate",
		Hosts: []hostEntry{
			{hostControl, []string{roleControl}, clockNote},
			{hostTransfer, []string{roleSource, roleCDS, roleHighGateway, roleLowGateway}, clockNote},
			{hostHigh, []string{roleHighDrop}, clockNote},
			{hostLow, []string{roleLowDrop}, clockNote},
		},
		Drops: map[string]dropEntry{
			roleHighDrop: {Listen: endpoint{Address: documentHigh, Port: documentPort}, Peer: endpoint{Host: documentHigh, Port: documentPort}},
			roleLowDrop:  {Listen: endpoint{Address: documentLow, Port: documentPort}, Peer: endpoint{Host: documentLow, Port: documentPort}},
		},
		Connections: slices.Clone(theFourConnections),
	}
}

// The ports. A port is taken from a range below the one Linux hands out to
// connections that choose their own (32768 and up, by default), so that nothing
// of the machine takes one in between: a client's own port, an earlier test's
// connection. Each site has its own run of numbers: a random start in the range,
// then one number after another, each one used only if a listener can bind it on
// the address now. There is no state outside the site.
//
// What remains: the test does not hold a port after the check, because the
// programs take an address and not an open socket. Another process may bind that
// very number on that address between the check and the program's bind, and two
// sites of tests that run together may start their runs within a few numbers of
// each other and be given the same number before either program has bound it.
// Either shows as a program that fails to start, which fails the test and is not
// a pass.
const (
	portBase = 20000
	portSpan = 10000
)

// portRun is the ports one site hands out.
type portRun struct {
	t    testing.TB
	next int // an offset into the range
}

func newPortRun(t testing.TB) *portRun {
	t.Helper()
	var b [2]byte
	if _, err := rand.Read(b[:]); err != nil {
		t.Fatalf("preparing the test: %v", err)
	}
	return &portRun{t: t, next: int(binary.BigEndian.Uint16(b[:])) % portSpan}
}

// reserve returns a port that nothing binds on the address now and that this
// run has not returned before. It is also the port of an address that must stay
// refused: nothing the tests start binds a port that was not given to it.
func (r *portRun) reserve(address string) int {
	r.t.Helper()
	for range portSpan {
		port := portBase + r.next%portSpan
		r.next++
		l, err := (&net.ListenConfig{}).Listen(r.t.Context(), "tcp", net.JoinHostPort(address, strconv.Itoa(port)))
		if err != nil {
			continue // In use by another process: the next number of the range.
		}
		if err := l.Close(); err != nil {
			r.t.Fatalf("preparing the test: %v", err)
		}
		return port
	}
	r.t.Fatalf("preparing the test: no free port in %d to %d on %s (Linux answers all of 127.0.0.0/8)",
		portBase, portBase+portSpan-1, address)
	return 0
}

// TestRealLoaderAcceptsTheExampleAndTheLayoutsOfTheTests: the loader, run as a
// program, accepts the example of deploy/hosts/examples and both layouts of
// these tests, and what it prints is what the files say.
func TestRealLoaderAcceptsTheExampleAndTheLayoutsOfTheTests(t *testing.T) {
	t.Parallel()
	root, err := judge.ModuleRoot()
	if err != nil {
		t.Fatalf("preparing the test: %v", err)
	}
	example, err := os.ReadFile(filepath.Join(root, "deploy", "hosts", "examples", "three-hosts.json")) //nolint:gosec // The repository's own example.
	if err != nil {
		t.Fatalf("preparing the test: %v", err)
	}
	if got := loadTopology(t, example); len(got.Hosts) != 3 || len(got.Drops) != 2 {
		t.Errorf("the example: %d hosts and %d drops, want 3 and 2", len(got.Hosts), len(got.Drops))
	}

	run := newTopology(41001, 41002)
	got := loadTopology(t, run.bytes(t))
	if err := got.requireLoopback(); err != nil {
		t.Errorf("the layout the programs run from: %v", err)
	}
	for role, want := range map[string]dropEntry{roleHighDrop: run.Drops[roleHighDrop], roleLowDrop: run.Drops[roleLowDrop]} {
		d := got.Drops[role]
		if d.Listen.Host != want.Listen.Address || d.Listen.Port != want.Listen.Port ||
			d.Peer.Host != want.Peer.Host || d.Peer.Port != want.Peer.Port {
			t.Errorf("%s: the loader prints %+v, the file says %+v", role, d, want)
		}
	}
	sum := got.TopologySHA256
	if len(sum) != 64 {
		t.Errorf("topology_sha256 %q is not 64 hex digits", sum)
	}
}

// TestRealLoaderPlacesTheRolesOnSeparateHosts: on four machines, each role is on
// exactly one host as the loader prints it, the drops are each alone on a host,
// CONTROL is on neither, and CDS, SOURCE and the gateways stay together.
func TestRealLoaderPlacesTheRolesOnSeparateHosts(t *testing.T) {
	t.Parallel()
	got := loadTopology(t, separateHosts().bytes(t))
	count := map[string]int{}
	for _, h := range got.Hosts {
		for _, r := range h.Roles {
			count[r]++
		}
	}
	for _, r := range allRoles {
		if count[r] != 1 {
			t.Errorf("role %s is on %d hosts, want 1", r, count[r])
		}
		if got.hostOf(r) == "" {
			t.Errorf("role %s is on no host", r)
		}
	}
	if got.hostOf(roleHighDrop) == got.hostOf(roleLowDrop) {
		t.Error("the drops share a host")
	}
	for _, h := range got.Hosts {
		if (slices.Contains(h.Roles, roleHighDrop) || slices.Contains(h.Roles, roleLowDrop)) && len(h.Roles) != 1 {
			t.Errorf("host %s holds a drop and %v", h.Name, h.Roles)
		}
	}
	if got.hostOf(roleControl) == got.hostOf(roleHighDrop) || got.hostOf(roleControl) == got.hostOf(roleLowDrop) {
		t.Error("CONTROL is on a drop's host")
	}
	if got.hostOf(roleHighGateway) != got.hostOf(roleLowGateway) || got.hostOf(roleSource) != got.hostOf(roleCDS) ||
		got.hostOf(roleSource) != got.hostOf(roleHighGateway) {
		t.Error("CDS, SOURCE and the gateways are apart")
	}
}

// TestLoopbackRuleOfTheTests: the test's own rule refuses what the loader
// accepts but is not on loopback, and accepts the layout the programs run from.
func TestLoopbackRuleOfTheTests(t *testing.T) {
	t.Parallel()
	if err := loadTopology(t, newTopology(41001, 41002).bytes(t)).requireLoopback(); err != nil {
		t.Errorf("the loopback layout is refused: %v", err)
	}
	if err := loadTopology(t, separateHosts().bytes(t)).requireLoopback(); err == nil {
		t.Error("the layout with documentation addresses passed the loopback rule")
	}
	mixed := newTopology(41001, 41002)
	mixed.Drops[roleLowDrop] = dropEntry{
		Listen: endpoint{Address: addressLow, Port: 41002}, Peer: endpoint{Host: documentLow, Port: 41002},
	}
	if err := loadTopology(t, mixed.bytes(t)).requireLoopback(); err == nil {
		t.Error("a peer outside 127.0.0.0/8 passed the loopback rule")
	}
}

// TestRealLoaderRefuses: the loader, run as a program, refuses a file that
// breaks a rule of docs/MULTIHOST.md section 4 or the schema, with exit status 2
// and nothing printed to standard output. Each case changes one thing in a layout
// that the loader accepts, so the refusal is that change's.
func TestRealLoaderRefuses(t *testing.T) {
	t.Parallel()
	good := separateHosts()
	if r := runLoader(t, good.bytes(t)); r.status != 0 {
		t.Fatalf("the layout the cases change is refused (exit status %d): %s", r.status, r.stderr)
	}
	sameAddress := newTopology(41001, 41002)
	sameAddress.Drops = map[string]dropEntry{
		roleHighDrop: {Listen: endpoint{Address: addressHigh, Port: 41001}, Peer: endpoint{Host: addressHigh, Port: 41001}},
		roleLowDrop:  {Listen: endpoint{Address: addressHigh, Port: 41002}, Peer: endpoint{Host: addressHigh, Port: 41002}},
	}
	if r := runLoader(t, sameAddress.bytes(t)); r.status != 0 {
		t.Fatalf("a file of one host with both drops on one address and two ports is refused (exit status %d): %s", r.status, r.stderr)
	}
	setDrop := func(role string, change func(*dropEntry)) func(*topology) {
		return func(x *topology) {
			d := x.Drops[role]
			change(&d)
			x.Drops[role] = d
		}
	}
	// reason is a stable part of what the loader says on standard error, which
	// the case is meant to provoke: another rule's refusal does not pass it.
	cases := []struct {
		name   string
		reason string
		change func(*topology)
	}{
		{"another version", "version is not 1", func(x *topology) { x.Version = 2 }},
		{"a role on two hosts", "CONTROL", func(x *topology) { x.Hosts[1].Roles = append(x.Hosts[1].Roles, roleControl) }},
		{"a drop's role on two hosts", "HIGH-DROP", func(x *topology) { x.Hosts[3].Roles = append(x.Hosts[3].Roles, roleHighDrop) }},
		{"the same role twice on one host", "holds an entry twice", func(x *topology) { x.Hosts[0].Roles = []string{roleControl, roleControl} }},
		{"a role on no host", "found 0 times", func(x *topology) { x.Hosts = x.Hosts[:3] }},
		{"an unknown role", "is none of the values allowed", func(x *topology) { x.Hosts[0].Roles = append(x.Hosts[0].Roles, "OPENER") }},
		{"a gateway apart from the spool roles", "LOW-GATEWAY", func(x *topology) {
			x.Hosts[1].Roles = []string{roleSource, roleCDS, roleHighGateway}
			x.Hosts = append(x.Hosts, hostEntry{"gateway-host", []string{roleLowGateway}, clockNote})
		}},
		{"more than one host and no drops", "no member drops", func(x *topology) { x.Drops = nil }},
		{"a HIGH gateway pointed at the LOW drop", "connections[0]", func(x *topology) { x.Connections[0] = connection{roleHighGateway, roleLowDrop} }},
		{"a LOW gateway pointed at the HIGH drop", "connections[1]", func(x *topology) { x.Connections[1] = connection{roleLowGateway, roleHighDrop} }},
		{"a fifth connection", "too many entries", func(x *topology) { x.Connections = append(x.Connections, connection{roleControl, roleLowDrop}) }},
		{"only three connections", "too few or too many", func(x *topology) { x.Connections = x.Connections[:3] }},
		{"two hosts with one name", "two hosts have one name", func(x *topology) { x.Hosts[3].Name = x.Hosts[2].Name }},
		{"a multicast listen address", "listen address is a multicast", setDrop(roleHighDrop, func(d *dropEntry) { d.Listen.Address = "224.0.0.1" })},
		{"a link-local listen address", "listen address is a multicast", setDrop(roleHighDrop, func(d *dropEntry) { d.Listen.Address = "169.254.1.1" })},
		{"both drops on one address and port", "one listen address and port", func(x *topology) {
			x.Drops[roleLowDrop] = dropEntry{Listen: x.Drops[roleHighDrop].Listen, Peer: x.Drops[roleLowDrop].Peer}
		}},
		{"both drops on one address on two hosts", "two hosts and have one listen address", setDrop(roleLowDrop, func(d *dropEntry) {
			d.Listen.Address = documentHigh
			d.Listen.Port = documentPort + 1
		})},
		{"both drops with one peer", "one peer host and port", setDrop(roleLowDrop, func(d *dropEntry) { d.Peer = peerAt(documentHigh) })},
		{"a port below 1024", "out of range", setDrop(roleLowDrop, func(d *dropEntry) { d.Listen.Port = 443 })},
		{"a peer of numbers and dots that is no address", "numbers and dots and no IPv4", setDrop(roleLowDrop, func(d *dropEntry) { d.Peer.Host = "198.51.100" })},
		{"a peer that is a name ending in a number", "ends in a number", setDrop(roleLowDrop, func(d *dropEntry) { d.Peer.Host = "host.5" })},
		{"a peer that is the other drop's name", "is the name of HIGH-DROP", setDrop(roleLowDrop, func(d *dropEntry) { d.Peer.Host = "high-drop.synthetic.invalid" })},
		{"a peer that is a multicast address", "peer host is a multicast", setDrop(roleLowDrop, func(d *dropEntry) { d.Peer.Host = "224.0.0.1" })},
		{"a drop's host that holds another role", "holds a drop and another role", func(x *topology) {
			x.Hosts = []hostEntry{x.Hosts[1], {hostHigh, []string{roleHighDrop, roleControl}, clockNote}, x.Hosts[3]}
		}},
		{"the two drops on one host", "holds a drop and another role", func(x *topology) {
			x.Hosts = []hostEntry{x.Hosts[0], x.Hosts[1], {hostHigh, []string{roleHighDrop, roleLowDrop}, clockNote}}
		}},
		{"swapped drops", "the drops are swapped", func(x *topology) {
			x.Drops[roleHighDrop] = dropEntry{Listen: x.Drops[roleHighDrop].Listen, Peer: peerAt(documentLow)}
			x.Drops[roleLowDrop] = dropEntry{Listen: x.Drops[roleLowDrop].Listen, Peer: peerAt(documentHigh)}
		}},
		// Rule 9's second clause: one host, one address, two ports, each drop's
		// peer holding the other's whole endpoint. The same file with each peer
		// its own drop's is accepted (checked below), so the refusal is the swap
		// and not the shared address.
		{"swapped drops on one address and two ports", "the drops are swapped", func(x *topology) {
			*x = newTopology(41001, 41002)
			x.Drops = map[string]dropEntry{
				roleHighDrop: {Listen: endpoint{Address: addressHigh, Port: 41001}, Peer: endpoint{Host: addressHigh, Port: 41002}},
				roleLowDrop:  {Listen: endpoint{Address: addressHigh, Port: 41002}, Peer: endpoint{Host: addressHigh, Port: 41001}},
			}
		}},
		{"a loopback peer on more than one host", "loopback name or address", setDrop(roleHighDrop, func(d *dropEntry) { d.Peer.Host = addressHigh })},
		{"a localhost peer on more than one host", "loopback name or address", setDrop(roleLowDrop, func(d *dropEntry) { d.Peer.Host = "low.localhost" })},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			in := good.clone()
			c.change(&in)
			r := runLoader(t, in.bytes(t))
			if r.status != refused || r.stdout != "" || r.stderr == "" {
				t.Fatalf("the loader on %s: exit status %d, stdout %q, stderr %q; want status %d, no stdout and a reason",
					c.name, r.status, r.stdout, r.stderr, refused)
			}
			if !strings.Contains(r.stderr, c.reason) {
				t.Fatalf("the loader on %s refused it for another reason: stderr %q does not hold %q", c.name, r.stderr, c.reason)
			}
		})
	}
}

// peerAt is a peer of an address, at the layout's port.
func peerAt(host string) endpoint { return endpoint{Host: host, Port: documentPort} }

// TestRealLoaderRefusesWhatIsNotOneKnownObject: a member twice, a member the
// file does not define, more than one object, a file over the limit, and a value
// of the wrong type are each refused.
func TestRealLoaderRefusesWhatIsNotOneKnownObject(t *testing.T) {
	t.Parallel()
	text := string(separateHosts().bytes(t))
	if !strings.HasPrefix(text, `{"version":1,`) || !strings.Contains(text, `"port":8443`) {
		t.Fatalf("preparing the test: the layout is not written as the cases assume: %.60s", text)
	}
	good := []byte(text)
	for _, c := range []struct {
		name string
		data []byte
	}{
		{"a member named twice", []byte(strings.Replace(text, `{"version":1,`, `{"version":1,"version":1,`, 1))},
		{"a nested member twice", []byte(strings.Replace(text, `"port":8443`, `"port":8443,"port":8443`, 1))},
		{"an unknown member", append(slices.Clone(good[:len(good)-1]), []byte(`,"interface":"eth0"}`)...)},
		{"two objects", append(slices.Clone(good), good...)},
		{"not an object", []byte(`[]`)},
		{"a file over 65536 bytes", append(slices.Clone(good), bytes.Repeat([]byte(" "), maxTopologyBytes)...)},
		{"an empty file", nil},
		{"an unknown host member", []byte(strings.Replace(text, `"clock_source"`, `"clock"`, 1))},
		{"a port that is a string", []byte(strings.Replace(text, `"port":8443`, `"port":"8443"`, 1))},
		{"a name with a capital", []byte(strings.Replace(text, `"stp-separate"`, `"Stp"`, 1))},
	} {
		r := runLoader(t, c.data)
		if r.status != refused || r.stdout != "" || r.stderr == "" {
			t.Errorf("the loader on %s: exit status %d, stdout %q, stderr %q; want status %d, no stdout and a reason",
				c.name, r.status, r.stdout, r.stderr, refused)
		}
	}
}
