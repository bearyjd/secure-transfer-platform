package multihost

// The topology file of a test: written by the test, read back by a strict
// reader that applies docs/MULTIHOST.md sections 1, 3 and 4 as far as these tests
// need them, and one rule more, which is the test's own: every address is in
// 127.0.0.0/8, so that nothing leaves the machine.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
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

const maxTopologyBytes = 65536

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
	Drops       map[string]dropEntry `json:"drops"`
	Connections []connection         `json:"connections"`
}

// theFourConnections are all of docs/MULTIHOST.md section 3.
var theFourConnections = []connection{
	{roleHighGateway, roleHighDrop}, {roleLowGateway, roleLowDrop},
	{roleControl, roleHighDrop}, {roleLowDrop, roleHighDrop},
}

// readTopology reads a topology file once and returns all of it or an error.
func readTopology(data []byte) (topology, error) {
	var t topology
	if len(data) > maxTopologyBytes {
		return t, errors.New("the file is over 65536 bytes")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&t); err != nil {
		return t, fmt.Errorf("not a topology: %w", err)
	}
	if _, err := dec.Token(); err == nil {
		return t, errors.New("more than one JSON value")
	}
	return t, t.check()
}

func (t topology) check() error {
	if t.Version != 1 {
		return fmt.Errorf("version %d", t.Version)
	}
	seen := map[string]string{}
	names := map[string]bool{}
	for _, h := range t.Hosts {
		if names[h.Name] {
			return fmt.Errorf("two hosts named %q", h.Name)
		}
		names[h.Name] = true
		for _, r := range h.Roles {
			if !slices.Contains(allRoles, r) {
				return fmt.Errorf("unknown role %q", r)
			}
			if other, twice := seen[r]; twice {
				return fmt.Errorf("role %s on %s and on %s", r, other, h.Name)
			}
			seen[r] = h.Name
		}
		if slices.Contains(h.Roles, roleCDS) || slices.Contains(h.Roles, roleSource) ||
			slices.Contains(h.Roles, roleHighGateway) || slices.Contains(h.Roles, roleLowGateway) {
			for _, r := range []string{roleCDS, roleSource, roleHighGateway, roleLowGateway} {
				if !slices.Contains(h.Roles, r) {
					return fmt.Errorf("%s is not with the other roles that share the spool", r)
				}
			}
		}
	}
	for _, r := range allRoles {
		if _, ok := seen[r]; !ok {
			return fmt.Errorf("role %s is on no host", r)
		}
	}
	if len(t.Connections) != 4 {
		return fmt.Errorf("%d connections, want the four", len(t.Connections))
	}
	for _, c := range theFourConnections {
		if !slices.Contains(t.Connections, c) {
			return fmt.Errorf("connection %v is missing", c)
		}
	}
	if len(t.Hosts) > 1 && len(t.Drops) == 0 {
		return errors.New("more than one host and no drops")
	}
	var listens []string
	for _, role := range []string{roleHighDrop, roleLowDrop} {
		d, ok := t.Drops[role]
		if !ok {
			return fmt.Errorf("no entry for %s", role)
		}
		addr, err := netip.ParseAddr(d.Listen.Address)
		if err != nil || !addr.Is4() {
			return fmt.Errorf("%s: listen address %q is not IPv4", role, d.Listen.Address)
		}
		if !addr.IsLoopback() {
			return fmt.Errorf("%s: listen address %s is not in 127.0.0.0/8", role, addr)
		}
		peer, err := netip.ParseAddr(d.Peer.Host)
		if err != nil || !peer.IsLoopback() {
			return fmt.Errorf("%s: peer host %q is not an address in 127.0.0.0/8", role, d.Peer.Host)
		}
		for _, p := range []int{d.Listen.Port, d.Peer.Port} {
			if p < 1024 || p > 65535 {
				return fmt.Errorf("%s: port %d", role, p)
			}
		}
		listens = append(listens, d.Listen.Address)
	}
	if len(t.Drops) != 2 {
		return errors.New("an entry that is not a drop")
	}
	if listens[0] == listens[1] {
		return errors.New("both drops listen on one address")
	}
	if t.Drops[roleHighDrop].Peer.Host == t.Drops[roleLowDrop].Peer.Host &&
		t.Drops[roleHighDrop].Peer.Port == t.Drops[roleLowDrop].Peer.Port {
		return errors.New("both drops have one peer")
	}
	return nil
}

// hostOf is the name of the host a role is on.
func (t topology) hostOf(role string) string {
	for _, h := range t.Hosts {
		if slices.Contains(h.Roles, role) {
			return h.Name
		}
	}
	return ""
}

func (e endpoint) listen() string { return net.JoinHostPort(e.Address, strconv.Itoa(e.Port)) }
func (e endpoint) peer() string   { return net.JoinHostPort(e.Host, strconv.Itoa(e.Port)) }

// The hosts of the test deployment: one for CONTROL, one for CDS, SOURCE and the
// two gateways, which stay together (docs/MULTIHOST.md section 1), and one for
// each drop.
const (
	hostControl  = "control-host"
	hostTransfer = "transfer-host"
	hostHigh     = "high-drop-host"
	hostLow      = "low-drop-host"
)

// The loopback address of each drop, in 127.0.0.0/8 and not 127.0.0.1, which
// nothing listens on.
const (
	addressHigh = "127.20.0.11"
	addressLow  = "127.20.0.12"
)

const clockNote = "a test: the system clock of the machine the test runs on"

// newTopology is the three-host layout of docs/MULTIHOST.md with the drops at
// the ports.
func newTopology(highPort, lowPort int) topology {
	return topology{
		Version: 1, Name: "stp-loopback",
		Hosts: []hostEntry{
			{hostControl, []string{roleControl}, clockNote},
			{hostTransfer, []string{roleSource, roleCDS, roleHighGateway, roleLowGateway}, clockNote},
			{hostHigh, []string{roleHighDrop}, clockNote},
			{hostLow, []string{roleLowDrop}, clockNote},
		},
		Drops: map[string]dropEntry{
			roleHighDrop: {Listen: endpoint{Address: addressHigh, Port: highPort}, Peer: endpoint{Host: addressHigh, Port: highPort}},
			roleLowDrop:  {Listen: endpoint{Address: addressLow, Port: lowPort}, Peer: endpoint{Host: addressLow, Port: lowPort}},
		},
		Connections: slices.Clone(theFourConnections),
	}
}

// freePort returns a port nothing listens on at the address, which the kernel
// chose.
func freePort(t testing.TB, address string) int {
	t.Helper()
	l, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", net.JoinHostPort(address, "0"))
	if err != nil {
		t.Fatalf("preparing the test: no loopback address %s (Linux answers all of 127.0.0.0/8): %v", address, err)
	}
	port := l.Addr().(*net.TCPAddr).Port //nolint:forcetypeassert // A TCP listener.
	if err := l.Close(); err != nil {
		t.Fatalf("preparing the test: %v", err)
	}
	return port
}

// writeTopology writes the file and reads it back, as every program of a host
// would: what the test uses is what the file says.
func writeTopology(t testing.TB, dir string, in topology) (string, topology) {
	t.Helper()
	data, err := json.MarshalIndent(in, "", "  ")
	if err != nil {
		t.Fatalf("preparing the test: %v", err)
	}
	path := filepath.Join(dir, "topology.json")
	if err := os.WriteFile(path, append(data, '\n'), 0o600); err != nil {
		t.Fatalf("preparing the test: %v", err)
	}
	onDisk, err := os.ReadFile(path) //nolint:gosec // The file just written.
	if err != nil {
		t.Fatalf("preparing the test: %v", err)
	}
	out, err := readTopology(onDisk)
	if err != nil {
		t.Fatalf("preparing the test: the topology file is refused: %v", err)
	}
	return path, out
}

// TestTopologyOfTheTestsIsAccepted: the layout every other test runs on passes
// the reader, and puts each role on one host.
func TestTopologyOfTheTestsIsAccepted(t *testing.T) {
	t.Parallel()
	in := newTopology(41001, 41002)
	data, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	got, err := readTopology(data)
	if err != nil {
		t.Fatalf("the layout of the tests is refused: %v", err)
	}
	for _, r := range allRoles {
		if got.hostOf(r) == "" {
			t.Errorf("role %s is on no host", r)
		}
	}
	if got.hostOf(roleHighDrop) == got.hostOf(roleLowDrop) {
		t.Error("the drops share a host")
	}
	if got.hostOf(roleHighGateway) != got.hostOf(roleLowGateway) || got.hostOf(roleSource) != got.hostOf(roleCDS) ||
		got.hostOf(roleSource) != got.hostOf(roleHighGateway) {
		t.Error("CDS, SOURCE and the gateways are apart")
	}
}

// TestTopologyIsRefusedWhenItBreaksARule: the reader refuses what the rules of
// docs/MULTIHOST.md section 4 and the test's own loopback rule refuse, so that
// a deployment never starts from a file the contract forbids.
func TestTopologyIsRefusedWhenItBreaksARule(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name   string
		change func(*topology)
	}{
		{"a HIGH gateway pointed at the LOW drop", func(x *topology) {
			x.Connections[0] = connection{roleHighGateway, roleLowDrop}
		}},
		{"a LOW gateway pointed at the HIGH drop", func(x *topology) {
			x.Connections[1] = connection{roleLowGateway, roleHighDrop}
		}},
		{"a fifth connection", func(x *topology) {
			x.Connections = append(x.Connections, connection{roleControl, roleLowDrop})
		}},
		{"a role on two hosts", func(x *topology) { x.Hosts[0].Roles = append(x.Hosts[0].Roles, roleHighDrop) }},
		{"a role on no host", func(x *topology) { x.Hosts[3].Roles = []string{} }},
		{"an unknown role", func(x *topology) { x.Hosts[0].Roles = append(x.Hosts[0].Roles, "OPENER") }},
		{"a gateway apart from the spool roles", func(x *topology) {
			x.Hosts[1].Roles = []string{roleSource, roleCDS, roleHighGateway}
			x.Hosts[0].Roles = []string{roleControl, roleLowGateway}
		}},
		{"two hosts with one name", func(x *topology) { x.Hosts[3].Name = x.Hosts[2].Name }},
		{"more than one host and no drops", func(x *topology) { x.Drops = nil }},
		{"a drop that listens outside 127.0.0.0/8", func(x *topology) {
			d := x.Drops[roleHighDrop]
			d.Listen.Address = "192.0.2.10"
			x.Drops[roleHighDrop] = d
		}},
		{"a peer outside 127.0.0.0/8", func(x *topology) {
			d := x.Drops[roleLowDrop]
			d.Peer.Host = "198.51.100.10"
			x.Drops[roleLowDrop] = d
		}},
		{"both drops on one address", func(x *topology) {
			d := x.Drops[roleLowDrop]
			d.Listen.Address = addressHigh
			x.Drops[roleLowDrop] = d
		}},
		{"a port below 1024", func(x *topology) {
			d := x.Drops[roleLowDrop]
			d.Listen.Port = 443
			x.Drops[roleLowDrop] = d
		}},
		{"another version", func(x *topology) { x.Version = 2 }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			in := newTopology(41001, 41002)
			in.Hosts = slices.Clone(in.Hosts)
			for i := range in.Hosts {
				in.Hosts[i].Roles = slices.Clone(in.Hosts[i].Roles)
			}
			c.change(&in)
			data, err := json.Marshal(in)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := readTopology(data); err == nil {
				t.Fatalf("the reader accepted %s", c.name)
			}
		})
	}
}

// TestTopologyIsRefusedWhenItIsNotOneKnownObject: a member the file does not
// define, more than one object, and a file over the limit are each refused.
func TestTopologyIsRefusedWhenItIsNotOneKnownObject(t *testing.T) {
	t.Parallel()
	good, err := json.Marshal(newTopology(41001, 41002))
	if err != nil {
		t.Fatal(err)
	}
	extra := append(slices.Clone(good[:len(good)-1]), []byte(`,"interface":"eth0"}`)...)
	for name, data := range map[string][]byte{
		"an unknown member":    extra,
		"two objects":          append(slices.Clone(good), good...),
		"not an object":        []byte(`[]`),
		"a file over 65536":    append(slices.Clone(good), bytes.Repeat([]byte(" "), maxTopologyBytes)...),
		"an empty file":        nil,
		"an unknown host key":  []byte(strings.Replace(string(good), `"clock_source"`, `"clock"`, 1)),
		"a port that is a str": []byte(strings.Replace(string(good), `"port":`, `"port":"`, 1)),
	} {
		if _, err := readTopology(data); err == nil {
			t.Errorf("the reader accepted %s", name)
		}
	}
}
