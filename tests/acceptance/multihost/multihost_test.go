package multihost

import (
	"net"
	"net/http"
	"strconv"
	"testing"
	"time"

	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/judge"
	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/netkit"
)

const (
	awaiting   = "AWAITING_RECEIPT"
	reconciled = "RECONCILED"
)

// TestEachRoleIsOnItsOwnAddress: each drop is where the loader says the topology
// file puts it, on its own address of 127.0.0.0/8, and the port of one drop is
// not open at the address of the other or at an address no program listens on.
// Only addresses that the test owns are dialled: not 127.0.0.1, where another
// process may hold any port number.
func TestEachRoleIsOnItsOwnAddress(t *testing.T) {
	s := newSite(t)
	highDrop, lowDrop := s.topo.Drops[roleHighDrop], s.topo.Drops[roleLowDrop]
	hostPort := func(address string, port int) string { return net.JoinHostPort(address, strconv.Itoa(port)) }
	s.acceptsConnection("HIGH-DROP at its address", highDrop.Listen.hostPort())
	s.acceptsConnection("LOW-DROP at its address", lowDrop.Listen.hostPort())
	s.refusesConnection("HIGH-DROP's port at LOW-DROP's address", hostPort(lowDrop.Listen.Host, highDrop.Listen.Port))
	s.refusesConnection("LOW-DROP's port at HIGH-DROP's address", hostPort(highDrop.Listen.Host, lowDrop.Listen.Port))
	s.refusesConnection("HIGH-DROP's port at an address of the test with no program", hostPort(addressNobody, highDrop.Listen.Port))
	s.refusesConnection("LOW-DROP's port at an address of the test with no program", hostPort(addressNobody, lowDrop.Listen.Port))
	if highDrop.Listen.Host == lowDrop.Listen.Host {
		t.Fatalf("both drops are at %s", highDrop.Listen.Host)
	}
}

// TestGatewayAndControlLegsWorkWithPinnedMutualTLS: a HIGH transfer and a LOW
// transfer go from CONTROL's authorization through SOURCE and the CDS to a
// gateway and over pinned mutual TLS to the drop of their route. CONTROL then
// asks HIGH-DROP over its own leg for the receipts. Nothing is called
// delivered until CONTROL has imported the HIGH receipt and shows RECONCILED.
func TestGatewayAndControlLegsWorkWithPinnedMutualTLS(t *testing.T) {
	s := newSite(t)
	h, hp := s.transfer("HIGH transfer", high)
	l, lp := s.transfer("LOW transfer", low)
	s.controlStatus("before any gateway ran", map[string]string{h.id: "HIGH:" + awaiting, l.id: "LOW:" + awaiting})

	s.gatewayRun("HIGH gateway to HIGH-DROP", high, s.legit(roleHighGateway),
		outcome{received: []parcel{hp}, acknowledged: []parcel{hp}})
	s.gatewayRun("LOW gateway to LOW-DROP", low, s.legit(roleLowGateway),
		outcome{received: []parcel{lp}, acknowledged: []parcel{lp}})

	// A drop's acknowledgement is its word and not a receipt CONTROL has
	// verified: CONTROL still shows both transfers awaiting one.
	s.controlStatus("after both uploads", map[string]string{h.id: "HIGH:" + awaiting, l.id: "LOW:" + awaiting})

	if got := len(s.receipts(s.high)); got != 1 {
		t.Fatalf("HIGH-DROP signed %d receipts, want 1", got)
	}
	if got := len(s.receipts(s.low)); got != 1 {
		t.Fatalf("LOW-DROP signed %d receipts, want 1", got)
	}

	// CONTROL asks HIGH-DROP, which holds only the HIGH transfer. sync writes
	// into its inbox and import takes the receipt into CONTROL's own state.
	st := s.newSyncState()
	sync := s.syncRun("CONTROL to HIGH-DROP", st, s.legit(roleControl))
	if sync.Status != judge.Accepted || len(asSlice(sync.Line["refused"])) != 0 || len(asSlice(sync.Line["accepted"])) != 1 {
		t.Fatalf("CONTROL's sync: exit status %d with line %v, want one receipt accepted and none refused", sync.Status, sync.Line)
	}
	s.controlStatus("after sync, before import", map[string]string{h.id: "HIGH:" + awaiting, l.id: "LOW:" + awaiting})
	imp := s.importRun("import", st)
	if imp.Status != judge.Accepted || len(asSlice(imp.Line["refused"])) != 0 {
		t.Fatalf("CONTROL's import: exit status %d with line %v", imp.Status, imp.Line)
	}
	s.controlStatus("after import", map[string]string{h.id: "HIGH:" + reconciled, l.id: "LOW:" + awaiting})
}

// TestWrongPinIsRefusedAndLeavesNothingBehind: a certificate that chains to the
// right authority, has the right names and is not the pinned one is refused at
// each leg, on either side of the connection, and no drop holds anything of the
// transfer. The package is still queued: the same gateway sends it once it has
// the pinned certificate.
func TestWrongPinIsRefusedAndLeavesNothingBehind(t *testing.T) {
	s := newSite(t)
	h, hp := s.transfer("HIGH transfer", high)

	// A second server for HIGH-DROP's address that shows a certificate of the
	// same names, issued by the same authority, which no client has pinned.
	other := dropCertificate(t, s.ca, s.topo.Drops[roleHighDrop].Peer.Host, netkit.HighDropName)
	entry := s.topo.Drops[roleHighDrop]
	entry.Listen.Port = s.ports.reserve(entry.Listen.Host)
	entry.Peer.Port = entry.Listen.Port
	impostor := s.startDrop(roleHighDrop, entry, other, "-impostor")
	toImpostor := target{impostor.url, s.serverHigh, s.roles.gatewayHigh}

	s.gatewayRun("gateway pinned to another certificate", high, toImpostor,
		outcome{received: []parcel{hp}, pending: []parcel{hp}, pendingCode: "SERVER_UNTRUSTED"})
	s.holdsNothing("after the gateway refused the server's certificate", impostor)
	s.holdsNothing("after the gateway refused the server's certificate", s.high)

	// CONTROL, pinned to the same wrong certificate, accepts nothing from it.
	st := s.newSyncState()
	unchanged := judge.Unchanged(t, s.controlState, st.inbox)
	if err := s.syncRun("CONTROL pinned to another certificate", st, toImpostor).RefusesWith("SERVER_UNTRUSTED"); err != nil {
		t.Fatalf("sync: %v", err)
	}
	unchanged("a sync that refused the server's certificate")

	// The drop's side: a gateway certificate that is not one the drop was given.
	stranger := s.ca.Client(t, "gateway-high", withURI(t, uriHigh))
	s.gatewayRun("gateway with a certificate the drop does not pin", high,
		target{s.high.url, s.serverHigh, stranger},
		outcome{pending: []parcel{hp}, pendingCode: "SERVER_UNAVAILABLE"})
	s.holdsNothing("after the drop refused the gateway's certificate", s.high)
	// A management certificate the drop does not pin is no better for CONTROL.
	strangerManagement := s.ca.Client(t, "management-high", withURI(t, uriHigh))
	st = s.newSyncState()
	if err := s.syncRun("CONTROL with a certificate the drop does not pin", st,
		target{s.high.url, s.serverHigh, strangerManagement}).RefusesWith("SERVER_UNAVAILABLE"); err != nil {
		t.Fatalf("sync: %v", err)
	}
	s.controlStatus("after the refusals", map[string]string{h.id: "HIGH:" + awaiting})

	// The pinned certificates work, on the same queue: nothing was lost or sent.
	s.gatewayRun("the pinned certificates", high, s.legit(roleHighGateway), outcome{acknowledged: []parcel{hp}})
	if got := len(s.receipts(s.high)); got != 1 {
		t.Fatalf("HIGH-DROP signed %d receipts, want 1", got)
	}
	s.holdsNothing("the impostor's drop, at the end", impostor)
}

// TestWrongNameIsRefusedAndLeavesNothingBehind: a pinned certificate that does
// not name the address the client was told, or that names the other drop, is
// refused: by the client at the connection, and by the drop at its start.
func TestWrongNameIsRefusedAndLeavesNothingBehind(t *testing.T) {
	s := newSite(t)
	h, hp := s.transfer("HIGH transfer", high)

	// The certificate is pinned and chains to the authority and names HIGH-DROP,
	// but it holds another address than the one in the URL.
	elsewhere := dropCertificate(t, s.ca, addressNobody, netkit.HighDropName)
	entry := s.topo.Drops[roleHighDrop]
	entry.Listen.Port = s.ports.reserve(entry.Listen.Host)
	entry.Peer.Port = entry.Listen.Port
	wrongAddress := s.startDrop(roleHighDrop, entry, elsewhere, "-wrong-address")
	to := target{wrongAddress.url, elsewhere, s.roles.gatewayHigh}
	s.gatewayRun("a certificate for another address", high, to,
		outcome{received: []parcel{hp}, pending: []parcel{hp}, pendingCode: "SERVER_UNTRUSTED"})
	s.holdsNothing("after the gateway refused the name", wrongAddress)
	st := s.newSyncState()
	if err := s.syncRun("CONTROL, a certificate for another address", st,
		target{wrongAddress.url, elsewhere, s.roles.managementHigh}).RefusesWith("SERVER_UNTRUSTED"); err != nil {
		t.Fatalf("sync: %v", err)
	}

	// The same pinned certificate at the right address is accepted, so that the
	// refusal above was the name and nothing else.
	s.gatewayRun("the right address", high, s.legit(roleHighGateway), outcome{acknowledged: []parcel{hp}})

	// A drop that names the other drop does not start, and listens nowhere.
	highHost := s.topo.Drops[roleHighDrop].Listen.Host
	for name, cert := range map[string]netkit.Identity{
		"a HIGH-DROP certificate that names LOW-DROP": s.ca.Server(t, netkit.OnlyAddress(highHost), netkit.Names(netkit.LowDropName)),
		"a HIGH-DROP certificate that names both":     s.ca.Server(t, netkit.OnlyAddress(highHost), netkit.Names(netkit.HighDropName, netkit.LowDropName)),
		"a HIGH-DROP certificate that names neither":  s.ca.Server(t, netkit.OnlyAddress(highHost)),
	} {
		// A port that nothing of the tests binds: the refusing program does not
		// listen, and no other program is ever given this number.
		port := s.ports.reserve(highHost)
		r := s.run(name, s.receiver, "serve", "--appliance", s.file("drop-high"), "--signing-key", s.file("high-seed"),
			"--state", s.dir(hostHigh, "refused-state"+strconv.Itoa(port)),
			"--listen", net.JoinHostPort(highHost, strconv.Itoa(port)),
			"--tls-cert", s.cert(hostHigh, cert), "--tls-key", s.key(hostHigh, cert),
			"--client-ca", s.write(hostHigh, "ca.pem", s.ca.PEM),
			"--gateway-cert", s.cert(hostHigh, s.roles.gatewayHigh),
			"--management-cert", s.cert(hostHigh, s.roles.managementHigh),
			"--promotion-cert", s.cert(hostHigh, s.roles.promotion))
		if err := r.RefusesWith("CONFIG_INVALID"); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		s.refusesConnection(name, net.JoinHostPort(highHost, strconv.Itoa(port)))
	}
	s.controlStatus("at the end", map[string]string{h.id: "HIGH:" + awaiting})
}

// TestHighTransferOfferedToLowPathIsRefused: a HIGH transfer is never sent by a
// LOW path. The LOW gateway, handed a HIGH package in its spool, quarantines it
// as WRONG_ROUTE and sends nothing of it; the HIGH gateway does the same with a
// LOW package. Each drop holds only the receipt of the transfer of its own route.
func TestHighTransferOfferedToLowPathIsRefused(t *testing.T) {
	s := newSite(t)
	h, hp := s.transfer("HIGH transfer", high)
	l, lp := s.transfer("LOW transfer", low)

	// The LOW gateway is handed the HIGH package, and the HIGH gateway the LOW one.
	s.mustPrepare(copyFile(hp.path, s.lowSpool+"/"+hp.id+".pkg"))
	s.mustPrepare(copyFile(lp.path, s.highSpool+"/"+lp.id+".pkg"))
	s.gatewayRun("the LOW gateway offered a HIGH package", low, s.legit(roleLowGateway),
		outcome{received: []parcel{lp}, acknowledged: []parcel{lp}, quarantined: []parcel{hp}, quarantineCode: "WRONG_ROUTE"})
	s.gatewayRun("the HIGH gateway offered a LOW package", high, s.legit(roleHighGateway),
		outcome{received: []parcel{hp}, acknowledged: []parcel{hp}, quarantined: []parcel{lp}, quarantineCode: "WRONG_ROUTE"})
	if got := len(s.receipts(s.low)); got != 1 {
		t.Fatalf("LOW-DROP signed %d receipts, want only the LOW transfer's", got)
	}
	if got := len(s.receipts(s.high)); got != 1 {
		t.Fatalf("HIGH-DROP signed %d receipts, want only the HIGH transfer's", got)
	}
	s.controlStatus("after the quarantines", map[string]string{h.id: "HIGH:" + awaiting, l.id: "LOW:" + awaiting})
}

// TestHighTransferPointedAtLowDropIsRefused is the route of the wrong leg: a
// second HIGH transfer whose gateway is given LOW-DROP's address and
// certificates, and then the package itself offered at LOW-DROP by the LOW
// gateway's identity.
func TestHighTransferPointedAtLowDropIsRefused(t *testing.T) {
	s := newSite(t)
	h, hp := s.transfer("HIGH transfer", high)

	// Every certificate of LOW-DROP is pinned, and its URL is the right one for
	// LOW-DROP; only the route is wrong.
	toLow := target{s.low.url, s.serverLow, s.roles.gatewayHigh}
	s.gatewayRun("a HIGH gateway pointed at LOW-DROP", high, toLow,
		outcome{received: []parcel{hp}, pending: []parcel{hp}, pendingCode: "SERVER_UNTRUSTED"})
	s.holdsNothing("after a HIGH gateway was pointed at LOW-DROP", s.low)
	s.holdsNothing("after a HIGH gateway was pointed at LOW-DROP", s.high)

	// CONTROL asks HIGH-DROP, so a sync at LOW-DROP's address is the same fault.
	st := s.newSyncState()
	if err := s.syncRun("CONTROL pointed at LOW-DROP", st,
		target{s.low.url, s.serverLow, s.roles.managementHigh}).RefusesWith("SERVER_UNTRUSTED"); err != nil {
		t.Fatalf("sync: %v", err)
	}

	// A LOW gateway pointed at HIGH-DROP, with a LOW package queued, is the
	// reverse and is refused alike.
	l, lp := s.transfer("LOW transfer", low)
	s.gatewayRun("a LOW gateway pointed at HIGH-DROP", low, target{s.high.url, s.serverHigh, s.roles.gatewayLow},
		outcome{received: []parcel{lp}, pending: []parcel{lp}, pendingCode: "SERVER_UNTRUSTED"})
	s.holdsNothing("after a LOW gateway was pointed at HIGH-DROP", s.high)

	// The package itself, offered at LOW-DROP by the identity that LOW-DROP does
	// pin for gateways: a route is a property of the package, so the drop
	// refuses it and keeps nothing.
	status, body, err := s.ask(s.low, s.roles.gatewayLow, http.MethodPost, "/v1/ingest/direct", "application/octet-stream", hp.body)
	if err != nil || status != http.StatusUnprocessableEntity || string(body) != `{"code":"WRONG_ROUTE"}` {
		t.Fatalf("a HIGH package offered at LOW-DROP: status %d, %q, %v; want 422 WRONG_ROUTE", status, body, err)
	}
	// LOW-DROP reached the package, refused it and audited the refusal: one
	// record, and no package, receipt or outbox entry.
	s.holdsNothingBesidesAudit("after a HIGH package was offered at LOW-DROP", s.low, 1)
	s.holdsNothing("after a HIGH package was offered at LOW-DROP", s.high)
	s.controlStatus("at the end", map[string]string{h.id: "HIGH:" + awaiting, l.id: "LOW:" + awaiting})
}

// TestExpiredAuthorizationIsRefusedAndLeavesNothingBehind: an authorization
// whose time ended is refused by SOURCE, before anything is recorded or written
// to the CDS, and no drop hears of it. A fresh authorization is then carried to
// its drop, so the refusal was the time and nothing else.
func TestExpiredAuthorizationIsRefusedAndLeavesNothingBehind(t *testing.T) {
	s := newSite(t)
	now := uint64(time.Now().Unix()) //nolint:gosec // The clock is after 1970.
	states := map[string]string{}
	for _, route := range []string{high, low} {
		expired := s.issue("an authorization issued two hours ago", route, now-7200, validity)
		states[expired.id] = route + ":" + awaiting
		unchanged := judge.Unchanged(t, s.sourceState, s.ingress, s.highSpool, s.lowSpool)
		if err := s.send("SOURCE offered an expired "+route+" authorization", expired, now).RefusesWith("EXPIRED"); err != nil {
			t.Fatalf("%s: %v", route, err)
		}
		unchanged("SOURCE refusing an expired " + route + " authorization")
		s.controlStatus("after the expired "+route+" authorization", states)
		s.holdsNothing("after the expired "+route+" authorization", s.high)
		s.holdsNothing("after the expired "+route+" authorization", s.low)
	}

	h, hp := s.transfer("fresh HIGH", high)
	s.gatewayRun("a fresh HIGH transfer", high, s.legit(roleHighGateway), outcome{received: []parcel{hp}, acknowledged: []parcel{hp}})
	if got := len(s.receipts(s.high)); got != 1 {
		t.Fatalf("HIGH-DROP signed %d receipts, want only the fresh transfer's", got)
	}
	s.holdsNothing("after only a HIGH transfer", s.low)
	states[h.id] = "HIGH:" + awaiting
	s.controlStatus("at the end", states)
}

// TestWrongPinAtLowDropIsRefusedAndLeavesNothingBehind is the wrong pin at the
// other drop: a certificate that chains to the authority and is not one LOW-DROP
// pins, for either role, fails the handshake, and LOW-DROP keeps nothing, writes
// no audit record (the connection never reaches the program's handler) and
// still takes the pinned gateway's upload afterwards.
func TestWrongPinAtLowDropIsRefusedAndLeavesNothingBehind(t *testing.T) {
	s := newSite(t)
	_, lp := s.transfer("LOW transfer", low)
	uris := withURI(t, uriLow)
	for _, c := range []struct {
		name   string
		who    netkit.Identity
		method string
		target string
		body   []byte
	}{
		{"the HIGH gateway's certificate", s.roles.gatewayHigh, http.MethodPost, "/v1/ingest/direct", lp.body},
		{"the HIGH management certificate", s.roles.managementHigh, http.MethodGet, "/v1/receipts", nil},
		{"a gateway certificate LOW-DROP does not pin", s.ca.Client(t, "gateway-low", uris), http.MethodPost, "/v1/ingest/direct", lp.body},
		{"a management certificate LOW-DROP does not pin", s.ca.Client(t, "management-low", uris), http.MethodGet, "/v1/receipts", nil},
	} {
		contentType := ""
		if c.body != nil {
			contentType = "application/octet-stream"
		}
		if status, body, err := s.ask(s.low, c.who, c.method, c.target, contentType, c.body); err == nil {
			t.Fatalf("LOW-DROP answered %s with status %d, %q: the handshake was to fail", c.name, status, body)
		}
		s.holdsNothing("after the handshake with "+c.name, s.low)
		s.holdsNothing("after the handshake with "+c.name, s.high)
	}
	s.gatewayRun("the pinned certificates", low, s.legit(roleLowGateway), outcome{received: []parcel{lp}, acknowledged: []parcel{lp}})
	if got := len(s.receipts(s.low)); got != 1 {
		t.Fatalf("LOW-DROP signed %d receipts, want 1", got)
	}
}
