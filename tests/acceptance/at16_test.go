package acceptance

import (
	"cmp"
	"slices"
	"strconv"
	"testing"

	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/judge"
	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/netkit"
	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/records"
)

// Test_AT_16: through a cloud outage the gateway keeps a persistent queue
// (docs/ACCEPTANCE.md section 6.3). A queued package gets exactly one attempt a
// run and stays queued on every answer but the two exact ones; nothing is sent
// to a server the gateway cannot authenticate, or after a redirect. When the
// receiver is back, each package arrives once.
//
// The choices of section 6.3 and of the test mTLS are provisional
// (docs/requests/T-005.md, items 1, 2 and 5).
func Test_AT_16(t *testing.T) {
	t.Parallel()
	at16(t, judge.Build(t, gatewayPackage))
}

func at16(t testing.TB, prog judge.Program) {
	outage(t, prog)
	untrustedServers(t, prog, records.HighGateway)
	misnamedServers(t, prog, records.HighGateway)
	misnamedServers(t, prog, records.LowGateway)
	doubtfulAnswers(t, prog)
	answersThatHold(t, prog)
}

// byID returns the packages in ascending order of transfer id, the order of
// their attempts.
func byID(packs ...pack) []pack {
	out := slices.Clone(packs)
	slices.SortFunc(out, func(a, b pack) int { return cmp.Compare(a.id(), b.id()) })
	return out
}

// outage: the receiver is away in every way it can be, and then back.
func outage(t testing.TB, prog judge.Program) {
	t.Helper()
	b := newGatewayBench(t, prog, records.HighGateway)
	b.accepted("the accepted case")
	// Three packages, which arrive in descending order of their ids.
	packs := byID(b.own("outage one"), b.own("outage two"), b.own("outage three"))
	lowest, middle, highest := packs[0], packs[1], packs[2]

	// The receiver reads each upload and closes the connection.
	b.drop.behave(drops)
	b.send(highest)
	b.run("the receiver closes the connection", b.drop, report{
		received: []pack{highest}, pending: pendingAll("SERVER_UNAVAILABLE", highest),
	})
	b.uploads("the receiver closes the connection: one attempt", b.drop, highest)
	b.holdsModel("the receiver closes the connection")
	b.send(middle)
	b.run("a second package during the outage", b.drop, report{
		received: []pack{middle}, pending: pendingAll("SERVER_UNAVAILABLE", middle, highest),
	})
	b.uploads("a second package during the outage: one attempt each", b.drop, middle, highest)
	b.send(lowest)
	hanging := b.newDrop(netkit.ServerConfig{Hangup: true})
	b.run("the receiver closes every connection at once", hanging, report{
		received: []pack{lowest}, pending: pendingAll("SERVER_UNAVAILABLE", packs...),
	})
	hanging.server.Silent(t, "the receiver closes every connection at once")
	away := peer(netkit.RefusedURL(t), b.ca, b.server, b.client)
	b.runWith("nothing listens", b.gatewayFlags(away), report{pending: pendingAll("SERVER_UNAVAILABLE", packs...)})
	b.drop.behave(answering(func(string, string) netkit.Answer {
		return answer(503, json, `{"code":"UNAVAILABLE"}`)
	}))
	b.run("the receiver answers 503", b.drop, report{pending: pendingAll("NOT_ACKNOWLEDGED", packs...)})
	b.uploads("the receiver answers 503: one attempt each", b.drop, packs...)
	b.holdsModel("after the outage runs")

	// The receiver is back: every queued package arrives, once, in order.
	b.drop.behave(b.drop.collects)
	b.run("the receiver is back", b.drop, report{acknowledged: []coded{
		{lowest, records.Collected}, {middle, records.Collected}, {highest, records.Collected},
	}})
	b.uploads("the receiver is back", b.drop, packs...)
	b.nothing("after the outage")
	b.holdsModel("after the outage")

	// One answer for each package, in one run.
	three := byID(b.own("mixed one"), b.own("mixed two"), b.own("mixed three"))
	b.drop.behave(answering(func(id, digest string) netkit.Answer {
		switch id {
		case three[0].id():
			return answer(503, json, `{"code":"UNAVAILABLE"}`)
		case three[1].id():
			return answer(409, json, result(records.Quarantined, id, digest, `"code":"CONFLICT"`))
		}
		return answer(200, json, result(records.Collected, id, digest))
	}))
	for _, p := range three {
		b.send(p)
	}
	b.run("three answers in one run", b.drop, report{
		received:     three,
		pending:      pendingAll("NOT_ACKNOWLEDGED", three[0]),
		held:         []coded{{three[1], "CONFLICT"}},
		acknowledged: []coded{{three[2], records.Collected}},
	})
	b.uploads("three answers in one run", b.drop, three...)
	b.drop.behave(b.drop.collects)
	b.run("the pending one alone is sent again", b.drop, report{
		acknowledged: []coded{{three[0], records.Collected}},
	})
	b.uploads("the pending one alone is sent again", b.drop, three[0])
	b.holdsModel("at the end of the outage cases")

	// The same at a LOW gateway.
	lowGateway := newGatewayBench(t, prog, records.LowGateway)
	waiting := lowGateway.own("LOW outage")
	lowGateway.drop.behave(drops)
	lowGateway.send(waiting)
	lowGateway.run("LOW: the receiver closes the connection", lowGateway.drop, report{
		received: []pack{waiting}, pending: pendingAll("SERVER_UNAVAILABLE", waiting),
	})
	lowGateway.uploads("LOW: the receiver closes the connection", lowGateway.drop, waiting)
	lowGateway.drop.behave(lowGateway.drop.collects)
	lowGateway.run("LOW: the receiver is back", lowGateway.drop, report{
		acknowledged: []coded{{waiting, records.Collected}},
	})
	lowGateway.uploads("LOW: the receiver is back", lowGateway.drop, waiting)
	lowGateway.nothing("LOW: after the outage")
}

// badServer is a server the gateway must send nothing to.
type badServer struct {
	label, code string
	// drop is the server, and flags how the gateway is told of it.
	drop  *judgeDrop
	flags [][2]string
}

// serversNotToBeTrusted are the servers of section 5.1 that a client sends no
// HTTP byte, each as the gateway is told of it.
func (b *gatewayBench) serversNotToBeTrusted() []badServer {
	b.t.Helper()
	var out []badServer
	add := func(label, code string, d *judgeDrop, p peerFlags, extra ...[2]string) {
		out = append(out, badServer{label, code, d, b.gatewayFlags(p, extra...)})
	}
	start := func(identity netkit.Identity) *judgeDrop {
		return b.newDrop(netkit.ServerConfig{Identity: identity})
	}
	// A certificate the CA issued for the address, but not the one given.
	named := netkit.Names(b.dropName())
	another := start(b.ca.Server(b.t, named))
	add("another certificate of the CA than --server-cert", "SERVER_UNTRUSTED", another,
		peer(another.server.URL, b.ca, b.server, b.client))
	// The very certificate given, which something else is wrong with.
	elsewhere := netkit.NewAuthority(b.t, "another CA")
	foreign := start(elsewhere.Server(b.t, named))
	add("--server-cert not issued by --server-ca", "SERVER_UNTRUSTED", foreign,
		peer(foreign.server.URL, b.ca, foreign.identity, b.client))
	host := start(b.ca.Server(b.t, named, netkit.OnlyAddress("127.0.0.2")))
	add("--server-cert for another address", "SERVER_UNTRUSTED", host,
		peer(host.server.URL, b.ca, host.identity, b.client))
	expired := start(b.ca.Server(b.t, named, netkit.Expired()))
	asGiven := peer(expired.server.URL, b.ca, expired.identity, b.client)
	add("an expired --server-cert", "SERVER_UNTRUSTED", expired, asGiven)
	// The certificate was valid from two days ago until an hour ago: --now does
	// not reach TLS.
	add("an expired --server-cert, with --now inside its validity", "SERVER_UNTRUSTED", expired, asGiven,
		[2]string{"--now", decimal(wallClock() - 24*3600)})
	old := b.newDrop(netkit.ServerConfig{OldTLS: true})
	add("a server that offers at most TLS 1.2", "SERVER_UNAVAILABLE", old, b.to(old))
	return out
}

func untrustedServers(t testing.TB, prog judge.Program, role string) {
	t.Helper()
	b := newGatewayBench(t, prog, role)
	b.accepted("before the untrusted servers")
	for _, s := range b.serversNotToBeTrusted() {
		p := b.own(s.label)
		b.send(p)
		b.runWith(s.label, s.flags, report{received: []pack{p}, pending: pendingAll(s.code, p)})
		s.drop.server.Silent(t, s.label)
		b.holdsModel(s.label)
		label := s.label + ": then the right server"
		b.run(label, b.drop, report{acknowledged: []coded{{p, records.Collected}}})
		b.uploads(label, b.drop, p)
		b.nothing(label)
		s.drop.server.Silent(t, label+": nothing took another route")
	}
	b.holdsModel("after the untrusted servers")
}

// misnamedServers: the very certificate the gateway was given, good in all else,
// that does not name the drop of the gateway's role alone. Nothing is sent to its
// server (section 5.1; provisional, requests/T-005.md, item 21).
func misnamedServers(t testing.TB, prog judge.Program, role string) {
	t.Helper()
	b := newGatewayBench(t, prog, role)
	b.accepted(role + ": before the misnamed servers")
	p := b.own("misnamed servers")
	b.send(p)
	want := report{received: []pack{p}, pending: pendingAll("SERVER_UNTRUSTED", p)}
	for _, c := range misnamedFor(b.dropName()) {
		label := role + ": " + c.label
		d := b.newDrop(netkit.ServerConfig{Identity: b.ca.Server(t, netkit.Names(c.names...))})
		b.runWith(label, b.gatewayFlags(b.to(d)), want)
		d.server.Silent(t, label)
		b.holdsModel(label)
		want.received = nil
	}
	label := role + ": the right server after the misnamed ones"
	b.run(label, b.drop, report{acknowledged: []coded{{p, records.Collected}}})
	b.uploads(label, b.drop, p)
	b.nothing(label)
}

// doubtfulAnswers sends one package at server after server whose answer is not
// one of the two exact ones: it stays queued, the same bytes are sent at the
// next run, and an exact answer then acknowledges them.
func doubtfulAnswers(t testing.TB, prog judge.Program) {
	t.Helper()
	b := newGatewayBench(t, prog, records.HighGateway)
	b.accepted("before the doubtful answers")
	other := b.own("another package")
	p := b.own("the doubted package")
	b.send(p)
	first := true
	doubt := func(label string, say func(id, digest string) netkit.Answer) {
		t.Helper()
		b.drop.behave(answering(say))
		want := report{pending: pendingAll("NOT_ACKNOWLEDGED", p)}
		if first {
			want.received, first = []pack{p}, false
		}
		b.run(label, b.drop, want)
		b.uploads(label, b.drop, p)
	}
	always := func(a netkit.Answer) func(string, string) netkit.Answer {
		return func(string, string) netkit.Answer { return a }
	}
	collected := records.Collected
	good := func(id, digest string) string { return result(collected, id, digest) }
	held := func(id, digest string) string {
		return result(records.Quarantined, id, digest, `"code":"CONFLICT"`)
	}
	// A redirect is followed nowhere: the second server shows the very
	// certificate the gateway was given.
	second := b.newDrop(netkit.ServerConfig{})
	for _, status := range []int{301, 302, 303, 307, 308} {
		a := netkit.Answer{Status: status, Location: second.server.URL + "/v1/ingest/direct"}
		doubt("a redirect, "+strconv.Itoa(status), always(a))
		second.server.Untouched(t, "a redirect")
	}
	for _, c := range []struct {
		label   string
		status  int
		kind    string
		members func(id, digest string) string
	}{
		{"200 with another package_digest", 200, json,
			func(id, _ string) string { return result(collected, id, other.digest()) }},
		{"200 with another transfer_id", 200, json,
			func(_, digest string) string { return result(collected, other.id(), digest) }},
		{"200 with the result RECEIVED", 200, json,
			func(id, digest string) string { return result("RECEIVED", id, digest) }},
		{"200 with an added member", 200, json,
			func(id, digest string) string { return result(collected, id, digest, `"more":"x"`) }},
		{"200 with a member twice", 200, json,
			func(id, digest string) string { return result(collected, id, digest, `"result":"COLLECTED"`) }},
		{"200 without package_digest", 200, json,
			func(id, _ string) string { return `{"result":"COLLECTED","transfer_id":"` + id + `"}` }},
		{"200 with a body that is not JSON", 200, json, func(string, string) string { return "COLLECTED" }},
		{"200 with something after the object", 200, json,
			func(id, digest string) string { return good(id, digest) + "{}" }},
		{"200 as text/plain", 200, "text/plain", good},
		{"200 with no content type", 200, "", good},
		{"202 with the body of a 200", 202, json, good},
		{"204", 204, json, good},
		{"409 with another package_digest", 409, json,
			func(id, _ string) string { return held(id, other.digest()) }},
		{"409 with another transfer_id", 409, json,
			func(_, digest string) string { return held(other.id(), digest) }},
		{"409 with the code WRONG_ROUTE", 409, json, func(id, digest string) string {
			return result(records.Quarantined, id, digest, `"code":"WRONG_ROUTE"`)
		}},
		{"409 with a body that is not JSON", 409, json, func(string, string) string { return "CONFLICT" }},
		{"409 with the body of a 200", 409, json, good},
		{"409 as text/plain", 409, "text/plain", held},
		{"200 with the body of a 409", 200, json, held},
		{"422 with a code", 422, json, func(string, string) string { return `{"code":"WRONG_ROUTE"}` }},
		{"413 with a code", 413, json, func(string, string) string { return `{"code":"TOO_LARGE"}` }},
		{"403", 403, json, func(string, string) string { return `{"code":"FORBIDDEN"}` }},
		{"500", 500, "", func(string, string) string { return "" }},
	} {
		doubt(c.label, func(id, digest string) netkit.Answer {
			return answer(c.status, c.kind, c.members(id, digest))
		})
	}
	b.holdsModel("after the doubtful answers")
	// A duplicate acknowledges as a collection does.
	b.drop.behave(answering(func(id, digest string) netkit.Answer {
		return answer(200, json, result(records.Duplicate, id, digest))
	}))
	b.run("an exact answer at last", b.drop, report{acknowledged: []coded{{p, records.Duplicate}}})
	b.uploads("an exact answer at last", b.drop, p)
	b.nothing("after the exact answer")
	second.server.Untouched(t, "nothing took another route")
	b.holdsModel("after the exact answer")
	b.drop.behave(b.drop.collects)
	b.accepted("after the doubtful answers")
}

// answersThatHold: an exact quarantine answer holds the package, which no run
// sends again.
func answersThatHold(t testing.TB, prog judge.Program) {
	t.Helper()
	b := newGatewayBench(t, prog, records.HighGateway)
	b.accepted("before the held packages")
	for _, code := range []string{"CONFLICT", "INCONSISTENT"} {
		label := "an exact 409 with " + code
		p := b.own(label)
		b.send(p)
		b.drop.behave(answering(func(id, digest string) netkit.Answer {
			return answer(409, json, result(records.Quarantined, id, digest, `"code":"`+code+`"`))
		}))
		b.run(label, b.drop, report{received: []pack{p}, held: []coded{{p, code}}})
		b.uploads(label, b.drop, p)
		b.drop.behave(b.drop.collects)
		b.nothing(label + ": no later run sends it")
		b.holdsModel(label)
		b.accepted(label)
		b.nothing(label + ": nor any run after that")
	}
}
