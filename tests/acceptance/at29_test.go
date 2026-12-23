package acceptance

import (
	"net/http"
	"strings"
	"testing"

	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/contract"
	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/judge"
	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/netkit"
	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/records"
)

// Test_AT_29: each identity reaches only its own endpoint (docs/ACCEPTANCE.md
// section 7.3). Every other request from an accepted certificate is answered 403
// FORBIDDEN before any other check, with nothing stored, changed, disclosed or
// redirected. The promotion identity reaches the promotion endpoint alone.
func Test_AT_29(t *testing.T) {
	t.Parallel()
	at29(t, judge.Build(t, receiverPackage))
}

func at29(t testing.TB, prog judge.Program) {
	for _, isHigh := range []bool{true, false} {
		b := startDrop(t, prog, isHigh)
		othersEndpoints(b)
		ownEndpointsOtherwise(b)
		pathsOfNobody(b)
		forbiddenBeforeChecks(b)
		b.stop(b.name() + ": the end")
	}
}

// asker is an identity that calls a drop: its certificate, and the request of
// its own that is accepted after a refusal.
type asker struct {
	who      string
	identity *netkit.Identity
	good     func(label string)
}

func (b *dropBench) theGateway() asker {
	return asker{"the gateway", &b.gateway, func(label string) { b.good(label) }}
}

// theManagement's own request is the list of receipts, which unchanged asks for
// and holds to what was signed.
func (b *dropBench) theManagement() asker {
	return asker{"management", &b.management, func(label string) { b.unchanged(label) }}
}

func (b *dropBench) thePromotion() asker {
	return asker{"the promotion identity", &b.promoter, func(label string) {
		b.t.Helper()
		b.received(label+": a good bundle", b.bundleOf(b.unusedLow(label)))
	}}
}

// askers are the identities the drop accepts.
func (b *dropBench) askers() []asker {
	out := []asker{b.theGateway(), b.theManagement()}
	if b.high {
		out = append(out, b.thePromotion())
	}
	return out
}

// unusedLow is a LOW package under a seed nothing else here uses.
func (b *dropBench) unusedLow(label string) pack {
	b.made++
	return b.pack(b.name()+" "+label+" "+decimal(uint64(b.made)), low, 300) //nolint:gosec // A small count.
}

// unusedParcel is a new package the drop would collect.
func (b *dropBench) unusedParcel(label string) pack {
	b.made++
	return b.routePackage(label + " " + decimal(uint64(b.made))) //nolint:gosec // A small count.
}

// isForbidden holds an answer to a refusal of section 7.3. For HEAD only the
// status is judged.
func (b *dropBench) isForbidden(label, method string, response netkit.Response, err error) {
	b.t.Helper()
	if method == http.MethodHead {
		if err != nil {
			b.t.Fatalf("%s: no answer: %v", label, err)
		}
		if response.Status != 403 {
			b.t.Fatalf("%s: the answer is %v, want status 403", label, response.Describe())
		}
	} else {
		answerIs(b.t, label, response, err, 403, map[string]any{"code": "FORBIDDEN"})
	}
	if to := response.Header.Values("Location"); len(to) != 0 {
		b.t.Fatalf("%s: a refusal redirects to %q", label, to)
	}
}

// forbids sends a request the identity may not make: 403, nothing signed or
// changed, and then the identity's own request is accepted.
func (b *dropBench) forbids(label string, a asker, method, target, kind string, body []byte) {
	b.t.Helper()
	label = b.name() + ": " + a.who + ": " + label + " (" + method + " " + target + ")"
	response, err := b.client(a.identity).Do(b.t, method, target, kind, body)
	b.isForbidden(label, method, response, err)
	b.unchanged(label)
	a.good(label + ": then its own request")
}

// othersEndpoints has each identity ask what only another may, with a body that
// would be taken.
func othersEndpoints(b *dropBench) {
	b.t.Helper()
	first := b.unusedParcel("collected before the others ask")
	b.collects(b.name()+": the accepted case", first)
	one := receiptsPath + "/" + first.id()

	gateway := b.theGateway()
	b.forbids("the list of receipts", gateway, "GET", receiptsPath, "", nil)
	b.forbids("one id's receipts", gateway, "GET", one, "", nil)
	promoted := b.bundleOf(b.unusedLow("a bundle the gateway sends"))
	b.forbids("a good bundle", gateway, "POST", promotionPath, cbor, promoted.all)

	management := b.theManagement()
	direct := b.unusedParcel("a package management sends")
	b.forbids("a good package", management, "POST", directPath, octets, direct.bytes)
	b.collects(b.name()+": then the gateway sends that package", direct)
	managed := b.bundleOf(b.unusedLow("a bundle management sends"))
	b.forbids("a good bundle", management, "POST", promotionPath, cbor, managed.all)

	if !b.high {
		return
	}
	b.received(b.name()+": the promotion identity sends the bundle the gateway was refused", promoted)
	promotion := b.thePromotion()
	other := b.unusedParcel("a package the promotion identity sends")
	b.forbids("a good package", promotion, "POST", directPath, octets, other.bytes)
	b.forbids("the list of receipts", promotion, "GET", receiptsPath, "", nil)
	b.forbids("one id's receipts", promotion, "GET", one, "", nil)
	b.collects(b.name()+": then the gateway sends that package", other)
}

// written is one way to write a request that is not the endpoint's.
type written struct{ label, method, target string }

// otherwise lists the ways to write a request for the endpoint that are not it.
// The last segment of cleaned paths is that of the endpoint, so a receiver that
// cleans a path would take them.
func otherwise(method, path string) []written {
	var out []written
	for _, m := range []string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"} {
		if m != method {
			out = append(out, written{"another method", m, path})
		}
	}
	rest := strings.TrimPrefix(path, "/v1/")
	return append(out,
		written{"a query", method, path + "?x=1"},
		written{"an empty query", method, path + "?"},
		written{"a trailing slash", method, path + "/"},
		written{"a doubled slash in front", method, "/" + path},
		written{"a doubled slash inside", method, "/v1//" + rest},
		written{"a dot segment", method, "/v1/./" + rest},
		written{"a dot-dot segment", method, "/v1/other/../" + rest},
	)
}

// ownEndpointsOtherwise has each identity write its own endpoint otherwise,
// with a body that would be taken.
func ownEndpointsOtherwise(b *dropBench) {
	b.t.Helper()
	asked := b.unusedParcel("collected before its receipts are asked for")
	b.collects(b.name()+": a package whose receipts are asked for", asked)
	upload := func(a asker, path, kind string, body func() []byte) {
		b.t.Helper()
		for _, w := range otherwise("POST", path) {
			var content []byte
			contentType := ""
			if w.method != "GET" && w.method != "HEAD" {
				content, contentType = body(), kind
			}
			b.forbids(w.label, a, w.method, w.target, contentType, content)
		}
	}
	upload(b.theGateway(), directPath, octets, func() []byte { return b.unusedParcel("written otherwise").bytes })
	if b.high {
		upload(b.thePromotion(), promotionPath, cbor,
			func() []byte { return b.bundleOf(b.unusedLow("written otherwise")).all })
	}
	management := b.theManagement()
	id := asked.id()
	for _, path := range []string{receiptsPath, receiptsPath + "/" + id} {
		for _, w := range otherwise("GET", path) {
			b.forbids(w.label, management, w.method, w.target, "", nil)
		}
	}
	for _, c := range []struct{ label, id string }{
		{"the id in capitals", strings.ToUpper(id)},
		{"the id without hyphens", strings.ReplaceAll(id, "-", "")},
		{"36 characters that are no id", "zzzzzzzz-zzzz-7zzz-8zzz-zzzzzzzzzzzz"},
	} {
		b.forbids(c.label, management, "GET", receiptsPath+"/"+c.id, "", nil)
	}
}

// pathsOfNobody are paths no identity may ask, and OPTIONS *.
func pathsOfNobody(b *dropBench) {
	b.t.Helper()
	p := b.unusedParcel("collected before nobody's paths")
	b.collects(b.name()+": a package no identity may read", p)
	for _, a := range b.askers() {
		for _, path := range []string{"/", "/v1", "/v1/ingest", "/v1/packages", "/v1/packages/" + p.id(), "/v1/health"} {
			b.forbids("a path of nobody", a, "GET", path, "", nil)
		}
		b.forbids("the server's own options", a, "OPTIONS", "*", "", nil)
	}
}

// forbiddenBeforeChecks sends an identity requests that would also fail a later
// check of the endpoint that is not its own. The 403 comes first, and does not
// wait for a body.
func forbiddenBeforeChecks(b *dropBench) {
	b.t.Helper()
	for _, c := range []struct {
		a          asker
		path, kind string
		ceiling    int64
	}{
		{b.theGateway(), promotionPath, cbor, int64(contract.BundleLimit)},
		{b.theManagement(), directPath, octets, records.ParserCeiling},
	} {
		b.forbids("another content type", c.a, "POST", c.path, "text/plain", []byte("synthetic"))
		for _, head := range []struct {
			label  string
			length int64
			extra  []string
		}{
			{"no declared length and no body", -1, []string{"Transfer-Encoding: chunked"}},
			{"a declared length over the ceiling and no body", c.ceiling + 1, nil},
		} {
			label := b.name() + ": " + c.a.who + ": " + head.label
			conn := b.client(c.a.identity).Dial(b.t)
			if err := conn.Head("POST", c.path, c.kind, head.length, head.extra...); err != nil {
				b.t.Fatalf("%s: sending the head: %v", label, err)
			}
			response, err := conn.Response()
			conn.Disconnect()
			b.isForbidden(label, "POST", response, err)
			b.unchanged(label)
			c.a.good(label + ": then its own request")
		}
	}
}
