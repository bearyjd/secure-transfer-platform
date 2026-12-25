package main

import (
	"bytes"
	"encoding/hex"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/bearyjd/secure-transfer-platform/internal/authorization"
	"github.com/bearyjd/secure-transfer-platform/internal/authorization/wire"
	"github.com/bearyjd/secure-transfer-platform/internal/crypto"
	"github.com/bearyjd/secure-transfer-platform/internal/manifest"
)

// An accepted send writes one package into the flow of the signed route and
// nothing else, and its sealed contents, opened here with the recipients'
// private keys, are what was authorized and collected. No acceptance test can
// open a package (docs/ACCEPTANCE.md section 11); this does.
func TestSendSealsForTheRouteOnly(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		label         string
		route         authorization.Route
		promotable    bool
		toHigh, toLow bool
		recipients    []authorization.Route
	}{
		{"HIGH", highRoute, true, true, false, []authorization.Route{highRoute}},
		{"HIGH, LOW not promotable", highRoute, false, true, false, []authorization.Route{highRoute}},
		{"LOW, promotable", lowRoute, true, true, true, []authorization.Route{highRoute, lowRoute}},
		{"LOW, not promotable", lowRoute, false, false, true, []authorization.Route{lowRoute}},
	} {
		t.Run(c.label, func(t *testing.T) {
			b := newBench(t)
			b.high = append(b.high, b.identity(), b.identity())
			b.rule(lowRoute, "promotable", c.promotable)
			p := b.parcel(c.route)
			away := otherThan(c.route)
			other := watch(t, b.flow(away), b.flow(away, "sent"), b.flow(away, "rejected"))
			before := b.tree(b.spool, b.ingest)

			line := b.accepted(b.args(commandSend, p))

			path := b.flow(c.route, p.name())
			pkg, data := b.opened(path)
			digest, err := crypto.Sum(data)
			check(t, err)
			authorized, err := crypto.Sum(p.envelope)
			check(t, err)
			flow := "route-low"
			if c.route == highRoute {
				flow = "route-high"
			}
			want := map[string]any{
				"status": "PENDING", "transfer_id": p.id(), "route": string(c.route), "flow": flow,
				"attempt": float64(1), "size": float64(len(data)),
				"package_digest":       hex.EncodeToString(digest[:]),
				"authorization_digest": hex.EncodeToString(authorized[:]),
			}
			if !maps.Equal(line, want) {
				t.Errorf("the line is %v, want %v", line, want)
			}
			// The one change: the package, in its flow.
			after := b.tree(b.spool, b.ingest)
			delete(after, path)
			if !maps.Equal(before, after) {
				t.Errorf("more changed than %s", path)
			}
			if events := other.events(); len(events) != 0 {
				t.Errorf("the other flow was touched: %q", events)
			}
			m := pkg.Manifest
			if m.TransferID != p.a.TransferID || m.Route != c.route || m.Source != sourceName ||
				m.AuthorizationDigest != authorized || m.ProcessedAt != testNow ||
				!slices.Equal(m.Recipients, c.recipients) {
				t.Errorf("the manifest is %+v", m.Manifest)
			}
			issuers, err := wire.NewKeySet([]wire.TrustedKey{{ApplianceID: controlName, Key: b.control.VerifyKey()}})
			check(t, err)
			for _, level := range []struct {
				name string
				ids  []crypto.Identity
				open bool
			}{{"HIGH", b.high, c.toHigh}, {"LOW", b.low, c.toLow}} {
				for i, id := range level.ids {
					plaintext, err := crypto.Decrypt(pkg.Ciphertext, id)
					if !level.open {
						if err == nil {
							t.Errorf("%s holder %d opens a package that is not for it", level.name, i)
						}
						continue
					}
					if err != nil {
						t.Errorf("%s holder %d cannot open it: %v", level.name, i, err)
						continue
					}
					sealed, err := manifest.Unseal(plaintext, issuers)
					if err != nil {
						t.Fatalf("the sealed contents: %v", err)
					}
					if !bytes.Equal(sealed.Envelope, p.envelope) || !bytes.Equal(sealed.Content, p.content) {
						t.Errorf("%s holder %d reads other contents", level.name, i)
					}
					if sealed.Authorization.TransferID != m.TransferID || sealed.Authorization.Route != m.Route {
						t.Errorf("the sealed authorization is not the manifest's")
					}
				}
			}
			// A key that is no recipient opens nothing.
			if _, err := crypto.Decrypt(pkg.Ciphertext, b.identity()); err == nil {
				t.Error("a key that is no recipient opens it")
			}
			b.nothingInClear(p, b.spool, b.state)
			if got := b.transfers(); !slices.Equal(got, []string{b.listed(p, "PENDING", 1)}) {
				t.Errorf("status: %q", got)
			}
		})
	}
}

func TestSendUsesTheSystemClockWithoutNow(t *testing.T) {
	t.Parallel()
	b := newBench(t)
	p := b.parcel(highRoute)
	b.sys.now = func() time.Time { return time.Unix(testNow+7, 5) }
	b.accepted(with(t, b.args(commandSend, p), flagNow, "-"))
	pkg, _ := b.opened(b.flow(highRoute, p.name()))
	if pkg.Manifest.ProcessedAt != testNow+7 {
		t.Errorf("processed_at %d", pkg.Manifest.ProcessedAt)
	}
}

// An authorization that stops being valid while the file is read and encrypted
// sends nothing and records nothing.
func TestSendRechecksTheWindowBeforeItRecords(t *testing.T) {
	t.Parallel()
	b := newBench(t)
	p := b.parcel(highRoute)
	reads := 0
	b.sys.now = func() time.Time {
		reads++
		// Valid when checked and when processed, expired at the last look.
		if reads > 2 {
			return time.Unix(int64(p.a.ExpiresAt), 0) //nolint:gosec // A time of the test.
		}
		return time.Unix(testNow, 0)
	}
	spool := watch(t, b.flow(highRoute), b.flow(lowRoute))
	b.refused(with(t, b.args(commandSend, p), flagNow, "-"), "EXPIRED")
	if events := spool.events(); len(events) != 0 {
		t.Errorf("the spool was touched: %q", events)
	}
	if got := b.transfers(); len(got) != 0 {
		t.Errorf("recorded: %q", got)
	}
	b.sys.now = time.Now
	b.accepted(b.args(commandSend, p))
}

// A refused send leaves the authorization unused and the spool as it was.
func TestSendRefusals(t *testing.T) {
	t.Parallel()
	b := newBench(t)
	b.limit = 70_000
	p := b.parcel(highRoute)
	item := filepath.Join(b.ingest, p.item)
	big := func(n uint64) func() {
		return func() { check(t, os.WriteFile(item, make([]byte, n), 0o600)) }
	}
	restore := func() { check(t, os.WriteFile(item, p.content, 0o600)) }
	for _, c := range []struct {
		label, code string
		before      func()
		args        func(args []string) []string
		after       func()
	}{
		{label: "a file over the limit", code: "CONTENT_OVER_LIMIT", before: big(b.limit + 1), after: restore},
		{label: "a file as long as the limit", code: "PACKAGE_OVER_LIMIT", before: big(b.limit), after: restore},
		{label: "an empty file", code: "CONTENT_EMPTY", before: big(0), after: restore},
		{label: "no file", code: "NO_INPUT", args: func(a []string) []string { return with(t, a, flagItem, "none") }},
		{label: "a path", code: "BAD_NAME", args: func(a []string) []string {
			return with(t, a, flagItem, "../inputs/signing-key")
		}},
		{label: "expired", code: "EXPIRED", args: func(a []string) []string {
			return with(t, a, flagNow, "1000000600")
		}},
		{label: "not yet valid", code: "NOT_YET_VALID", args: func(a []string) []string {
			return with(t, a, flagNow, "999999399")
		}},
		{label: "a long authorization", code: "TOO_LARGE", args: func(a []string) []string {
			return with(t, a, flagAuthorization,
				b.write("long", append(bytes.Clone(p.envelope), make([]byte, authorization.Limit)...)))
		}},
	} {
		if c.before != nil {
			c.before()
		}
		args := b.args(commandSend, p)
		if c.args != nil {
			args = c.args(args)
		}
		spool := b.tree(b.spool)
		b.refused(args, c.code)
		if !maps.Equal(spool, b.tree(b.spool)) {
			t.Errorf("%s: the spool changed", c.label)
		}
		if got := b.transfers(); len(got) != 0 {
			t.Fatalf("%s: recorded %q", c.label, got)
		}
		if c.after != nil {
			c.after()
		}
	}
	b.accepted(b.args(commandSend, p))
	b.refused(b.args(commandSend, p), "REPLAYED")
}

// An authorization file that cannot be read is a fault, not a refusal.
func TestUnreadableAuthorizationIsAFault(t *testing.T) {
	t.Parallel()
	b := newBench(t)
	p := b.parcel(highRoute)
	for _, command := range []string{commandSend, commandRetry} {
		for _, path := range []string{filepath.Join(b.root, "none"), b.inputs, ""} {
			b.faults(with(t, b.args(command, p), flagAuthorization, path))
		}
	}
}

// Of two sends of one authorization at once, one writes.
func TestSendsAtOnce(t *testing.T) {
	for i := range 8 {
		b := newBench(t)
		p := b.parcel(highRoute)
		args := b.args(commandSend, p)
		var wg sync.WaitGroup
		results := make([]int, 2)
		output := make([]bytes.Buffer, 2)
		for j := range 2 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				var stderr bytes.Buffer
				results[j] = run(args, &output[j], &stderr, theSystem())
			}()
		}
		wg.Wait()
		slices.Sort(results)
		if !slices.Equal(results, []int{exitAccepted, exitRefused}) {
			t.Fatalf("round %d: exits %v: %s %s", i, results, output[0].String(), output[1].String())
		}
		if got := b.transfers(); !slices.Equal(got, []string{b.listed(p, "PENDING", 1)}) {
			t.Errorf("round %d: status %q", i, got)
		}
	}
}

// What cannot be told about whether an id is used is a fault, and nothing is
// sent.
func TestSendWithAnUnreadableMemory(t *testing.T) {
	t.Parallel()
	for label, damage := range map[string]func(b *bench, p shipment){
		"something else under the id": func(b *bench, p shipment) {
			check(b.t, os.WriteFile(filepath.Join(b.state, p.id()), []byte("?"), 0o600))
		},
		"an empty directory under the id": func(b *bench, p shipment) {
			check(b.t, os.Mkdir(filepath.Join(b.state, p.id()), 0o700))
		},
		"a rejected/ that leads out of the flow": func(b *bench, p shipment) {
			dir := b.flow(lowRoute, "rejected")
			check(b.t, os.Remove(dir))
			check(b.t, os.Symlink(b.inputs, dir))
		},
		"a sent/ that leads out of the flow": func(b *bench, p shipment) {
			dir := b.flow(highRoute, "sent")
			check(b.t, os.Remove(dir))
			check(b.t, os.Symlink(b.inputs, dir))
		},
	} {
		t.Run(label, func(t *testing.T) {
			b := newBench(t)
			p := b.parcel(highRoute)
			damage(b, p)
			spool := watch(t, b.flow(highRoute), b.flow(lowRoute))
			b.faults(b.args(commandSend, p))
			if events := spool.events(); len(events) != 0 {
				t.Errorf("the spool was touched: %q", events)
			}
		})
	}
}

// An id that either flow shows is used, whatever the state knows: here nothing.
func TestSendRefusesAnIDTheSpoolShows(t *testing.T) {
	for _, route := range []authorization.Route{highRoute, lowRoute} {
		for _, place := range []string{"", "sent", "rejected"} {
			for _, kind := range []string{"a file", "a directory", "a link"} {
				b := newBench(t)
				p := b.parcel(highRoute)
				path := b.flow(route, place, p.name())
				switch kind {
				case "a file":
					check(t, os.WriteFile(path, nil, 0o600))
				case "a directory":
					check(t, os.Mkdir(path, 0o700))
				default:
					check(t, os.Symlink(path+".gone", path))
				}
				spool := watch(t, b.flow(highRoute), b.flow(lowRoute))
				o := b.run(b.args(commandSend, p))
				if o.code() != "REPLAYED" || len(spool.events()) != 0 || len(b.transfers()) != 0 {
					t.Errorf("%s in %s/%s: %d %v", kind, route, place, o.status, o.line)
				}
			}
		}
	}
}
