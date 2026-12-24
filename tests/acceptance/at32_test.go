package acceptance

import (
	"archive/tar"
	"bytes"
	"testing"

	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/judge"
	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/records"
)

// Test_AT_32: a collected package is opened and the content is the one SOURCE
// sealed, with its authorization (docs/ACCEPTANCE.md section 13).
func Test_AT_32(t *testing.T) {
	t.Parallel()
	opener := judge.Build(t, openerPackage)
	at32(t, judge.Build(t, sourcePackage), opener)
}

func at32(t testing.TB, source, opener judge.Program) {
	openedByRoute(t, source, opener)
	openedPromoted(t, source, opener)
	openedAsBytes(t, source, opener)
}

// openedByRoute opens a HIGH package at HIGH-DROP, and LOW packages at LOW-DROP
// with each identity that can open them.
func openedByRoute(t testing.TB, source, opener judge.Program) {
	t.Helper()
	b := newOpenerBench(t, source, opener)
	p := b.usual("a HIGH transfer", high)
	b.unseals("a HIGH transfer, a DIRECT HIGH receipt, the HIGH identity",
		b.opening(p, records.HighDrop, dropReceipt(p.wrapped, records.HighDrop), high))

	both := b.usual("a LOW transfer for both sets", low)
	for _, level := range []string{low, high} {
		b.unseals("a LOW transfer for both sets at LOW-DROP, the "+level+" identity",
			b.opening(both, records.LowDrop, dropReceipt(both.wrapped, records.LowDrop), level))
	}
	only := b.sealed("a LOW transfer for LOW only", low, b.source.content("LOW only", contentLength), false)
	b.unseals("a LOW transfer for the LOW set alone, the LOW identity",
		b.opening(only, records.LowDrop, dropReceipt(only.wrapped, records.LowDrop), low))
}

// openedPromoted opens a LOW package that HIGH-DROP received by promotion.
func openedPromoted(t testing.TB, source, opener judge.Program) {
	t.Helper()
	b := newOpenerBench(t, source, opener)
	p := b.usual("a promoted LOW transfer", low)
	b.unseals("a PROMOTED HIGH receipt, the HIGH identity",
		b.opening(p, records.HighDrop, promotedReceipt(p.wrapped), high))
}

// openedAsBytes opens contents that a program might treat as more than bytes.
// SOURCE sends them under authorizations valid at testNow, which has long passed
// by the system clock: they open all the same.
func openedAsBytes(t testing.TB, source, opener judge.Program) {
	t.Helper()
	b := newOpenerBench(t, source, opener)
	random := func(label string) string { return string(b.source.content(label, 32)) }
	var archive bytes.Buffer
	w := tar.NewWriter(&archive)
	body := []byte(random("in the archive"))
	b.mustPrepare(w.WriteHeader(&tar.Header{Name: "../../escaped", Mode: 0o755, Size: int64(len(body))}))
	_, err := w.Write(body)
	b.mustPrepare(err)
	b.mustPrepare(w.Close())
	for _, c := range []struct {
		what    string
		content []byte
	}{
		{"an authorization that has expired by the system clock", b.source.content("expired", contentLength)},
		{"a content that is a script", []byte("#!/bin/sh\ntouch marker-created\n# " + random("script"))},
		{"a content that is an executable", []byte("\x7fELF\x02\x01\x01" + random("elf"))},
		{"a content that looks like a path", []byte("../../../../etc/passwd\x00" + random("path"))},
		{"a content that is an archive naming ../ paths", archive.Bytes()},
		{"a content of several chunks", b.source.content("large", largeContent)},
	} {
		p := b.sealed(c.what, high, c.content, true)
		b.unseals(c.what, b.opening(p, records.HighDrop, dropReceipt(p.wrapped, records.HighDrop), high))
	}
}
