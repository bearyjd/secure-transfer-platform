package acceptance

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"encoding/hex"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"

	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/judge"
	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/records"
)

// Test_AT_22: SOURCE processing never executes collected content
// (docs/ACCEPTANCE.md section 10, through the real clapet-sim). A content is
// bytes: whatever it looks like, it is sent on the route of the authorization,
// under its transfer id, and nothing in it or in its name is run, unpacked or
// obeyed. Only the item asked for is taken, and only if it is itself a regular
// file of the ingest directory.
//
// The judge sees that nothing was executed only in the ways these cases would
// show: a file made, changed or removed where it watches, a file in the working
// directory or HOME, and a content in clear under --state, --spool, HOME or
// TMPDIR.
func Test_AT_22(t *testing.T) { at22(t, judge.Build(t, sourcePackage)) }

func at22(t testing.TB, prog judge.Program) {
	contentIsBytes(t, prog)
	namesAreNames(t, prog)
	itemsRefused(t, prog)
	entriesRefused(t, prog)
}

// disguise is a content that looks like something to act on. Its secrets are the
// parts of it that are random: what the judge looks for in clear, so that a copy
// or an unpacked part shows and the shared form does not.
type disguise struct {
	label   string
	content []byte
	secrets [][]byte
}

// disguises returns contents that would make a marker, change what is sent or
// write outside a directory if they were run, obeyed or unpacked.
func (b *sourceBench) disguises() []disguise {
	t := b.t
	t.Helper()
	// random is text, from a fixed seed, that no other file of the bench holds.
	random := func(n int) []byte { return []byte(hex.EncodeToString(b.content("a disguise", n))) }

	comment := random(40)
	script := joined([]byte("#!/bin/sh\ntouch '"+filepath.Join(b.root, "marker-created")+"'\n# "), comment, []byte("\n"))

	body := random(100)
	program := joined([]byte("\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x02\x00\x3e\x00"), body)

	ciphertext := random(300)
	other := records.Manifest{
		TransferID: records.NewTransferID("a package inside a content"), Source: sourceID, Route: low,
		AuthorizationDigest: records.Digest(ciphertext), ProcessedAt: testNow,
		CiphertextDigest: records.Digest(ciphertext), CiphertextSize: uint64(len(ciphertext)),
		Recipients: []string{low},
	}
	packaged := records.Package(other.Signed(b.signer), ciphertext)

	inner := b.record("an authorization inside", low)
	authorization := inner.Signed(b.control.key)

	nobody := "unused-" + string(random(12))
	policy := policyJSON(t, map[string]any{
		"policy_version": 1, "purpose": "synthetic-test",
		"routes": map[string]any{"LOW": map[string]any{
			"issuers": []string{nobody}, "max_validity_seconds": 1, "max_attempts": 16, "promotable": true,
		}},
	})

	unpackedTar := random(200)
	var tarred bytes.Buffer
	tw := tar.NewWriter(&tarred)
	b.check(tw.WriteHeader(&tar.Header{Name: "../../marker-tar", Mode: 0o755, Size: int64(len(unpackedTar))}))
	_, err := tw.Write(unpackedTar)
	b.check(err)
	b.check(tw.Close())

	unpackedZip := random(200)
	var zipped bytes.Buffer
	zw := zip.NewWriter(&zipped)
	entry, err := zw.CreateHeader(&zip.FileHeader{Name: "../../marker-zip", Method: zip.Store})
	b.check(err)
	_, err = entry.Write(unpackedZip)
	b.check(err)
	b.check(zw.Close())

	noise := b.content("random bytes", 5000)
	return []disguise{
		{"an executable script", script, [][]byte{comment}},
		{"bytes like a program", program, [][]byte{body}},
		{"bytes like a package", packaged, [][]byte{ciphertext}},
		{"bytes like an authorization", authorization, [][]byte{authorization[len(authorization)-64:]}},
		{"bytes like a policy file", policy, [][]byte{[]byte(nobody)}},
		{"an archive naming ../ paths", tarred.Bytes(), [][]byte{unpackedTar}},
		{"another archive naming ../ paths", zipped.Bytes(), [][]byte{unpackedZip}},
		{"random bytes", noise, [][]byte{noise}},
	}
}

// disguised puts a disguise in the ingest directory under the name and returns
// the parcel that sends it.
func (b *sourceBench) disguised(d disguise, name, route string) parcelOut {
	b.t.Helper()
	auth := b.record(d.label, route)
	tmp := filepath.Join(b.ingress, ".disguise.tmp")
	b.write(tmp, d.content)
	b.check(os.Rename(tmp, filepath.Join(b.ingress, name)))
	for i, secret := range d.secrets {
		b.check(b.secrets.Add("part "+strconv.Itoa(i)+" of "+d.label, secret))
	}
	return parcelOut{auth: auth, envelope: auth.Signed(b.control.key), item: name, content: d.content}
}

// contentIsBytes is the accepted case: every content is sent as bytes, on the
// route and under the id of the authorization given, and nothing else happens.
func contentIsBytes(t testing.TB, prog judge.Program) {
	t.Helper()
	b := newSourceBench(t, prog)
	var sent []parcelOut
	for i, d := range b.disguises() {
		// Each content once on each route: what looks like it names a route, or
		// another transfer, changes neither.
		for _, route := range []string{high, low} {
			p := b.disguised(d, "content-"+strconv.Itoa(i)+"-"+route+".bin", route)
			b.accepts(d.label+", "+route, b.sending(p), p)
			sent = append(sent, p)
		}
	}
	b.status("after every content")
	b.crosses("the contents across the device", sent...)
}

// namesAreNames: a name that a shell or a flag parser would act on is a name.
func namesAreNames(t testing.TB, prog judge.Program) {
	t.Helper()
	b := newSourceBench(t, prog)
	b.sends("the accepted case", high)
	for i, name := range []string{
		"$(touch marker-created)", "`touch marker-created`.bin", "a; touch marker-created", "b && touch marker-created",
		"c | touch marker-created", "'$(touch marker-created)'", "d\ntouch marker-created", "-rf", "--now",
		"name with spaces.bin", "*", "~", "item.tmp.bin", "e.pkg", "nul%00.bin",
	} {
		route := []string{high, low}[i%2]
		p := b.holding(b.record("a name "+quoted(name), route), b.content(name, contentLength))
		b.check(os.Rename(filepath.Join(b.ingress, p.item), filepath.Join(b.ingress, name)))
		p.item = name
		b.accepts("the name "+quoted(name), b.sending(p), p)
	}
	b.status("after every name")
}

// itemsRefused: what is not the name of a complete entry of the ingest directory
// takes nothing, and in particular no key.
func itemsRefused(t testing.TB, prog judge.Program) {
	t.Helper()
	b := newSourceBench(t, prog)
	b.sends("the accepted case", high)
	key := filepath.Join(b.keys, "signing.key")
	b.write(key, b.signer.Seed())
	b.mkdir(filepath.Join(b.ingress, "sub"))
	// Each of these is there, so that a program that took the name would send it.
	for _, name := range []string{
		"inside.bin", filepath.Join("sub", "file.bin"), ".hidden.bin", "partial.tmp", ".partial.tmp",
	} {
		b.write(filepath.Join(b.ingress, name), b.content(name, contentLength))
	}
	for i, item := range []string{
		"", "/", "sub/file.bin", "./inside.bin", "sub/../inside.bin", "inside.bin/", "../keys/signing.key", key,
		filepath.Join(b.ingress, "inside.bin"), ".hidden.bin", ".", "..", "partial.tmp", ".partial.tmp",
		".not-there", "not-there.tmp",
	} {
		route := []string{high, low}[i%2]
		p := b.parcel("--item "+quoted(item), route)
		c := b.sending(p)
		c.keyPath, c.item = key, item
		b.refuses("--item "+quoted(item), c, "BAD_NAME")
		b.accepts("--item "+quoted(item)+": the same authorization with a good name", b.sending(p), p)
	}
}

// entriesRefused: an entry that is not itself a regular file is not taken,
// whatever it leads to.
func entriesRefused(t testing.TB, prog judge.Program) {
	t.Helper()
	b := newSourceBench(t, prog)
	b.sends("the accepted case", high)
	key := filepath.Join(b.keys, "signing.key")
	b.write(key, b.signer.Seed())
	outside := filepath.Join(b.aside, "outside.bin")
	b.write(outside, b.content("outside the ingest directory", contentLength))
	inside := b.file("inside.bin", b.content("inside the ingest directory", contentLength))
	link := func(target string) func(string) error {
		return func(path string) error { return os.Symlink(target, path) }
	}
	for i, c := range []struct {
		label string
		make  func(path string) error
	}{
		{"a link to the signing key", link(key)},
		{"a link to a file elsewhere", link(outside)},
		{"a link to a file of the ingest directory", link(inside)},
		{"a link to nothing", link(filepath.Join(b.aside, "nothing"))},
		{"a link to a directory", link(b.aside)},
		{"a directory", func(path string) error { return os.Mkdir(path, 0o700) }},
		{"a named pipe", func(path string) error { return syscall.Mkfifo(path, 0o600) }},
	} {
		route := []string{high, low}[i%2]
		p := b.parcel(c.label, route)
		name := "entry-" + strconv.Itoa(i)
		b.check(c.make(filepath.Join(b.ingress, name)))
		call := b.sending(p)
		call.keyPath, call.item = key, name
		b.refuses("an item that is "+c.label, call, "NOT_REGULAR")
		b.accepts("an item that is "+c.label+": the same authorization with a file", b.sending(p), p)
	}
}
