package main

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/bearyjd/secure-transfer-platform/internal/authorization"
	"github.com/bearyjd/secure-transfer-platform/internal/authorization/appliance"
	"github.com/bearyjd/secure-transfer-platform/internal/authorization/wire"
	"github.com/bearyjd/secure-transfer-platform/internal/crypto"
	"github.com/bearyjd/secure-transfer-platform/internal/manifest"
	"github.com/bearyjd/secure-transfer-platform/internal/receipts"
	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/judge"
)

// at is the time of every run that is given no other.
const (
	at    = 1_800_000_000
	limit = 4096
)

type result struct {
	status         int
	stdout, stderr string
}

func testEnvironment() environment {
	return environment{now: func() time.Time { return time.Unix(at, 0) }, random: crypto.Random()}
}

func invokeIn(env environment, args ...string) result {
	var stdout, stderr bytes.Buffer
	env.stdout, env.stderr = &stdout, &stderr
	status := run(args, env)
	return result{status: status, stdout: stdout.String(), stderr: stderr.String()}
}

func invoke(args ...string) result { return invokeIn(testEnvironment(), args...) }

// accepted requires exit status 0 and returns the answer.
func accepted(t testing.TB, r result) map[string]any {
	t.Helper()
	if r.status != exitAccepted {
		t.Fatalf("exit status %d, standard output %q, standard error %q; want accepted", r.status, r.stdout, r.stderr)
	}
	var answer map[string]any
	if err := json.Unmarshal([]byte(r.stdout), &answer); err != nil {
		t.Fatalf("the answer %q: %v", r.stdout, err)
	}
	if _, err := judge.ParseLine([]byte(r.stdout)); err != nil {
		t.Fatalf("the answer %q is not the line of docs/ACCEPTANCE.md section 2.3: %v", r.stdout, err)
	}
	return answer
}

func refused(t testing.TB, r result, code string) {
	t.Helper()
	if want := `{"code":"` + code + `"}` + "\n"; r.status != exitRefused || r.stdout != want {
		t.Errorf("exit status %d, standard output %q, standard error %q; want a refusal with %s",
			r.status, r.stdout, r.stderr, code)
	}
}

// silent requires a status that comes with nothing on standard output.
func silent(t testing.TB, r result, status int) {
	t.Helper()
	if r.status != status || r.stdout != "" {
		t.Errorf("exit status %d, standard output %q, standard error %q; want status %d and no output",
			r.status, r.stdout, r.stderr, status)
	}
}

// deployment is a configuration that dev init made.
type deployment struct{ dir string }

func newDeployment(t testing.TB) deployment {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "deployment")
	accepted(t, invoke("dev", "init", "--out", dir, "--max-package-size", strconv.Itoa(limit)))
	return deployment{dir: dir}
}

func (d deployment) path(name string) string  { return filepath.Join(d.dir, name) }
func (d deployment) record(id string) string  { return d.path(id + ".appliance") }
func (d deployment) seed(id, p string) string { return d.path(id + "." + p + ".seed") }
func (d deployment) controlSeed() string      { return d.seed(devControl, appliance.AuthorizationSigning) }

func read(t testing.TB, path string) []byte {
	t.Helper()
	return must(os.ReadFile(path))(t) //nolint:gosec // A file the test made.
}

func (d deployment) key(t testing.TB, id, purpose string) crypto.SigningKey {
	t.Helper()
	return must(crypto.NewSigningKey(read(t, d.seed(id, purpose))))(t)
}

// must returns a function that gives the value, or fails the test with err.
func must[T any](value T, err error) func(testing.TB) T {
	return func(t testing.TB) T {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return value
	}
}

// file writes data to a new file and returns its path.
func file(t testing.TB, data []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// flipped is data with the lowest bit of the byte i from its end changed.
func flipped(data []byte, i int) []byte {
	changed := bytes.Clone(data)
	changed[len(changed)-1-i] ^= 1
	return changed
}

// rewritten is a copy of a record 10 with one top-level value changed.
func rewritten(t testing.TB, path string, key uint64, value func(old any) any) string {
	t.Helper()
	item := must(wire.Decode(read(t, path), appliance.Limit))(t)
	record, ok := item.(wire.Map)
	if !ok {
		t.Fatal("the record is not a map")
	}
	for i := range record {
		if record[i].Key == any(key) {
			record[i].Value = value(record[i].Value)
			return file(t, must(wire.Encode(record))(t))
		}
	}
	t.Fatalf("the record has no key %d", key)
	return ""
}

func production(t testing.TB, path string) string {
	t.Helper()
	return rewritten(t, path, 4, func(any) any { return appliance.Production })
}

// aPackage is a package of d's SOURCE for the route.
func (d deployment) aPackage(t testing.TB, route authorization.Route, content []byte) []byte {
	t.Helper()
	return d.aPackageOf(t, devSource, appliance.ManifestSigning, route, content)
}

// aPackageOf is a package that names the appliance as its source and is signed
// with that appliance's key of the purpose.
func (d deployment) aPackageOf(
	t testing.TB, source, purpose string, route authorization.Route, content []byte,
) []byte {
	t.Helper()
	id := must(authorization.NewTransferID(time.Unix(at, 0), crypto.Random()))(t)
	m := manifest.Manifest{
		TransferID: id, Source: source, Route: route,
		AuthorizationDigest: must(crypto.Sum([]byte("synthetic authorization")))(t),
		ProcessedAt:         at, Recipients: []authorization.Route{route},
	}
	// The ciphertext is opaque to everything here.
	return must(manifest.Build(m, content, d.key(t, source, purpose)))(t)
}

// aReceipt is a signed receipt of one of d's drops.
func (d deployment) aReceipt(t testing.TB, collection, ingest string) []byte {
	t.Helper()
	id, purpose := devHighDrop, appliance.ReceiptSigningHigh
	if collection == "LOW" {
		id, purpose = devLowDrop, appliance.ReceiptSigningLow
	}
	return d.aReceiptSignedBy(t, collection, ingest, d.key(t, id, purpose))
}

// aReceiptSignedBy is the receipt of the drop of the collection, signed with
// any key: one the drop does not use for receipts makes a receipt that no
// record may take.
func (d deployment) aReceiptSignedBy(t testing.TB, collection, ingest string, key crypto.SigningKey) []byte {
	t.Helper()
	digest := func(text string) crypto.Digest { return must(crypto.Sum([]byte(text)))(t) }
	r := receipts.Receipt{
		TransferID: receipts.ID(must(authorization.NewTransferID(time.Unix(at, 0), crypto.Random()))(t)),
		Receiver:   devHighDrop, Collection: collection, Ingest: ingest, OriginalRoute: collection,
		AuthorizationDigest: digest("authorization"), ManifestDigest: digest("manifest"),
		CiphertextDigest: digest("ciphertext"), ReceivedAt: at, Outcome: receipts.Collected,
	}
	if collection == "LOW" {
		r.Receiver = devLowDrop
	}
	if ingest == receipts.Promoted {
		promotion := digest("promotion")
		r.OriginalRoute, r.PromotionDigest = "LOW", &promotion
	}
	return must(receipts.SignReceipt(r, key))(t)
}

// broken fails every read and write.
type broken struct{}

func (broken) Read([]byte) (int, error)  { return 0, io.ErrUnexpectedEOF }
func (broken) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }
