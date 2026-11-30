package acceptance

// The bench of AT-01 to AT-05: the authorization check program of
// docs/ACCEPTANCE.md section 3.
//
//	check verify --appliance <file> --authorization <file> [--now <seconds>]

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"testing"

	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/judge"
	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/records"
)

const (
	// authorizationPackage is the program under test of AT-01 to AT-05.
	authorizationPackage = "./internal/authorization/check"

	// testNow is the time the tests give with --now where the time itself is
	// not what is tested, and window is how far around it an ordinary
	// authorization is valid. It is long past, so that a program that reads the
	// system clock in spite of --now fails on every date.
	testNow = uint64(1_000_000_000)
	window  = uint64(3600)
)

// issuer is a CONTROL appliance and the key it signs authorizations with.
type issuer struct {
	id  string
	key records.SigningKey
}

// authzBench runs the program with files it writes and keys it made.
type authzBench struct {
	t    testing.TB
	prog judge.Program
	// control and second are the two issuers the ordinary appliance trusts.
	control, second issuer
	// source is the appliance's own manifest key.
	source                      records.SigningKey
	recipientHigh, recipientLow []byte
	// inputs holds the files of the run at hand.
	inputs string
	runs   int
}

func newAuthzBench(t testing.TB, prog judge.Program) *authzBench {
	t.Helper()
	return &authzBench{
		t: t, prog: prog,
		control:       issuer{"control-01", records.NewSigningKey(t)},
		second:        issuer{"control-02", records.NewSigningKey(t)},
		source:        records.NewSigningKey(t),
		recipientHigh: records.NewRecipientKey(t),
		recipientLow:  records.NewRecipientKey(t),
		inputs:        t.TempDir(),
	}
}

// appliance returns the ordinary configuration, a SOURCE in the environment
// test that trusts both issuers. Each call returns its own copy.
func (b *authzBench) appliance() records.Appliance {
	return records.Appliance{
		ID: "source-01", Role: records.Source, Environment: records.Test,
		MaxPackageSize: records.ParserCeiling,
		Keys:           []records.KeyEntry{records.OwnKey(records.ManifestSigning, b.source.Public)},
		Trusted: []records.TrustEntry{
			records.Trusted(b.control.id, records.AuthorizationSigning, b.control.key.Public),
			records.Trusted(b.second.id, records.AuthorizationSigning, b.second.key.Public),
			records.Trusted("recipient-high-01", records.RecipientHigh, b.recipientHigh),
			records.Trusted("recipient-low-01", records.RecipientLow, b.recipientLow),
		},
		IssuedAt: testNow - 100*window,
	}
}

// record returns a HIGH authorization of the first issuer that is valid at
// testNow, with a transfer id of its own for the seed.
func (b *authzBench) record(seed string) records.Authorization {
	return records.Authorization{
		TransferID: records.NewTransferID(seed), Issuer: b.control.id,
		IssuedAt: testNow - window, ExpiresAt: testNow + window, Route: records.High,
		Provenance: records.Provenance{
			Who: "Synthetic originator", What: "Synthetic test package", When: testNow - window,
			Where: "Test environment", Why: "Acceptance testing",
		},
		Operator: "op-0001",
	}
}

// request is what one run of the program is given.
type request struct {
	// appliance is the content of the appliance file. appliancePath, when set,
	// is passed in its place and no file is written.
	appliance     []byte
	appliancePath string
	// authorization is the content of the authorization file.
	authorization []byte
	// now is the value of --now, absent when nil.
	now *uint64
}

func seconds(n uint64) *uint64 { return &n }

// ordinary is a request with the ordinary appliance at testNow.
func (b *authzBench) ordinary(authorization []byte) request {
	return request{appliance: b.appliance().Bytes(), authorization: authorization, now: seconds(testNow)}
}

// baseline is the accepted case a test starts with and returns to after every
// refusal.
func (b *authzBench) baseline() (request, records.Authorization) {
	a := b.record("baseline")
	return b.ordinary(a.Signed(b.control.key)), a
}

// invoke runs the program once. It fails the test if the run broke a common
// rule or changed a file it was given.
func (b *authzBench) invoke(label string, r request) judge.Result {
	t := b.t
	t.Helper()
	// Each run has the files of its own, under new names, and nothing else.
	b.runs++
	dir := b.inputs
	earlier, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("%s: %v", label, err)
	}
	for _, entry := range earlier {
		if err := os.RemoveAll(filepath.Join(dir, entry.Name())); err != nil {
			t.Fatalf("%s: %v", label, err)
		}
	}
	number := strconv.Itoa(b.runs)
	appliance := r.appliancePath
	if appliance == "" {
		appliance = filepath.Join(dir, "appliance-"+number+".cbor")
		if err := os.WriteFile(appliance, r.appliance, 0o600); err != nil {
			t.Fatalf("%s: %v", label, err)
		}
	}
	authorization := filepath.Join(dir, "authorization-"+number+".cose")
	if err := os.WriteFile(authorization, r.authorization, 0o600); err != nil {
		t.Fatalf("%s: %v", label, err)
	}
	flags := [][]string{{"--appliance", appliance}, {"--authorization", authorization}}
	if r.now != nil {
		flags = append(flags, []string{"--now", strconv.FormatUint(*r.now, 10)})
	}
	// Flags may come in any order, so the tests do not always use one.
	turn := b.runs % len(flags)
	flags = append(flags[turn:], flags[:turn]...)
	if b.runs%2 == 0 {
		slices.Reverse(flags)
	}
	args := []string{"verify"}
	for _, flag := range flags {
		args = append(args, flag...)
	}
	unchanged := judge.Unchanged(t, dir)
	result, err := b.prog.Invoke(t.Context(), args...)
	if err != nil {
		t.Fatalf("%s: %v", label, err)
	}
	unchanged(label + ": the program may change no file it is given")
	return result
}

// accepts fails the test unless the program accepts the request with the line
// that describes want.
func (b *authzBench) accepts(label string, r request, want records.Authorization) {
	b.t.Helper()
	digest := sha256.Sum256(r.authorization)
	line := map[string]any{
		"result": "accepted", "transfer_id": want.TransferID.String(), "issuer": want.Issuer,
		"route": want.Route, "issued_at": want.IssuedAt, "expires_at": want.ExpiresAt,
		"authorization_digest": hex.EncodeToString(digest[:]),
	}
	if err := b.invoke(label, r).Accepts(line); err != nil {
		b.t.Fatalf("%s: %v", label, err)
	}
}

// refuses fails the test unless the program refuses the request with the code,
// and then accepts the baseline again.
func (b *authzBench) refuses(label string, r request, code string) {
	b.t.Helper()
	if err := b.invoke(label, r).RefusesWith(code); err != nil {
		b.t.Fatalf("%s: %v", label, err)
	}
	good, want := b.baseline()
	b.accepts(label+": the good case after the refusal", good, want)
}

// showAccepted shows the accepted case with the ordinary program and
// configuration, which every rejection test does first.
func (b *authzBench) showAccepted() {
	b.t.Helper()
	good, want := b.baseline()
	b.accepts("the accepted case", good, want)
}

// positions returns the places in n bytes that a test changes: both ends, the
// quarters, and those given.
func positions(n int, also ...int) []int {
	all := append([]int{0, 1, n / 4, n / 2, 3 * n / 4, n - 2, n - 1}, also...)
	slices.Sort(all)
	return slices.DeleteFunc(slices.Compact(all), func(p int) bool { return p < 0 || p >= n })
}

// flipped returns a copy of b with one bit of the byte at p changed.
func flipped(b []byte, p int, bit byte) []byte {
	out := slices.Clone(b)
	out[p] ^= bit
	return out
}

// joined returns the parts one after another.
func joined(parts ...[]byte) []byte { return slices.Concat(parts...) }
