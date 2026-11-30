package authorization_test

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"slices"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/bearyjd/secure-transfer-platform/internal/authorization"
	"github.com/bearyjd/secure-transfer-platform/internal/authorization/internal/authztest"
	"github.com/bearyjd/secure-transfer-platform/internal/authorization/wire"
	"github.com/bearyjd/secure-transfer-platform/internal/crypto"
	"github.com/bearyjd/secure-transfer-platform/internal/provenance"
)

type vectorFile struct {
	Trust []struct {
		Appliance string `json:"appliance_id"`
		Purpose   string `json:"purpose"`
		Public    string `json:"public_key"`
	} `json:"trust"`
	Valid   []vector `json:"valid"`
	Invalid []vector `json:"invalid"`
}

type vector struct {
	Name  string `json:"name"`
	Hex   string `json:"hex"`
	Error string `json:"error"`
}

func vectors(t testing.TB) vectorFile {
	t.Helper()
	raw, err := os.ReadFile("../../tests/fixtures/vectors/authorization.json")
	if err != nil {
		t.Fatalf("read vectors: %v", err)
	}
	var f vectorFile
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatalf("parse vectors: %v", err)
	}
	if len(f.Valid) < 3 || len(f.Invalid) < 3 || len(f.Trust) == 0 {
		t.Fatalf("%d valid and %d invalid vectors, %d keys", len(f.Valid), len(f.Invalid), len(f.Trust))
	}
	return f
}

func unhex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("hex: %v", err)
	}
	return b
}

// vectorIssuers is the published trust of the vectors, for authorizations.
func vectorIssuers(t testing.TB) wire.KeySet {
	t.Helper()
	var trusted []wire.TrustedKey
	for _, k := range vectors(t).Trust {
		if k.Purpose != "authorization-signing" {
			continue
		}
		key, err := crypto.NewVerifyKey(crypto.AlgEd25519, unhex(t, k.Public))
		if err != nil {
			t.Fatalf("a vector key: %v", err)
		}
		trusted = append(trusted, wire.TrustedKey{ApplianceID: k.Appliance, Key: key})
	}
	return issuers(t, trusted...)
}

func issuers(t testing.TB, trusted ...wire.TrustedKey) wire.KeySet {
	t.Helper()
	set, err := wire.NewKeySet(trusted)
	if err != nil {
		t.Fatalf("key set: %v", err)
	}
	return set
}

func control(t testing.TB, key crypto.SigningKey) wire.KeySet {
	t.Helper()
	return issuers(t, wire.TrustedKey{ApplianceID: "control-01", Key: key.VerifyKey()})
}

func wantCode(t testing.TB, label string, err error, want wire.Code) {
	t.Helper()
	if code, ok := wire.CodeOf(err); !ok || code != want {
		t.Errorf("%s: %v, want %s", label, err, want)
	}
}

// refusedRecord fails unless the refused call returned nothing of the record.
func refusedRecord(t testing.TB, label string, r authorization.Record) {
	t.Helper()
	if r != (authorization.Record{}) {
		t.Errorf("%s: a refusal returned %+v", label, r)
	}
}

func TestVectors(t *testing.T) {
	t.Parallel()
	f := vectors(t)
	trusted := vectorIssuers(t)
	for _, v := range f.Valid {
		envelope := unhex(t, v.Hex)
		record, err := authorization.VerifyRecord(envelope, trusted)
		if err != nil {
			t.Errorf("%s: %v", v.Name, err)
			continue
		}
		digest, err := crypto.Sum(envelope)
		if err != nil || record.Digest != digest {
			t.Errorf("%s: digest %x", v.Name, record.Digest)
		}
		// Signing what was read, with the vectors' published key, gives the
		// vector byte for byte. That key checks bytes here and is configured
		// nowhere.
		seed, err := crypto.Sum([]byte("secure-transfer-platform golden vector test key: control-01 authorization-signing"))
		if err != nil {
			t.Fatal(err)
		}
		key, err := crypto.NewSigningKey(seed[:])
		if err != nil {
			t.Fatal(err)
		}
		again, err := authorization.Sign(record.Authorization, key)
		if err != nil || !bytes.Equal(again, envelope) {
			t.Errorf("%s: signed as %x, %v", v.Name, again, err)
		}
	}
	for _, v := range f.Invalid {
		record, err := authorization.VerifyRecord(unhex(t, v.Hex), trusted)
		wantCode(t, v.Name, err, wire.Code(v.Error))
		refusedRecord(t, v.Name, record)
	}
}

func TestSignAndVerify(t *testing.T) {
	t.Parallel()
	key := authztest.Key(t, "control")
	long := strings.Repeat("x", 128)
	for label, change := range map[string]func(*authorization.Authorization){
		"as it is":      func(*authorization.Authorization) {},
		"LOW":           func(a *authorization.Authorization) { a.Route = authorization.Low },
		"no operator":   func(a *authorization.Authorization) { a.Operator = "" },
		"widest window": func(a *authorization.Authorization) { a.IssuedAt, a.ExpiresAt = 0, wire.MaxTime },
		"longest": func(a *authorization.Authorization) {
			a.Provenance.Who, a.Provenance.What, a.Provenance.Where, a.Provenance.Why = long, long, long, long
			a.Provenance.When, a.IssuedAt, a.ExpiresAt = wire.MaxTime, wire.MaxTime-1, wire.MaxTime
			a.Issuer, a.Operator = "c"+long[:31], long[:32]
		},
	} {
		a := authztest.Authorization(100, 200)
		change(&a)
		envelope := authztest.Sign(t, a, key)
		if len(envelope) > authorization.Limit {
			t.Errorf("%s: %d bytes", label, len(envelope))
		}
		set := issuers(t, wire.TrustedKey{ApplianceID: a.Issuer, Key: key.VerifyKey()})
		record, err := authorization.VerifyRecord(envelope, set)
		if err != nil || record.Authorization != a {
			t.Errorf("%s: %+v, %v", label, record.Authorization, err)
		}
		kid, err := key.VerifyKey().KeyID()
		if err != nil || record.KeyID != kid {
			t.Errorf("%s: key %x, %v", label, record.KeyID, err)
		}
		// Ed25519 is deterministic: the same record gives the same label.
		if again := authztest.Sign(t, a, key); !bytes.Equal(again, envelope) {
			t.Errorf("%s: signed differently the second time", label)
		}
	}
}

func TestSignRefusals(t *testing.T) {
	t.Parallel()
	key := authztest.Key(t, "control")
	for label, c := range map[string]struct {
		change func(*authorization.Authorization)
		want   wire.Code
	}{
		"no transfer id":    {func(a *authorization.Authorization) { a.TransferID = authorization.TransferID{} }, wire.BadValue},
		"a version 4 id":    {func(a *authorization.Authorization) { a.TransferID[6] = 0x40 }, wire.BadValue},
		"another variant":   {func(a *authorization.Authorization) { a.TransferID[8] = 0xc0 }, wire.BadValue},
		"no issuer":         {func(a *authorization.Authorization) { a.Issuer = "" }, wire.BadValue},
		"no route":          {func(a *authorization.Authorization) { a.Route = "" }, wire.BadValue},
		"a lower route":     {func(a *authorization.Authorization) { a.Route = "high" }, wire.BadValue},
		"a time too late":   {func(a *authorization.Authorization) { a.ExpiresAt = wire.MaxTime + 1 }, wire.BadValue},
		"an empty window":   {func(a *authorization.Authorization) { a.ExpiresAt = a.IssuedAt }, wire.Inconsistent},
		"a reversed window": {func(a *authorization.Authorization) { a.ExpiresAt = a.IssuedAt - 1 }, wire.Inconsistent},
		"a bad operator":    {func(a *authorization.Authorization) { a.Operator = "OP" }, wire.BadValue},
		"no provenance":     {func(a *authorization.Authorization) { a.Provenance.Who = "" }, wire.BadValue},
		"a bad provenance":  {func(a *authorization.Authorization) { a.Provenance.Why = "\n" }, wire.BadValue},
	} {
		a := authztest.Authorization(100, 200)
		c.change(&a)
		envelope, err := authorization.Sign(a, key)
		wantCode(t, label, err, c.want)
		if envelope != nil {
			t.Errorf("%s: returned a label", label)
		}
	}
	if _, err := authorization.Sign(authztest.Authorization(1, 2), crypto.SigningKey{}); err == nil {
		t.Error("signed with the zero key")
	}
}

func TestTransferIDString(t *testing.T) {
	t.Parallel()
	id := authorization.TransferID{0x01, 0x9f, 0xab, 0xcd, 0xef, 0x01, 0x7f, 0x00, 0xbf, 0xff, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60}
	if got, want := id.String(), "019fabcd-ef01-7f00-bfff-102030405060"; got != want {
		t.Errorf("%s, want %s", got, want)
	}
}

func TestNewTransferID(t *testing.T) {
	t.Parallel()
	ones := bytes.Repeat([]byte{0xff}, 10)
	for _, c := range []struct {
		now    time.Time
		random []byte
		want   string
	}{
		{time.UnixMilli(0), make([]byte, 10), "00000000-0000-7000-8000-000000000000"},
		{time.UnixMilli(0x0123456789ab), ones, "01234567-89ab-7fff-bfff-ffffffffffff"},
		{time.UnixMilli(1<<48 - 1), ones, "ffffffff-ffff-7fff-bfff-ffffffffffff"},
		{time.UnixMilli(1).Add(999 * time.Microsecond), []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10},
			"00000000-0001-7102-8304-05060708090a"},
	} {
		id, err := authorization.NewTransferID(c.now, bytes.NewReader(c.random))
		if err != nil || id.String() != c.want {
			t.Errorf("%v: %s, %v; want %s", c.now, id, err, c.want)
		}
	}
	for label, c := range map[string]struct {
		now    time.Time
		random io.Reader
	}{
		"before 1970":        {time.UnixMilli(-1), bytes.NewReader(ones)},
		"the zero time":      {time.Time{}, bytes.NewReader(ones)},
		"past 48 bits":       {time.UnixMilli(1 << 48), bytes.NewReader(ones)},
		"far past 48 bits":   {time.Unix(1<<62, 0), bytes.NewReader(ones)},
		"no random source":   {time.Unix(1, 0), nil},
		"short randomness":   {time.Unix(1, 0), bytes.NewReader(ones[:9])},
		"no randomness":      {time.Unix(1, 0), bytes.NewReader(nil)},
		"failing randomness": {time.Unix(1, 0), iotest.ErrReader(errors.New("broken"))},
	} {
		if id, err := authorization.NewTransferID(c.now, c.random); err == nil || id != (authorization.TransferID{}) {
			t.Errorf("%s: %s, %v", label, id, err)
		}
	}
}

func request() authorization.Request {
	a := authztest.Authorization(0, 1)
	return authorization.Request{
		Issuer: a.Issuer, Operator: a.Operator, Route: authorization.Low, Provenance: a.Provenance,
		Lifetime: time.Hour,
	}
}

func TestNew(t *testing.T) {
	t.Parallel()
	now := time.Unix(1_700_000_000, 999_999_999)
	a, err := authorization.New(request(), now, authztest.Random(t, "ids"))
	if err != nil {
		t.Fatal(err)
	}
	want := authorization.Authorization{
		TransferID: a.TransferID, Issuer: "control-01", IssuedAt: 1_700_000_000, ExpiresAt: 1_700_003_600,
		Route: authorization.Low, Provenance: request().Provenance, Operator: "op-0001",
	}
	if a != want {
		t.Errorf("%+v, want %+v", a, want)
	}
	id, err := authorization.NewTransferID(now, authztest.Random(t, "ids"))
	if err != nil || a.TransferID != id {
		t.Errorf("transfer id %s, want %s (%v)", a.TransferID, id, err)
	}
	// Two requests with one random source get two ids.
	random := authztest.Random(t, "ids")
	first, err1 := authorization.New(request(), now, random)
	second, err2 := authorization.New(request(), now, random)
	if err1 != nil || err2 != nil || first.TransferID == second.TransferID {
		t.Errorf("%s and %s: %v, %v", first.TransferID, second.TransferID, err1, err2)
	}
	// What it makes can be signed and is valid from the moment it was made.
	key := authztest.Key(t, "control")
	record, err := authorization.VerifyRecord(authztest.Sign(t, a, key), control(t, key))
	if err != nil || authorization.CheckWindow(record.Authorization, now) != nil {
		t.Errorf("%v", err)
	}
	// The shortest lifetime, ending at the last time there is.
	least := request()
	least.Lifetime = time.Second
	last, err := authorization.New(least, time.Unix(wire.MaxTime-1, 0), random)
	if err != nil || last.ExpiresAt != wire.MaxTime {
		t.Errorf("%+v, %v", last, err)
	}
}

func TestNewRefusals(t *testing.T) {
	t.Parallel()
	for label, change := range map[string]func(*authorization.Request, *time.Time){
		"no lifetime":         func(r *authorization.Request, _ *time.Time) { r.Lifetime = 0 },
		"a negative lifetime": func(r *authorization.Request, _ *time.Time) { r.Lifetime = -time.Hour },
		"under a second":      func(r *authorization.Request, _ *time.Time) { r.Lifetime = time.Second - 1 },
		"a part of a second":  func(r *authorization.Request, _ *time.Time) { r.Lifetime = time.Second + 1 },
		"an end past the year 9999": func(r *authorization.Request, now *time.Time) {
			r.Lifetime, *now = 2*time.Second, time.Unix(wire.MaxTime-1, 0)
		},
		"before 1970":         func(_ *authorization.Request, now *time.Time) { *now = time.Unix(-1, 0) },
		"past the year 9999":  func(_ *authorization.Request, now *time.Time) { *now = time.Unix(wire.MaxTime+1, 0) },
		"a bad issuer":        func(r *authorization.Request, _ *time.Time) { r.Issuer = "Control" },
		"no route":            func(r *authorization.Request, _ *time.Time) { r.Route = "" },
		"a bad operator":      func(r *authorization.Request, _ *time.Time) { r.Operator = " " },
		"an empty provenance": func(r *authorization.Request, _ *time.Time) { r.Provenance.Where = "" },
		"another route":       func(r *authorization.Request, _ *time.Time) { r.Route = "BOTH" },
	} {
		r, now := request(), time.Unix(1_700_000_000, 0)
		change(&r, &now)
		if a, err := authorization.New(r, now, authztest.Random(t, label)); err == nil || a != (authorization.Authorization{}) {
			t.Errorf("%s: %+v, %v", label, a, err)
		}
	}
	if _, err := authorization.New(request(), time.Unix(1, 0), nil); err == nil {
		t.Error("made an authorization without randomness")
	}
}

func TestCheckWindow(t *testing.T) {
	t.Parallel()
	a := authztest.Authorization(100, 200)
	for _, c := range []struct {
		now  time.Time
		want wire.Code
	}{
		{time.Time{}, authorization.NotYetValid},
		{time.Unix(-1<<62, 0), authorization.NotYetValid},
		{time.Unix(-1, 0), authorization.NotYetValid},
		{time.Unix(0, 0), authorization.NotYetValid},
		{time.Unix(99, 999_999_999), authorization.NotYetValid},
		{time.Unix(100, 0), ""},
		{time.Unix(199, 999_999_999), ""},
		{time.Unix(200, 0), authorization.Expired},
		{time.Unix(201, 0), authorization.Expired},
		{time.Unix(1<<32+150, 0), authorization.Expired},
		{time.Unix(wire.MaxTime+1, 0), authorization.Expired},
	} {
		err := authorization.CheckWindow(a, c.now)
		if c.want == "" {
			if err != nil {
				t.Errorf("%v: %v", c.now, err)
			}
			continue
		}
		wantCode(t, c.now.String(), err, c.want)
	}
	// A window from 1970 on: before it nothing is valid.
	wantCode(t, "before 1970", authorization.CheckWindow(authztest.Authorization(0, 10), time.Unix(-1, 0)),
		authorization.NotYetValid)
	// A record with an empty window is never valid.
	for _, now := range []int64{99, 100, 101} {
		if authorization.CheckWindow(authztest.Authorization(100, 100), time.Unix(now, 0)) == nil {
			t.Errorf("an empty window is open at %d", now)
		}
	}
}

// Every changed bit of a signed authorization, and every cut or addition, is
// refused.
func TestEveryChangeIsRefused(t *testing.T) {
	t.Parallel()
	key := authztest.Key(t, "control")
	trusted := control(t, key)
	envelope := authztest.Sign(t, authztest.Authorization(100, 200), key)
	refused := func(data []byte) {
		t.Helper()
		record, err := authorization.VerifyRecord(data, trusted)
		if _, ok := wire.CodeOf(err); !ok {
			t.Errorf("%x: %v", data, err)
		}
		refusedRecord(t, "a changed record", record)
	}
	for i := range envelope {
		for bit := range 8 {
			changed := slices.Clone(envelope)
			changed[i] ^= 1 << bit
			refused(changed)
		}
		refused(envelope[:i])
	}
	refused(append(slices.Clone(envelope), 0))
	refused(append(slices.Clone(envelope), '\r'))
}

// The record returned does not change with the caller's buffer.
func TestRecordKeepsNoInput(t *testing.T) {
	t.Parallel()
	key := authztest.Key(t, "control")
	a := authztest.Authorization(100, 200)
	envelope := authztest.Sign(t, a, key)
	record, err := authorization.VerifyRecord(envelope, control(t, key))
	if err != nil {
		t.Fatal(err)
	}
	clear(envelope)
	if record.Authorization != a {
		t.Errorf("after the input changed: %+v", record.Authorization)
	}
}

// Errors never carry what a record says.
func TestErrorsCarryNoContent(t *testing.T) {
	t.Parallel()
	const marker = "SENSITIVE-MARKER"
	key := authztest.Key(t, "control")
	a := authztest.Authorization(100, 200)
	a.Provenance.Who, a.Provenance.Why = marker, marker
	a.Issuer, a.Operator = "marker-issuer", "marker-operator"
	envelope := authztest.Sign(t, a, key)
	_, mismatch := authorization.VerifyRecord(envelope, control(t, key))
	_, untrusted := authorization.VerifyRecord(envelope, wire.KeySet{})
	verifier := verifierFor(t, authztest.Source(t, "test", "marker-issuer", key), 300)
	_, expired := verifier.Verify(envelope)
	bad := a
	bad.Provenance.Why = marker + "\x00"
	_, unsigned := authorization.Sign(bad, key)
	for _, err := range []error{mismatch, untrusted, expired, unsigned} {
		if err == nil {
			t.Fatal("not refused")
		}
		for _, secret := range []string{marker, "marker-issuer", "marker-operator"} {
			if strings.Contains(err.Error(), secret) {
				t.Errorf("an error carries content: %v", err)
			}
		}
	}
}

// FuzzSign: whatever an operator enters, what is signed is a record that
// verifies to exactly that, and anything else is refused.
func FuzzSign(f *testing.F) {
	a := authztest.Authorization(100, 200)
	p := a.Provenance
	f.Add(a.TransferID[:], a.Issuer, a.Operator, string(a.Route), p.Who, p.What, p.Where, p.Why, p.When,
		a.IssuedAt, a.ExpiresAt)
	f.Add([]byte(nil), "", "", "", "", "", "", "", uint64(0), uint64(1), uint64(1))
	key := authztest.Key(f, "control")
	f.Fuzz(func(t *testing.T, id []byte, issuer, operator, route, who, what, where, why string,
		when, issued, expires uint64) {
		in := authorization.Authorization{
			Issuer: issuer, Operator: operator, Route: authorization.Route(route),
			IssuedAt: issued, ExpiresAt: expires,
			Provenance: provenance.Provenance{Who: who, What: what, When: when, Where: where, Why: why},
		}
		copy(in.TransferID[:], id)
		envelope, err := authorization.Sign(in, key)
		if err != nil {
			if _, ok := wire.CodeOf(err); !ok || envelope != nil {
				t.Fatalf("%+v: %v", in, err)
			}
			return
		}
		if !wire.ValidApplianceID(issuer) || (route != "HIGH" && route != "LOW") || expires <= issued {
			t.Fatalf("signed %+v", in)
		}
		set := issuers(t, wire.TrustedKey{ApplianceID: issuer, Key: key.VerifyKey()})
		record, err := authorization.VerifyRecord(envelope, set)
		if err != nil || record.Authorization != in {
			t.Fatalf("%+v verifies as %+v, %v", in, record.Authorization, err)
		}
	})
}

// FuzzVerifyRecord: whatever is accepted is exactly the record the trusted key
// signs for what it was read as.
func FuzzVerifyRecord(f *testing.F) {
	key := authztest.Key(f, "control")
	trusted := control(f, key)
	good := authztest.Sign(f, authztest.Authorization(100, 200), key)
	f.Add(good)
	f.Add(good[:len(good)-1])
	v := vectors(f)
	for _, c := range append(v.Valid, v.Invalid...) {
		f.Add(unhex(f, c.Hex))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		record, err := authorization.VerifyRecord(data, trusted)
		if err != nil {
			if _, ok := wire.CodeOf(err); !ok || record != (authorization.Record{}) {
				t.Fatalf("%x: %v, %+v", data, err, record)
			}
			return
		}
		again, err := authorization.Sign(record.Authorization, key)
		if err != nil || !bytes.Equal(again, data) || record.Issuer != "control-01" {
			t.Fatalf("accepted %x as %+v, which signs as %x (%v)", data, record, again, err)
		}
	})
}
