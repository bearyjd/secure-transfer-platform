package authorization_test

import (
	"bytes"
	"testing"
	"time"

	"github.com/bearyjd/secure-transfer-platform/internal/authorization"
	"github.com/bearyjd/secure-transfer-platform/internal/authorization/internal/authztest"
	"github.com/bearyjd/secure-transfer-platform/internal/authorization/wire"
)

// A record whose transfer id is not 16 bytes is refused as a bad value, however
// well it is signed.
func TestATransferIDOfAnotherSizeIsRefused(t *testing.T) {
	t.Parallel()
	key := authztest.Key(t, "control")
	trusted := control(t, key)
	envelope := authztest.Sign(t, authztest.Authorization(100, 200), key)
	opened, err := wire.OpenSigned(envelope, authorization.Limit, trusted)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	record, ok := opened.Payload.(wire.Map)
	if !ok {
		t.Fatalf("the payload is a %T", opened.Payload)
	}
	for label, id := range map[string][]byte{"short": make([]byte, 15), "long": make([]byte, 17), "empty": {}} {
		payload := authztest.Encode(t, authztest.With(record, 2, id))
		forged, err := wire.Sign(payload, key, authorization.Limit)
		if err != nil {
			t.Fatalf("%s: sign: %v", label, err)
		}
		got, err := authorization.VerifyRecord(forged, trusted)
		wantCode(t, label, err, wire.BadValue)
		refusedRecord(t, label, got)
	}
}

// Whatever the random source gives, a transfer id is a UUIDv7 or an error, and
// the time in it is the time asked for.
func FuzzNewTransferID(f *testing.F) {
	f.Add(int64(0), []byte("0123456789"))
	f.Add(int64(1_700_000_000_123), bytes.Repeat([]byte{0xff}, 10))
	f.Add(int64(-1), []byte("0123456789"))
	f.Add(int64(1<<48), []byte("short"))
	f.Fuzz(func(t *testing.T, milliseconds int64, random []byte) {
		now := time.UnixMilli(milliseconds)
		id, err := authorization.NewTransferID(now, bytes.NewReader(random))
		if err != nil {
			if id != (authorization.TransferID{}) {
				t.Fatalf("an error %v with the id %s", err, id)
			}
			return
		}
		if id[6]>>4 != 7 || id[8]>>6 != 0b10 {
			t.Fatalf("%s is no UUIDv7", id)
		}
		var got int64
		for _, b := range id[:6] {
			got = got<<8 | int64(b)
		}
		if got != milliseconds {
			t.Fatalf("%s holds %d ms, want %d", id, got, milliseconds)
		}
	})
}

// A new authorization is a valid, signable record for the window asked for, or
// there is an error and nothing else.
func FuzzNew(f *testing.F) {
	f.Add("control-01", "op-0001", "HIGH", int64(3600), int64(1_700_000_000), []byte("0123456789"))
	f.Add("control-01", "", "LOW", int64(1), int64(0), []byte("0123456789"))
	f.Add("Control", " ", "BOTH", int64(0), int64(-1), []byte(nil))
	key := authztest.Key(f, "control")
	trusted := control(f, key)
	f.Fuzz(func(t *testing.T, issuer, operator, route string, seconds, now int64, random []byte) {
		request := request()
		request.Issuer, request.Operator, request.Route = issuer, operator, authorization.Route(route)
		request.Lifetime = time.Duration(seconds%1e9) * time.Second
		at := time.Unix(now, 0)
		a, err := authorization.New(request, at, bytes.NewReader(random))
		if err != nil {
			if a != (authorization.Authorization{}) {
				t.Fatalf("an error %v with %+v", err, a)
			}
			return
		}
		if now < 0 {
			t.Fatalf("an authorization issued at %d, before 1970", now)
		}
		issued, lifetime := uint64(now), uint64(request.Lifetime/time.Second) //nolint:gosec // Both are at least zero: checked above and by New.
		if a.IssuedAt != issued || a.ExpiresAt != issued+lifetime {
			t.Fatalf("the window %d to %d for %d and %v", a.IssuedAt, a.ExpiresAt, now, request.Lifetime)
		}
		envelope, err := authorization.Sign(a, key)
		if a.Issuer != "control-01" {
			return // the key is control-01's alone; only its own issuer verifies
		}
		if err != nil {
			t.Fatalf("a new authorization cannot be signed: %v", err)
		}
		record, err := authorization.VerifyRecord(envelope, trusted)
		if err != nil || record.Authorization != a {
			t.Fatalf("verified as %+v, %v; made as %+v", record.Authorization, err, a)
		}
	})
}
