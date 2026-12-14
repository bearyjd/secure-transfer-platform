package authorization_test

import (
	"bytes"
	"slices"
	"testing"
	"time"

	"github.com/bearyjd/secure-transfer-platform/internal/authorization"
	"github.com/bearyjd/secure-transfer-platform/internal/authorization/internal/authztest"
	"github.com/bearyjd/secure-transfer-platform/internal/authorization/wire"
	"github.com/bearyjd/secure-transfer-platform/internal/crypto"
)

// at is a test clock that stands still.
func at(seconds int64) authorization.Clock {
	return authorization.Clock{Now: func() time.Time { return time.Unix(seconds, 0) }, Test: true}
}

func verifierFor(t testing.TB, record []byte, seconds int64) *authorization.Verifier {
	t.Helper()
	v, err := authorization.NewVerifier(record, at(seconds))
	if err != nil {
		t.Fatalf("verifier: %v", err)
	}
	return v
}

func TestVerifier(t *testing.T) {
	t.Parallel()
	key, stranger := authztest.Key(t, "control"), authztest.Key(t, "stranger")
	a := authztest.Authorization(100, 200)
	envelope := authztest.Sign(t, a, key)
	appliance := authztest.Source(t, "test", "control-01", key)
	v := verifierFor(t, appliance, 150)
	// The verifier stores nothing: replay is its caller's business.
	for range 2 {
		record, err := v.Verify(envelope)
		if err != nil || record.Authorization != a {
			t.Fatalf("%+v, %v", record, err)
		}
	}
	// It keeps nothing of the record it was made from.
	clear(appliance)
	if _, err := v.Verify(envelope); err != nil {
		t.Errorf("after the configuration's buffer changed: %v", err)
	}
	other := a
	other.Issuer = "control-02"
	for label, c := range map[string]struct {
		seconds  int64
		envelope []byte
		want     wire.Code
	}{
		"early":                 {99, envelope, authorization.NotYetValid},
		"at expiry":             {200, envelope, authorization.Expired},
		"a stranger":            {150, authztest.Sign(t, a, stranger), wire.UntrustedKey},
		"another issuer":        {150, authztest.Sign(t, other, key), wire.IssuerMismatch},
		"malformed":             {150, envelope[:10], wire.Malformed},
		"expired and forged":    {500, append(slices.Clone(envelope[:len(envelope)-1]), envelope[len(envelope)-1]^1), wire.BadSignature},
		"expired and unknown":   {500, authztest.Sign(t, a, stranger), wire.UntrustedKey},
		"early, another issuer": {1, authztest.Sign(t, other, key), wire.IssuerMismatch},
	} {
		record, err := verifierFor(t, authztest.Source(t, "test", "control-01", key), c.seconds).Verify(c.envelope)
		wantCode(t, label, err, c.want)
		refusedRecord(t, label, record)
	}
}

// The clock is read once for each authorization that verified, and not before.
func TestVerifierClock(t *testing.T) {
	t.Parallel()
	key := authztest.Key(t, "control")
	envelope := authztest.Sign(t, authztest.Authorization(100, 200), key)
	reads := 0
	times := []int64{99, 100, 199, 200}
	v, err := authorization.NewVerifier(authztest.Source(t, "production", "control-01", key),
		authorization.Clock{Now: func() time.Time {
			reads++
			return time.Unix(times[reads-1], 0)
		}})
	if err != nil {
		t.Fatal(err)
	}
	if reads != 0 {
		t.Fatalf("%d reads before any authorization", reads)
	}
	if _, err := v.Verify([]byte{0xff}); err == nil || reads != 0 {
		t.Fatalf("%v, %d reads for a refused record", err, reads)
	}
	for i, want := range []wire.Code{authorization.NotYetValid, "", "", authorization.Expired} {
		_, err := v.Verify(envelope)
		if want == "" && err != nil {
			t.Errorf("read %d: %v", i, err)
		} else if want != "" {
			wantCode(t, "a later time", err, want)
		}
		if reads != i+1 {
			t.Fatalf("%d reads after %d authorizations", reads, i+1)
		}
	}
}

func TestVerifierNeedsToBeMade(t *testing.T) {
	t.Parallel()
	key := authztest.Key(t, "control")
	envelope := authztest.Sign(t, authztest.Authorization(0, wire.MaxTime), key)
	var none *authorization.Verifier
	for _, v := range []*authorization.Verifier{none, {}} {
		record, err := v.Verify(envelope)
		if err == nil {
			t.Error("an unmade verifier accepted")
		}
		refusedRecord(t, "unmade", record)
	}
	if v, err := authorization.NewVerifier(authztest.Source(t, "test", "control-01", key),
		authorization.Clock{}); err == nil || v != nil {
		t.Errorf("a verifier without a clock: %v", err)
	}
}

func TestTestClock(t *testing.T) {
	t.Parallel()
	key := authztest.Key(t, "control")
	for _, c := range []struct {
		environment string
		test        bool
		want        wire.Code
	}{
		{"development", true, ""}, {"test", true, ""}, {"production", true, authorization.TestClockRefused},
		{"development", false, ""}, {"test", false, ""}, {"production", false, ""},
	} {
		clock := at(1)
		clock.Test = c.test
		v, err := authorization.NewVerifier(authztest.Source(t, c.environment, "control-01", key), clock)
		if c.want == "" {
			if err != nil || v == nil {
				t.Errorf("%s, test clock %t: %v", c.environment, c.test, err)
			}
			continue
		}
		wantCode(t, c.environment, err, c.want)
		if v != nil {
			t.Errorf("%s: a verifier was returned", c.environment)
		}
	}
}

func TestInvalidConfiguration(t *testing.T) {
	t.Parallel()
	key := authztest.Key(t, "control")
	public := key.VerifyKey().Bytes()
	good := authztest.TrustEntry(t, "control-01", "authorization-signing", public)
	smallOrder := append([]byte{1}, make([]byte, crypto.PublicKeySize-1)...)
	source := func(environment string, trusted ...wire.Map) []byte {
		return authztest.Encode(t, authztest.Appliance("source-01", "SOURCE", environment, nil, trusted))
	}
	valid := source("test", good)
	for label, record := range map[string][]byte{
		"nothing":          nil,
		"malformed":        valid[:len(valid)-1],
		"a byte after it":  append(slices.Clone(valid), 0),
		"too large":        bytes.Repeat([]byte{0}, 65537),
		"an authorization": authztest.Sign(t, authztest.Authorization(1, 2), key),
		"a CONTROL":        authztest.Encode(t, authztest.Appliance("control-01", "CONTROL", "test", nil, nil)),
		"a gateway":        authztest.Encode(t, authztest.Appliance("gateway-01", "HIGH-GATEWAY", "test", nil, nil)),
		"an inconsistency": source("test", good, good),
		"a key of small order": source("test", good,
			authztest.TrustEntry(t, "control-09", "authorization-signing", smallOrder)),
		"only a key of small order": source("production",
			authztest.TrustEntry(t, "control-09", "authorization-signing", smallOrder)),
	} {
		// The configuration is judged before the test clock.
		for _, clock := range []authorization.Clock{at(1), {Now: time.Now}} {
			v, err := authorization.NewVerifier(record, clock)
			wantCode(t, label, err, authorization.ConfigInvalid)
			if v != nil {
				t.Errorf("%s: a verifier was returned", label)
			}
		}
	}
	// A SOURCE that trusts nobody is configured, and accepts nothing. A key of
	// small order of another purpose is not looked at.
	for label, record := range map[string][]byte{
		"nobody": source("test"),
		"recipients only": source("test",
			authztest.TrustEntry(t, "r-01", "recipient-high", public),
			authztest.TrustEntry(t, "r-02", "recipient-low", smallOrder)),
	} {
		_, err := verifierFor(t, record, 1).Verify(authztest.Sign(t, authztest.Authorization(0, 10), key))
		wantCode(t, label, err, wire.UntrustedKey)
	}
}

// FuzzNewVerifier: a configuration is accepted only if it is a valid record 10
// of a SOURCE; every refusal says CONFIG_INVALID.
func FuzzNewVerifier(f *testing.F) {
	key := authztest.Key(f, "control")
	f.Add(authztest.Source(f, "test", "control-01", key))
	f.Add(authztest.Source(f, "production", "control-01", key))
	f.Add([]byte(nil))
	f.Fuzz(func(t *testing.T, record []byte) {
		for _, test := range []bool{false, true} {
			clock := at(1)
			clock.Test = test
			v, err := authorization.NewVerifier(record, clock)
			if err == nil {
				if v == nil {
					t.Fatalf("%x: no verifier and no error", record)
				}
				continue
			}
			code, ok := wire.CodeOf(err)
			if !ok || v != nil || (code != authorization.ConfigInvalid &&
				(code != authorization.TestClockRefused || !test)) {
				t.Fatalf("%x: %v", record, err)
			}
		}
	})
}

// FuzzVerify: a Verifier accepts only what the trusted key signed, inside its
// window.
func FuzzVerify(f *testing.F) {
	key := authztest.Key(f, "control")
	appliance := authztest.Source(f, "test", "control-01", key)
	good := authztest.Sign(f, authztest.Authorization(100, 200), key)
	f.Add(good, int64(150))
	f.Add(good, int64(200))
	f.Add(good[1:], int64(150))
	f.Fuzz(func(t *testing.T, envelope []byte, now int64) {
		record, err := verifierFor(t, appliance, now).Verify(envelope)
		if err != nil {
			if record != (authorization.Record{}) {
				t.Fatalf("a refusal returned %+v", record)
			}
			return
		}
		again := authztest.Sign(t, record.Authorization, key)
		if !bytes.Equal(again, envelope) || now < 0 || uint64(now) < record.IssuedAt || uint64(now) >= record.ExpiresAt {
			t.Fatalf("accepted %x at %d", envelope, now)
		}
	})
}
