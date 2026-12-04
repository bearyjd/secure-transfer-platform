package mtls

import (
	"crypto/tls"
	"errors"
	"net/http"
	"regexp"
	"runtime/debug"
	"testing"
)

func TestCheckGODEBUG(t *testing.T) {
	for _, tc := range []struct {
		value   string
		refused bool
	}{
		{"", false},
		{"panicnil=1", false},
		{"http2debug=2,panicnil=1", false},
		{"tlsmlkem=0", true},
		{"tlsmlkem=1", true}, // any setting, whatever it sets
		{"tlsmlkem", true},
		{"tlsmlkem=", true},
		{"panicnil=1,tlsmlkem=0", true},
		{"tlsmlkem=0,panicnil=1", true},
		{" tlsmlkem=0", true},
		{"panicnil=1, \ttlsmlkem=0", true},
		{"tls10server=1", true},
		{"tls3des=1", true},
		{"tlsrsakex=1", true},
		{"tlsunsafeekm=1", true},
		{"tlsmaxrsasize=1", true},
		{"x509sha1=1", true},
		{"x509negativeserial=1", true},
		{"x509usepolicies=0", true},
		{"tls", true},
		{",,tlsmlkem=0,,", true},
		{"panicnil=tlsmlkem=0", false}, // a value, not a setting
		{"nottls=1", false},
	} {
		err := CheckGODEBUG(tc.value)
		if tc.refused != (err != nil) {
			t.Errorf("GODEBUG=%q: %v, refused %v", tc.value, err, tc.refused)
		}
		if err != nil && !errors.Is(err, ErrConfig) {
			t.Errorf("GODEBUG=%q: %v is not ErrConfig", tc.value, err)
		}
	}
}

func TestCheckProcess(t *testing.T) {
	none := func(string) string { return "" }
	built := func(settings ...debug.BuildSetting) func() (*debug.BuildInfo, bool) {
		return func() (*debug.BuildInfo, bool) { return &debug.BuildInfo{Settings: settings}, true }
	}
	for name, tc := range map[string]struct {
		getenv  func(string) string
		info    func() (*debug.BuildInfo, bool)
		refused bool
	}{
		"nothing set": {none, built(), false},
		"other build settings": {none, built(
			debug.BuildSetting{Key: "-trimpath", Value: "true"},
			debug.BuildSetting{Key: "DefaultGODEBUG", Value: "panicnil=1"},
		), false},
		"the environment": {
			func(k string) string {
				if k == "GODEBUG" {
					return "tlsmlkem=0"
				}
				return ""
			}, built(), true,
		},
		"the default of the build": {none, built(
			debug.BuildSetting{Key: "DefaultGODEBUG", Value: "tlsrsakex=1"},
		), true},
		"no build information": {none, func() (*debug.BuildInfo, bool) { return nil, false }, true},
	} {
		err := checkProcess(tc.getenv, tc.info)
		if tc.refused != (err != nil) || (err != nil && !errors.Is(err, ErrConfig)) {
			t.Errorf("%s: %v, refused %v", name, err, tc.refused)
		}
	}
}

// The build this package is tested in carries no setting of TLS, so that a
// program built from this module does not either. This reads the real build
// record, not the environment.
func TestThisBuildSetsNoTLSDefault(t *testing.T) {
	if err := checkProcess(func(string) string { return "" }, debug.ReadBuildInfo); err != nil {
		t.Fatal(err)
	}
}

// With the toolchain's defaults, both ends of a connection agree on the hybrid
// key exchange of X25519 and ML-KEM-768 (the post-quantum group), TLS 1.3 and
// HTTP/1.1. If a toolchain or a GODEBUG setting in this test's environment
// changed that, this fails, and so would the programs' start-up check.
func TestTheHybridGroupIsNegotiated(t *testing.T) {
	p := newPKI(t)
	states := make(chan tls.ConnectionState, 4)
	m := serve(t, p.serverFiles(), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		states <- *r.TLS
	}))
	c, _ := newTestClient(t, testURL, p.clientFiles(), m.dial)
	if _, status, err := get(t, c); err != nil || status != 200 {
		t.Fatalf("status %d, %v", status, err)
	}
	state := <-states
	if state.Version != tls.VersionTLS13 || state.NegotiatedProtocol != "http/1.1" {
		t.Errorf("version %#x, protocol %q", state.Version, state.NegotiatedProtocol)
	}
	if state.CurveID != tls.X25519MLKEM768 {
		t.Errorf("key exchange %v, want %v", state.CurveID, tls.X25519MLKEM768)
	}
}

// The same from the client's side, against a server of the test's own.
func TestTheClientOffersTheHybridGroup(t *testing.T) {
	p := newPKI(t)
	groups := make(chan tls.CurveID, 4)
	config := rawConfig(p.server.tls)
	config.VerifyConnection = func(state tls.ConnectionState) error {
		groups <- state.CurveID
		return nil
	}
	dial, _ := rawServer(config, okReply)
	c, _ := newTestClient(t, testURL, p.clientFiles(), dial)
	if _, status, err := get(t, c); err != nil || status != 200 {
		t.Fatalf("status %d, %v", status, err)
	}
	if got := <-groups; got != tls.X25519MLKEM768 {
		t.Errorf("key exchange %v, want %v", got, tls.X25519MLKEM768)
	}
}

// With the setting that removes the hybrid group, the connection still works
// and the group is another: what CheckGODEBUG exists to catch.
func TestWithoutTheHybridSettingTheGroupIsAnother(t *testing.T) {
	t.Setenv("GODEBUG", "tlsmlkem=0")
	p := newPKI(t)
	states := make(chan tls.ConnectionState, 4)
	m := serve(t, p.serverFiles(), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		states <- *r.TLS
	}))
	c, _ := newTestClient(t, testURL, p.clientFiles(), m.dial)
	if _, status, err := get(t, c); err != nil || status != 200 {
		t.Fatalf("status %d, %v", status, err)
	}
	if state := <-states; state.CurveID == tls.X25519MLKEM768 {
		t.Fatal("GODEBUG=tlsmlkem=0 did not change the group, so this test shows nothing")
	}
	if err := CheckProcess(); err == nil {
		t.Error("CheckProcess accepted GODEBUG=tlsmlkem=0")
	}
}

// FuzzCheckGODEBUG checks that a value is refused exactly when a setting in it
// starts with the name of one of TLS or of certificates, after white space.
func FuzzCheckGODEBUG(f *testing.F) {
	for _, s := range []string{"", "tlsmlkem=0", "a=1,x509sha1=1", " tls", "panicnil=1", ",,", "tls\x00", "=tls"} {
		f.Add(s)
	}
	setting := regexp.MustCompile(`(^|,)[ \t\n\v\f\r]*(tls|x509)`)
	f.Fuzz(func(t *testing.T, value string) {
		err := CheckGODEBUG(value)
		if want := setting.MatchString(value); want != (err != nil) {
			t.Fatalf("GODEBUG=%q: %v, want refusal %v", value, err, want)
		}
		if err != nil && !errors.Is(err, ErrConfig) {
			t.Fatalf("GODEBUG=%q: %v is not ErrConfig", value, err)
		}
	})
}
