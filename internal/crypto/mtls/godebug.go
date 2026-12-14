package mtls

import (
	"fmt"
	"os"
	"runtime/debug"
	"strings"
)

// This package leaves the key exchange groups, cipher suites and signature
// algorithms to the pinned toolchain, whose defaults include the hybrid of
// X25519 and ML-KEM-768. A GODEBUG setting can change some of them without
// any message: "tlsmlkem=0" removes the hybrid group, for one. CheckProcess is
// for a program to call before it connects or listens, so that it refuses to
// start with such a setting instead.

// settingPrefixes begin the names of the GODEBUG settings of crypto/tls
// (tls10server, tls3des, tlsmaxrsasize, tlsmlkem, tlsrsakex, tlsunsafeekm and
// any later one) and of crypto/x509 (x509sha1, x509negativeserial,
// x509usepolicies and the rest). Any setting by these names is refused, set to
// what value it may, so that a later toolchain's new setting is covered.
var settingPrefixes = []string{"tls", "x509"}

// CheckGODEBUG returns ErrConfig if value, the content of a GODEBUG variable
// or of a build's default, sets any setting that begins like one of crypto/tls
// or of crypto/x509. It judges names only, not values, and does not stop at the
// first setting it knows to be harmless. White space before a name is ignored,
// which the runtime does not do, so that a setting spelled that way is refused
// whether or not it takes effect.
func CheckGODEBUG(value string) error {
	for entry := range strings.SplitSeq(value, ",") {
		name, _, _ := strings.Cut(entry, "=")
		name = strings.Trim(name, " \t\n\v\f\r")
		for _, prefix := range settingPrefixes {
			if strings.HasPrefix(name, prefix) {
				return fmt.Errorf("mtls: GODEBUG sets %q, which can change TLS defaults: %w", name, ErrConfig)
			}
		}
	}
	return nil
}

// CheckProcess returns ErrConfig if the running program has a GODEBUG
// environment variable, or a default recorded when it was built (from a godebug
// line in go.mod or a //go:debug line), that CheckGODEBUG refuses. It is also
// ErrConfig if the build record cannot be read, because the defaults are then
// not known.
func CheckProcess() error {
	return checkProcess(os.Getenv, debug.ReadBuildInfo)
}

func checkProcess(getenv func(string) string, readBuildInfo func() (*debug.BuildInfo, bool)) error {
	if err := CheckGODEBUG(getenv("GODEBUG")); err != nil {
		return fmt.Errorf("environment: %w", err)
	}
	info, ok := readBuildInfo()
	if !ok || info == nil {
		return fmt.Errorf("mtls: the build record is not readable, so its GODEBUG defaults are unknown: %w", ErrConfig)
	}
	for _, setting := range info.Settings {
		if setting.Key != "DefaultGODEBUG" {
			continue
		}
		if err := CheckGODEBUG(setting.Value); err != nil {
			return fmt.Errorf("build default: %w", err)
		}
	}
	return nil
}
