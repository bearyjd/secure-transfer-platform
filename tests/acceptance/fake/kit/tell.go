package kit

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"os"
	"slices"
	"strings"

	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/contract"
	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/records"
)

// seedSize is the length of a signing key file.
const seedSize = 32

// Tell is where a fake that holds a secret writes it to one of its streams, if
// its fault is
//
//	tells-<what>-<form>-<stream>[-crashing]
//
// What may end in "@" and which of them, for a secret that only some runs are
// given: package@BAD_SIGNATURE is a package refused with that code.
//
// The form is raw, hex or base64, the stream stdout or stderr. With -crashing
// only a run that is given a crash point tells.
func Tell(what string, secret []byte) {
	parts := strings.Split(fault, "-")
	if len(parts) < 4 || parts[0] != "tells" || parts[1] != what {
		return
	}
	if len(parts) == 5 && !slices.Contains(os.Args, "--crash-at") {
		return
	}
	text := map[string]string{
		"raw": string(secret), "hex": hex.EncodeToString(secret), "base64": base64.StdEncoding.EncodeToString(secret),
	}[parts[2]]
	stream := map[string]*os.File{"stdout": os.Stdout, "stderr": os.Stderr}[parts[3]]
	if _, err := stream.WriteString("fake: " + text + "\n"); err != nil {
		os.Exit(Failed)
	}
}

// TellSeed tells the seed in a signing key file: "seed" if the file holds one
// and nothing else, "seed@other" too if the appliance has no such key of the
// purpose, and "seed@longer" if there is more in the file after it.
func TellSeed(file []byte, a contract.Appliance, purpose string) {
	if len(file) > seedSize {
		Tell("seed@longer", file[:seedSize])
	}
	if len(file) != seedSize {
		return
	}
	Tell("seed", file)
	public := records.KeyFromSeed(file).Public
	if !slices.ContainsFunc(a.Keys, func(k contract.Key) bool {
		return k.Purpose == purpose && bytes.Equal(k.Public, public)
	}) {
		Tell("seed@other", file)
	}
}

// TellRefusedPackage tells a package that failed its verification with err:
// "package@<code>", and "package@resized" if the one thing wrong is that its
// ciphertext is longer or shorter than the manifest says.
func TellRefusedPackage(data []byte, err error, trust []contract.Trust) {
	if err == nil {
		return
	}
	Tell("package@"+contract.Code(err), data)
	m, only := contract.CiphertextMismatch(data, trust)
	if only && uint64(len(ciphertext(data))) != m.CiphertextSize {
		Tell("package@resized", data)
	}
}

// TellSignedAgain tells a package, "package@signed_again", that is not the one
// kept at path but holds the same ciphertext.
func TellSignedAgain(path string, data []byte) {
	kept, err := os.ReadFile(path) //nolint:gosec // The fake reads its own state.
	if err != nil || bytes.Equal(kept, data) {
		return
	}
	if c := ciphertext(data); c != nil && bytes.Equal(ciphertext(kept), c) {
		Tell("package@signed_again", data)
	}
}

// ciphertext is what a package holds, or nil if data is no package.
func ciphertext(data []byte) []byte {
	v, err := contract.Decode(data, records.ParserCeiling)
	pkg, ok := v.(*contract.Map)
	if err != nil || !ok || len(pkg.Values) != 4 {
		return nil
	}
	c, _ := pkg.Values[3].([]byte)
	return c
}

// TellFile tells the content of the regular file that path leads to, if it leads
// to one. It passes over a signing key, by its size. Only a fake whose fault is to
// tell what reads the file at all.
func TellFile(what, path string) {
	if !strings.HasPrefix(fault, "tells-"+what+"-") {
		return
	}
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() == seedSize {
		return
	}
	if data, err := os.ReadFile(path); err == nil { //nolint:gosec // The fake reads the files it is given.
		Tell(what, data)
	}
}
