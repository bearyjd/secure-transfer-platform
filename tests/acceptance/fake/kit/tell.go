package kit

import (
	"encoding/base64"
	"encoding/hex"
	"os"
	"slices"
	"strings"
)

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
