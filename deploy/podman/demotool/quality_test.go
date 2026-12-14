package main

import (
	"path/filepath"
	"strings"
	"testing"
)

// receipts reads its four files before it opens a connection: a file that is
// missing, or that is no certificate, is a fault with nothing on standard output.
func TestReceiptsFaultsBeforeAnyConnection(t *testing.T) {
	dir := t.TempDir()
	junk := write(t, filepath.Join(dir, "junk.pem"), []byte("not a certificate"))
	absent := filepath.Join(dir, "absent")
	args := func(ca, server, cert, key string) []string {
		return []string{
			"receipts", "--drop", "HIGH", "--url", "https://127.0.0.1:1", "--server-ca", ca,
			"--server-cert", server, "--client-cert", cert, "--client-key", key,
		}
	}
	for name, a := range map[string][]string{
		"no server authority":   args(absent, junk, junk, junk),
		"no server certificate": args(junk, absent, junk, junk),
		"no client certificate": args(junk, junk, absent, junk),
		"no client key":         args(junk, junk, junk, absent),
		"files that are no PEM": args(junk, junk, junk, junk),
	} {
		status, stdout, stderr := invoke(a...)
		if status != 1 || stdout != "" || !strings.Contains(stderr, "demotool:") {
			t.Errorf("%s: status %d, output %q, error %q", name, status, stdout, stderr)
		}
	}
}
