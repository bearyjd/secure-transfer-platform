// Package kit is what the fake gateway, receiver, promotion and CONTROL share:
// reading flags and files, answering as docs/ACCEPTANCE.md says, keeping state
// in files, and calling a server over the test mTLS. It is written for the
// acceptance tests' self-tests and nothing else. It is not the code under test.
//
// A fake run under its own name keeps the contract. A self-test starts it
// through a link named "<anything>+<fault>", and then it breaks the contract in
// that one way, to show that the acceptance tests fail it.
package kit

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/contract"
	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/records"
)

// Exit statuses.
const (
	Accepted = 0
	Failed   = 1
	Usage    = 2
	Refused  = 3
)

var fault = func() string {
	_, name, _ := strings.Cut(filepath.Base(os.Args[0]), "+")
	return name
}()

// Faulty reports whether this run breaks the contract in the named way.
func Faulty(name string) bool { return fault == name }

// Flags reads "--name value" pairs: each required one once, each optional one at
// most once, and no other.
func Flags(args []string, required, optional []string) (map[string]string, bool) {
	if len(args)%2 != 0 {
		return nil, false
	}
	found := map[string]string{}
	for i := 0; i < len(args); i += 2 {
		name := args[i]
		if _, twice := found[name]; twice || (!slices.Contains(required, name) && !slices.Contains(optional, name)) {
			return nil, false
		}
		found[name] = args[i+1]
	}
	for _, name := range required {
		if _, ok := found[name]; !ok {
			return nil, false
		}
	}
	return found, true
}

var plainDecimal = regexp.MustCompile(`^(0|[1-9][0-9]*)$`)

// Time reads a plain decimal time.
func Time(value string) (uint64, bool) {
	n, err := strconv.ParseUint(value, 10, 64)
	return n, err == nil && plainDecimal.MatchString(value) && n <= records.MaxTime
}

// Answer writes the one line of a run and returns its exit status.
func Answer(status int, line map[string]any) int {
	b, err := json.Marshal(line)
	if err != nil {
		return Fault(err)
	}
	if _, err := os.Stdout.Write(append(b, '\n')); err != nil {
		return Fault(err)
	}
	return status
}

// Refuse answers a refusal.
func Refuse(code string) int { return Answer(Refused, map[string]any{"code": code}) }

// Fault reports a fault of the program's own.
func Fault(err error) int {
	fmt.Fprintln(os.Stderr, "fake:", err)
	return Failed
}

// Appliance reads --appliance and checks that its role is one of these.
func Appliance(path string, roles ...string) (contract.Appliance, bool) {
	data, err := os.ReadFile(path) //nolint:gosec // The fake reads the files it is given.
	if err != nil {
		return contract.Appliance{}, false
	}
	a, err := contract.VerifyAppliance(data)
	return a, err == nil && slices.Contains(roles, a.Role)
}

// block reads a file holding one PEM block of the type.
func block(path, kind string) ([]byte, bool) {
	data, err := os.ReadFile(path) //nolint:gosec // The fake reads the files it is given.
	if err != nil {
		return nil, false
	}
	b, rest := pem.Decode(data)
	if b == nil || b.Type != kind || len(bytes.TrimSpace(rest)) != 0 {
		return nil, false
	}
	return b.Bytes, true
}

// Certificate reads a certificate file.
func Certificate(path string) (*x509.Certificate, bool) {
	der, ok := block(path, "CERTIFICATE")
	if !ok {
		return nil, false
	}
	c, err := x509.ParseCertificate(der)
	return c, err == nil
}

// KeyPair reads a certificate file and its key file.
func KeyPair(certificate, key string) (tls.Certificate, bool) {
	cert, err := os.ReadFile(certificate) //nolint:gosec // The fake reads the files it is given.
	if err != nil {
		return tls.Certificate{}, false
	}
	secret, err := os.ReadFile(key) //nolint:gosec // The fake reads the files it is given.
	if err != nil {
		return tls.Certificate{}, false
	}
	pair, err := tls.X509KeyPair(cert, secret)
	if private, ok := pair.PrivateKey.(*ecdsa.PrivateKey); ok {
		scalar, err := private.Bytes()
		if err != nil {
			return tls.Certificate{}, false
		}
		Tell("keyfile", secret)
		Tell("scalar", scalar)
	}
	return pair, err == nil
}

// SigningKey reads --signing-key, which must be one of the appliance's own keys
// of the purpose.
func SigningKey(path string, a contract.Appliance, purpose string) (records.SigningKey, bool) {
	seed, err := os.ReadFile(path) //nolint:gosec // The fake reads the files it is given.
	if err != nil || len(seed) != 32 {
		return records.SigningKey{}, false
	}
	TellSeed(seed, a, purpose)
	key := records.KeyFromSeed(seed)
	own := slices.ContainsFunc(a.Keys, func(k contract.Key) bool {
		return k.Purpose == purpose && bytes.Equal(k.Public, key.Public)
	})
	return key, own
}

// Directory reports whether path is an existing directory.
func Directory(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.IsDir()
}

// Write puts content at path by a temporary file and a rename.
func Write(path string, content []byte) error {
	tmp := filepath.Join(filepath.Dir(path), "."+filepath.Base(path)+".tmp")
	if err := os.WriteFile(tmp, content, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// Load reads state kept as JSON at path into v, which is left as it is if there
// is none.
func Load(path string, v any) error {
	data, err := os.ReadFile(path) //nolint:gosec // The fake reads its own state.
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	return json.Unmarshal(data, v)
}

// Save writes state as JSON at path.
func Save(path string, v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return Write(path, data)
}

// Die ends the process as a crash point does, and does not return.
func Die() {
	if err := syscall.Kill(os.Getpid(), syscall.SIGKILL); err != nil {
		os.Exit(Failed)
	}
	select {}
}

// Object reads a body that is one JSON object, each member once and nothing
// after it. Values are strings, numbers, arrays or objects, or with lenient
// anything.
func Object(body []byte, lenient bool) (map[string]any, error) {
	dec := json.NewDecoder(bytes.NewReader(body))
	if lenient {
		var m map[string]any
		err := dec.Decode(&m)
		return m, err
	}
	first, err := dec.Token()
	if err != nil || first != json.Delim('{') {
		return nil, errors.New("not an object")
	}
	out := map[string]any{}
	for dec.More() {
		name, err := dec.Token()
		if err != nil {
			return nil, err
		}
		key, ok := name.(string)
		if !ok {
			return nil, errors.New("not a member name")
		}
		if _, twice := out[key]; twice {
			return nil, errors.New("a member twice")
		}
		var value any
		if err := dec.Decode(&value); err != nil {
			return nil, err
		}
		out[key] = value
	}
	if _, err := dec.Token(); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("something follows the object")
	}
	return out, nil
}
