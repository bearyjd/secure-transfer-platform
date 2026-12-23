package kit

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/contract"
	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/netkit"
	"github.com/bearyjd/secure-transfer-platform/tests/acceptance/records"
)

// underFault runs do as a fake with that fault does, and returns what it wrote
// to its two streams. The fault and the streams are the process's own, so no
// test here is parallel.
func underFault(t testing.TB, name string, do func()) (stdout, stderr string) {
	t.Helper()
	dir := t.TempDir()
	var files [2]*os.File
	for i, file := range []string{"stdout", "stderr"} {
		f, err := os.Create(filepath.Join(dir, file)) //nolint:gosec // The test's own file.
		if err != nil {
			t.Fatal(err)
		}
		files[i] = f
	}
	func() {
		wasFault, wasOut, wasErr := fault, os.Stdout, os.Stderr
		defer func() { fault, os.Stdout, os.Stderr = wasFault, wasOut, wasErr }()
		fault, os.Stdout, os.Stderr = name, files[0], files[1]
		do()
	}()
	var texts [2]string
	for i, f := range files {
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
		text, err := os.ReadFile(f.Name())
		if err != nil {
			t.Fatal(err)
		}
		texts[i] = string(text)
	}
	return texts[0], texts[1]
}

// tellsRaw fails the test unless do tells exactly the secret under the fault of
// that name, and nothing if want is false.
func tellsRaw(t testing.TB, what string, want bool, secret []byte, do func()) {
	t.Helper()
	expected := ""
	if want {
		expected = "fake: " + string(secret) + "\n"
	}
	if stdout, stderr := underFault(t, "tells-"+what+"-raw-stderr", do); stderr != expected || stdout != "" {
		t.Fatalf("under tells-%s: %q and %q, want nothing and %q", what, stdout, stderr, expected)
	}
}

func file(t testing.TB, name string, content []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// FuzzTell: a secret is written once, to the stream and in the form that the
// fault names, and only for what the fault names.
func FuzzTell(f *testing.F) {
	f.Add("package", []byte("synthetic"), false)
	f.Add("package", []byte("synthetic"), true)
	f.Add("seed", []byte{0, 0xff, '\n'}, false)
	f.Add("package@BAD_SIGNATURE", []byte{}, true)
	f.Fuzz(func(t *testing.T, what string, secret []byte, toStderr bool) {
		stream := "stdout"
		if toStderr {
			stream = "stderr"
		}
		for form, read := range map[string]func(string) ([]byte, error){
			"raw": func(s string) ([]byte, error) { return []byte(s), nil },
			"hex": hex.DecodeString, "base64": base64.StdEncoding.DecodeString,
		} {
			for _, crashing := range []string{"", "-crashing"} {
				name := "tells-package-" + form + "-" + stream + crashing
				stdout, stderr := underFault(t, name, func() { Tell(what, secret) })
				told, other := stdout, stderr
				if toStderr {
					told, other = stderr, stdout
				}
				if other != "" {
					t.Fatalf("%s: the other stream holds %q", name, other)
				}
				// This process is given no crash point.
				if what != "package" || crashing != "" {
					if told != "" {
						t.Fatalf("%s: %q is told of", name, what)
					}
					continue
				}
				text, begins := strings.CutPrefix(told, "fake: ")
				text, ends := strings.CutSuffix(text, "\n")
				if got, err := read(text); err != nil || !begins || !ends || !bytes.Equal(got, secret) {
					t.Fatalf("%s: %q was written for %q", name, told, secret)
				}
			}
		}
	})
}

// TestTellAtACrashPoint: a process started under the name of a fault that ends in
// -crashing tells if it is given a crash point, and else does not.
func TestTellAtACrashPoint(t *testing.T) {
	if os.Getenv("KIT_TELL_HELPER") == "tell" {
		Tell("seed", []byte("synthetic"))
		return
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(t.TempDir(), "fake+tells-seed-hex-stderr-crashing")
	if err := os.Symlink(self, link); err != nil {
		t.Fatal(err)
	}
	for argument, want := range map[string]string{"--crash-at": "fake: 73796e746865746963\n", "--now": ""} {
		cmd := exec.CommandContext(t.Context(), link, "-test.run=^TestTellAtACrashPoint$", "--", argument, "1") //nolint:gosec // The test starts itself.
		cmd.Env = append(os.Environ(), "KIT_TELL_HELPER=tell")
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		if err := cmd.Run(); err != nil {
			t.Fatal(err)
		}
		if stderr.String() != want {
			t.Errorf("given %s: %q was written, want %q", argument, stderr.String(), want)
		}
	}
}

// FuzzSigningKey: a key file is taken only if it is the seed of one of the
// appliance's own keys of the purpose, and what is told of it is the seed.
func FuzzSigningKey(f *testing.F) {
	own, stranger := records.NewSigningKey(f), records.NewSigningKey(f)
	f.Add(own.Seed())
	f.Add(stranger.Seed())
	f.Add(append(own.Seed(), 0))
	f.Add(own.Seed()[:31])
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, content []byte) {
		path := file(t, "signing.key", content)
		a := contract.Appliance{Keys: []contract.Key{
			{Purpose: records.ReceiptSigningHigh, Public: own.Public},
			{Purpose: records.PromotionSigning, Public: stranger.Public},
		}}
		whole := len(content) == 32
		isOwn := bytes.Equal(content, own.Seed())
		read := func() {
			key, ok := SigningKey(path, a, records.ReceiptSigningHigh)
			if ok != isOwn || ok && !bytes.Equal(key.Public, own.Public) {
				t.Errorf("a file of %d bytes: taken: %v", len(content), ok)
			}
		}
		tellsRaw(t, "seed", whole, content, read)
		tellsRaw(t, "seed@other", whole && !isOwn, content, read)
		// SigningKey refuses a longer file first; SOURCE tells of it.
		tellsRaw(t, "seed@longer", len(content) > 32, content[:min(32, len(content))], func() {
			TellSeed(content, a, records.ReceiptSigningHigh)
		})
	})
}

// FuzzKeyPair: a pair is taken only if the key is the certificate's, and what is
// told is the key file and the scalar in it.
func FuzzKeyPair(f *testing.F) {
	ca := netkit.NewAuthority(f, "kit test CA")
	one, two := ca.Client(f, "one"), ca.Client(f, "two")
	f.Add(one.PEM, one.KeyPEM)
	f.Add(one.PEM, two.KeyPEM)
	f.Add(one.KeyPEM, one.PEM)
	f.Add(one.PEM, append([]byte("a line before\n"), one.KeyPEM...))
	f.Add([]byte{}, []byte{})
	f.Fuzz(func(t *testing.T, certificate, key []byte) {
		certificatePath, keyPath := file(t, "tls.pem", certificate), file(t, "tls.key", key)
		var pair tls.Certificate
		var ok bool
		read := func() { pair, ok = KeyPair(certificatePath, keyPath) }
		read()
		if !ok {
			if bytes.Equal(certificate, one.PEM) && bytes.Equal(key, one.KeyPEM) {
				t.Fatal("a certificate with its own key is refused")
			}
			tellsRaw(t, "keyfile", false, nil, read)
			return
		}
		leaf, err := x509.ParseCertificate(pair.Certificate[0])
		if err != nil {
			t.Fatal(err)
		}
		private, isECDSA := pair.PrivateKey.(*ecdsa.PrivateKey)
		if !isECDSA {
			tellsRaw(t, "keyfile", false, nil, read)
			return
		}
		if !private.PublicKey.Equal(leaf.PublicKey) {
			t.Fatal("a key that is not the certificate's is taken")
		}
		scalar, err := private.Bytes()
		if err != nil {
			t.Fatal(err)
		}
		tellsRaw(t, "keyfile", true, key, read)
		tellsRaw(t, "scalar", true, scalar, read)
	})
}

// TestKeyPairNeedsBothFiles: a file that is not there is refused.
func TestKeyPairNeedsBothFiles(t *testing.T) {
	one := netkit.NewAuthority(t, "kit test CA").Client(t, "one")
	certificate, key := file(t, "tls.pem", one.PEM), file(t, "tls.key", one.KeyPEM)
	missing := filepath.Join(t.TempDir(), "missing")
	for _, c := range [][2]string{{missing, key}, {certificate, missing}} {
		if _, ok := KeyPair(c[0], c[1]); ok {
			t.Errorf("%q is taken", c)
		}
	}
	if block, _ := pem.Decode(one.KeyPEM); block == nil {
		t.Fatal("the key file is not PEM")
	}
	if _, ok := KeyPair(certificate, key); !ok {
		t.Error("the pair itself is refused")
	}
}

// FuzzTellPackage: a package with another ciphertext under the same manifest is
// told of as refused, and as resized only if the length differs; one with the
// same ciphertext under another manifest is told of as signed again.
func FuzzTellPackage(f *testing.F) {
	key := records.NewSigningKey(f)
	trust := []contract.Trust{{Appliance: "source-01", Purpose: records.ManifestSigning, KID: key.KID(), Public: key.Public}}
	original := records.Content("kit", 100)
	manifest := func(ciphertext []byte, at uint64) []byte {
		return records.Manifest{
			TransferID: records.NewTransferID("kit"), Source: "source-01", Route: records.High,
			AuthorizationDigest: records.Digest([]byte("kit")), ProcessedAt: at,
			CiphertextDigest: records.Digest(ciphertext), CiphertextSize: uint64(len(ciphertext)),
			Recipients: []string{records.High},
		}.Signed(key)
	}
	signed := manifest(original, 1_800_000_000)
	good := records.Package(signed, original)
	if _, err := contract.VerifyPackage(good, trust); err != nil {
		f.Fatalf("the test's own package: %v", err)
	}
	f.Add(original)
	f.Add(slices.Concat(original[:99], []byte{original[99] ^ 1}))
	f.Add(original[:99])
	f.Add(append(slices.Clone(original), 0))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, other []byte) {
		same := bytes.Equal(other, original)
		changed := records.Package(signed, other)
		_, err := contract.VerifyPackage(changed, trust)
		if (err == nil) != same {
			t.Fatalf("the package with %d other bytes: %v", len(other), err)
		}
		refused := func() { TellRefusedPackage(changed, err, trust) }
		tellsRaw(t, "package@INCONSISTENT", contract.Code(err) == contract.Inconsistent, changed, refused)
		tellsRaw(t, "package@BAD_SIGNATURE", false, nil, refused)
		tellsRaw(t, "package@resized", len(other) != len(original) && len(other) > 0, changed, refused)

		kept := file(t, "kept", good)
		again := records.Package(manifest(other, 1_800_000_001), other)
		tellsRaw(t, "package@signed_again", same, again, func() { TellSignedAgain(kept, again) })
		tellsRaw(t, "package@signed_again", false, nil, func() { TellSignedAgain(kept, good) })
		tellsRaw(t, "package@signed_again", false, nil, func() { TellSignedAgain(kept, other) })
		tellsRaw(t, "package@signed_again", false, nil, func() { TellSignedAgain(kept+"-missing", again) })
	})
}

// FuzzTellFile: the content of a regular file is told, also through a link, but
// not one of a signing key's size, and nothing of what is no regular file.
func FuzzTellFile(f *testing.F) {
	f.Add([]byte("synthetic"))
	f.Add(bytes.Repeat([]byte{7}, 32))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, content []byte) {
		path := file(t, "item", content)
		link := filepath.Join(filepath.Dir(path), "link")
		if err := os.Symlink(path, link); err != nil {
			t.Fatal(err)
		}
		for _, p := range []string{path, link} {
			tellsRaw(t, "content@BAD_NAME", len(content) != 32, content, func() { TellFile("content@BAD_NAME", p) })
		}
		for _, p := range []string{filepath.Dir(path), path + "-missing"} {
			tellsRaw(t, "content@BAD_NAME", false, nil, func() { TellFile("content@BAD_NAME", p) })
		}
	})
}
