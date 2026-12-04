package manifest_test

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/bearyjd/secure-transfer-platform/internal/authorization"
	"github.com/bearyjd/secure-transfer-platform/internal/authorization/wire"
	"github.com/bearyjd/secure-transfer-platform/internal/crypto"
	"github.com/bearyjd/secure-transfer-platform/internal/manifest"
)

const (
	vectorDir = "../../tests/fixtures/vectors"
	// Every golden key is SHA-256 of this and its name (docs/PROTOCOL.md,
	// "Golden vectors"). These are published test keys, not secrets.
	keyPrefix = "secure-transfer-platform golden vector test key: "
)

type vector struct {
	Name  string `json:"name"`
	Hex   string `json:"hex"`
	Error string `json:"error"`
}

type vectorFile struct {
	Trust []struct {
		ApplianceID string `json:"appliance_id"`
		Purpose     string `json:"purpose"`
		PublicKey   string `json:"public_key"`
	} `json:"trust"`
	Valid   []vector `json:"valid"`
	Invalid []vector `json:"invalid"`
}

func readVectors(t testing.TB, name string) vectorFile {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(vectorDir, name)) //nolint:gosec // The repository's own vectors.
	if err != nil {
		t.Fatalf("read vectors: %v", err)
	}
	var f vectorFile
	if err := json.Unmarshal(data, &f); err != nil {
		t.Fatalf("read vectors %s: %v", name, err)
	}
	// The contract promises at least three of each.
	if len(f.Valid) < 3 || len(f.Invalid) < 3 {
		t.Fatalf("%s holds %d valid and %d invalid vectors", name, len(f.Valid), len(f.Invalid))
	}
	return f
}

func unhex(t testing.TB, text string) []byte {
	t.Helper()
	data, err := hex.DecodeString(text)
	if err != nil {
		t.Fatalf("a vector: %v", err)
	}
	return data
}

// trusted is the file's trusted keys of the purpose.
func (f vectorFile) trusted(t testing.TB, purpose string) wire.KeySet {
	t.Helper()
	var keys []wire.TrustedKey
	for _, entry := range f.Trust {
		if entry.Purpose != purpose {
			continue
		}
		key, err := crypto.NewVerifyKey(crypto.AlgEd25519, unhex(t, entry.PublicKey))
		if err != nil {
			t.Fatalf("a vector key: %v", err)
		}
		keys = append(keys, wire.TrustedKey{ApplianceID: entry.ApplianceID, Key: key})
	}
	set, err := wire.NewKeySet(keys)
	if err != nil || len(keys) == 0 {
		t.Fatalf("the trusted keys of %s: %d, %v", purpose, len(keys), err)
	}
	return set
}

// goldenKey is the published signing key of the name.
func goldenKey(t testing.TB, name string) crypto.SigningKey {
	t.Helper()
	seed, err := crypto.Sum([]byte(keyPrefix + name))
	if err != nil {
		t.Fatalf("seed: %v", err)
	}
	key, err := crypto.NewSigningKey(seed[:])
	if err != nil {
		t.Fatalf("key: %v", err)
	}
	return key
}

func expectCode(t testing.TB, err error, want string) {
	t.Helper()
	if err == nil {
		t.Fatalf("accepted, want %s", want)
	}
	code, ok := wire.CodeOf(err)
	if !ok || string(code) != want {
		t.Fatalf("refused with %q (%v), want %s", code, err, want)
	}
}

func TestManifestVectors(t *testing.T) {
	f := readVectors(t, "manifest.json")
	sources := f.trusted(t, "manifest-signing")
	signer := goldenKey(t, "source-01 manifest-signing")
	for _, v := range f.Valid {
		t.Run(v.Name, func(t *testing.T) {
			envelope := unhex(t, v.Hex)
			got, err := manifest.Verify(envelope, sources)
			if err != nil {
				t.Fatalf("verify: %v", err)
			}
			sum, err := crypto.Sum(envelope)
			if err != nil || got.Digest != sum {
				t.Errorf("digest %x, want %x (%v)", got.Digest, sum, err)
			}
			// What was read, signed with the published key, is the vector.
			again, err := manifest.Sign(got.Manifest, signer)
			if err != nil {
				t.Fatalf("sign: %v", err)
			}
			if !bytes.Equal(again, envelope) {
				t.Errorf("signing what was read gives other bytes:\n%x\n%x", again, envelope)
			}
		})
	}
	for _, v := range f.Invalid {
		t.Run(v.Name, func(t *testing.T) {
			got, err := manifest.Verify(unhex(t, v.Hex), sources)
			expectCode(t, err, v.Error)
			if got.Source != "" || got.Route != "" {
				t.Errorf("a refused manifest returned %+v", got.Manifest)
			}
		})
	}
}

func TestPackageVectors(t *testing.T) {
	f := readVectors(t, "package.json")
	sources := f.trusted(t, "manifest-signing")
	signer := goldenKey(t, "source-01 manifest-signing")
	for _, v := range f.Valid {
		t.Run(v.Name, func(t *testing.T) {
			data := unhex(t, v.Hex)
			got, err := manifest.Open(data, sources)
			if err != nil {
				t.Fatalf("open: %v", err)
			}
			// Built again from what was read, the package is the vector's.
			again, err := manifest.Build(got.Manifest.Manifest, got.Ciphertext, signer)
			if err != nil {
				t.Fatalf("build: %v", err)
			}
			if !bytes.Equal(again, data) {
				t.Errorf("building what was read gives other bytes")
			}
		})
	}
	for _, v := range f.Invalid {
		t.Run(v.Name, func(t *testing.T) {
			got, err := manifest.Open(unhex(t, v.Hex), sources)
			expectCode(t, err, v.Error)
			if got.Ciphertext != nil || got.Manifest.Source != "" {
				t.Errorf("a refused package returned something")
			}
		})
	}
}

func TestSealedVectors(t *testing.T) {
	f := readVectors(t, "sealed.json")
	issuers := f.trusted(t, "authorization-signing")
	for _, v := range f.Valid {
		t.Run(v.Name, func(t *testing.T) {
			data := unhex(t, v.Hex)
			got, err := manifest.Unseal(data, issuers)
			if err != nil {
				t.Fatalf("unseal: %v", err)
			}
			if _, err := authorization.VerifyRecord(got.Envelope, issuers); err != nil {
				t.Errorf("the embedded envelope: %v", err)
			}
			again, err := manifest.Seal(got.Envelope, got.Content)
			if err != nil {
				t.Fatalf("seal: %v", err)
			}
			if !bytes.Equal(again, data) {
				t.Errorf("sealing what was read gives other bytes")
			}
		})
	}
	for _, v := range f.Invalid {
		t.Run(v.Name, func(t *testing.T) {
			got, err := manifest.Unseal(unhex(t, v.Hex), issuers)
			expectCode(t, err, v.Error)
			if got.Content != nil || got.Envelope != nil {
				t.Errorf("refused sealed contents returned something")
			}
		})
	}
}

// The three transfers of the vectors agree with one another: the manifest of a
// package is of the authorization its sealed contents hold.
func TestVectorTransfersCohere(t *testing.T) {
	packages, sealed := readVectors(t, "package.json"), readVectors(t, "sealed.json")
	sources := packages.trusted(t, "manifest-signing")
	issuers := sealed.trusted(t, "authorization-signing")
	for i, v := range packages.Valid {
		opened, err := manifest.Open(unhex(t, v.Hex), sources)
		if err != nil {
			t.Fatalf("%s: %v", v.Name, err)
		}
		contents, err := manifest.Unseal(unhex(t, sealed.Valid[i].Hex), issuers)
		if err != nil {
			t.Fatalf("%s: %v", sealed.Valid[i].Name, err)
		}
		m, a := opened.Manifest, contents.Authorization
		if m.AuthorizationDigest != a.Digest || m.TransferID != a.TransferID || m.Route != a.Route {
			t.Errorf("%s: manifest %v %s does not fit authorization %v %s", v.Name, m.TransferID, m.Route,
				a.TransferID, a.Route)
		}
	}
}
