package crypto_test

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/bearyjd/secure-transfer-platform/internal/crypto"
)

const (
	vectorDir = "../../tests/fixtures/vectors"
	// Every golden key is SHA-256 of this and its name (docs/PROTOCOL.md,
	// "Golden vectors"). These are published test keys, not secrets.
	keyPrefix = "secure-transfer-platform golden vector test key: "

	bundleFile = "promotion-bundle.json"
	// profileFile holds items that test the encoding rules. They are no
	// records and nothing in them is cryptographic.
	profileFile = "cbor-profile.json"
)

// vectorFiles names every vector file and the number of signed envelopes, at
// least, that its valid vectors hold. A new or renamed file fails the tests
// until it is listed.
var vectorFiles = map[string]int{
	"appliance.json":          0,
	"audit-event.json":        0,
	"authorization.json":      3,
	profileFile:               0,
	"collection-receipt.json": 3,
	"gateway-receipt.json":    0,
	"manifest.json":           3,
	"package.json":            3,
	bundleFile:                9,
	"promotion.json":          3,
	"provenance.json":         0,
	"sealed.json":             3,
	"submission.json":         0,
}

type trustEntry struct {
	ApplianceID string `json:"appliance_id"`
	Purpose     string `json:"purpose"`
	Kid         string `json:"kid"`
	PublicKey   string `json:"public_key"`
}

type vector struct {
	Name       string `json:"name"`
	Hex        string `json:"hex"`
	SHA256     string `json:"sha256"`
	Error      string `json:"error"`
	Package    string `json:"package"`
	LowReceipt string `json:"low_receipt"`
	Promotion  string `json:"promotion"`
}

// encodings returns the hex of every record the vector holds: one, or the
// three parts of a promotion bundle.
func (v vector) encodings() []string {
	if v.Hex != "" {
		return []string{v.Hex}
	}
	return []string{v.Package, v.LowReceipt, v.Promotion}
}

type vectorFile struct {
	Trust   []trustEntry `json:"trust"`
	Valid   []vector     `json:"valid"`
	Invalid []vector     `json:"invalid"`
}

func readVectors(t testing.TB) map[string]vectorFile {
	t.Helper()
	paths, err := filepath.Glob(filepath.Join(vectorDir, "*.json"))
	if err != nil {
		t.Fatal(err)
	}
	files := make(map[string]vectorFile, len(paths))
	for _, path := range paths {
		name := filepath.Base(path)
		if _, ok := vectorFiles[name]; !ok {
			t.Fatalf("%s: a vector file these tests do not know", name)
		}
		data, err := os.ReadFile(filepath.Clean(path))
		if err != nil {
			t.Fatal(err)
		}
		var f vectorFile
		if err := json.Unmarshal(data, &f); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if len(f.Valid) == 0 || len(f.Invalid) == 0 {
			t.Fatalf("%s: %d valid and %d invalid vectors", name, len(f.Valid), len(f.Invalid))
		}
		files[name] = f
	}
	if len(files) != len(vectorFiles) {
		t.Fatalf("read %d vector files, want %d", len(files), len(vectorFiles))
	}
	return files
}

func unhex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("bad hex: %v", err)
	}
	return b
}

func decode(t testing.TB, data []byte) item {
	t.Helper()
	it, err := decodeItem(data)
	if err != nil {
		t.Fatal(err)
	}
	return it
}

func sum(t testing.TB, data []byte) crypto.Digest {
	t.Helper()
	d, err := crypto.Sum(data)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// goldenSeed is the private key bytes behind the golden key of that name.
func goldenSeed(t testing.TB, name string) []byte {
	t.Helper()
	d := sum(t, []byte(keyPrefix+name))
	return d[:]
}

func goldenSigningKey(t testing.TB, name string) crypto.SigningKey {
	t.Helper()
	k, err := crypto.NewSigningKey(goldenSeed(t, name))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// envelope is a signed record found in a vector.
type envelope struct {
	raw, protected, payload, signature []byte
	kid                                []byte
}

// envelopes returns every signed record in it: itself, ones embedded in it and
// ones embedded in a signed payload.
func envelopes(t testing.TB, it item) []envelope {
	t.Helper()
	var found []envelope
	if it.major == majorTag && it.n == 18 {
		parts := it.kids[0]
		if parts.major != majorArray || len(parts.kids) != 4 {
			t.Fatalf("envelope %x: not four items", it.raw)
		}
		e := envelope{
			raw:       it.raw,
			protected: parts.kids[0].str,
			payload:   parts.kids[2].str,
			signature: parts.kids[3].str,
		}
		kid, ok := decode(t, e.protected).field(4)
		if !ok {
			t.Fatalf("envelope %x: no kid", it.raw)
		}
		e.kid = kid.str
		found = append(found, e)
		return append(found, envelopes(t, decode(t, e.payload))...)
	}
	for _, kid := range it.kids {
		found = append(found, envelopes(t, kid)...)
	}
	return found
}

// signer returns the trust entry with the envelope's kid.
func signer(trust []trustEntry, kid []byte) (trustEntry, bool) {
	for _, e := range trust {
		if e.Kid == hex.EncodeToString(kid) {
			return e, true
		}
	}
	return trustEntry{}, false
}

// checkKey reproduces one golden public key and its identifier from its name.
func checkKey(t *testing.T, name, purpose, alg string, public, kid []byte) {
	t.Helper()
	var got []byte
	switch alg {
	case crypto.AlgEd25519:
		key := goldenSigningKey(t, name).VerifyKey()
		got = key.Bytes()
		id, err := key.KeyID()
		if err != nil || !bytes.Equal(id[:], kid) {
			t.Errorf("%s: VerifyKey.KeyID = %x, %v, want %x", name, id, err, kid)
		}
		if _, err := crypto.NewVerifyKey(alg, public); err != nil {
			t.Errorf("%s: NewVerifyKey: %v", name, err)
		}
	case crypto.AlgX25519:
		got = goldenIdentity(t, name).PublicKey()
		r, err := crypto.NewRecipient(purpose, alg, public)
		if err != nil {
			t.Fatalf("%s: NewRecipient: %v", name, err)
		}
		if !bytes.Equal(r.PublicKey(), public) {
			t.Errorf("%s: recipient holds %x, want %x", name, r.PublicKey(), public)
		}
	default:
		t.Fatalf("%s: unknown algorithm %q", name, alg)
	}
	if !bytes.Equal(got, public) {
		t.Errorf("%s: public key %x, want %x", name, got, public)
	}
	id, err := crypto.KeyIDOf(public)
	if err != nil || !bytes.Equal(id[:], kid) {
		t.Errorf("%s: KeyIDOf = %x, %v, want %x", name, id, err, kid)
	}
}

func TestGoldenTrustKeys(t *testing.T) {
	checked := 0
	for file, f := range readVectors(t) {
		for _, e := range f.Trust {
			t.Run(file+"/"+e.ApplianceID+"/"+e.Purpose, func(t *testing.T) {
				checkKey(t, e.ApplianceID+" "+e.Purpose, e.Purpose, crypto.AlgEd25519,
					unhex(t, e.PublicKey), unhex(t, e.Kid))
			})
			checked++
		}
	}
	if checked == 0 {
		t.Fatal("no trust entry checked")
	}
}

// The appliance records hold every kind of key, recipients included.
func TestGoldenApplianceKeys(t *testing.T) {
	checked := map[string]int{}
	for _, v := range readVectors(t)["appliance.json"].Valid {
		record := decode(t, unhex(t, v.Hex))
		holder, ok := record.field(2)
		if !ok {
			t.Fatalf("%s: no appliance_id", v.Name)
		}
		// Own keys are {1: purpose, 2: alg, 3: kid, 4: key}; trust entries
		// add the holder's appliance id in front.
		for list, first := range map[uint64]uint64{6: 1, 7: 2} {
			entries, ok := record.field(list)
			if !ok {
				t.Fatalf("%s: no field %d", v.Name, list)
			}
			for _, entry := range entries.kids {
				get := func(k uint64) []byte {
					f, ok := entry.field(k)
					if !ok {
						t.Fatalf("%s: entry without field %d", v.Name, k)
					}
					return f.str
				}
				owner := string(holder.str)
				if list == 7 {
					owner = string(get(1))
				}
				purpose, alg := string(get(first)), string(get(first+1))
				name := owner + " " + purpose
				if alg == crypto.AlgX25519 {
					// A recipient key is named after its holder alone.
					name = owner
				}
				checkKey(t, name, purpose, alg, get(first+3), get(first+2))
				checked[alg]++
			}
		}
	}
	if checked[crypto.AlgEd25519] == 0 || checked[crypto.AlgX25519] == 0 {
		t.Fatalf("checked %v: want keys of both algorithms", checked)
	}
}

// Every signature in a valid vector verifies, and signing the same bytes with
// the same golden key gives the same signature.
func TestGoldenSignatures(t *testing.T) {
	for file, f := range readVectors(t) {
		if file == profileFile {
			continue
		}
		t.Run(file, func(t *testing.T) {
			count := 0
			for _, v := range f.Valid {
				for _, encoded := range v.encodings() {
					for _, e := range envelopes(t, decode(t, unhex(t, encoded))) {
						checkSignature(t, v.Name, f.Trust, e)
						count++
					}
				}
			}
			if count < vectorFiles[file] {
				t.Fatalf("checked %d signatures, want at least %d", count, vectorFiles[file])
			}
		})
	}
}

func checkSignature(t *testing.T, name string, trust []trustEntry, e envelope) {
	t.Helper()
	entry, ok := signer(trust, e.kid)
	if !ok {
		t.Fatalf("%s: kid %x is not trusted", name, e.kid)
	}
	key, err := crypto.NewVerifyKey(crypto.AlgEd25519, unhex(t, entry.PublicKey))
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	message := sigStructure(e.protected, e.payload)
	if err := key.Verify(message, e.signature); err != nil {
		t.Errorf("%s: %v", name, err)
	}
	got, err := goldenSigningKey(t, entry.ApplianceID+" "+entry.Purpose).Sign(message)
	if err != nil || !bytes.Equal(got, e.signature) {
		t.Errorf("%s: Sign = %x, %v, want %x", name, got, err, e.signature)
	}
	for what, bad := range map[string][2][]byte{
		"message":   {flip(message, len(message)-1), e.signature},
		"signature": {message, flip(e.signature, 0)},
	} {
		wantError(t, key.Verify(bad[0], bad[1]), crypto.ErrSignature, name+": changed "+what)
	}
}

// Every vector whose stated fault is a bad signature has one that Verify
// refuses, under a key that is trusted.
func TestGoldenBadSignatures(t *testing.T) {
	checked := map[string]int{}
	for file, f := range readVectors(t) {
		for _, v := range f.Invalid {
			if v.Error != "BAD_SIGNATURE" {
				continue
			}
			refused := 0
			for _, e := range envelopes(t, decode(t, unhex(t, v.Hex))) {
				entry, ok := signer(f.Trust, e.kid)
				if !ok {
					t.Fatalf("%s/%s: kid %x is not trusted", file, v.Name, e.kid)
				}
				key, err := crypto.NewVerifyKey(crypto.AlgEd25519, unhex(t, entry.PublicKey))
				if err != nil {
					t.Fatal(err)
				}
				if err := key.Verify(sigStructure(e.protected, e.payload), e.signature); err != nil {
					wantError(t, err, crypto.ErrSignature, file+"/"+v.Name)
					refused++
				}
			}
			if refused != 1 {
				t.Errorf("%s/%s: %d signatures refused, want 1", file, v.Name, refused)
			}
			checked[file]++
		}
	}
	for file, signed := range vectorFiles {
		// A bundle is checked part by part against the record's own vectors.
		if signed > 0 && file != bundleFile && checked[file] == 0 {
			t.Errorf("%s: no BAD_SIGNATURE vector checked", file)
		}
	}
}

func TestGoldenVectorDigests(t *testing.T) {
	checked := 0
	for file, f := range readVectors(t) {
		for _, v := range f.Valid {
			// Bundles and the profile items state no digest of their own.
			if v.SHA256 == "" {
				if file != bundleFile && file != profileFile {
					t.Errorf("%s/%s: no sha256", file, v.Name)
				}
				continue
			}
			data, want := unhex(t, v.Hex), unhex(t, v.SHA256)
			if got := sum(t, data); !bytes.Equal(got[:], want) {
				t.Errorf("%s/%s: Sum = %x, want %x", file, v.Name, got, want)
			}
			if err := crypto.CheckDigest(data, want); err != nil {
				t.Errorf("%s/%s: %v", file, v.Name, err)
			}
			wantError(t, crypto.CheckDigest(flip(data, 0), want), crypto.ErrDigest, file+"/"+v.Name)
			checked++
		}
	}
	if checked == 0 {
		t.Fatal("no digest checked")
	}
}

// The record types of schemas/common.cddl that hold or are named by a digest.
const (
	typeAuthorization  = 1
	typeManifest       = 3
	typePackage        = 4
	typeSubmission     = 5
	typeGatewayReceipt = 6
	typeCollection     = 7
	typePromotion      = 8
	typeAuditEvent     = 9
	typeSealed         = 11
)

// What a digest field is a digest of.
const (
	ofAuthorization = "authorization envelope"
	ofManifest      = "manifest envelope"
	ofReceipt       = "collection receipt envelope"
	ofPromotion     = "promotion envelope"
	ofPackage       = "package"
	ofCiphertext    = "ciphertext"
	ofContent       = "content"
	ofSignedRecord  = "signed record"
)

// digestFields is every digest field of every record: record type, key, and
// what it is the digest of.
var digestFields = map[uint64]map[uint64]string{
	typeManifest:       {5: ofAuthorization, 7: ofCiphertext},
	typeSubmission:     {6: ofPackage},
	typeGatewayReceipt: {5: ofPackage, 9: ofManifest},
	typeCollection:     {7: ofAuthorization, 8: ofManifest, 9: ofCiphertext, 12: ofPromotion},
	typePromotion:      {7: ofAuthorization, 8: ofManifest, 9: ofReceipt},
	typeAuditEvent:     {9: ofSignedRecord},
	typeSealed:         {3: ofContent},
}

// records returns every record in it, embedded and signed ones included, and
// adds each thing a digest can name to preimages.
func records(t *testing.T, it item, preimages map[string][][]byte) []item {
	t.Helper()
	add := func(kind string, data []byte) { preimages[kind] = append(preimages[kind], data) }
	var found []item
	if it.major == majorTag {
		payload := decode(t, it.kids[0].kids[2].str)
		recordType, ok := payload.field(0)
		if !ok {
			t.Fatalf("signed payload without a type: %x", it.raw)
		}
		kind := map[uint64]string{
			typeAuthorization: ofAuthorization, typeManifest: ofManifest,
			typeCollection: ofReceipt, typePromotion: ofPromotion,
		}[recordType.n]
		if kind == "" {
			t.Fatalf("signed record of type %d", recordType.n)
		}
		add(kind, it.raw)
		add(ofSignedRecord, it.raw)
		return records(t, payload, preimages)
	}
	if recordType, ok := it.field(0); ok {
		found = append(found, it)
		part := func(key uint64) []byte {
			f, ok := it.field(key)
			if !ok {
				t.Fatalf("record of type %d without field %d", recordType.n, key)
			}
			return f.str
		}
		switch recordType.n {
		case typePackage:
			add(ofPackage, it.raw)
			add(ofCiphertext, part(3))
		case typeSealed:
			add(ofContent, part(4))
		}
	}
	for _, kid := range it.kids {
		found = append(found, records(t, kid, preimages)...)
	}
	return found
}

// Every digest field in every valid vector is the digest of a thing of the
// right kind that the vectors hold.
func TestGoldenRecordDigests(t *testing.T) {
	preimages := map[string][][]byte{}
	var all []item
	for file, f := range readVectors(t) {
		if file == profileFile {
			continue
		}
		for _, v := range f.Valid {
			for _, encoded := range v.encodings() {
				all = append(all, records(t, decode(t, unhex(t, encoded)), preimages)...)
			}
		}
	}
	checked := map[uint64]map[uint64]int{}
	for _, record := range all {
		recordType, _ := record.field(0)
		for key, kind := range digestFields[recordType.n] {
			want, ok := record.field(key)
			if !ok {
				continue // optional in this record
			}
			matched := false
			for _, data := range preimages[kind] {
				if crypto.CheckDigest(data, want.str) == nil {
					matched = true
					break
				}
			}
			if !matched {
				t.Errorf("type %d field %d: %x is the digest of no %s in the vectors", recordType.n, key, want.str, kind)
			}
			if checked[recordType.n] == nil {
				checked[recordType.n] = map[uint64]int{}
			}
			checked[recordType.n][key]++
		}
	}
	for recordType, fields := range digestFields {
		for key := range fields {
			if checked[recordType][key] == 0 {
				t.Errorf("type %d field %d was never checked", recordType, key)
			}
		}
	}
}

// Each valid package's own ciphertext is the one its own manifest names. A
// bundle holds a second copy of a package, so a search for any matching bytes
// would not notice a damaged one.
func TestGoldenPackageCiphertexts(t *testing.T) {
	files := readVectors(t)
	for _, file := range []string{"package.json", bundleFile} {
		for _, v := range files[file].Valid {
			encoded := v.Hex
			if file == bundleFile {
				encoded = v.Package
			}
			pkg := decode(t, unhex(t, encoded))
			signed, ok := pkg.field(2)
			if !ok || signed.major != majorTag {
				t.Fatalf("%s/%s: no embedded manifest", file, v.Name)
			}
			manifest := decode(t, envelopes(t, signed)[0].payload)
			ciphertext, haveCiphertext := pkg.field(3)
			digest, haveDigest := manifest.field(7)
			if !haveCiphertext || !haveDigest {
				t.Fatalf("%s/%s: no ciphertext or no ciphertext digest", file, v.Name)
			}
			if err := crypto.CheckDigest(ciphertext.str, digest.str); err != nil {
				t.Errorf("%s/%s: ciphertext: %v", file, v.Name, err)
			}
		}
	}
}

// The invalid vectors whose fault is a digest or key identifier that does not
// match its bytes.
func TestGoldenMismatches(t *testing.T) {
	files := readVectors(t)
	invalid := func(file, name string) item {
		for _, v := range files[file].Invalid {
			if v.Name == name {
				encoded := v.Hex
				if file == bundleFile {
					encoded = v.Package
				}
				return decode(t, unhex(t, encoded))
			}
		}
		t.Fatalf("%s: no invalid vector %q", file, name)
		return item{}
	}
	field := func(it item, key uint64) item {
		f, ok := it.field(key)
		if !ok {
			t.Fatalf("no field %d in %x", key, it.raw)
		}
		return f
	}
	for _, c := range []struct{ file, name string }{
		{"package.json", "corrupted-ciphertext"},
		{"package.json", "truncated-ciphertext"},
		{"package.json", "swapped-manifest"},
		{bundleFile, "package-tampered"},
	} {
		pkg := invalid(c.file, c.name)
		manifest := decode(t, field(pkg, 2).kids[0].kids[2].str)
		wantError(t, crypto.CheckDigest(field(pkg, 3).str, field(manifest, 7).str), crypto.ErrDigest, c.name)
	}
	sealed := invalid("sealed.json", "content-digest-mismatch")
	wantError(t, crypto.CheckDigest(field(sealed, 4).str, field(sealed, 3).str), crypto.ErrDigest, "content")

	entry := field(invalid("appliance.json", "kid-mismatch"), 6).kids[0]
	id, err := crypto.KeyIDOf(field(entry, 4).str)
	if err != nil || bytes.Equal(id[:], field(entry, 3).str) {
		t.Errorf("kid-mismatch: KeyIDOf = %x, %v: want an identifier other than the record's", id, err)
	}
}
