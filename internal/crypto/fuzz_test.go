package crypto_test

import (
	"bytes"
	"crypto/sha256"
	"math/big"
	"slices"
	"testing"

	"github.com/bearyjd/secure-transfer-platform/internal/crypto"
)

// One fuzz target for each exported function that parses outside input. Each
// checks what must hold of whatever the function accepts, not only that it
// does not crash.

func FuzzSum(f *testing.F) {
	f.Add([]byte(nil))
	f.Add([]byte("synthetic"))
	f.Fuzz(func(t *testing.T, data []byte) {
		d, err := crypto.Sum(data)
		if err != nil || d != sha256.Sum256(data) {
			t.Fatalf("Sum = %x, %v", d, err)
		}
	})
}

func FuzzCheckDigest(f *testing.F) {
	d := sha256.Sum256([]byte("synthetic"))
	f.Add([]byte("synthetic"), d[:])
	f.Add([]byte("synthetic"), d[:31])
	f.Add([]byte(nil), []byte(nil))
	f.Fuzz(func(t *testing.T, data, want []byte) {
		real := sha256.Sum256(data)
		matches := bytes.Equal(want, real[:])
		if err := crypto.CheckDigest(data, want); (err == nil) != matches {
			t.Fatalf("CheckDigest = %v, matching %t", err, matches)
		}
	})
}

func FuzzKeyIDOf(f *testing.F) {
	f.Add([]byte(nil))
	f.Add(make([]byte, crypto.PublicKeySize))
	f.Add(make([]byte, crypto.PublicKeySize+1))
	f.Fuzz(func(t *testing.T, public []byte) {
		id, err := crypto.KeyIDOf(public)
		if (err == nil) != (len(public) == crypto.PublicKeySize) {
			t.Fatalf("%d bytes: %v", len(public), err)
		}
		d := sha256.Sum256(public)
		if err == nil && !bytes.Equal(id[:], d[:crypto.KeyIDSize]) {
			t.Fatalf("identifier %x", id)
		}
	})
}

func FuzzNewSigningKey(f *testing.F) {
	f.Add([]byte(nil))
	f.Add(goldenSeed(f, "source-01 manifest-signing"))
	f.Add(make([]byte, 64))
	f.Fuzz(func(t *testing.T, seed []byte) {
		key, err := crypto.NewSigningKey(seed)
		if (err == nil) != (len(seed) == crypto.SeedSize) {
			t.Fatalf("%d bytes: %v", len(seed), err)
		}
		if err != nil {
			return
		}
		signature, err := key.Sign(seed)
		if err != nil || key.VerifyKey().Verify(seed, signature) != nil || !bytes.Equal(key.Seed(), seed) {
			t.Fatalf("the key does not verify its own signature: %v", err)
		}
	})
}

func FuzzNewVerifyKey(f *testing.F) {
	public := goldenSigningKey(f, "source-01 manifest-signing").VerifyKey().Bytes()
	f.Add(crypto.AlgEd25519, public)
	f.Add(crypto.AlgX25519, public)
	f.Add(crypto.AlgEd25519, public[:31])
	f.Add(crypto.AlgEd25519, bytes.Repeat([]byte{0xff}, crypto.PublicKeySize))
	weak := map[string]bool{}
	for _, k := range smallOrderKeys(f) {
		f.Add(crypto.AlgEd25519, k)
		weak[string(k)] = true
	}
	f.Fuzz(func(t *testing.T, alg string, public []byte) {
		key, err := crypto.NewVerifyKey(alg, public)
		want := alg == crypto.AlgEd25519 && len(public) == crypto.PublicKeySize && !weak[string(public)]
		if (err == nil) != want {
			t.Fatalf("%q, %d bytes: %v", alg, len(public), err)
		}
		if err != nil {
			return
		}
		if !bytes.Equal(key.Bytes(), public) {
			t.Fatal("the key is not the bytes given")
		}
		// Bytes that are no curve point make a key that verifies nothing.
		if key.Verify([]byte("synthetic"), make([]byte, crypto.SignatureSize-1)) == nil {
			t.Fatal("a short signature verified")
		}
	})
}

// Under a golden key, only the signature that key makes over a message is
// accepted for it.
func FuzzVerify(f *testing.F) {
	key := goldenSigningKey(f, "source-01 manifest-signing")
	message := []byte("synthetic")
	signature, err := key.Sign(message)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(message, signature)
	f.Add(message, signature[:63])
	f.Add([]byte("another"), signature)
	f.Add([]byte(nil), []byte(nil))
	f.Fuzz(func(t *testing.T, message, signature []byte) {
		if key.VerifyKey().Verify(message, signature) != nil {
			return
		}
		want, err := key.Sign(message)
		if err != nil || !bytes.Equal(signature, want) {
			t.Fatalf("accepted %x for %x", signature, message)
		}
	})
}

func FuzzNewRecipient(f *testing.F) {
	public := goldenIdentity(f, "recipient-high-01").PublicKey()
	f.Add(crypto.PurposeRecipientHigh, crypto.AlgX25519, public)
	f.Add(crypto.PurposeRecipientLow, crypto.AlgX25519, make([]byte, crypto.PublicKeySize))
	f.Add(crypto.PurposeRecipientLow, crypto.AlgX25519, public[:31])
	f.Add("manifest-signing", crypto.AlgEd25519, public)
	// p = 2^255 - 19, the first value that is not canonical, with the values
	// either side of it and the last below the top bit.
	for _, low := range []byte{0xec, 0xed, 0xef, 0xff} {
		edge := bytes.Repeat([]byte{0xff}, crypto.PublicKeySize)
		edge[0], edge[31] = low, 0x7f
		f.Add(crypto.PurposeRecipientHigh, crypto.AlgX25519, edge)
	}
	p := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 255), big.NewInt(19))
	f.Fuzz(func(t *testing.T, purpose, alg string, public []byte) {
		r, err := crypto.NewRecipient(purpose, alg, public)
		high := purpose == crypto.PurposeRecipientHigh
		want := (high || purpose == crypto.PurposeRecipientLow) && alg == crypto.AlgX25519 &&
			len(public) == crypto.PublicKeySize
		if want {
			// The key is little-endian and must be below p.
			reversed := bytes.Clone(public)
			slices.Reverse(reversed)
			want = new(big.Int).SetBytes(reversed).Cmp(p) < 0
		}
		if (err == nil) != want {
			t.Fatalf("%q, %q, %x: %v", purpose, alg, public, err)
		}
		if err == nil && (!bytes.Equal(r.PublicKey(), public) || (r.Level() == crypto.LevelHigh) != high) {
			t.Fatalf("recipient %x at %q", r.PublicKey(), r.Level())
		}
	})
}

// Whatever is accepted is the one text form of the identity it gives.
func FuzzParseIdentity(f *testing.F) {
	text := goldenIdentity(f, "recipient-high-01").SecretText()
	f.Add(text)
	f.Add(text + "\n")
	f.Add("AGE-SECRET-KEY-1")
	f.Add("")
	f.Fuzz(func(t *testing.T, text string) {
		id, err := crypto.ParseIdentity(text)
		if err != nil {
			if id.PublicKey() != nil {
				t.Fatal("an identity came with the error")
			}
			return
		}
		if id.SecretText() != text || len(id.PublicKey()) != crypto.PublicKeySize {
			t.Fatalf("accepted another form: %q", text)
		}
	})
}

// A file is refused whole, or opens to exactly what was encrypted: the fuzzer
// cannot make an authentic file that holds anything else.
func FuzzDecrypt(f *testing.F) {
	id := goldenIdentity(f, "recipient-low-01")
	plaintexts := map[string]bool{}
	for _, v := range readAgeVectors(f) {
		ciphertext := unhex(f, v.Ciphertext)
		f.Add(ciphertext)
		f.Add(ciphertext[:len(ciphertext)-1])
		f.Add(append(bytes.Clone(ciphertext), 0))
		plaintexts[string(goldenPlaintext(f, v.Name))] = true
	}
	f.Add([]byte(nil))
	f.Add([]byte("age-encryption.org/v1\n"))
	f.Add([]byte("age-encryption.org/v1\n-> scrypt AAAAAAAAAAAAAAAAAAAAAA 30\n\n--- AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n"))
	f.Fuzz(func(t *testing.T, ciphertext []byte) {
		plaintext, err := crypto.Decrypt(ciphertext, id)
		if err != nil {
			if plaintext != nil {
				t.Fatalf("plaintext came with %v", err)
			}
			return
		}
		if !plaintexts[string(plaintext)] {
			t.Fatalf("opened to %x", plaintext)
		}
	})
}

// Whatever the route and the collected bytes, a file is made only for a known
// route, and a HIGH one never opens with the LOW key.
func FuzzEncrypt(f *testing.F) {
	high := goldenIdentity(f, "recipient-high-01")
	low := goldenIdentity(f, "recipient-low-01")
	list := []crypto.Recipient{goldenRecipient(f, "recipient-high-01"), goldenRecipient(f, "recipient-low-01")}
	f.Add("HIGH", []byte("synthetic"), false)
	f.Add("HIGH", []byte("synthetic"), true)
	f.Add("LOW", []byte("synthetic"), true)
	f.Add("LOW", []byte(nil), true)
	f.Add("low", []byte("synthetic"), true)
	f.Fuzz(func(t *testing.T, route string, plaintext []byte, withLow bool) {
		given := list[:1]
		if withLow {
			given = list
		}
		out, err := crypto.Encrypt(crypto.Level(route), plaintext, given)
		want := len(plaintext) > 0 &&
			(route == "HIGH" && !withLow || route == "LOW" && withLow)
		if (err == nil) != want {
			t.Fatalf("route %q, %d bytes, LOW %t: %v", route, len(plaintext), withLow, err)
		}
		if err != nil {
			if out != nil {
				t.Fatal("ciphertext came with the error")
			}
			return
		}
		got, err := crypto.Decrypt(out, high)
		if err != nil || !bytes.Equal(got, plaintext) {
			t.Fatalf("HIGH: %x, %v", got, err)
		}
		if _, err := crypto.Decrypt(out, low); (err == nil) != withLow {
			t.Fatalf("route %q: LOW key: %v", route, err)
		}
	})
}
