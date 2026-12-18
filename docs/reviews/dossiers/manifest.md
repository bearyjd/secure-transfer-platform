# Review dossier: internal/manifest (manifest signing and verification)

**This is NOT a review.** It is a fact sheet to help a human cryptographic
reviewer. It does not say the package is correct or secure, and nothing here
should be read as such. Source: origin/main at 9c57a4e (fetched 2026-12-16); all file:line citations are for that commit. A later main (ea7ede5) has the same internal/ tree.
Files: internal/manifest/{manifest.go (246 lines), package.go (140), sealed.go (115)}
and tests manifest_test.go (402), vectors_test.go (234). Synthetic data only.
Line references are file:line in internal/manifest unless a path is given.

## 1. What it does

Three records of docs/PROTOCOL.md (manifest.go:1-4):
- Record 3, the processing manifest SOURCE signs: transfer id, source appliance
  id, route (HIGH/LOW), authorization digest, processed_at, ciphertext digest,
  ciphertext size, recipient sets (manifest.go:53-67). Sign (:109), Verify (:128).
- Record 4, the package: signed manifest embedded as an item plus the ciphertext
  (package.go:29-35). Build (package.go:42), Open (package.go:86).
- Record 11, the sealed contents (plaintext of the ciphertext): the signed
  authorization embedded byte for byte, content digest, content
  (sealed.go:27-35). Seal (sealed.go:44), Unseal (sealed.go:86).

Signing and COSE envelope handling are delegated to
internal/authorization/wire (OpenSigned signed.go:76, Sign signed.go:155,
CheckRecord record.go:74) and internal/crypto (Ed25519 verify crypto/sign.go:152,163;
Sum crypto/digest.go:26; CheckDigest crypto/digest.go:35, constant-time compare :43).
This package does no encryption: the age encryption of record 11 is not in it
(package.go:34 says only "age encryption of a record 11").

Out of scope by its own doc (manifest.go:10-21): which keys a package is
encrypted to (D-16), the configured size limit (D-08), send/replay/retry,
anything about delivery. Only the parser ceiling (64 MiB, wire/record.go:17) is applied.

## 2. Where it handles keys, nonces, signatures, untrusted input

Keys
- Sign takes a crypto.SigningKey (manifest.go:109); Build passes it through (package.go:42,54).
- Verify/Open take a wire.KeySet of trusted verify keys, "purpose manifest-signing"
  (manifest.go:125-129; package.go:79-86). Unseal takes a KeySet for
  "authorization-signing" (sealed.go:78-86). The package does not check the
  purpose itself; the caller supplies the set.
- Signer identity binding: m.Source must equal signed.Signer.ApplianceID, else
  IssuerMismatch (manifest.go:137-140). Sign cannot check this (manifest.go:107-108).
- KeyID is returned in Signed (manifest.go:145).

Nonces: none in this package. No randomness is used. (age ciphertext nonces are outside it.)
The comment at package.go:58-59 says the manifest encoding is deterministic; whether wire.Encode is deterministic is not examined here (see section 3). Ed25519 is in internal/crypto.

Signatures
- Sign: encode item, wire.Sign with Limit 1024 (manifest.go:114-118).
- Verify: wire.OpenSigned with Limit 1024: steps 1-7, payload decoded only after the signature verifies (manifest.go:129; wire/signed.go:76-101).
- Digest of the whole signed record = SHA-256 of the envelope (manifest.go:141-145).
- Embedded manifest in a package is re-encoded from the decoded item and
  verified (package.go:93-99; embeddedRecord package.go:120-131). Build embeds it by
  decoding and re-encoding (package.go:58-69); comment says encoding is
  deterministic so bytes are identical.

Untrusted input (parsers/checks)
- Verify(envelope) manifest.go:128; fromValue field checks manifest.go:149-187
  (transferID UUIDv7 version/variant :190-202; digest :205-211; recipientSets
  :214-234; consistentRecipients :238-246; ciphertext_size 1..ParserCeiling :171-174;
  Source regex via wire.ValidApplianceID :157; processed_at via wire.Time :166).
- Open(data) package.go:86: wire.Decode with PackageLimit (64 MiB); size
  check (package.go:109) and digest check with constant-time compare (package.go:113, via crypto.CheckDigest).
- byteString package.go:134-140 (1 byte to ceiling).
- Unseal(plaintext) sealed.go:86: decode, embedded authorization verified by
  authorization.VerifyRecord (sealed.go:98), content digest check (sealed.go:110).
- Seal(envelope, content) sealed.go:44: takes envelope from the caller, only
  checks it decodes as one tagged item (sealed.go:45-51); does NOT verify it (sealed.go:41).
- Build/Seal accept caller bytes (ciphertext, content) and bound them by ceiling (package.go:46; sealed.go:55).

## 3. Invariants the code relies on

- A HIGH manifest has recipients exactly [HIGH]; recipients must contain the route; only the three arrays [HIGH], [LOW], [HIGH,LOW] are accepted (manifest.go:225-246). Enforced in Sign too, via value() calling fromValue (manifest.go:99).
- The package doc says a refusal returns the zero value and no part of a refused record is returned (manifest.go:6-9). The vector tests check only a few fields of the returned value on refusal (vectors_test.go:141-143, 173-175, 206-208).
- Refusals made by Verify, Open and Unseal are meant to carry a wire code of the first failing step, and the package doc says errors never hold record content (manifest.go:21; not checked here). Errors of Build and Seal for empty, oversized or not-a-signed-record input are plain errors with no code (package.go:44,47,74; sealed.go:50,53,56). Some errors from lower layers keep a code when wrapped (sealed.go:47 wraps wire.Decode, which refuses with a code, wire/cbor.go:66-88; wire.Sign wraps Decode at wire/signed.go:156-157); whether every wrapped lower error (wire.Sign, crypto) has a code was not checked. FuzzVerify, FuzzOpen and FuzzUnseal assert a code exists on refusal (manifest_test.go:317,347,374); FuzzSeal does not.
- The code relies on wire.Encode being deterministic and wire.Decode being strict (not examined here): the fuzz targets and vectors assert that a record that was accepted re-signs, rebuilds or reseals to identical bytes (manifest_test.go:323,352,379; vectors_test.go:128,160,193).
- Signature is checked before payload is decoded (wire/signed.go:93-96: signature Verify at 93, payload Decode at 96).
- In Build, ciphertext digest and size are always recomputed, overwriting caller values (package.go:53).
- Open binds ciphertext to the manifest only by size and SHA-256 equality (package.go:109-116).
- Manifest limit 1024 bytes (manifest.go:37) and authorization limit 1024 (authorization/authorization.go:39) are the limits passed to wire.Sign and wire.OpenSigned. No test or calculation in the files read shows that a record fits; the only variable-length text field read is Source, at most 32 bytes by the regex at wire/record.go:126.
- Caller must run: configured size limit, route/file-name checks (package.go:83-84), comparison of authorization to manifest, time, replay (sealed.go:84-85). Nothing here compares manifest.AuthorizationDigest with the digest of the embedded authorization; only the vector test does (vectors_test.go:215-234).
- Sealed.Envelope bytes are what authorization_digest is "of" (sealed.go:28-29); the code does not compute or compare it.
- The size and ciphertext are opaque here; Seal's content is "never executed or rendered" (sealed.go:33).
- Open's returned Package says "nothing about the plaintext" (package.go:31).

## 4. Test and fuzz coverage, and what is not covered

Covered (manifest_test.go, vectors_test.go)
- Build fills digest/size, both routes, round trip through Open (manifest_test.go:83).
- HIGH-only recipients on Sign (:119); bad values on Sign (:155).
- Wrong key, empty key set, other appliance id: UntrustedKey, IssuerMismatch (:184-200).
- Flipping bit 0x01 and bit 0x80 of each byte of a package (2 of 8 bits per byte) is refused; truncation at four lengths (0, 1, len/2, len-1) and one trailing byte give Malformed (:202-224).
- Size refusals, no ciphertext, over-ceiling, zero SigningKey (:226-242).
- Seal/Unseal round trip and refusals (:244-297).
- Golden vectors for manifest, package, sealed, valid and invalid with expected codes, and cross-vector coherence of the three transfers (vectors_test.go:112-234).
- Fuzz (manifest_test.go): FuzzVerify (:299), FuzzOpen (:333), FuzzUnseal (:359), FuzzSeal (:386). Verify/Open/Unseal fuzz re-sign/build/seal and require identical bytes; FuzzVerify also checks HIGH recipients.

Not covered, or not seen in these files (facts from reading; confirm by running coverage)
- No package test builds a key set of the wrong purpose for Verify/Open; each builds its set from one purpose (manifest_test.go:42; vectors_test.go:114, 150, 182). The invalid vector `signed-by-control` (tests/fixtures/vectors/manifest.json, expects UNTRUSTED_KEY) is run by TestManifestVectors (vectors_test.go:137-145) against a set holding only manifest-signing keys (vectors_test.go:66-85 filters by purpose); it exercises a caller-supplied set, not a purpose check inside the package.
- No test in this package that authorization_digest of a manifest equals the digest of the embedded authorization except in vector coherence (vectors_test.go:215).
- Large-size boundary: only the over-ceiling and exactly-ceiling Build cases; no test of a ceiling-sized Open (expensive).
- No concurrency or timing tests; the use of subtle.ConstantTimeCompare in CheckDigest (crypto/digest.go:43) is not tested here.
- Fuzz seeds come from the vectors and the tests' own records; whether the fuzz runs longer than the seed corpus in the gate was not checked.
- Cryptographic primitives (Ed25519, SHA-256, KeyID derivation) are tested in internal/crypto, not here.
- Whether the tests are mutation-tested at the D-29 ratio was not checked.

## 5. Decisions the package rests on (docs/DECISIONS.md)

- D-16 (provisional): SOURCE encrypts promotable LOW packages to both recipient sets; the allowed arrays [HIGH], [LOW], [HIGH,LOW] in manifest.go:225-229 are where the manifest allows this. The manifest only records which sets were used (manifest.go:12-14).
- D-08 (provisional): 64 MiB maximum transfer size; the parser ceiling equals it (ADR 0003); configured limit is the caller's (manifest.go:15-16).
- D-19 (provisional): key provisioning; hybrid post-quantum age recipients are the chosen direction, X25519 is what the code does; production scheme not designed; needs a person's cryptographic review. The package doesn't encrypt, but the ciphertext it carries depends on this.
- D-13 (open): HIGH/LOW handling policies, label provenance; contract v1 defines only the plaintext label for synthetic data.
- D-14 (provisional): independent release authority is SOURCE's local policy file.
- D-15 (decided): promotion is enforced logically only.
- D-02 and D-06 (decided) context only. D-39 (provisional) on secrets in test output concerns tests, not this package.

## 6. Questions for the reviewer

1. Signed bytes: the fuzz and vector tests check that accepted records re-sign to the same bytes. Whether Verify accepts only one encoding of a record is for review. Is the wire.Decode strictness (duplicate keys, indefinite lengths, tag handling) sufficient for that claim? See wire/cbor.go.
2. The embedded manifest in Open is decoded, re-encoded (package.go:126) and verified. Could re-encoding differ from the signed bytes? Is the signature checked over the bytes SOURCE signed or over the re-encoded form?
3. Verify binds Source to the signer's appliance (manifest.go:137), but where is the KeySet's purpose (manifest-signing vs authorization-signing) enforced? Is a CONTROL key being usable as a manifest key prevented by the caller only?
4. The signed message is a Sig_structure (context, protected header, payload); apart from that and the record_type key inside the payload, this package adds nothing that separates record types (wire/signed.go:146-150, signedMessage, a Sig_structure with a context string). Is the in-payload type sufficient for a record 3 vs record 1 confusion?
5. Open and Unseal do not tie the manifest to the sealed authorization (AuthorizationDigest vs Sealed.Envelope digest, TransferID, Route). Where is this enforced and by whom? Is the gap acceptable?
6. A package binds the ciphertext by SHA-256 and size, not by a key or by the age header. Does anything bind the recipient sets claimed in the manifest to the actual age recipients? (The manifest only says which sets were used, manifest.go:13-14.)
7. HIGH-only rule: enforced when signing and verifying, at manifest.go:242. Does the allowed-array list (manifest.go:225-229) match PROTOCOL.md and D-16 exactly, including order?
8. ProcessedAt is any time up to wire.MaxTime; no freshness is checked here. Who checks it?
9. Resource use: Open decodes up to 64 MiB; embeddedRecord re-encodes and Encode in Build and Seal copies the ciphertext or content at least once (copy count not measured). Is memory behaviour acceptable?
10. Error messages include codes and sometimes wrapped lower errors (%w). Check whether record content can appear in them (manifest.go:21 says it does not; package.go:115 wraps a lower error; not verified here).
11. Which crypto.SigningKey zero value and key-erasure behavior is relied on in Sign (TestBuildRefusesSizes builds with a zero crypto.SigningKey and expects an error, manifest_test.go:239-241; Sign with a zero key: :179)?
12. D-19 hybrid post-quantum direction: does the manifest record (recipient set names only) need any change if the age recipient type changes?
