# Review dossier: internal/authorization

**This is NOT a review.** It is a map of the code for a human cryptographic reviewer. It makes no claim that anything here is secure, correct or complete. Statements are read from the source at the commit named below, with file:line; some rest on doc comments or test names and not on code that was read, and each says so. Where something was not checked, it says so.

- Base: origin/main at 9c57a4e. Paths are relative to `internal/authorization/` unless they start with `internal/crypto`, `docs/` or `tests/`. The file:line references are for that commit (9c57a4e); `internal/authorization` and `internal/crypto` are byte-identical on origin/main at ea7ede5, so they point at the same lines there. A separate citation check found one wrong line range, one false absence claim and three imprecise references; all are corrected here. A bare name such as `cbor.go`, `record.go` or `signed.go` means the file under `wire/`; `internal/authztest` is `internal/authorization/internal/authztest`. A reference to a doc comment names the comment's lines.
- Subpackages: `wire`, `appliance`, `check`, `qr`, `internal/authztest`.
- Not read in full: `internal/crypto` (only the functions this package calls), `internal/provenance` (only `FromValue`/`Value`), `wire/cbor.go` encoder half (lines 345-441), the `_test.go` files (only names and doc comments).

## 1. What it does

Record 1 of `docs/PROTOCOL.md`: a transfer authorization that CONTROL signs and SOURCE verifies (authorization.go:1-9).

- **Make:** `New` builds an `Authorization` with a new UUIDv7 transfer id, `issued_at` = now, `expires_at` = now + lifetime (create.go:59-84). `Sign` encodes it as deterministic CBOR and wraps it in a COSE_Sign1 (tag 18) signed with Ed25519 through `internal/crypto` (create.go:90-104, wire/signed.go:155-183).
- **Verify:** `VerifyRecord` runs contract steps 1-14 (verify.go:35-60): size/CBOR/canonical checks, envelope shape, trusted key lookup by key id, signature, payload decode, field checks, issuer == signer's appliance. It does not look at the time (verify.go:40).
- **Window:** `CheckWindow` accepts when `issued_at <= now < expires_at`, no tolerance (verify.go:62-75).
- **Verifier:** `NewVerifier` takes SOURCE's own record 10 and a `Clock`, and builds the trusted key set from `authorization-signing` entries (verify.go:107-137). `Verifier.Verify` = `VerifyRecord` then `CheckWindow` with one clock read (verify.go:150-162).
- **Label text:** `EncodeLabel`/`DecodeLabel` carry the signed bytes as `STP1` + unpadded upper-case base32 (label.go:15-21, 31-36, 46-64). The `qr` package turns that into a QR symbol with gozxing (qr/qr.go:50-82).
- **appliance:** parser for record 10, SOURCE's installed configuration (appliance/appliance.go:117-162).
- **check:** CLI `check verify --appliance F --authorization F [--now N]`; exit 0 accepted, 3 refused, 1 fault, 2 usage; one JSON line on stdout (check/main.go:1-13).
- **authztest:** test helpers that derive keys and records from labels (internal/authztest/authztest.go).
- Not in this package (authorization.go:11-21): replay and retry memory, release/route policy (D-13, D-14), maximum lifetime, key provisioning and rotation (D-19).

## 2. Where it handles keys, nonces, signatures and untrusted input

### Keys

| Where | What |
|---|---|
| verify.go:107-137 | Trusted keys come from the `Trusted` entries of purpose `authorization-signing` in the appliance record (verify.go:115-125). Each is passed to `crypto.NewVerifyKey(entry.Algorithm, entry.PublicKey[:])` (verify.go:120). A refusal gives `CONFIG_INVALID`. |
| internal/crypto/sign.go:117-128 (called, not in this package) | `NewVerifyKey` accepts only Ed25519, 32 bytes, and refuses seven byte patterns for small-order points by string comparison of hex after clearing the top bit of the last byte (internal/crypto/sign.go:124, 135-146). The doc comment names the all-zero key (internal/crypto/sign.go:114-116). Whether this list is complete is for the reviewer: verify.go:98-101 and docs/requests/T-004.md item 3 say a person has to confirm this. |
| wire/signed.go:41-57 | `NewKeySet` derives each key id from the key (`k.Key.KeyID()`), rejects a bad appliance id and a repeated key id. The ids in the set are derived from the configured keys, not from the data being verified; the verifier does read a kid out of the data, but only to look it up (wire/signed.go:81-85, 134). |
| appliance/appliance.go:240-243 | A record 10 entry is accepted only if its `kid` equals `crypto.KeyIDOf(public_key)`. |
| appliance/appliance.go:237-239 | Algorithm must match the purpose (`authorization-signing` is Ed25519, appliance/appliance.go:56-66). |
| appliance/appliance.go:249-275 | Each role may hold/trust only listed purposes; no repeated (purpose, kid). A SOURCE trusts `authorization-signing`, `recipient-high`, `recipient-low` (appliance/appliance.go:74). |
| create.go:90 | `Sign` takes a `crypto.SigningKey`. Nothing in this package (outside `internal/authztest`) generates, stores or loads private keys. `internal/authztest` makes them from a label and a seeded ChaCha8 (internal/authztest/authztest.go:19-37). |
| verify.go:133-135 | A `Clock{Test: true}` with a `production` appliance is refused (`TEST_CLOCK_REFUSED`). |
| check/main.go:180-184 | `--now` builds a `Test: true` clock; the system clock is `time.Now` passed from `main` (check/main.go:41). |

The trusted keys are looked up by key id only (wire/signed.go:85). Binding of key to issuer is a separate later step (verify.go:51-54).

### Nonces and randomness

- There is no nonce, IV or per-signature randomness in this package. Ed25519 signing is inside `internal/crypto`.
- `NewTransferID` reads 10 bytes from an injected `io.Reader` into `id[6:]` with `io.ReadFull` (create.go:31), writes the 48-bit millisecond time into `id[:6]` (create.go:34-36), then sets version 7 and variant bits (create.go:37-38). A short or failing reader is an error (create.go:31-33). A nil reader is refused (create.go:27-29). A time outside the 48-bit range is refused (create.go:24-26).
- The transfer id is the only unique value in the record. Nothing here checks that one was not used before (authorization.go:13).
- The caller supplies the random source and the time for `New` (create.go:59). In production the source is meant to be the system CSPRNG (create.go:18-20, a doc comment); no code here enforces that.

### Signatures

- Message signed: COSE `Sig_structure` `["Signature1", protected, h'', payload]` (wire/signed.go:148-150).
- Protected header must be byte-identical to the one encoding of `{1: -8, 4: kid}` (wire/signed.go:129-138). The kid is read from the last `KeyIDSize` bytes of the protected bytes (wire/signed.go:134), then the whole is recomputed and compared with `bytes.Equal`.
- Signature length checked in the envelope (wire/signed.go:126) and again in `crypto.VerifyKey.Verify` (internal/crypto/sign.go:160).
- Verification order in `OpenSigned` (wire/signed.go:76-101): decode the whole envelope (steps 1-3), open it (4), look up the key (5), verify the signature (6), and only then decode the payload (7). The payload is decoded from the signed bytes, with the same `limit`.
- Unprotected header must be an empty map (wire/signed.go:123).
- Step 14: `a.Issuer != signed.Signer.ApplianceID` gives `ISSUER_MISMATCH` (verify.go:51-54).
- The authorization digest is SHA-256 of the whole envelope, via `crypto.Sum` (verify.go:55).
- `Sign` also checks the payload decodes and the envelope is within the limit (wire/signed.go:156-158, 179-181). It does not check what the payload says (wire/signed.go:153).
- `Authorization.value` runs `fromValue` (steps 8-13 only) on the record before signing (authorization.go:110), and `Sign` returns that error (create.go:91-94). It does not check the signature, issuer-to-key binding or window, and the comment says it cannot tell whether the key belongs to the issuer (create.go:86-89).

### Untrusted input

| Input | Where it enters | Handling |
|---|---|---|
| Signed authorization bytes | `Verifier.Verify`, `VerifyRecord`, `OpenSigned`, `Decode` (verify.go:150, 42; wire/signed.go:76; wire/cbor.go:64) | Length checked first (wire/cbor.go:65). Parser reads well-formed CBOR, notes non-canonical input, then requires encode(decode(x)) == x (wire/cbor.go:83-89). Depth limit 8 (wire/cbor.go:13, 166-168). Indefinite lengths, floats, simple values, tags other than 18, non-ascending/duplicate map keys and key types other than uint/negative/text all set `nonCanonical` (wire/cbor.go:173, 211, 199, 267-272). The decoder's doc comment says it allocates in step with bytes read, not by a stated length (wire/cbor.go:100-101); `array` (wire/cbor.go:244-254) and `mapping` (256-281) append to slices once per item; `take` refuses a length above what is left (wire/cbor.go:110-117). |
| Label text from a scanner | `DecodeLabel` (label.go:46-64) | Length cap, exact prefix, base32 decode, then re-encode and compare to reject line ends, lower case, padding and non-zero trailing bits (label.go:58-62). Output is not verified. |
| Appliance record 10 | `appliance.Parse`, called from `NewVerifier` (verify.go:108) | Treated as trusted configuration, but parsed fully with limit 65536 (appliance/appliance.go:21, 118). At most 16 own and 64 trusted entries (appliance/appliance.go:23-24, 169). |
| Files named on the command line | `check/main.go:100-119` (`readFile`) | Opens with `O_NONBLOCK`, requires a regular file after `Stat` (follows symlinks), reads at most `limit+1` bytes. |
| `--now` | `plainDecimal`, check/main.go:89-96 | Digits only, no leading zero, 0 to `MaxTime`. |
| Command-line shape | `parseArguments`, check/main.go:52-85 | Exactly `verify` and flag pairs, no repeat, no unknown flag. |
| Authorization field values | `fromValue`, authorization.go:117-165 | Required keys 2-7, optional 8. Id is 16 bytes with version 7 and RFC 9562 variant (authorization.go:73, 126). Issuer matches `^[a-z][a-z0-9-]{0,31}$` (wire/record.go:126). Operator matches `^[a-z0-9][a-z0-9._-]{0,31}$` (wire/record.go:127). Times 0..`MaxTime` (wire/record.go:14, 99-100). Route is exactly `HIGH` or `LOW` (authorization.go:144). `expires_at > issued_at` else `INCONSISTENT` (authorization.go:160-163). Unknown and non-uint keys are refused (wire/record.go:42-44). Provenance is `provenance.FromValue`. |
| Time passed to `CheckWindow` | verify.go:66-75 | Negative or pre-`issued_at` is `NOT_YET_VALID`; `>= expires_at` is `EXPIRED`. Uses `now.Unix()`, so sub-second parts are dropped. |

The `Refusef` doc comment asks that the message hold no content of the refused input (wire/code.go:46-47); nothing in the code enforces it, and error text can name a key number (wire/record.go:49, `"key %d"`). `TestErrorsCarryNoContent` exists (authorization_test.go); I did not read it.

## 3. Invariants the code relies on

1. The appliance record given to `NewVerifier` is the appliance's own installed configuration, never data from the thing being verified (appliance/appliance.go:4-6; wire/signed.go:37-40). Nothing in the code can tell.
2. `Verifier`/`KeySet` are not mutated after construction (verify.go:87-88, wire/signed.go:30). `KeySet` has an unexported map and no methods (checked by grep for `func (.*KeySet)` in wire/).
3. The zero `Verifier` and zero `KeySet` accept nothing (verify.go:87, 151-153; wire/signed.go:30).
4. A key id is a function of the public key (wire/signed.go:47; appliance/appliance.go:240); `NewKeySet` rejects two keys with one id (wire/signed.go:51-53).
5. The key id in the protected header is used only as a lookup; the signature is then verified under the key found, and an id not in the set is refused `UNTRUSTED_KEY` (wire/signed.go:85-95).
6. The check of canonical form is `encode(decode(x)) == x` (wire/cbor.go:81-89). It depends on the deterministic encoding being unique and on `Encode` doing what is meant; neither was shown, and `Encode` was not read in full.
7. `VerifyKey.Verify` checks key size, message size (`ParserCeiling`) and signature length before calling `ed25519.Verify` (internal/crypto/sign.go:152-163); `NewVerifyKey` checks the key size (internal/crypto/sign.go:121).
8. Small-order public keys are refused by comparison against a fixed list (internal/crypto/sign.go:135-146). If the list is incomplete, a trust-list entry could verify without a private key.
9. Only `authorization-signing` entries become issuers (verify.go:117-119). An entry of another purpose with the same key bytes is skipped, not rejected.
10. The `limit` for an authorization is 1024 bytes (authorization.go:39), applied to both envelope and payload decode (wire/signed.go:77, 96). Decoded payload is separately bounded by the envelope, since it is inside it.
11. Time units are whole seconds since 1970; `now` is taken from the clock once per `Verify` (verify.go:158).
12. Replay protection is left to the caller; this rests on a doc comment (authorization.go:13), and no code was read that does it.
13. The caller supplies a trustworthy clock and (in production) a CSPRNG; `Clock.Test` is the caller's flag, not detected (verify.go:77-84).
14. In non-test code, `check` is the only place found that sets `Test: true` (grep over the repository, non-`_test.go` files), and only from `--now` (check/main.go:181-184). Test files were not searched.
15. `DecodeLabel` re-encodes the decoded bytes and compares them to the input text (label.go:58-62), so it accepts only the text that `EncodeLabel` makes for those bytes; that the form is unique was not shown beyond this comparison.

## 4. What the tests cover, and what they do not

### Present (names and doc comments read; bodies mostly not). The entries below say what a test is named or documented to do, not what it shows.

- **Golden vectors:** `TestVectors` reads `tests/fixtures/vectors/authorization.json` (authorization_test.go:39-52, 110) with valid and invalid vectors and a trust list. `appliance_test.go`, `cbor_test.go` have their own vector tests (`tests/fixtures/vectors/{appliance,cbor-profile}.json` exist).
- **Changes to the signed bytes (by name):** `TestEveryChangeIsRefused` in both authorization_test.go and wire/signed_test.go.
- **Window:** `TestCheckWindow` (authorization_test.go), `TestVerifier`, `TestVerifierClock`, `TestTestClock` (verify_test.go).
- **Config:** `TestInvalidConfiguration`, `TestVerifierNeedsToBeMade` (verify_test.go).
- **Envelope shapes and key sets:** `TestEnvelopeShapes`, `TestNewKeySet`, `TestSignRefusals` (wire/signed_test.go).
- **CBOR:** `TestDecodeCodes`, `TestDecodeLimit`, `TestDepth`, `TestRoundTrip`, `TestBadChunksOfAStringOfIndefiniteLength`, `TestDecodeKeepsNoInput`.
- **Label:** `TestLabelText`, `TestLabelEveryLength`, `TestDecodeLabelRefusals`.
- **QR:** `TestDamage`, `TestLabelLimits`, `TestSizesFit` in qr/qr_test.go.
- **Transfer id:** `TestNewTransferID`, `TestATransferIDOfAnotherSizeIsRefused`.
- **Acceptance-level** tests exist under `tests/acceptance/` (`at01_test.go` to `at33_test.go`, with gaps at 20, 21, 23 and 24, and `authz_test.go`, whose comment at line 6 names `check verify`); I did not read their bodies or check which cover the `check` program.

### Fuzz tests (all in the package tree)

| Fuzz | Stated property (doc comment) |
|---|---|
| FuzzVerifyRecord (authorization_test.go:488) | doc comment: whatever is accepted is exactly the record the trusted key signs for what it read |
| FuzzSign (authorization_test.go:453) | what is signed verifies to exactly that; else refused |
| FuzzNew (quality_test.go:71), FuzzNewTransferID (quality_test.go:42), both in the package root | FuzzNew: a valid, signable record for the window asked for, or an error and nothing else. FuzzNewTransferID: a UUIDv7 or an error, with the time asked for |
| FuzzNewVerifier (verify_test.go:197) | accepted only if a valid SOURCE record 10; every refusal says `CONFIG_INVALID` (per its doc comment) |
| FuzzVerify (verify_test.go:224) | accepts only what the trusted key signed, inside the window |
| FuzzDecode (wire/cbor_test.go:271) | accepted is within limit and the one encoding; refusals have one of three codes |
| FuzzOpenSigned (wire/signed_test.go:254) | whatever opens is byte for byte what the trusted key signs for that payload |
| FuzzSign (wire/signed_test.go:285) | signed opens with the same payload |
| FuzzCheckRecord (wire/record_test.go:151), FuzzValues (:185) | FuzzCheckRecord: a map of the type, version 1, no key but those of the schema. FuzzValues: the value checks held to a second statement of the rules |
| FuzzRefusef (wire/quality_test.go:55) | code and wrapped error kept |
| FuzzParse (appliance/appliance_test.go:256) | accepted is within limit and ids match their keys |
| FuzzDecodeLabel, FuzzEncodeLabel (label_test.go) | accepted is the one text of the bytes; every carriable envelope round-trips |
| FuzzParseArguments (check/main_test.go:234) | accepted names both files and a plain time |
| FuzzEncode (qr/qr_test.go:348) | symbol reads back |
| FuzzRandom, FuzzKey, FuzzKID, FuzzEntries, FuzzAppliance (authztest_test.go) | helper determinism |

### Not covered, or not found

- I ran nothing: no `go test`, no fuzzing, no coverage or mutation score. Whether any of the above passes today is unknown to me.
- No fuzz test found for `readFile` (check/main.go:100); `TestReadFile` exists.
- Small-order list: tests exist in `internal/crypto` (not read in full): `smallOrderKeys` (internal/crypto/sign_test.go:157-179, seven y values with the sign bit clear and set, 14 encodings), `TestSmallOrderVerifyKeys` (internal/crypto/sign_test.go:183-214: the library accepts a forgery under each, `NewVerifyKey` refuses each, one-byte changes are not refused, 14 distinct encodings) and `FuzzNewVerifyKey` seeded with them (internal/crypto/fuzz_test.go:77). The test list is the same seven y values as the code list (internal/crypto/sign.go:135-146), so it does not independently show the list is complete.
- The key-id-in-protected-header extraction (wire/signed.go:131-134, including the `len(protected) < KeyIDSize` refusal at 131) has `TestEnvelopeShapes` and the fuzzers; I did not check for a specific case with a protected header shorter than 16 bytes.
- Replay, retry, and clock skew are out of scope of the package and have no test here.
- No test of the CSPRNG in production use (the reader is injected).
- No timing or side-channel tests (none expected by this code; the signature check is a call to `crypto/ed25519`, whose timing behaviour was not read or tested).
- `FuzzVerify` and `FuzzVerifyRecord` use test keys made by `authztest` from labels; they do not cover a key chosen by an attacker (small-order, non-canonical encodings) unless the seed corpus has them. I did not check the corpus.
- The fuzz properties say "accepted is exactly X", and the tests share helper code with the package (authztest builds records through `authorization.Sign`); an error in both would not be found. I did not verify how independent the second statement of the rules is in `FuzzValues`.
- Not checked against any test: the 8-level depth limit versus the nesting a real record 1 uses (payload map -> provenance map is shallow; the envelope is tag -> array -> bytes).

## 5. Provisional or open decisions it rests on

From `docs/DECISIONS.md`:

- **D-13 (Open):** exact HIGH and LOW handling policies, and how sensitive provenance shows on the label. The code puts provenance in plaintext in the signed record and the label, for synthetic data only (authorization.go:20-21; qr/qr.go:11-12). `HIGH`/`LOW` is whatever the signer asked for (authorization.go:14-15).
- **D-14 (Provisional):** release authority is SOURCE's local policy; this package does not apply it.
- **D-19 (Provisional):** key provisioning and rotation; the owner's chosen direction is hybrid post-quantum age recipients. This package signs with Ed25519 only and has no rotation or revocation. Revocation: nothing here removes a trusted key except a new record 10. The D-19 text says nothing on main uses the hybrid scheme.
- **D-08 (Provisional):** 64 MiB maximum size; `ParserCeiling` = 67108864 (wire/record.go:17). `appliance.MaxPackageSize` is bounded by it (appliance/appliance.go:137). Authorization limit 1024 is separate and comes from the protocol.
- **D-21 (Open):** printer model; the QR parameters assume 300 dpi and 696 dots (qr/qr.go:31-34).
- **D-39 (Provisional):** about what the judged acceptance programs may write to stdout/stderr; relevant to `check` (refusals print the code on stdout and the message on stderr, check/main.go:153-156). The authorization `check` prints no provenance (check/main.go:121).
- **D-01, D-15:** `check` and docs/ARCHITECTURE.md are not read for this dossier beyond the rule in AGENTS.md; no isolation claim is made here.

Provisional points not in DECISIONS.md but marked in text:

- docs/ACCEPTANCE.md 3.1 rows 1, 3, 4, 5 and the no-tolerance statement (ACCEPTANCE.md:310-318, the table at 308-314 and the no-tolerance line at 318), taken from `docs/requests/T-004.md` (item 1 window; item 3 trust list source, option A at T-004.md:78).
- The label text form and QR parameters: `docs/requests/T-020.md` (label.go:10; qr/qr.go:5). The QR comment says nothing proves 1024 bytes scan reliably (qr.go:7-10).
- `TEST_CLOCK_REFUSED` and `CONFIG_INVALID` codes are provisional (verify.go:13-21).
- `crypto.NewVerifyKey` small-order refusal: provisional and "a cryptographic choice a person has to confirm" (verify.go:98-101).

## 6. Questions the reviewer should ask

Keys and signatures
1. Is the seven-entry small-order list in `internal/crypto/sign.go:135-146` the complete set of encodings `crypto/ed25519` treats as small order? Is a list the right mechanism, and does `crypto/ed25519`'s verification (ZIP-215 vs RFC 8032 strict) match what the contract wants for non-canonical `S` or `R`?
2. Is Ed25519 with no context or domain separation beyond the COSE `"Signature1"` string acceptable? Other records use the same algorithm: does the protected header or payload record type (key 0) prevent a signature of one record type being used as another? Which of the two does the code actually rely on? (The `record_type` check is at wire/record.go:79, in `CheckRecord`, which `fromValue` calls after the signature has verified.)
3. The kid is read from the tail of the protected bytes and then the whole is recompared (wire/signed.go:131-138). Is that sufficient given `Decode` has already required canonical encoding of the outer item?
4. Signature verification precedes payload decode (wire/signed.go:89-100). Is there a reason the payload is decoded a second time from `payload` bytes instead of using the first decode? Could the two differ? (They decode the same bytes in different contexts; the outer pass sees a byte string.)
5. Key lookup is by 16-byte key id only (wire/signed.go:85). What is `KeyIDSize` (16, internal/crypto/digest.go:13) and the derivation in `internal/crypto/digest.go:50-56` (first 16 bytes of SHA-256 over the raw key)? How are collisions treated? (NewKeySet rejects duplicates only among the configured keys, wire/signed.go:51-53.)
6. `Verify` is called on the key found for the kid, but a kid is also the only key-to-appliance link until step 14 (verify.go:51). Is it intended that one appliance may have more than one `authorization-signing` key in the trust list? `consistent()` allows several with different kids (appliance/appliance.go:265-273).
7. Step 14 compares `issuer` with the trusted entry's `appliance_id`. Both come from SOURCE's configuration and from the signed record. Does anything else bind an issuer to CONTROL?

Time and replay
8. The window uses `now.Unix()` with truncation (verify.go:67). Is truncation of sub-second time the intended rule? The clock is called once (verify.go:158).
9. There is no maximum lifetime (authorization.go:16). `ExpiresAt` can be `MaxTime`. Who stops an authorization valid until year 9999?
10. Nothing remembers a transfer id (authorization.go:13). Where is replay decided, and is that code in scope of a later review?
11. `Clock.Test` is a bool set by the caller; production refusal depends on `config.Environment` from the same record 10 (verify.go:133). Can a production image be given a record 10 that says `development`? (Question about how record 10 is protected; appliance/appliance.go:5-6 says that is outside the contract.)

Parsing
12. The decoder loops `for range n` with `n` read from the input up to 2^64 (`array` is declared at wire/cbor.go:244 and loops at 246; `mapping` at 256 and 259). Each iteration consumes input or fails, so it ends at truncation; is that enough for the concern about allocation?
13. `item` passes depth+1 for each tag (wire/cbor.go:201), array (247) and map (261, 274), and the limit check at wire/cbor.go:166-168 applies to major types 4-6; are there other nesting paths (indefinite items go through `d.item(depth+1)`, wire/cbor.go:300)?
14. `keyType` allows string and negative keys in the decoder (wire/cbor.go:338-344) but `CheckFields` refuses any non-uint key (wire/record.go:42-44). Are there paths where non-uint keys are accepted?
15. `DecodeLabel` checks length before decoding (label.go:47-49). Is the limit exactly `len(LabelPrefix) + ceil(1024*8/5)` (label.go:20)? A 1024-byte envelope gives 1639 base32 characters.

Operational
16. `check` follows symlinks and reads whatever file is named (check/main.go:100-118). Is that acceptable for a program that SOURCE or a test harness calls?
17. `check` prints the refusal code on stdout and the error text on stderr (check/main.go:153-156). Error text can name the field key number (wire/record.go:49, 69). Is that acceptable under D-39 and the "no content in errors" rule?
18. What would a hybrid post-quantum signature (if D-19's direction extends to signing; the text names recipients only) do to the 1024-byte limit and `LabelTextLimit`/QR version 28 (qr.go:28-30)?
19. `NewTransferID` takes time from the caller's `now` (create.go:21-40); two authorizations in the same millisecond differ only in 74 random bits (id[6:] minus version and variant). Is a collision handled by the caller? Where is the random source supplied in real code?
20. `authztest` derives private keys from a label (internal/authztest/authztest.go:29-37). Is there a guard against these test keys being trusted in a non-test appliance record?

## 7. Not checked

- No command was run. No test, fuzz, vet, coverage or mutation result is claimed.
- `internal/crypto`, `internal/provenance`, wire encoder lines 345-441, `authztest.go` bodies and every `_test.go` body were not read in full.
- docs/ARCHITECTURE.md was not read; this dossier does not describe any part of the system as one-way, isolated or accredited.
- Line numbers were taken from the source at 9c57a4e; the `internal/crypto/sign.go:135-146` range for the small-order list is the function `smallOrder` (135) to the end of its case list.
