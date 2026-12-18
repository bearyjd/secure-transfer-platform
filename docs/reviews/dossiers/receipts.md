# Review dossier: internal/receipts (including receiptstest)

**This is not a review.** It is a map of the code to help a human cryptographic reviewer. It states facts with file:line and makes no claim that anything is secure or correct. Nothing was executed: `go` is not installed in the preparation environment, so no test, fuzz or coverage result below was observed running. Every statement about tests is from reading them.

Source state: `origin/main` at 9c57a4e. Paths are relative to the repository root; all package files are under `internal/receipts/`. Line numbers are of that commit. `internal/authorization/wire` and `internal/crypto` were read only where cited; they are not part of this package and need their own review.

## 1. What it does

Per `doc.go:1-17`, it reads and writes the cloud-side records of `docs/PROTOCOL.md`:

| Record | Type | Code | Signed by purpose |
|---|---|---|---|
| 3 manifest | `package.go:14` | `OpenManifest` `package.go:120` | manifest-signing |
| 4 package | `package.go:15` | `OpenPackage` `package.go:58` | (embeds the signed record 3) |
| 7 collection receipt | `receipt.go:11` | `OpenReceipt` `receipt.go:79`, `SignReceipt` `receipt.go:136` | receipt-signing-high or -low |
| 8 promotion | `promotion.go:11` | `OpenPromotion` `promotion.go:39`, `SignPromotion` `promotion.go:81` | promotion-signing |
| 9 audit event (LOCAL, unsigned) | `audit.go:12` | `EncodeLocalEvent` `audit.go:42` | none |
| promotion bundle (frame of three byte strings) | | `ParseBundle` `bundle.go:34`, `Bundle.Encode` `bundle.go:64`, `CheckBundle` `bundle.go:99` | |

- `doc.go:11-13`: "Only a receipt that OpenReceipt accepts under a trusted key shows anything, and nothing here calls a package delivered." The only occurrence of "deliver" in non-test code is that comment (grep). The receipt `Outcome` enum is COLLECTED, DUPLICATE, QUARANTINED (`receipt.go:21-23`), and a golden vector `delivered-outcome` is expected to be refused (`tests/fixtures/vectors/collection-receipt.json`).
- `doc.go:15-16`: no primitive is implemented here; signing, verification and digests go through `internal/crypto` via `internal/authorization/wire`.
- `receiptstest/receiptstest.go` builds synthetic keys, packages, and bundles for tests (generated at run time, `receiptstest.go:23-30`).
- A receipt is a signed statement by a drop that it collected, saw again, or quarantined a package. The package does not store or transport anything.

## 2. Every place it handles keys, nonces, signatures or untrusted input

### Keys

- `receipt.go:46-49` `ReceiptKeys{all wire.KeySet; collection map[KeyID]string}`; zero value trusts nobody.
- `receipt.go:54-75` `NewReceiptKeys(high, low)`: derives `KeyID` per key (`:62`), records which collection each key belongs to (`:66`), then builds one combined `wire.KeySet` (`:71`). Refusal of one key in both lists comes from `wire.NewKeySet` rejecting a duplicate key id (`wire/signed.go:41-57`); the test is `receipts_test.go:118` (`TestSignRefusesWhatWouldNotVerify`).
- `receipt.go:108`: binding of key to collection: `r.Collection != keys.collection[signed.KeyID]`. A key id absent from the map yields `""`, which is not one of the `Collection` enum values (`receipt.go:88`); `OpenSigned` rejects untrusted kids before this point (`wire/signed.go:85-88`).
- `receipt.go:108` also binds `Receiver` to `signed.Signer.ApplianceID` (the appliance id configured with the key). Same pattern: manifest `package.go:149` (Source), promotion `promotion.go:69-70` (Promoter).
- `bundle.go:77-84` `BundleTrust`: the comment at `:75-76` says trust comes from configuration, not the bundle; this package does not show which callers supply the keys. An empty `Destination` matches nothing, per `bundle.go:128`.
- `SignReceipt`/`SignPromotion` take a `crypto.SigningKey` from the caller (`receipt.go:136`, `promotion.go:81`); the package does not generate, load, store or rotate keys. `receiptstest.Key` calls `crypto.GenerateSigningKey(crypto.Random())` (`receiptstest.go:25`).
- Not in this package, but relied on: `crypto.NewVerifyKey` refuses small-order points (`internal/crypto/sign.go:117-128`); `KeyIDOf` is the first 16 bytes of SHA-256 of the raw public key (`internal/crypto/digest.go:50-55`).

### Signatures

- Verification is delegated: `wire.OpenSigned(data, limit, keys)` at `receipt.go:80`, `package.go:121`, `promotion.go:40`. Its steps (`wire/signed.go:76-100`): decode with limit, parse COSE_Sign1 envelope (`openEnvelope`), look up kid in trusted set, rebuild Sig_structure, `Verify` (`:93`), and only then decode the payload (`:96`).
- Signing: `values.go:124-130` `sign()` encodes the record then calls `wire.Sign(payload, key, limit)`. Both `SignReceipt` (`receipt.go:157-173`) and `SignPromotion` (`promotion.go:97-107`) re-open their own output under a key set built from the signing key's own verify key and return an error if it does not verify. `SignReceipt` picks HIGH or LOW key list by `r.Collection` (`receipt.go:163-167`).
- Manifest signing is not in the package's non-test API; `receiptstest.PackageOfSize` signs a manifest with `wire.Sign` (`receiptstest.go:87`) and has no `Manifest` signing function in the library.
- Digest of the signed manifest: `package.go:153` `crypto.Sum(envelope)`, where `envelope` is the bytes passed in. For a package, those bytes are re-encoded from the decoded item (`embedded`, `package.go:107-116`, with `wire.Encode` at `:111`); the comment at `:105-106` says the outer record passed encoding checks so encoding again gives the same bytes.
- Digest of the receipt bytes and promotion bytes for the bundle: `bundle.go:113`, `bundle.go:117`, over the raw `b.Receipt` and `b.Promotion` as given, after both were opened.
- Ciphertext digest: `package.go:93`, compared to the manifest at `package.go:97-101` (size and digest). Comparison is `digest != manifest.CiphertextDigest` on fixed arrays (Go `==`, not constant-time; digests are public values). Cross-record digest comparisons in `bundle.go:130-132` likewise use `==`.

### Nonces and randomness

- No nonce or IV is generated in this package. Ed25519 signing is inside `crypto.SigningKey.Sign` (`internal/crypto/sign.go:66`).
- The only randomness read: `audit.go:50` `io.ReadFull(random, id[6:])` for the audit event id (UUIDv7), where `random` is an injected `io.Reader`. Bytes 0-5 are the time in milliseconds (`audit.go:53-55`, `OccurredAt*1000` with `OccurredAt <= wire.MaxTime` checked at `:43`), version and variant bits are forced at `:56-57`. A short reader yields an error (test: `receipts_test.go:172`, the empty `strings.NewReader`).
- Event id is not signed; record 9 here is LOCAL evidence with no signature (`audit.go:66`, `:27`).

### Untrusted input (parsers)

| Entry point | Input | Guards, in order |
|---|---|---|
| `OpenPackage` `package.go:58` | whole package bytes | `len <= wire.ParserCeiling` then `boundItems` (`:59-63`); `wire.Decode` with ceiling (`:64`); `CheckRecord` type 4, field 2 must be a Tag and is opened as a manifest (`:73-80`), field 3 is bytes of length 1..ceiling (`:81-88`); digest and size check (`:93-101`) |
| `OpenManifest` `package.go:120` | signed record 3, limit `ManifestLimit`=1024 (`:17`) | `OpenSigned`; `CheckRecord` fields at `:126-141`; `CiphertextSize` 1..ceiling (`:134`); recipients (`:160`); recipients must contain the route and HIGH is single (`:145`); source equals signer's appliance (`:149`) |
| `OpenReceipt` `receipt.go:79` | signed record 7, limit 1024 (`:13`) | `OpenSigned`; `CheckRecord` fields `:85-101`; `consistent()` `:116-131`; issuer binding `:108` |
| `OpenPromotion` `promotion.go:39` | signed record 8, limit 1024 (`:13`) | `OpenSigned`; `CheckRecord` `:45-58`; switch at `:62-71` |
| `ParseBundle` `bundle.go:34` | bundle frame up to `BundleLimit`=67110924 (`:21`) | if `len <= BundleLimit`, `boundItems`; `wire.Decode`; must be array of exactly three byte strings (`:47-58`); every failure is `BAD_BUNDLE` (`:35-37`) |
| `CheckBundle` `bundle.go:99` | three unverified byte strings | P1 `OpenPackage` (`:100`), P2 `OpenReceipt` (`:105`), P3 `OpenPromotion` (`:109`), then P4-P9 (`:121-138`); first failing step returns |
| `ParseID` `values.go:46` | text | exactly 36 bytes with dashes at fixed positions (`:47`), `hex.Decode` (`:52`), then version/variant check and round trip through `String()` (`:56`) to reject upper case |
| `boundItems` `items.go:28` | raw CBOR bytes | counts heads, passes over string contents, refuses more than `maxItems`=4096 (`items.go:12`) as MALFORMED; the comment at `items.go:24-27` says this is before the decoder allocates and that where it cannot go on the decoder fails "at the same place or earlier" (not tested; see question 7). Where it cannot parse further it returns nil and leaves the failure to the decoder (`items.go:40, 47, 51`) |
| `EncodeLocalEvent` `audit.go:42` | caller struct (not wire input) | validity check at `:43-45`; encoded length `<= AuditLimit` (`:76`); `Reason` must match `^[A-Z][A-Z0-9_]{0,47}$` (`values.go:62`) |

- Field-level checks live in `values.go`: `idField` (`:66`, 16 bytes and UUIDv7 bits), `applianceField` (`:80`), `enumField` (`:87`), `digestField` (`:94`), `optionalDigestField` (`:103`), `timeField` (`:115`, at most `wire.MaxTime`).
- Receipt and promotion text fields use `wire.Text` with `wire.ValidApplianceID`, `wire.ValidOperatorID` (`promotion.go:55`), or `reasonCode` (`receipt.go:98`).
- `wire.CheckRecord` (`wire/record.go:74`) is relied on for record type, schema version, unknown and missing fields; it was not read for this dossier beyond its signature.

## 3. Invariants the code relies on

Each is stated by the code or a comment; none is verified here.

1. Per the comments, trusted keys come from installed configuration, not from the data being verified (`bundle.go:75-76`; `wire/signed.go:35-40`; `crypto/sign.go:105-109`).
2. The payload of a signed record is decoded only after the signature verified (`wire/signed.go:93-96`).
3. A decoded then re-encoded item equals the input bytes (`wire.Decode` round-trip, `wire/cbor.go:81-89`); `embedded` (`package.go:107`) and the digest of the manifest depend on it.
4. A verified `Receipt` says: receiver is the signing key's appliance, and the collection is the one the key is trusted for (`receipt.go:108`).
5. Consistency rules (`receipt.go:116-131`): LOW collection implies DIRECT and original route LOW; DIRECT implies original route equals collection; PROMOTED implies original route LOW; promotion digest present exactly when PROMOTED; a reason only with QUARANTINED. Mirrored by the golden invalid cases `low-promoted`, `promoted-without-record`, `promoted-high`.
6. Promotion rules (`promotion.go:62-71`): promoter differs from destination; MANUAL needs an approver; AUTOMATIC must not have one; SELECTIVE has no rule on approver in this code.
7. Bundle: manifest route is LOW (P4), the receipt is a LOW collection (P5), destination equals the local appliance (P6), transfer ids and promoter/receiver agree (P7), digests chain: receipt and promotion manifest digest equal the digest of the manifest envelope, authorization digests equal the manifest's, receipt ciphertext digest equals the manifest's, `LowReceiptDigest` equals SHA-256 of the receipt bytes (P8), outcome is not QUARANTINED (P9, code `NOT_ELIGIBLE`). `bundle.go:121-138`.
8. `CheckBundle` passing is "necessary and not sufficient": recipients, transfer limit and local policy are the caller's checks (`bundle.go:86-88`; `package.go:56-57` for the transfer limit).
9. `OpenPackage` on a ciphertext mismatch returns an `INCONSISTENT` refusal wrapping `*CiphertextMismatch` carrying the verified manifest (`package.go:42-53, 97-101`; `MismatchOf` `:180-185`); callers are expected to quarantine. No other path with a verified value alongside an error was seen in the code read; this was not tested.
10. Refusals from the openers carry a wire code: the fuzzers assert this for `OpenManifest`, `OpenPackage`, `OpenReceipt`, `OpenPromotion` (`vectors_test.go:214-226`) and `CheckBundle` (`:263-270`), and `FuzzParseBundle` asserts `BAD_BUNDLE` (`:241-246`). Other errors carry no wire code: `EncodeLocalEvent` (`audit.go:47, 51, 74, 77`, plain `fmt.Errorf`), `ParseID` (`values.go:48, 53, 57`, `errID`), `NewReceiptKeys` (`receipt.go:64`; `wire.NewKeySet` errors at `wire/signed.go:45, 49, 52`) and `crypto.Sum` failures (`package.go:154`, `bundle.go:115, 119`). `FuzzParseID`, `FuzzEncodeLocalEvent` and the `receiptstest` fuzzers assert no code.
11. The `noPartial` check (`vectors_test.go:121-130`) in the fuzz harness for the four openers flags a refusal that came with a record or an acceptance without one. It is not applied to `CheckBundle` or `ParseBundle` in the tests.
12. `Receipt.ReceivedAt`, `Manifest.ProcessedAt`, `Promotion.PromotedAt` are only range checked (at most `MaxTime`); no ordering or freshness check exists in this package.
13. Replay and duplicate handling are not done here: DUPLICATE is only an enum value the signer asserts.
14. `ReceiptKeys` and `wire.KeySet` are not modified after construction (comment at `wire/signed.go:30`), but they are value types holding maps; Go maps are shared if a struct is copied.

## 4. What the tests and fuzz tests cover, and what they do not

Observed by reading only; not run.

Covered, by test:
- `ParseID`: upper case, no dashes, extra chars, wrong version or variant, misplaced dashes, non-hex (`receipts_test.go:21`). `FuzzParseID` with a path-like seed (`vectors_test.go:273-276`).
- Ciphertext mismatch carries the manifest, and a bad manifest is not reported as a mismatch (`:38`); wrong size with right digest (`:64`).
- Item bound before decode, for package and for bundle (`:84`).
- Bundle frame: empty, two and four items, text, long length, indefinite, trailing byte, truncated, huge declared length, map (`:93`).
- Sign refuses what would not verify: HIGH key under LOW list is `ISSUER_MISMATCH`, empty keys `UNTRUSTED_KEY`, one key in both lists refused, eight bad receipts not signed, promotion to self not signed (`:118`).
- `EncodeLocalEvent`: canonical decode, id version and variant, four bad inputs, empty random source (`:172`).
- Golden vectors under `tests/fixtures/vectors/` (protected path): manifest 3 valid / 22 invalid, package 3 / 14, collection-receipt 5 / 20, promotion 3 / 19, promotion-bundle 3 / 15. Invalid cases are checked against an expected error code. Receipt invalid names include `modified-payload`, `corrupted-signature`, `untrusted-key`, `issuer-mismatch`, `low-key-signs-high`, `unprotected-header`, `wrong-algorithm`, `delivered-outcome` (`vectors_test.go:132-147`). `TestGoldenBundles` at `:170` also checks that invalid bundles fail under HIGH-DROP's keys and that an empty destination does not pass for `f.Valid[0]` only (`:201-204`).
- Fuzz tests: `FuzzOpenManifest`, `FuzzOpenPackage`, `FuzzOpenReceipt`, `FuzzOpenPromotion` (`vectors_test.go:228-231`), `FuzzParseBundle` (round-trip equality of accepted frames, `:233-254`), `FuzzCheckBundle` (random three byte strings against fixed trust; asserts a coded error, `:256-271`), `FuzzParseID`, `FuzzEncodeLocalEvent` (`quality_test.go:15`; decodes the output and compares fields; determinism for a fixed reader). `receiptstest` has `FuzzTrust`, `FuzzKeySet`, `FuzzPackage`, `FuzzBundle` (`receiptstest_test.go:43, 54, 72, 105`).

What the tests, as read, do not show:
- Fuzzers assert "an error has a code" and "no partial result"; they do not assert that a mutated valid input is refused, and do not check for a false accept other than through the golden invalid list. Seeds are the golden vectors.
- No fuzz test for `SignReceipt`, `SignPromotion`, `NewReceiptKeys`, `OpenReceipt` with random key sets, or `boundItems` directly.
- `SignReceipt` and `SignPromotion` are tested through a few bad inputs; a promoted receipt (with `PromotionDigest`) signed by `SignReceipt` was not seen in the unit tests, though the `high-promoted` golden vector is a valid case.
- No test of key rotation, multiple keys per collection, or two trusted keys for one appliance.
- No test of timestamps ordering across records (none implemented), replay, or duplicate transfer ids.
- No test that proves constant-time behaviour or lack of it; none is claimed by the code.
- Test code uses the golden vectors' public keys in trust; the vectors' keys are made from seeds in `tests/fixtures/vectors/generate.py` (`seed(name)`, line 1326; the file was otherwise not read for this dossier).
- Coverage and mutation figures (D-28, D-29) were not obtained.
- `receiptstest` is test support: the synthetic authorization digest is `id[15]` in byte 0 and zeros elsewhere (`receiptstest.go:73-74`), `Now` is fixed at 1800000000 (`:19`); a search of `*.go` files finds it imported only by `_test.go` files.

## 5. Provisional or open decisions it rests on (`docs/DECISIONS.md`)

- D-17 provisional, automatic promotion of all eligible LOW with manual and selective modes: cited in code at `promotion.go:16-21`.
- D-19 provisional, key provisioning and rotation, hybrid post-quantum direction chosen, X25519 and Ed25519 stay what the code does until a task, contract change and person's cryptographic review say otherwise: this package signs only with Ed25519 through `internal/crypto`; there is no provisioning, rotation or revocation here. A request on the naming of the recipient key in the label is open: `docs/requests/D-19.md`.
- D-08 provisional, maximum transfer size 64 MiB; the parser ceiling equals the confirmed value (`wire.ParserCeiling` 67108864, `wire/record.go:17`); `BundleLimit` is a literal constant, 67110924, whose comment at `bundle.go:19-21` describes it as a package at the parser ceiling plus both envelopes at their limits.
- D-16 provisional, SOURCE encrypts promotable LOW packages to both recipient sets: the recipient list rules (`package.go:145, 160`) assume this.
- D-15 decided, promotion is logical only; D-02 decided; D-40 provisional (whether a HIGH transfer may go through LOW infrastructure as ciphertext): the P4-P5 checks (`bundle.go:126-127`) treat only LOW-route manifests as promotable.
- D-18 provisional (CONTROL sees receipts and status only) relates to who trusts receipt keys; not in this code.
- D-13 open (handling policies) and D-26 open (retention): no code here; mentioned only because receipts are retained records.
- The task that introduced this code is T-080 ("provisional", `docs/requests/T-080.md`; `tasks/tasks.toml:196-200` lists `internal/receipts/` among its paths).

## 6. Questions the reviewer should ask

Signatures and keys
1. Is it right that `OpenReceipt` trusts one combined `KeySet` plus a separate map to decide the collection (`receipt.go:46-75`), rather than two sets? Can the map and the set disagree?
2. `NewReceiptKeys` relies on `wire.NewKeySet` to reject one key listed twice; the map write at `receipt.go:66` happens before that check. Is the order safe on the error path (the struct is discarded, `:72`)?
3. `Receiver` is bound to the key's appliance id, but is there any binding of a receipt key to a particular HIGH or LOW drop beyond the appliance id string in configuration?
4. What does the signature cover? Only the COSE Sig_structure with empty external data (`signedMessage` in `wire/signed.go`). Should the record type or purpose be bound into the signed bytes, given that one key id can in principle be trusted in two different `KeySet`s (manifest, promotion) by configuration mistake?
5. `VerifyKey.Verify` (`internal/crypto/sign.go:152-167`) calls Go's `ed25519.Verify` and was not read further. Does any malleability of an accepted signature matter where the signed envelope's digest is used as an identifier? The package does not use signature bytes as an id, but the digests of the signed envelopes are used as identifiers (`package.go:153`, `bundle.go:113-117`).
6. Digest of a signed envelope identifies the exact bytes. Is that the intended identity, given a differently-encoded but valid signature over the same payload would give another digest? (Deterministic encoding is enforced by decode round-trip.)

Parsing and limits
7. `boundItems` stops counting and returns nil where it cannot parse (`items.go:40, 47, 51`). Is it sound that the decoder alone catches those cases? Does `maxItems`=4096 leave room for every valid record (a package has fewer than twenty, comment `items.go:9-11`)?
8. `ParseBundle` and `OpenPackage` skip `boundItems` when the input exceeds the limit (`bundle.go:38`, `package.go:59`), relying on `Decode` to refuse it first by length. Confirm `Decode` checks length before allocating (`wire/cbor.go:65-67`).
9. `embedded` (`package.go:107`) re-encodes the nested tag and the manifest digest is taken over that re-encoding. Is this equal to the bytes the signer signed in every accepted case, and is that tested outside the golden vectors?
10. Memory: a package up to 64 MiB is decoded into an in-memory structure and `crypto.Sum` runs over it; `FuzzCheckBundle` takes three arbitrary slices. Is that acceptable on the receiver?

Semantics
11. Why does P6 compare `p.Destination` with local `trust.Destination` but nothing checks that the manifest's recipients include HIGH (the caller's job per `bundle.go:86-88`)? Is every caller documented to do so?
12. SELECTIVE mode has no approver rule (`promotion.go:62-71`). Is that intended under D-17?
13. A receipt of outcome DUPLICATE is accepted as a valid receipt. Is any consumer expected to treat it as proof of anything? What stops a LOW receipt for transfer X being reused with a promotion for a different manifest of the same transfer id (P8 chains digests; confirm that is sufficient)?
14. No check relates `ReceivedAt`, `ProcessedAt` and `PromotedAt` to each other or to a clock. Is that deliberate, and where is freshness decided?
15. Rule 9: how will a consumer of `Receipt` know that a HIGH receipt with outcome COLLECTED means "collected by the drop" and nothing more? Does the type or naming help prevent a call site from treating it as delivered?

Audit event and test support
16. Event id: first 48 bits are `OccurredAt*1000` and the rest random from an injected reader (`audit.go:50-57`). Is a predictable timestamp prefix a concern, and is the reader always `crypto.Random()` in production (T-080 answer 4)?
17. `receiptstest` is a non-test package that imports `testing`. Is it excluded from release builds, and does anything outside tests import it?
18. The golden vectors are protected files; who regenerates them (`tests/fixtures/vectors/generate.py`) and with which keys?
