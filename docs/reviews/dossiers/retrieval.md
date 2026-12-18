# Review dossier: internal/retrieval

**THIS IS NOT A REVIEW.** It is a map of facts for a human cryptographic
reviewer. It makes no claim that the code is secure, correct or complete. Line
numbers are for commit 9c57a4e (the same at origin/main ea7ede5 for the files cited). Paths are
relative to the repository root; `internal/retrieval/` is abbreviated `R/`.
Code outside the package is cited only where the package hands it the work.
Each file:line below was checked against 9c57a4e; see the caveat at the end.

## 1. What it does

Package doc: R/retrieval.go:1-15. It opens an export of a drop offline: reads
two files, verifies the receipt, verifies the package, decrypts, verifies the
sealed contents. The package doc says it writes no file, opens no connection, reads no clock
(R/retrieval.go:10-11). Its contract is docs/ACCEPTANCE.md sections 12.2 and 13,
marked provisional (R/retrieval.go:3-4; ACCEPTANCE.md:2567).
"No file, no connection, no clock" is the package doc's statement; the non-test
files of `internal/retrieval` itself import no `time` or `net` package (its sibling `retrievaltest/retrievaltest.go:7` imports `time`) and only `export.go`
touches the file system, to read (R/export.go:57, 64, 118; root.Open at 84 and root.Lstat at 110 also touch it).

| Part | File | Role |
| --- | --- | --- |
| `Configure(drop, control, identity)` | R/trust.go:31 | Steps 1-2 of 13.1: builds trust from two appliance records and one age identity |
| `ExportReader` / `DirReader.Read` | R/export.go:31, 44 | Step 3: reads `package.pkg` and `receipt.cose` from a directory |
| `ReceiptVerifier` / `dropReceipts` | R/receipt.go:10, 17 | Steps 6-7 |
| `PackageOpener` / `sealedPackages.OpenPackage` | R/open.go:26, 44 | Steps 8-13 |
| `retrievaltest` | R/retrievaltest/retrievaltest.go | Synthetic fixtures; keys generated per run (retrievaltest.go:2, 33-43) |

Caller order (R/retrieval.go:7-9): reader, receipt verifier, package opener. The
order is the caller's, not enforced by the package: `OpenPackage` takes a
`receipts.Receipt` value (R/open.go:44) and cannot tell whether a
`ReceiptVerifier` produced it. Only caller found: `cmd/opener/main.go:82, 112,
145-160` (`cmd/opener/output.go` also imports the package).

Error codes it adds: R/retrieval.go:21-30 (`CONFIG_INVALID`,
`PRODUCTION_REFUSED`, `EXPORT_INVALID`, `NOT_COLLECTED`, `PACKAGE_OVER_LIMIT`,
`RECEIPT_MISMATCH`, `CANNOT_DECRYPT`, `AUTHORIZATION_MISMATCH`).

Order of `OpenPackage`: parse and verify package twice (R/open.go:47, 50),
size limit (54), receipt-vs-manifest match (58), decrypt (61), unseal and
verify authorization (65), compare authorization to manifest (69-73), return
(74-77).

## 2. Where it handles keys, nonces, signatures, untrusted input

No nonce is created, read or checked in this package (nonces, if any, are inside
age, called from `crypto.Decrypt`). No randomness is used outside the test
fixtures (R/retrievaltest/retrievaltest.go:36, 121, `crypto.Random()`).

### Keys

| What | file:line | Fact |
| --- | --- | --- |
| Recipient private key parsed | R/trust.go:41 | `crypto.ParseIdentity(string(identity))`; its doc says the error never quotes the input (crypto/encrypt.go:151-154). Accepts exactly 74 bytes, prefix `AGE-SECRET-KEY-1`, no line end (crypto/encrypt.go:33-34, 156-158) |
| Identity held | R/open.go:36, R/trust.go:51 | Stored in `sealedPackages.identity` for the life of the value; no zeroing in this package. `crypto.Identity` keeps the age identity behind a closure (crypto/encrypt.go:189) |
| Identity used | R/open.go:61 | `crypto.Decrypt(pkg.Ciphertext, o.identity)`; per its doc: age X25519 only, at most 64 recipient stanzas (encrypt.go:25, 336-345), whole file, no armor (encrypt.go:291-328) |
| Drop receipt keys | R/trust.go:78, 94-98 | Taken from the drop record's own `keys` list of the purpose for its role (HIGH-DROP: `ReceiptSigningHigh`; LOW-DROP: `ReceiptSigningLow`, R/trust.go:70-77); put into the HIGH or the LOW slot of `receipts.NewReceiptKeys` |
| Manifest-signing keys | R/trust.go:83-92, 102 | Every `trusted` entry of the drop record with purpose `ManifestSigning`, each under the entry's `ApplianceID` |
| Authorization-signing keys | R/trust.go:118-122, 130-141 | CONTROL record's own `keys` of purpose `AuthorizationSigning`, under CONTROL's `ApplianceID` (R/trust.go:140) |
| Key construction | R/trust.go:87, 136 | `crypto.NewVerifyKey(e.Algorithm, e.PublicKey[:])`; failure is `CONFIG_INVALID` (R/trust.go:34, 38) |
| Where trust comes from | R/trust.go:25-28; appliance/appliance.go:4 | Operator-supplied records; "whoever chooses them chooses what is trusted". The record is not signed (appliance.go:4). By reading `Configure` (R/trust.go:31), its inputs are the two records and the identity; no export bytes are passed to it |

### Signatures

| What | file:line | Fact |
| --- | --- | --- |
| Receipt signature | R/receipt.go:21 -> receipts/receipt.go:79-80 -> authorization/wire/signed.go:76-101 | Order: decode, envelope shape and exact protected header, kid in trusted set, signature verify, only then payload decode (signed.go:77-96) |
| Receipt signer binding | receipts/receipt.go:108-111 | `Receiver == signer's ApplianceID` and `Collection == keys.collection[KeyID]`, else `ISSUER_MISMATCH` |
| Outcome gate | R/receipt.go:25-27 | Anything but COLLECTED is `NOT_COLLECTED` |
| Manifest signature | R/open.go:47, 50 -> receipts/package.go:58, 78, 120-121; manifest/package.go:86-100; manifest/manifest.go:128-146 | Verified twice by two parsers over the same bytes. Source appliance must equal the signer's appliance (manifest.go:137-140) |
| Authorization signature | R/open.go:65 -> manifest/sealed.go:86-114; authorization/verify.go:42-59 | Verified inside the decrypted plaintext against CONTROL's keys; issuer must equal signer's appliance (verify.go:51-54). VerifyRecord "does not look at the time" (verify.go:40) |

### Digests and comparisons

| What | file:line | Fact |
| --- | --- | --- |
| Ciphertext size and digest | manifest/package.go:109-116; receipts/package.go:93-100 | Length and SHA-256 compared in both parsers. `manifest.Open` uses `crypto.CheckDigest`, which uses `subtle.ConstantTimeCompare` (crypto/digest.go:43); `receipts.OpenPackage` compares the two digest arrays with `!=` (receipts/package.go:97) |
| Content digest | manifest/sealed.go:110-113 | `CheckDigest` on the decrypted content |
| Receipt-vs-manifest match | R/open.go:81-98 | Five fields compared with `!=` on fixed-size arrays and strings: transfer_id, original_route, authorization_digest, manifest_digest, ciphertext_digest. Not constant time; values are not secret as far as this package says |
| Authorization-vs-manifest | R/open.go:70 | `Digest`, `TransferID`, `Route` compared |
| Limit | R/open.go:54 | `len(data) > maxPackageSize` taken from the drop record (`config.MaxPackageSize`, R/trust.go:93); it runs after parsing and signature verification (R/open.go:47, 50), not before |

### Untrusted input

| Input | file:line | Handling |
| --- | --- | --- |
| Export path | R/export.go:54-56 | Trailing `/` and `/.` stripped so a final link is not followed |
| Directory | R/export.go:57-69, 83-106 | `Lstat` must be a directory; `os.OpenRoot`; `SameFile` check against the Lstat result (R/export.go:93); `Readdirnames(3)`, sorted, must equal exactly the two names (97-104) |
| Files | R/export.go:109-130 | `root.Lstat` regular; `OpenFile` with `O_NOFOLLOW|O_NONBLOCK`; `Stat` regular and `SameFile` with Lstat result; `io.ReadAll(io.LimitReader(f, limit+1))`. Limits: `receipts.ReceiptLimit` = 1024 (receipts/receipt.go:13), `manifest.PackageLimit` = `wire.ParserCeiling` = 64 MiB (manifest/package.go:16; wire/record.go:17). One byte over the limit is returned so the verifier refuses (R/export.go:39-41, 130) |
| Receipt bytes | R/receipt.go:21 | `receipts.OpenReceipt`, which calls `wire.OpenSigned(envelope, ReceiptLimit, ...)` (receipts/receipt.go:80) |
| Package bytes | R/open.go:47, 50 | `receipts.OpenPackage` bounds item count (`maxItems` 4096, receipts/items.go:12) only `if len(data) <= wire.ParserCeiling` (receipts/package.go:59-62); then `wire.Decode` with ceiling. `manifest.Open`, the second parser, calls no item bound (manifest/package.go:87), and runs only after the first accepted |
| Appliance records | R/trust.go:65, 111 | `appliance.Parse` |
| Identity bytes | R/trust.go:41 | See Keys |
| Decrypted plaintext | R/open.go:65 | `manifest.Unseal` with limit `SealedLimit` = ceiling (manifest/sealed.go:16, 87) |
| Content | R/open.go:15-17, 75 | Returned as opaque bytes; "never executed, interpreted, unpacked or rendered" (R/open.go:16-17, comment only) |

Error text: errors are built with `wire.Refusef` and formatted with `%v` of
inner errors (R/open.go:63 `"%v", err` from `crypto.Decrypt`; R/trust.go:34,
38, 43; R/export.go:47 formats the `os` error of the export read, which can
carry the path). The package doc says errors never name content, a plaintext or a key
(R/retrieval.go:13-14); this holds only as far as the inner errors do.

## 3. Invariants the code relies on

1. Trust configuration is the operator's, not the export's (R/trust.go:25-28).
   Nothing checks where the files came from.
2. Records passed to `Configure` verify as roles: HIGH-DROP/LOW-DROP for the
   first, CONTROL for the second (R/trust.go:70-77, 115-117). Swapped records
   are refused (test R/retrieval_test.go:105).
3. Receipt keys are the drop's own only, and the receipt's collection is the
   key's (receipts/receipt.go:108-111). A LOW receipt key is trusted at
   HIGH-DROP only if the HIGH-DROP record lists it as its own `receipt-signing-high`
   key (R/trust.go:70-72, 94-95 put `own` in one slot only).
4. A receipt shows the drop collected the package, nothing more
   (docs/requests/T-150.md section 3, fourth item).
5. `OpenPackage` must be called with a receipt from `VerifyReceipt`. Not
   enforced by types (R/open.go:28 comment only; `receipts.Receipt` is a plain
   struct).
6. The caller reads the files once; the bytes verified are the bytes decrypted
   (R/open.go:42-43, doc comment: "The bytes judged
   are the bytes decrypted"). The same `data` slice is parsed at
   R/open.go:47 and 50 and the ciphertext decrypted at 61 comes from the second
   parse; nothing in the package stops a caller changing that slice between the
   calls.
7. Order in the code: package parse and verify (R/open.go:47, 50) and the receipt
   match (58) come before the decrypt call (61); the doc comment at R/open.go:41-43
   states the same order.
8. Production is refused after parsing and key construction, so a production
   record with a bad key is `CONFIG_INVALID` first (R/trust.go:45-46; test case
   R/retrieval_test.go:112).
9. The decryption key is HIGH or LOW by what the identity is; this package does
   not compare the identity's level to the manifest's route. A wrong-level
   identity ends in `CANNOT_DECRYPT` (ACCEPTANCE.md:2664, an expected-result row of AT-33), not a route
   check. (Fact only: no route-versus-identity check exists in R/.)
10. Expiry is deliberately not checked at opening (T-150 item 7;
    ACCEPTANCE.md:2597-2599; authorization/verify.go:40-41).
11. `Opened.Content` and `Authorization` are slices the CBOR decoder copied
    out of the input (wire/cbor.go:190; the envelope is re-encoded,
    manifest/package.go:122); nothing in the package copies or wipes them.
12. Size limit uses the drop record's `max_package_size`, which could be lower
    than the parser ceiling (T-150 item 10).
13. Filesystem: `Lstat` then `OpenFile` is not atomic; the code detects change
    with `os.SameFile` (R/export.go:93, 127), not prevents it.
14. AGENTS.md rule 9: the only occurrence of "delivered" in the package is the
    doc's denial (R/retrieval.go:11).

## 4. What tests and fuzz tests cover, and what they do not

Test file: R/retrieval_test.go (252 lines). No tests in R/retrievaltest. No
files under `tests/` import this package directly; `cmd/opener/main_test.go`
imports it (lines 12-13) and ACCEPTANCE.md 13.4 lists AT-32/AT-33 for the
program (not verified here that those acceptance tests exist or pass).

### Covered

| Test | file:line | Covers |
| --- | --- | --- |
| `TestOpenedIsWhatWasSealed` | 44-56 | Happy path, HIGH route, DIRECT receipt: transfer id, content and authorization bytes round-trip |
| `TestSealedContentsThatAreRefused` | 60-94 | Plaintext not CBOR, truncated, trailing byte, another record, empty map, empty content, wrong content digest, other content: codes `MALFORMED`, `WRONG_RECORD`, `BAD_VALUE`, `INCONSISTENT`; refusal returns no content |
| `TestConfigureRefuses` | 96-120 | Swapped records, trailing line end, no identity, production drop, production control, production plus bad identity |
| `TestExportDirectory` | 122-155 | Oversize receipt returns limit+1 bytes; link, link with `/`, `/.`, `/./`, parent dir, empty path, a file path refused; a third entry refused |
| `FuzzConfigure` | 157-173 | Trust and error agree; every error has a code |
| `FuzzVerifyReceipt` | 175-191 | Any accepted receipt equals the seed receipt; refusal returns zero value |
| `FuzzOpenPackage` | 193-214 | Any accepted package equals the seed; refusal returns no content or authorization |
| `FuzzDirReader` | 216-247 | Random file contents and a third directory entry; returned bytes are prefixes of the files |

AGENTS.md Conventions ask for a fuzz test of each exported function that parses
untrusted input; one exists for each of `Configure`, `VerifyReceipt`,
`OpenPackage` and `DirReader.Read`. Whether they have been run beyond their
seeds is not recorded in the package.

### Not covered by tests in this package (facts from reading the file)

- No unit test for the mismatch of each of the five `matches` fields
  (R/open.go:81-98); these are listed in ACCEPTANCE.md AT-33 for the program.
- No test of `PACKAGE_OVER_LIMIT` (R/open.go:54), `NOT_COLLECTED`
  (R/receipt.go:25), `RECEIPT_MISMATCH`, `CANNOT_DECRYPT` or
  `AUTHORIZATION_MISMATCH` here.
- No test of a LOW drop record or LOW receipt; fixtures build only a HIGH
  drop, a HIGH route and a DIRECT receipt (R/retrievaltest/retrievaltest.go:53-59,
  155-178). No PROMOTED, DUPLICATE or QUARANTINED receipts.
- No test of an untrusted manifest key, a tampered signature or an
  `ISSUER_MISMATCH` here (the fuzz seeds are the only mutation, and only
  assert accept-implies-equal).
- `FuzzVerifyReceipt` and `FuzzOpenPackage` assert only that acceptance implies
  byte-equality with one seed; neither checks that a different valid input
  (a second legitimate transfer) is accepted, and `FuzzOpenPackage` holds one
  receipt fixed, so mismatch is checked only through byte equality of the
  package.
- `FuzzOpenPackage` reaches decryption with its first seed; a mutated package
  must still pass the manifest signature and the ciphertext digest to get
  there. Whether `crypto.Decrypt` and `Unseal` are fuzzed in their own packages
  was not checked.
- No test of the TOCTOU branches R/export.go:93-95, 127-129 (a directory or
  file replaced between Lstat and open), nor of a FIFO or device (the
  `O_NONBLOCK` comment at 117).
- No test that errors omit content or key bytes (R/retrieval.go:13-14).
- No test with `maxPackageSize` below the parser ceiling.
- Concurrency: none; values are not documented as safe or unsafe for shared
  use.
- `retrievaltest` is test support; it encrypts with `internal/crypto`
  wrappers (retrievaltest.go:157-160), which AGENTS.md rule 7 allows for
  non-acceptance code.

## 5. Provisional or open decisions it rests on

Decision ids are from docs/DECISIONS.md; the T-150 items are from
docs/requests/T-150.md, which says every item there is PROVISIONAL and items 4-8
are cryptographic and need a person's review (T-150.md, header).

| Id | Status | How the package depends on it |
| --- | --- | --- |
| D-19 key provisioning and rotation (DECISIONS.md:33) | Provisional | Identity is an age X25519 key (R/trust.go:41, crypto/encrypt.go:156). The owner's chosen direction is hybrid ML-KEM-768 + X25519; "Nothing on main uses them yet". Production key scheme not designed. `PRODUCTION_REFUSED` (R/trust.go:45-46) exists because of D-13 and D-19 (T-150 item 9) |
| D-13 handling policies | Open | Basis of refusing production (T-150 item 9) |
| D-18 CONTROL may view HIGH content | Provisional (No) | ACCEPTANCE.md:2574-2576 says the receiver, CONTROL and every other program are never given the key and the opener is not a step of any of them; the package cannot see where it runs |
| D-16 LOW-to-HIGH encryption compatibility | Provisional | LOW packages encrypted to both sets decrypt with either identity (ACCEPTANCE.md AT-32 rows); the package does no route-to-identity check (invariant 9) |
| D-08 max transfer size | Provisional | Parser ceiling 64 MiB (crypto/crypto.go:32; wire/record.go:17) bounds reading and decryption |
| D-01, D-03, D-15, D-40 | Provisional/Decided | The package says nothing about diodes or isolation; route separation is logical (D-15) |
| D-32 how the gate learns acceptance results | Decided, not built | Per DECISIONS.md, not yet built |
| T-150 items 4-8, 10, 12 | Provisional | 4 trust from two existing records (R/trust.go:25-28); 5 receipt required (R/receipt.go:25); 6 PROMOTED HIGH receipt accepted alone (no chain re-check: R/open.go does not look at `PromotionDigest`); 7 no expiry check; 8 dev keys unencrypted; 10 size limit from the drop record; 12 one receipt that does not verify stops every export, as it stops the receiver from starting |

## 6. Questions the reviewer should ask

Keys and trust
1. Is taking trust from the operator's two records, with no signature on those
   records (appliance.go:4), acceptable (R/trust.go:25-28)? What stops a wrong record being
   passed? `Configure` checks the role and that the keys construct (R/trust.go:70-77,
   115-117).
2. `readDrop` accepts every `ManifestSigning` entry of `trusted`, from any
   appliance id (R/trust.go:83-92). Should the set be limited to the SOURCE
   expected for this drop?
3. The receipt key set is built from all `own` keys of one purpose (R/trust.go:78,
   94-98). By reading, a drop record with zero own keys of that purpose
   configures: `NewReceiptKeys` says "Either list may be empty"
   (receipts/receipt.go:52) and `wire.NewKeySet` has no non-empty check
   (wire/signed.go:41-57); every receipt would then fail at the trusted-set
   check (signed.go:85-88). Is that behaviour intended?
4. The identity bytes are converted to a Go string (R/trust.go:41) and held in a
   long-lived struct (R/open.go:36). Is there any residual-copy concern, and is
   `crypto.Identity` meant to be zeroed?
5. `newIdentity` re-derives the public key by decoding age's recipient text with
   `encoding/base32` over the bech32 alphabet and checks it encodes back
   (crypto/encrypt.go:167-190). Is that design acceptable to the reviewer?

Verification order and bindings
6. The package is parsed and signature-verified twice by two independent
   parsers (R/open.go:47, 50). Can their results diverge (different limits,
   `embedded` vs `embeddedRecord`, `OpenManifest` vs `Verify`)? Which one's
   manifest is matched to the receipt? (`pkg.Manifest` from `manifest.Open`.)
7. The size limit (R/open.go:54) runs after full parse and signature checks.
   Is the order intended, as ACCEPTANCE.md 13.1 steps 8-9 say?
8. `matches` (R/open.go:81-98) does not compare `Receiver` to anything in the
   manifest, and does not compare `Collection` to `Route`. Is the receipt's
   binding sufficient? What does a PROMOTED receipt bind beyond what is
   compared (`PromotionDigest` is never read here)?
9. The package's `source` appliance and the drop's trusted-key `ApplianceID`
   are bound by `manifest.Verify` (manifest.go:137-140). `wire.NewKeySet` refuses
   one key identifier given twice (signed.go:51-53), so by reading a key cannot
   sit under two appliance ids in one set; is that the property the binding
   needs?
10. Step 13 compares the sealed authorization to the manifest by digest, id and
    route (R/open.go:70). Should `Issuer` or `Lifetime` be compared as well?
    Should `Recipients` of the manifest be compared with the identity used?
11. Sealed authorization is verified under CONTROL's keys after decryption; the
    plaintext is judged only after decryption. Is decrypting before knowing the
    signer of the plaintext acceptable given that "anyone with the public key can
    encrypt to it" (T-150.md section 3)?

Decryption
12. `crypto.Decrypt` says it returns "an error and no plaintext" and its comment
    says the ciphertext length bounds the plaintext (crypto/encrypt.go:291-295,
    318). Is a decompression-free
    bound enough for age streaming (chunk authentication, truncation, trailing
    data)? The doc says "nothing after its last chunk".
13. `CANNOT_DECRYPT` wraps the inner error with `%v` (R/open.go:63). Could the
    inner text ever carry header bytes? crypto/encrypt.go:315 says age's errors
    are dropped.
14. Does the opener leak, by distinct error codes, whether a package was
    intended for the other level (`CANNOT_DECRYPT`) versus corrupt?

Filesystem
15. R/export.go reads the files through an `os.Root` and checks `SameFile`
    after open. Is the residual window between `holdsTheTwo` and `readEntry`
    (directory contents can change in between) acceptable? Only existence and
    names are checked at the first stage, and `readEntry` Lstats again.
16. `O_NONBLOCK`: the comment gives its purpose as a pipe put there after the
    Lstat (R/export.go:117-118). Is `SameFile` after open enough
    for other platforms (`syscall.O_NOFOLLOW` is not portable beyond Unix)?
17. Reading up to 64 MiB + 1 into memory and then decrypting into a second
    buffer (crypto/encrypt.go:319-320): is the memory bound intended?

Process
18. Which tests would the reviewer expect for the HIGH/LOW, PROMOTED, and
    the five `matches` cases at package level, given only fuzz and 4 unit tests
    exist here (section 4)?
19. `Opened.Authorization` is returned "byte for byte" as provenance; nothing
    in R/ re-checks that it is the same bytes the digest was computed over
    (the digest is computed over `envelope` in `VerifyRecord`,
    authorization/verify.go:55, and `Envelope` is the re-encoded bytes,
    manifest/sealed.go:94, `embeddedRecord` at manifest/package.go:122). Does re-encoding equal the
    original under the canonical encoding rules?

## Caveat on this dossier

This is a map of facts read from code and comments, not a review. A statement
that a limit, check or order exists means the code was read to say so, not that
it works under attack or has been tested for it. Line numbers inside
`internal/retrieval` and in the other packages cited were re-read at 9c57a4e
in a second pass; confirm before relying on them. Whether AT-32 and AT-33 exist
and pass was not checked.
