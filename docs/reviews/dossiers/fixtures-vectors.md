# Review dossier: tests/fixtures/vectors

**THIS IS NOT A REVIEW.** It is a list of facts, with file:line, to help a human
cryptographic reviewer. It does not say that anything is secure, correct or fit
for use. Read at origin/main 9c57a4e0a89a76e191ebc2e338a25860a419e478 (2026-12-16).
Paths are repo-relative. `G` below means `tests/fixtures/vectors/generate.py`.
All data in the package is synthetic.

## 1. What it does

- `G` (2193 lines) is a Python program that writes 13 JSON vector files (the
  ten numbered record kinds plus `sealed`, `promotion-bundle`, `cbor-profile`; G:2152-2189) and with `--check` confirms
  each file equals the generator's output and each vector gives the result it
  states (G:2125-2149, G:2175-2183). Run on this commit, `--check` printed
  `checked 13 vector files` (exit status not recorded here).
- It is a second reading of `docs/PROTOCOL.md` (G:6-9): a deterministic-CBOR
  decoder and re-encoder (G:133-330), per-record field rules (G:331-723), a
  COSE_Sign1 verifier (G:726-784), the promotion-bundle checks P1 to P9
  (G:788-818), and a small CDDL parser and validator for `schemas/` (G:821-1320).
- It builds three coherent transfers TA (HIGH), TB (LOW to both recipient sets),
  TC (LOW only) (class G:1397-1419, instances G:1422-1425) and derived invalid vectors by mutation.
- It signs with Ed25519 and hashes with SHA-256 using the `cryptography` package
  and `hashlib` (G:13-14, G:21, G:29-35). It states it implements no cryptography itself.
- The vector files are consumed by Go tests (internal/crypto, internal/manifest,
  internal/receipts, internal/authorization, tests/acceptance/contract and
  /records and others) and by `tools/refdecode.py` (run by `make verify`,
  Makefile:351-352).
- Package ciphertexts are placeholders, "NOT AGE OUTPUT" (G:1410-1411;
  docs/PROTOCOL.md:580-582). No vector tests encryption or decryption.

## 2. Where it handles keys, nonces, signatures, untrusted input

### Keys
- Private keys are derived from a published string:
  `sha256(b"secure-transfer-platform golden vector test key: " + name)` (G:1326-1327).
  Ed25519 keys from that seed: G:1333-1335. X25519 "recipient" public keys: G:1341-1343, G:1354-1355
  (the private halves are derived in memory and dropped).
  Docs say they are published test keys, never to be configured on an appliance
  (G:16-18; docs/PROTOCOL.md:574-578; docs/PROCESS.md:158-162).
- Named keys: K_CONTROL, K_SOURCE, K_HIGH_RECEIPT, K_LOW_RECEIPT, K_PROMOTION,
  K_ROGUE (G:1346-1351); K_LOW_RECEIPT_2 and BUNDLE_TRUST (G:1844-1845).
- Key id = first 16 bytes of SHA-256 of the raw public key (G:729-730). Checked
  in key and trust entries (G:665-669).
- Purpose to algorithm table (G:89-97); which appliance role owns or trusts which
  purpose (G:98-113, enforced G:691-698 in appliance records).
- Key selection when verifying: first trust entry whose kid matches and whose
  purpose is allowed for the record type (G:762-765, uses `found[0]`; `verify_envelope` does not check for two entries sharing a kid).
  Appliance records do reject a repeated (purpose, kid) pair in `keys` and in `trusted` (G:697-698);
  that rule is not applied to the `trust` list passed to `verify`. docs/requests/T-222.md:91-95 says
  PROTOCOL.md is silent on this and that `generate.py` takes the first.
- Key files for the private seeds are not written anywhere; public halves are in each file's `trust`.

### Nonces
- No nonce, IV or AEAD parameter appears in `G`. grep for `nonce` and `os.urandom`,
  `random`, `secrets` finds none. The only randomness-like value is the UUIDv7
  tail: `sha256(b"uuid " + n)[:10]` (G:1362-1368), deterministic.
- Ed25519 signing is deterministic, so signatures reproduce byte for byte.

### Signatures
- Signing: `sign()` builds COSE_Sign1 tag 18 with protected header `{1: -8, 4: kid}`,
  empty unprotected map, signs `["Signature1", protected, h'', payload]` (G:733-738, G:1376-1380).
- Verifying: `verify_envelope` (G:741-776). Order: decode whole item (G:743), size
  (G:744, repeats the limit `decode` already applies), envelope shape (G:746-753), protected header decode with limit 64
  (G:755-761), key lookup (G:762-765), signature check (G:766-769), payload decode
  (G:770), record rules (G:771), issuer equals key owner (G:772-773), collection-receipt purpose matches `collection` route (G:774-775).
  Note the payload is decoded and rule-checked only after the signature verifies.
- Signature length must be 64 (G:753). No explicit check on small-order public
  keys or non-canonical S in `G`; that is left to `cryptography`. (Compare docs/requests/T-222.md:44-49, which records that openssl accepts a signature under a small-order key and what the decoder does about it.)
- Signed record types and their key purposes: G:114-119.
- Invalid-vector mutations on signatures: modified payload, flipped signature bit,
  untrusted key, issuer mismatch, unprotected header, untagged, wrong algorithm (-7),
  indefinite array (G:1521-1548).
- Bundle: package, LOW receipt and promotion signatures verified (G:801-805), digest
  cross-checks (G:806-816).

### Untrusted input (the decoder and checks)
- Size ceiling before parsing: G:313-314; per-type sizes G:61-73.
- Depth limit 8 counting arrays, maps and tags: G:220-221; MAX_DEPTH G:47.
- Truncation, reserved additional info, break byte, indefinite lengths, simple
  values and floats (flagged noncanonical): G:200-252.
- Tags other than 18 flagged; duplicate and non-int/str map keys flagged: G:250-251, G:266-271.
- UTF-8 validation including per-chunk for indefinite text: G:254-258, G:282-285.
- Trailing bytes, and a re-encode-and-compare to prove deterministic form:
  G:313-326 (`again != data` at G:325).
- Field rules: unknown fields, then missing, then bad values in key order (G:413-427);
  uuid7 (G:353-357); text with control-character ban (G:390-401); ASCII patterns (G:378-388, G:122-124);
  uint53 only for audit sequence (G:46, G:655).
- Digest checks: ciphertext digest and length against manifest (G:540-543);
  content digest in sealed (G:552-553).
- CDDL file reading: `load_schema` reads `schemas/*.cddl` (G:1005-1013); output
  written to `HERE / name.json` (G:2178-2183). Command line input is only `--check`
  (G:2173). Without `--check`, files are written before problems are printed, so a
  run that finds problems still overwrites the files (G:2177-2187).

## 3. Invariants the code relies on

- Python 3.11 or later and `cryptography` available (docs/PROTOCOL.md:593-594); run with `python3 -I` (G:4-5).
- The generator and `docs/PROTOCOL.md` agree; on conflict PROTOCOL.md wins (G:8-9). Nothing in the code enforces this.
- Output is meant to be deterministic: Ed25519 signing is deterministic, `enc` sorts map
  entries by their encoded bytes (G:187), timestamps are fixed strings run through `at()` (G:1358-1359; uses `time.strptime` and `calendar.timegm`, UTC).
- Every valid vector must decode to exactly its own deterministic re-encoding (G:316-327).
- The same `enc` that writes vectors also judges them (G:172-193, G:322-326), so a fault in `enc` that both writing and re-encoding share would not show as a difference inside `--check`.
- Maps: only int and text keys are accepted (G:266-269); `enc` sorts entries by encoded key bytes (G:187).
- A record's own key `0` is its type and key `1` is version 1 (G:429-443).
- Signed record's `m[3]` is the issuer (G:772); assumed for all four signed types.
- Trust list is data in each file; verification does not consult any clock. Expiry
  (`expires_at`) is checked only as `> issued_at` (G:492-493); no "now" in `G`.
- Trust entry kid and public key consistency is a rule of appliance records (G:665-669, G:682-688);
  `verify` takes the generator's own `trust` list and does not re-check it.
- `--check` writes nothing; without it, files are overwritten (G:2178-2183).
- Test keys must never reach a real appliance (docs/PROTOCOL.md:574-578).

## 4. What tests and fuzz tests cover, and what they do not

Covered (facts):
- `G --check`: byte equality of every file, every vector's stated error code, and
  CDDL validity of every valid vector (G:2125-2149, G:2152-2189). Self-tests for the CDDL checker: G:1281-1320.
- Second decoder `tools/refdecode.py` (openssl for Ed25519, hashlib for SHA-256), run by `make verify` (Makefile:351-352), with its own tests (Makefile:372). It imports nothing from `G` (refdecode.py:10-11).
  docs/requests/T-222.md:60-86 records two kinds of random input where it and `G` give different error codes (and one where they differ on acceptance for `cbor-profile` items); no golden vector holds either, and the file marks the choice PROVISIONAL.
- Go readers of the vectors: `tests/acceptance/contract/golden_test.go` (TestGoldenVectors :111, TestGoldenBundles :129, writers match :190, :257, ciphertext mismatch :323);
  `internal/crypto/vectors_test.go` (signatures :295, bad signatures :345, digests :381, :493, ciphertexts :542, mismatches :570);
  `internal/receipts/vectors_test.go`, `internal/manifest/vectors_test.go`, `internal/authorization/*_test.go`, `internal/provenance`, `internal/queue/pkgrecord`.
- Fuzz tests that use the vectors as seeds: `tests/acceptance/contract/golden_test.go:385-392` (Decode, provenance, authorization, manifest, package, receipt, promotion, appliance), :394 CiphertextMismatch, :405 ParseBundle, :418 VerifyBundle; `internal/receipts/vectors_test.go:217-273` (OpenManifest, OpenPackage, OpenReceipt, OpenPromotion, ParseBundle, CheckBundle, ParseID).
- The generic fuzz body asserts only that an error carries a code (golden_test.go:375-383); FuzzCiphertextMismatch (:394-403) and FuzzParseBundle (:405-416) assert one further property each.

Not covered, or not shown by anything I found:
- `G` itself has no fuzz test and no unit test; it is checked only by `--check` and by agreement of other programs with its output. I found no reference to `generate.py` from Makefile, scripts, workflows or tasks other than as a path in tasks.toml:16 and :32 and in docs (PROTOCOL.md:12, :593, CODEMAP.md:34, requests/T-222.md). grep over Makefile, scripts/*.sh, .github/workflows, *.py and *.go found no automated call to it, so I did not find that `--check` is run by the gate or CI (Makefile matches only `refdecode`); I did not read gate.sh or the workflow beyond that grep.
- The contract-package fuzz readers (golden_test.go:73-109, readers map) list provenance, authorization, manifest, package, collection-receipt, promotion, appliance and cbor-profile. No fuzz target there for submission, gateway-receipt, audit-event or sealed. Other test files may read them (internal/crypto, internal/manifest reference sealed or audit-event; not examined in depth).
- Fuzz seeds are the valid and invalid vectors, so fuzz agreement with `G` (Python) is not tested; only "error has a code".
- No vector uses real age output (G:1410-1411); encryption, decryption, recipient
  selection and X25519 key use are untested here (docs/PROTOCOL.md:581-582 defers to T-010). The X25519 public keys are
  placeholders to fill the `recipient` shape.
- I found no vector with a non-canonical Ed25519 signature encoding, small-order public key or malleable S; docs/requests/T-222.md:47-49 says this for unusual signature encodings only, and shows the small-order case by a test of the decoder, not by a vector.
- No clock, replay, policy or configured size-limit behaviour (tools/refdecode.py:16-17 says the same for the decoder; G:42-43 for the size).
- Two trust entries with the same kid, or `found[0]` ordering: no vector (G:762-765; T-222.md:95 says none repeats a kid).
- Timestamps, expiry against a clock: no vector.
- Only the pure-Python decoder and the Go decoders are compared; no third-party CBOR library is used (G imports none).

## 5. Provisional or open decisions it rests on (docs/DECISIONS.md)

- D-08 (Provisional): 64 MiB maximum; MAX_PACKAGE = 67108864 (G:44-45, G:62, G:72); DECISIONS.md:22.
- D-16 (Provisional): LOW packages promotable are encrypted to both recipient sets; recipients `["HIGH","LOW"]` (G:516-530, G:1417-1419); DECISIONS.md:30.
- D-17 (Provisional): automatic, manual and selective promotion modes (G:626-643); DECISIONS.md:31.
- D-19 (Provisional): key provisioning and rotation; the owner's provisional direction is hybrid post-quantum
  age recipients (DECISIONS.md:33 says nothing on `main` uses them and X25519 stays what the code does); the vectors use X25519 keys and
  Ed25519 signatures (G:89-97, G:1341-1353); DECISIONS.md:33.
- D-13 (Open): provenance text and label handling for real data; the vectors' provenance is plaintext synthetic five-Ws (G:480-488); DECISIONS.md:27.
- D-14 (Provisional): release authority, relevant to the SOURCE manifest-signing role (G:98-113); DECISIONS.md:28.
- D-15 (Decided): promotion is logical only; promotion records at G:626-643.
- D-18 (Provisional): CONTROL does not view HIGH content; trust sets give CONTROL only receipt-signing keys (G:106-113).
- D-26 (Open): retention; no vector concerns it.
- Requests, not decisions: docs/requests/T-222.md (PROVISIONAL choice to use openssl in refdecode).
- `G` uses the `cryptography` package, not the `internal/crypto` wrappers. AGENTS.md rule 7 names an exception for `tests/acceptance/` only and does not mention `tests/fixtures/`; T-222.md:56-57 records a PROVISIONAL exception for `tools/refdecode.py` only. `tools/rulecheck` (lint.go:139-141) is Go code. Whether rule 7 covers `G` is not settled by anything I read; it is for the lead, not for this dossier.

## 6. Questions for the reviewer

1. `enc` (G:172-193) both writes and judges the vectors. Is the deterministic-CBOR profile in docs/PROTOCOL.md specified tightly enough that an error in `enc` would be caught by `tools/refdecode.py` and the Go decoders, and which of them is truly independent of G? (refdecode.py:10-11 says it imports nothing from `G`; T-222.md:60-86 lists where the two already differ.)
2. Seeds are SHA-256 of a public string (G:1326-1327). Does the documentation (docs/PROTOCOL.md:574-578) suffice to keep these keys from being loaded outside tests? Is there a mechanical guard (for example a denylist of these kids in the Go code)? I did not look for one.
3. `found[0]` (G:762-765) picks the first trust entry for a kid and purpose. Should duplicate kids in a trust list be rejected, and does PROTOCOL.md say so? (T-222.md:91-95: it does not; the decoder rejects, `G` takes the first.)
4. The signature check delegates to `cryptography`'s Ed25519 verify (G:767). Do the Go wrappers and openssl (refdecode) and this verifier agree on small-order keys, non-canonical S and non-canonical R? No vector exercises that.
5. The protected header is decoded with limit 64 and must be exactly `{1: -8, 4: kid}` (G:755-761). The trust entry's `alg` is not consulted in `verify_envelope`; `Ed25519PublicKey.from_public_bytes` is used for every signed purpose (G:767). Is that intended?
6. Is the order "verify signature, then decode and rule-check the payload" (G:766-774) the order PROTOCOL.md requires, and the error-code precedence consistent with it?
7. `expires_at > issued_at` is the only time rule (G:492-493). Where is expiry checked against a clock, and is there a vector for it elsewhere?
8. Placeholders for ciphertext and X25519 keys: is it acceptable that no vector ties the recipient keys in `appliance` records to a real age recipient, given D-19 says the scheme may change to hybrid ML-KEM-768 with X25519?
9. Fuzz targets for submission, gateway-receipt, audit-event and sealed are not in the contract fuzz list (golden_test.go:385-392; the package reads submission and gateway-receipt vectors in non-fuzz tests at :295 and :308). Does the "every exported function that parses untrusted input has a fuzz test" rule (AGENTS.md) need them elsewhere, and do they exist?
10. Is `generate.py --check` run by the gate or CI? I did not find it in Makefile, scripts or the workflow; if not, drift between generator and files relies on other tests.
11. `G` has eleven type codes (T_SEALED = 11, G:49-59) and its docstring says "ten shared records" (G:2). docs/PROTOCOL.md:34-36 says type 11 is not an eleventh record but the plaintext inside a package's ciphertext. Confirm the vector file `sealed.json` is meant to sit beside the ten.
12. The `untrusted-key` mutation signs with `SigningKey("rogue " + key.purpose, ...)` (G:1534); for authorization records that string is identical to K_ROGUE's name `"rogue authorization-signing"` (G:1351), so they are the same key. K_ROGUE is not in `TRUSTED` (G:1352). I did not look for a vector with a trusted kid used under a wrong purpose; G:1625 (`sign(K_CONTROL, ...)` expecting UNTRUSTED_KEY) may be one.
