# Review dossier: cmd/opener

**This is NOT a review.** It is a map for a human cryptographic reviewer: facts
with file:line, read from origin/main at 9c57a4e (2026-12-16). Nothing here says
that any of this code is secure, correct or fit for real data. No code was run
for it, and no test was run for it. Line numbers are of that commit.

Scope note: `cmd/opener` is only the command wrapper (main.go 178 lines,
output.go 154 lines, main_test.go 176 lines). The cryptographic work it calls is
in `internal/retrieval` (trust.go, open.go, export.go, receipt.go) and then in
`internal/crypto`, `internal/manifest`, `internal/receipts`,
`internal/authorization`. Those are listed where they are the place a key,
signature or untrusted input is handled. Their own contents are not reviewed
here beyond the lines named.

## 1. What it does

- `opener run-once --drop-appliance F --control-appliance F --identity F --export DIR --out NEWDIR`
  (main.go:40, 53-71). Exactly these five flags, each once, none empty, else exit 2.
- Offline: the comment at main.go:9 says it opens no connection and listens nowhere. main.go itself
  imports no `net` package (its imports are `encoding/hex`, `encoding/json`, `errors`, `fmt`, `io`, `os`
  and three internal packages); the imports of the packages below it I did not check. Whether it
  actually opens none is not tested by anything I found.
- Flow, `openExport` (main.go:112-142), numbered by docs/ACCEPTANCE.md section 13.1:
  1-2 `configure` -> `retrieval.Configure` (main.go:145-161, trust.go:31);
  3 `DirReader.Read` (export.go:44);
  4-5 `checkOutput` (output.go:33);
  6-7 `VerifyReceipt` (receipt.go:20);
  8-13 `OpenPackage` (open.go:44);
  then `out.write` (output.go:104). The comments say that plaintext reaches a file
  only after all checks (main.go:12, open.go:40-43); the order of the calls in
  `openExport` is the one listed here.
- Writes `content` and `authorization.cose` into a new directory made by one
  rename (output.go:104-129). Prints one JSON line: `transfer_id`, `route`,
  `collection`, `ingest`, `content_digest`, `content_size` (`result`, main.go:100-108).
  On refusal prints `{"code":...}` and exits 3; a fault exits 1; usage exits 2
  (main.go:31-35, 74-98).
- Does not check expiry of the authorization, no `--now` (ACCEPTANCE.md section 13 preamble).
  Does not check replay or duplicates across runs (nothing in cmd/opener keeps state).
- Refuses `production` environment records (trust.go:45-47).
- Says nothing of delivery (main.go:15, open.go:11-23). I did not search the strings of
  the whole binary for the word.

## 2. Where keys, nonces, signatures and untrusted input are handled

Nonces: the opener makes none and passes none. Nonces and IVs are inside
`filippo.io/age`, which `crypto.Decrypt` calls (encrypt.go:299-328). I found no
randomness use in cmd/opener or internal/retrieval.

### Keys

| What | Where |
| --- | --- |
| Identity file read, limit 256 bytes (an identity is 74) | main.go:37-38, 153, 163-178 |
| Identity text passed as `string(identity)` to the parser; the Go string and the `[]byte` are not cleared | trust.go:41 |
| Parse: exactly 74 bytes, prefix `AGE-SECRET-KEY-1`, no line end; comment at encrypt.go:153-154 says the error never quotes the input | internal/crypto/encrypt.go:155-165 |
| Public key re-derived and compared by re-encoding | encrypt.go:171-190 (the comparison is at 186) |
| `Identity` holds the age key behind a closure; `Format` prints `Identity(private)` | encrypt.go:131-138, 212-214 |
| `SecretText()` returns the private key text (called by tests and by `cmd/transferctl/devinit.go:151`; not by `cmd/opener` or non-test `internal/retrieval` code) | encrypt.go:203 |
| Identity used once, to decrypt | open.go:61 -> encrypt.go:299 |
| Drop record: own receipt keys of the role's purpose, trusted `manifest-signing` keys, `max_package_size` | trust.go:64-106 |
| CONTROL record: own `authorization-signing` keys, environment | trust.go:110-127 |
| Verify keys built with `NewVerifyKey` (Ed25519 only, 32 bytes, small-order points refused by byte comparison) | trust.go:87, 136; internal/crypto/sign.go:117-148 |
| Key sets: one entry per key id, appliance id checked | internal/authorization/wire/signed.go:41-53 |
| Receipt key set built from the drop's keys: HIGH-DROP gets `high` only, LOW-DROP `low` only | trust.go:94-98; receipts/receipt.go:54-75 (`NewReceiptKeys`) |
| The records are read as lists of public keys, not verified as signed by anything the opener holds. `appliance.Parse` checks them against record 10 rules | trust.go:65, 112; internal/authorization/appliance/appliance.go:117 |

### Signatures

| What | Where |
| --- | --- |
| Receipt: envelope verify with drop's own receipt key, then record 7 fields, `COLLECTED` only | receipt.go:20-28; receipts/receipt.go:79-113 (`OpenReceipt`); the issuer/collection check is at 108-110, `IssuerMismatch` |
| Receipt's `receiver` must equal the signer's appliance id, collection must be the key's collection | receipts/receipt.go:108 (`r.Receiver != signed.Signer.ApplianceID || r.Collection != keys.collection[...]`) |
| Package parsed twice: bound items and verify manifest, then again for ciphertext | open.go:47-53; receipts/package.go:58; manifest/package.go:86 |
| Manifest signature under `manifest-signing` keys; manifest `source` must equal the signer's appliance id | manifest/manifest.go:128-146 |
| Ciphertext size and SHA-256 compared to the signed manifest | manifest/package.go:109-116 (`Open`), receipts/package.go:97-100 |
| Raw Ed25519 verify | crypto/sign.go:152-166 |
| Sealed contents: authorization verified under CONTROL's keys, content digest checked | manifest/sealed.go:86-115 (`Unseal`); authorization/verify.go:42 (`VerifyRecord`) |
| Authorization digest, transfer id and route compared with the manifest | open.go:69-73 |
| Receipt compared with the manifest on five members (transfer id, route, authorization digest, manifest digest, ciphertext digest) | open.go:81-98 |

### Untrusted input

| Input | Where handled | Bound |
| --- | --- | --- |
| Export directory path and its entries | export.go:52-81 (`readExport` is 52-79), `holdsTheTwo` 81-106, `readEntry` 108-131 | exactly `package.pkg` and `receipt.cose`; `os.Root`, `O_NOFOLLOW|O_NONBLOCK`, `SameFile` checks at export.go:93 and 127; the opens are `OpenRoot` (export.go:64) and `OpenFile` (export.go:118) |
| `receipt.cose` bytes | export.go:130; receipts `ReceiptLimit` | reads limit+1 bytes (export.go:130); what verification does with a longer file I did not read in full |
| `package.pkg` bytes | export.go:130; manifest `PackageLimit` | reads limit+1 |
| Package size against the drop's `max_package_size` | open.go:54-56 | after verification (step 9), not before |
| CBOR decode of package, manifest, receipt, sealed contents | receipts/package.go:58 (`boundItems`, decoder), manifest/package.go:86, manifest/sealed.go:86 via `wire.Decode` | `wire.ParserCeiling` 64 MiB (authorization/wire/record.go:17; `crypto.ParserCeiling` is the same size, crypto/crypto.go:32) |
| Age ciphertext | crypto/encrypt.go:299-328, `x25519Only` from 330 (to 347) | at most 64 MiB, at most 64 stanzas, all X25519, binary form; plaintext buffered whole in memory |
| Decrypted plaintext | open.go:65 `Unseal` | `SealedLimit` (manifest/sealed.go) |
| Sealed `content` | open.go:74-77; output.go:104-129 | comment at open.go:16-17 calls it opaque; `write` writes the bytes (output.go:104-129); `Unseal` parses the sealed record that holds it. Files mode 0600 (output.go:133-138) |
| `--out` path | output.go:33-70 | `Lstat`, `EvalSymlinks` of parent, `within` walks `..` with `SameFile` (output.go:76-99) |
| Appliance and identity files | main.go:145-178 | 65536 (`appliance.Limit`) and 256 bytes |
| Command-line arguments | main.go:53-71 | operator input, trusted by assumption |

Error text: refusals use `wire.Refusef`; `CannotDecrypt` wraps the crypto error
text (open.go:63). crypto.Decrypt says it drops age's messages
(encrypt.go:309-316). All errors go to stderr (main.go:75, 86).

## 3. Invariants the code relies on

Each is stated by a comment or doc; none is proven here.

1. The two appliance files are the operator's own and trusted: "whoever chooses
   them chooses what is trusted" (trust.go:25-27; ACCEPTANCE.md section 13).
   Nothing in the code can tell an operator's file from a planted one.
2. The `appliance_id` inside each key entry names the real owner. The receipt's
   `receiver` is compared with the signing key's appliance id
   (receipts/receipt.go:108), so this rests on record 10 being right.
3. The receipt key of a drop role is the only receipt key accepted, so, by the code at trust.go:94-98 and the test name at at33_test.go:114 (not run), a LOW
   receipt at a HIGH drop is `UNTRUSTED_KEY`.
4. By the order of calls and the comment, verification precedes decryption: receipt (steps 6-7), package signature and
   ciphertext digest (step 8), size (9), receipt match (10), then decrypt (11)
   (open.go:44-66). The comment says "the bytes judged are the bytes decrypted"; by reading, `pkg.Ciphertext`
   comes out of `manifest.Open` after the digest check (manifest/package.go:109-116).
5. By the comment at encrypt.go:297, a successful age decrypt shows the file is intact and was made for this key,
   and **nothing about who made it**; anyone with the public key can encrypt
   (crypto/encrypt.go:297-298). Authorship rests on the manifest signature and
   on CONTROL's authorization signature inside the plaintext.
6. At step 13 the authorization is bound to the manifest only by digest,
   transfer id and route equality (open.go:69-73).
7. `route`/level separation (HIGH package not opened by LOW identity) rests on
   the encrypting side (SOURCE) having encrypted to the right set; the opener
   does not check the manifest's `recipients` (manifest.go:64-66) against its identity.
8. The identity is one X25519 key. A hybrid or other identity is refused
   (encrypt.go:155-165); D-19 says hybrid is the chosen direction; the samples in
   `internal/crypto/samples` (hybrid.go) exist at 9c57a4e, and no non-test code imports that
   package (grep), while DECISIONS.md:33 calls these samples "not merged".
9. The export directory and `--out` parent are not changed by another process
   during the run. The code has `SameFile` checks that aim at this (export.go:93,
   127; output.go:76-99) but `--out` is created by `MkdirTemp` then `Rename`
   (output.go:105, 125) on a path resolved earlier (output.go:57); I did not
   analyse races on rename.
10. A killed or faulted write may leave `.stp-opener-*` holding plaintext
    (output.go:101-103 comment; ACCEPTANCE.md section 13.2). Disk, swap and
    memory residue of plaintext and key are not handled by the code.
11. Time and randomness are not used by the opener; there is no clock for expiry.
12. Exit code and JSON line shape: refused vs faulted is decided by whether
    `wire.CodeOf` finds a code (main.go:86-91). A fault in writing is
    deliberately not wrapped with `%w` so it is not read as a refusal
    (main.go:134-135).

## 4. What tests cover, and what they do not

### Present

- `cmd/opener/main_test.go` (unit; uses `retrievaltest`, which builds keys at
  test time): TestOpens (main_test.go:73), TestRefusedWritesNothing (106; malformed
  sealed content, digest mismatch, six `--out` refusals), TestOutputThroughALink
  (147), TestUsage (164).
- `internal/retrieval/retrieval_test.go`: TestOpenedIsWhatWasSealed (44),
  TestSealedContentsThatAreRefused (60; eight sealed-content cases), TestConfigureRefuses
  (96), TestExportDirectory (122; link, trailing `/`, `/.`, third entry,
  over-limit receipt). Fuzz: FuzzConfigure (157), FuzzVerifyReceipt (175),
  FuzzOpenPackage (193), FuzzDirReader (216).
- Acceptance (judged, may use loopback): `tests/acceptance/at32_test.go` (81
  lines) and `at33_test.go` (446 lines) with `opener_test.go` (300 lines). AT-33
  groups: receiptsNotTaken, receiptsOfLowDrop, packagesNotTaken,
  packagesOverLimit, receiptsOfOtherPackages, ciphertextsNotOpened,
  authorizationsNotTaken, manifestsAgainstSealed, exportsNotTaken,
  openerConfigRefused, openerOutputsRefused, openerOrder (at33_test.go:25-33, list at 26-30).
  at32_test.go and at33_test.go run against the real binary built by
  `judge.Build(t, openerPackage)` (at32_test.go:15, at33_test.go:18). The
  self-tests, `self_opener_test.go:19, 44`, run the same bodies against the
  fake opener `./tests/acceptance/fake/opener` and wrong variants of it, not
  against the real binary.
- Crypto layers, fuzz: crypto FuzzParseIdentity, FuzzDecrypt, FuzzNewVerifyKey,
  FuzzVerify (crypto/fuzz_test.go:166, 188, 77, 109); manifest FuzzVerify, FuzzOpen,
  FuzzUnseal (manifest/manifest_test.go:299, 333, 359); receipts FuzzOpenReceipt,
  FuzzOpenPackage, FuzzOpenManifest (receipts/vectors_test.go:228-230); golden
  vectors (manifest/vectors_test.go:112-215, receipts/vectors_test.go).

### Not covered, or not found

- `cmd/opener` has no Fuzz test. It has no exported functions; its argument,
  file-size and `--out` path code is covered by examples only. Whether the
  AGENTS.md fuzz rule is meant to reach it is a question for the owner.
- No test that the opener opens no connection (section 13 says a program of that
  section opens none; I did not find a judging test for it).
- No test of races: the export directory or `--out` changed between check and
  use; `SameFile` checks are there but I saw no test that races them.
- No test of a killed process leaving `.stp-opener-*` (output.go:101-103 says it may).
- No test for what remains of the key or plaintext in memory.
- FuzzOpenPackage / FuzzVerifyReceipt in retrieval fuzz around one fixed valid
  input and assert only "a changed input is not accepted" and "a refusal returns
  nothing"; they do not fuzz the key sets or the identity. (FuzzConfigure, retrieval_test.go:157,
  does fuzz the two records and the identity bytes.)
- Fuzzing of the age library itself is not in this repository's tests (only the
  wrapper, FuzzDecrypt at crypto/fuzz_test.go:188).
- Tests of the `matches` function members individually are in AT-33
  (`receiptsOfOtherPackages`); no unit test in retrieval_test.go changes each of
  the five alone (I read it, no such case). The test file contains no hybrid cases.
- Nothing checks that the opener's output (`content_digest`) is stable across
  runs or that stdout holds no secret (D-39 covers other programs; the opener
  is not on its list in DECISIONS.md:48). ACCEPTANCE section 13.3 says nothing
  secret is printed; I found no test that scans the opener's stdout for a key; tests/acceptance/opener_test.go:40-47, 282-293 scan a refused run's files for contents, and judge/line.go:210 rejects stdout members outside the contract.
- I did not run the tests, the gate, mutation or coverage numbers (D-28, D-29).

## 5. Provisional or open decisions it rests on (docs/DECISIONS.md)

| Id | Status | How it touches the opener |
| --- | --- | --- |
| D-19 | Provisional | Key provisioning and rotation. Hybrid post-quantum age recipients chosen as the direction (2026-12-12); X25519 is what runs. Production key scheme not designed. The opener takes one X25519 identity (encrypt.go:155-165). Request `docs/requests/D-19.md` (commit 9c57a4e, origin/main) on key ids in the label, which recommends no change: a package does not say which key opens it, and the opener takes one identity at a time |
| D-14 | Provisional | Release authority is SOURCE's policy file. The opener relies on SOURCE's and CONTROL's signatures only (THREAT-MODEL TM-42, TM-43) |
| D-16 | Provisional | LOW packages encrypted to both sets; the opener decrypts a LOW package with either identity (AT-32) |
| D-17 | Provisional | Automatic promotion; a promoted package is not rechecked by the opener beyond the receipt (TM-42 text) |
| D-18 | Provisional | CONTROL does not hold a HIGH key and may not view HIGH; the opener must run elsewhere (ACCEPTANCE section 13, ARCHITECTURE.md:34) |
| D-13 | Open | Handling policies, including provenance on the label. The opener applies no release or handling policy |
| D-26 | Open | Retention and deletion; the opener leaves plaintext on the host with no deletion rule |
| D-39 | Provisional | Judged tests fail on secrets in output; the opener is not in its list. Not confirmed from the register that it is excluded, only that it is not named |
| T-150 / ACCEPTANCE section 13 | Provisional "as a whole" | The opener contract itself; marked as needing a person's review |
| D-25 / D-24 | Decided | Not relevant to review. |

ARCHITECTURE.md:34 describes the opener as not merged ("PR #119"); the code is
on origin/main by commit 5721f50 (`git log` for cmd/opener and internal/retrieval).
That document line and the repository disagree; I did not edit it.

## 6. Questions a reviewer may want to ask

1. Is trusting two operator-chosen files, with no signature on them and no
   binding between them and the machine, an acceptable root of trust? What stops
   them from being swapped (TM-42)? Is there any pinning or hash of them?
2. `Configure` reads `appliance.Parse` records as public-key lists. Does it matter
   that the opener does not check that the CONTROL record and drop record belong
   to the same installation?
3. The receipt's signing key is selected by the drop's role. Is checking
   `Receiver == signer.ApplianceID` and `Collection == key's collection` enough
   when both records are operator-chosen?
4. Decrypt happens after the receipt, signature and digest checks (open.go:44-66).
   Is it an issue that age's own header checks run on a ciphertext whose
   signature is verified but whose sender is not? (Crypto comment encrypt.go:297-298.)
5. The package is parsed twice (open.go:47, 50). Could the two parsers disagree
   on one input? The bytes decrypted come from the second parse.
6. `x25519Only` (encrypt.go:330-347) refuses non-X25519 stanzas and more than 64.
   Does the age library's own handling of extra or `grease` stanzas matter?
7. `crypto.Decrypt` buffers up to 64 MiB of plaintext, and `Unseal` and the
   write buffer it again. Is memory use or lack of zeroing of the key and
   plaintext acceptable? (Go strings of the key at trust.go:41 are not cleared.)
8. What are the semantics of the bounds: step 9 compares `len(data)` with
   `max_package_size` after the signature check (open.go:54), while the file was
   read up to `PackageLimit`. Is the order intended?
9. Hybrid recipients (D-19): which of encrypt.go:155-190, 330-347 and the
   `Identity` type and the 74-byte rule would change? Does the key id rule
   (`KeyIDOf`, digest.go:50) need to?
10. Replay: no state is kept, and expiry is not checked. A valid older export
    opens again (TM-43). Is that fine, given opening sends nothing back?
11. Output: is mode 0700/0600 plus rename (output.go:104-129) enough on the
    target filesystem? What about `MkdirTemp` in a world-writable parent, the
    leftover directory, and the use of `os.RemoveAll(temp)` on a name that is
    made by the program (output.go:110)?
12. `within` follows `..` upward with `os.Stat` (output.go:76-99). Are there
    cases (bind mounts, a root where `..` is itself) it does not handle?
13. Error text: `CannotDecrypt` carries the crypto error string
    (open.go:63) and goes to stderr. Does any such string repeat input?
14. Signatures: only Ed25519 verification of the stdlib is used, plus a
    byte-compare list of small-order points (sign.go:117-150). Is the list
    complete and is the stdlib's strictness (cofactor, malleability) acceptable
    for this contract? Which signature scheme replaces it later is left open in D-19.
15. Who reviews `filippo.io/age` v1.4.0 behavior with the deprecated X25519
    calls (encrypt.go `//nolint:staticcheck` at GenerateIdentity, Owner's choice 2026-12-11)?

## 7. Files read

cmd/opener/main.go, output.go, main_test.go; internal/retrieval/{retrieval,trust,
open,export,receipt}.go and retrieval_test.go; parts of internal/crypto/{encrypt,
sign,crypto}.go and fuzz_test.go; internal/manifest/{package,sealed,manifest}.go;
internal/receipts/{receipt,package}.go; internal/authorization/wire/signed.go;
docs/ACCEPTANCE.md section 13; docs/DECISIONS.md; docs/THREAT-MODEL.md TM-40 to
TM-44; docs/ARCHITECTURE.md:34; docs/requests/D-19.md. Not read in full:
tests/acceptance/at33_test.go and opener_test.go (headers and function names
only), internal/authorization/appliance, internal/authorization/verify.go,
the `filippo.io/age` module (go.mod:6, v1.4.0; no vendor directory).
