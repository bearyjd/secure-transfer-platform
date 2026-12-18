# Review dossier: cmd/receiver

**THIS IS NOT A REVIEW.** It is a list of facts and pointers, with file:line,
to help a human cryptographic reviewer. It makes no claim that anything is
secure, correct or complete. Snapshot: origin/main at 9c57a4e (2026-12-16).
Paths are relative to the repository root. Line numbers refer to that commit.
Synthetic data only is assumed throughout (docs/DECISIONS.md D-19, D-20).

## 0. Scope note

The task text calls this package "verifying signatures and issuing receipts".
In the files of cmd/receiver itself, no signature is verified and none is
made except through calls into other packages. cmd/receiver is the program
shell: it reads files, builds keys, configures `internal/api` and
`internal/crypto/mtls`, and runs the export command. The verification and
signing logic sits in the packages named in section 2 and is outside this
dossier except as pointers. Files: `cmd/receiver/main.go` (600 lines),
`cmd/receiver/export.go` (218), `main_test.go` (382), `export_test.go` (75).

## 1. What it does

- `receiver serve` (main.go:5-9, 177-244): HIGH-DROP or LOW-DROP, chosen by
  the appliance record's role (main.go:284, 292-298). Takes packages over
  mutual TLS, stores them, signs collection receipts (main.go:1-4). Config
  checks run in the order of docs/ACCEPTANCE.md 7.1: step 1 `configure`
  (main.go:178), step 2 test clock (187), step 3 state dir (191), step 4
  outbox dir (195-203).
- `receiver export` (export.go:42-75): offline; copies one collected package
  and its receipt to a new directory. Refused for a production appliance
  (export.go:47). Marked provisional (export.go:3, docs/requests/T-150.md).
- Exit codes: 1 fault, 2 usage, 3 refused with `{"code":...}` on stdout
  (main.go:47-50, 106-120).
- The handler (`api.New`, main.go:231) and the TLS server (`mtls.NewServer`,
  main.go:271) are not in this package.

## 2. Where it handles keys, nonces, signatures and untrusted input

### Keys
- Appliance record read, size-bounded by `appliance.Limit`, parsed by
  `appliance.Parse`: main.go:320-326, 574-588.
- Trusted entries to verify keys: `crypto.NewVerifyKey(e.Algorithm,
  e.PublicKey[:])` main.go:342 (trusted) and 356 (own). Both take the
  algorithm from the record.
- Signing key: raw seed file, read with limit `crypto.SeedSize`
  (main.go:404), `crypto.NewSigningKey(seed)` (408). The seed is held in
  `seed` for the function's duration; no zeroing is visible in this file.
- Signing key must equal an own receipt-signing key of the record, compared
  by `KeyID()` (main.go:412-426). The loop sets `listed = listed || ...` and
  does not stop early.
- Purposes: the drop's own purpose is `ReceiptSigningHigh` or `...Low`
  (main.go:330-337). Manifest-signing trusted keys go to
  `wire.NewKeySet` (main.go:428). HIGH only: promotion-signing keys
  (441) and trusted `ReceiptSigningLow` keys (446) for bundle checks.
  Comment at main.go:445: "a HIGH collection in a bundle is untrusted".
- Comment at main.go:393 says a drop's record trusts only purposes a drop
  verifies with. The loop at main.go:392-399 does not itself check the
  purpose; main_test.go case "a trusted purpose it may not have"
  (main_test.go:168-172) expects an error containing "purpose". The check is
  in `Config.consistent` (internal/authorization/appliance/appliance.go:249,
  purpose test at 266-267), which `appliance.Parse` calls (appliance.go:158).
  Also read: `checkEntry` requires the algorithm to equal the one of the
  purpose (appliance.go:237) and the key id to be that of the public key
  (appliance.go:240-243). Whether those checks are right was not judged.
- Receipt keys wrapper `receipts.NewReceiptKeys(high, low)`: main.go:366-371.
- TLS: certificate, key, client CA and role certificate files, each bounded
  by `maxPEM` = 64 KiB (main.go:53, 462-490). Passed to `mtls.NewServer`
  (489). The role certificates are `--gateway-cert`, `--management-cert`
  and for HIGH `--promotion-cert` (469-472). No TLS setting is made here
  (docs/requests/T-080.md "Owner answers").
- Export keys: own receipt keys and trusted manifest keys only; no signing
  key is read (export.go:77-116).
- The receipt-key set is only the drop's **current** own keys. A stored
  receipt that does not verify under them fails the state open
  (docs/requests/T-080.md item 4; main.go:373-386, 204). The refusal itself
  happens in `storage.Open`, which was not read.

### Signatures
- Receiver-side signing: `receipts.SignReceipt` in internal/api/api.go:312,
  called from `sign` (api.go:310). The key is `config.SigningKey`
  (main.go:434).
- Package verification on upload: `receipts.OpenPackage(body, s.Manifest)`
  internal/api/api.go:344. Bundle verification uses `Config.Bundle`
  (BundleTrust, main.go:450-452).
- Receipt verification within this package: `inspectReceipts`
  main.go:375-386 (state open and export), `receipts.OpenReceipt`
  export.go:184, `receipts.OpenPackage` export.go:176.
- Export consistency check, after both verify: outcome Collected, transfer
  id, route, authorization digest, manifest digest, ciphertext digest all
  equal (comparisons at export.go:189-191; the refusal at 192). Digests are compared as values with `!=`; the
  fields are `crypto.Digest`, a `[DigestSize]byte` array
  (internal/crypto/digest.go:19; internal/receipts/receipt.go:33-35). Nothing
  read here says the comparison is constant time.
- `crypto.Sum(pkg)` for the exported package digest: export.go:194.

### Nonces and randomness
- No nonce is generated or checked in cmd/receiver. `env.random` is
  `crypto.Random()` (main.go:67), passed as `config.Random` (219), which
  `internal/api` documents as filling audit event identifiers
  (api.go:107-108, 461). No replay-protection logic is in this package; whether
  one exists is a question for internal/api and internal/receipts (see
  section 6).

### Time
- `config.Now` (main.go:220-229): the `--now` value if given, otherwise the
  system clock, error if outside `wire.MaxTime`. `--now` is refused for a
  production appliance (187-189). Receipt `ReceivedAt` is this time
  (`s.Now()` at internal/api/api.go:288, `ReceivedAt` at 305).

### Untrusted or operator input
- Arguments: `parseArguments` main.go:139-173. Known flags per command, no
  repeats, plain-decimal `--now`. Note the loop `rest = rest[2:]` at 152
  relies on the `len(rest) < 2` check at 157.
- Listen address: `checkAddress` main.go:507-513, IP:port only, no zone.
- Files: `readFile` bounded read (main.go:574-588). `os.Open` follows
  symlinks (nolint comment at 575).
- State, outbox and out paths: `directory` uses Lstat so a symlink is not a
  directory (515-524). `within`/`apart` compare with `os.SameFile` and walk
  `..` (531-571). Comment states a bind mount below either directory is not
  seen (main.go:529-530).
- `--transfer`: `receipts.ParseID` export.go:50.
- `--out`: `newName` trims trailing slashes (120-125); `checkOutput`
  export.go:130-161 (Lstat, parent Stat, `within` against state).
  Time of check to time of use between `checkOutput` and `storage.Export` is
  not addressed in this package.
- Stored bytes read back from the state are untrusted and re-verified in
  export (export.go:169-192).
- Network input (HTTP bodies, TLS peers) is handled in internal/api
  (`ServeHTTP` api.go:145; `upload` limits passed at 155 and 158) and
  internal/crypto/mtls, not here.
- Output: JSON lines through `printLine` (main.go:591-600); export line holds
  transfer id, route, collection, ingest and package digest (export.go:198).
  `Report` writes faults to stderr (main.go:230); the comment at
  internal/api/api.go:109-110 says these hold no package content and no key.
  That is a comment; it was not checked against the code.

## 3. Invariants the code relies on

1. The code's comment says the appliance record is the only source of
   trust: keys come from it and "nowhere else" (main.go:388). Drop identity comes from the record's role,
   "never a flag or a certificate" (main.go:289-290).
2. The signing key's public half is listed in the record under the drop's own
   purpose (main.go:412-426).
3. HIGH takes `--promotion-cert` and refuses `--promotion-outbox`; LOW the
   reverse (292-306). `api.New` also refuses a mixed configuration
   (internal/api/api.go:122-138).
4. A HIGH bundle's collection receipts verify only under LOW receipt keys
   (main.go:445-446).
5. State and outbox are separate directories, checked before the state is
   opened because opening removes entries from the state's tmp/
   (main.go:199-200, 526-530).
6. A production appliance accepts no `--now` and exports nothing
   (main.go:187; export.go:47).
7. Export reads the state and the appliance record (export.go:85) and
   writes nothing under the state (export.go:3-5); `--out` is new and not
   inside the state (export.go:130-161). It decrypts
   nothing (main.go:15).
8. Not claiming what is not committed: a stop with a request in flight
   exits 0 and "what is not committed is not claimed" (main.go:246-254).
   Read with rule 9 of AGENTS.md (delivered only on a valid signed receipt);
   what the receipt's fields mean is in internal/receipts, not read.
9. The system clock is correct and in range (main.go:224-227).
10. `storage.Open` and `OpenOutbox` (main.go:204, 215) are relied on for
    durability and for refusing a bad state; not examined here.
11. Role certificates are judged by mtls at each connection, "not here"
    (main.go:459-460).

## 4. What the tests cover, and what they do not

Tests in this package (`go test ./cmd/receiver`); none is a fuzz test
(`grep Fuzz cmd/receiver` finds nothing).

Cover (main_test.go, export_test.go):
- `TestConfigurationIsRefused` (main_test.go:133): missing flags, refused
  flag for the role, non-IP listen address, wrong role of record, oversize
  record, oversize signing key, signing key not listed, trusted key of small
  order, trusted purpose a drop may not have.
- `TestDropNameIsTheApplianceRole` (186): the drop name given to the TLS
  maker follows the record's role.
- `TestOutboxApartFromState` (214), with cases through links (main_test.go:241,
  250; helper `link` at 293).
- `TestChecksAfterTheConfiguration` (300): the order of refusals
  TEST_CLOCK_REFUSED, STATE_UNAVAILABLE, OUTBOX_UNAVAILABLE.
- `TestUsage` (339), `TestStopped` (357), `TestListenAddress` (371).
- `TestExportIsRefused` (export_test.go:15): 13 refusal cases and a check that the
  root and state directories hold at most one entry afterwards
  (export_test.go:57-61); `TestExportUsage` (64).
- TLS creation is replaced in some unit tests by `unreadTLS`
  (main_test.go:102, used at 259). `TestConfigurationIsRefused` calls
  `configure` with the real `mtls.NewServer` (main_test.go:136-138) but only
  to see it stop at "server identity" on files that are no certificates;
  no test here makes it accept a certificate (docs/requests/T-080.md "Tests").

Do not cover (from reading; not exhaustive):
- No unit test of a successful export (`collected`, `write`, the
  `receiptMismatch` branch at export.go:189-192, `NOT_COLLECTED` only with an
  empty state).
- No test in this package of `inspectReceipts` with a receipt from another
  key, or of a state opened with a rotated key.
- No fuzz test of anything here. AGENTS.md says every exported function that
  parses untrusted input has one; the functions here are unexported.
  `parseArguments`, `checkAddress`, `readFile` and `newName` have none.
- The mTLS and HTTP paths, signing, duplicate/conflict and size limits are
  not in this package's tests. Files under tests/acceptance that mention
  "receiver": at11, at13-19, at27-31, at33, export_test.go,
  self_export_test.go and others (a text search, `grep -rl receiver`; the
  files were not read, so what they judge is not stated). internal/api has
  its own tests, also not read.
- Fuzz tests of the callees exist: `FuzzOpenPackage`, `FuzzOpenReceipt`,
  `FuzzParseBundle`, `FuzzCheckBundle`, `FuzzParseID`
  (internal/receipts/vectors_test.go:229-273), `FuzzParse` (appliance_test.go:256),
  `FuzzServeHTTP` (internal/api/api_test.go:551), storage fuzzers
  (storage/quality_test.go, source_test.go:160, 207). What they cover was not
  read for this dossier.
- Race between check and use of paths (symlink swaps); signal handling
  (main.go:65); and the readiness line before serving are not tested here
  (as far as read).
- D-32: the acceptance tests' result is not yet judged from outside the
  change's process, so a passing gate finds mistakes, not forgery.

## 5. Decisions it rests on (docs/DECISIONS.md)

- D-19 Key provisioning and rotation: Provisional. X25519 stays what the
  code does; hybrid post-quantum is the chosen direction and not built.
  Production key scheme not designed. T-080 item 4 (state fails to open when
  an old receipt key is removed) is tied to D-19 (docs/requests/T-080.md).
- D-08 Maximum transfer size: Provisional (64 MiB); `MaxPackageSize` comes
  from the record and `api.New` bounds it by `wire.ParserCeiling`
  (api.go:123).
- D-12 Persistent storage: Provisional (SD card in development).
- D-13 HIGH and LOW handling policies: Open; no real data.
- D-26 Retention, deletion, backup: Open.
- D-18 CONTROL may view HIGH content (register answer: No, receipts and
  status only): Provisional (export.go:3-5 says it writes ciphertext and a
  signed record; the stored bytes were not read).
- D-39 Secrets in stdout/stderr of judged tests: Provisional; not judged on
  `main` yet.
- D-15 and D-40 describe logical promotion and design choice. D-32 above.
- Not in the register but marked provisional in code or requests:
  `apart` (main.go:527, docs/requests/T-080.md); the whole of `export`
  (export.go:3, docs/requests/T-150.md, whose items 4-8 are stated there as
  cryptographic and needing a person's review). T-080 itself is stated as
  built on a provisional base and provisional (docs/requests/T-080.md).

## 6. Questions for the reviewer

1. Which package owns replay protection and freshness of authorizations
   and manifests? No nonce or expiry check is in cmd/receiver; trace
   `OpenPackage` (internal/receipts/package.go:58) and `wire.OpenSigned`
   (internal/authorization/wire/signed.go:76).
2. The algorithm of a record entry (main.go:342, 356) is tied to its purpose
   at appliance.go:237; is the map `algorithms()` (appliance.go:56) right? What does `NewVerifyKey` do with a
   non-Ed25519 or small-order key? (A test expects refusal for small order.)
3. The signing key is a raw seed file (main.go:404-408). Are file
   permissions, memory handling and seed zeroing in scope?
4. `listed` compares KeyIDs (main.go:412-426). What is the key id
   derivation, and can two distinct keys share one?
5. Export compares digests in a plain `!=` chain (export.go:189-191). Do
   those values need a constant-time comparison, given the inputs are
   public digests?
6. Export verifies the receipt under the drop's current keys. After a key
   rotation (D-19) old receipts fail; is this the intended failure mode
   (T-080 item 4)?
7. Is `within` (main.go:548-571) sound against a path swapped between check
   and use, and is the stated bind-mount gap acceptable?
8. Is the TOCTOU between `checkOutput` (export.go:130) and `storage.Export`
   (export.go:207) handled in storage?
9. In `start`, the clock is read per request via `config.Now`; a clock
   outside the contract range returns an error (main.go:225). Does the api
   treat that as a refusal with no receipt?
10. `--now` is allowed for non-production environments. What marks an
    appliance as production, and who can write that record?
11. Does a refused or faulted start (main.go:106-120) ever leak a key or
    package byte into stderr through wrapped errors?
12. The test double `unreadTLS` returns a nil server (main_test.go:102).
    Does an acceptance test cover the real certificate rules end to end?
13. The comment at main.go:393 sits on a loop that checks no purpose; the
    check was found at appliance.go:266-267 (via `Parse`, 158). Is that the
    right place for it?
14. Confirm that the receipt `Collection`/`Outcome` fields keep the
    distinction between collected at a drop and delivered (AGENTS.md rule 9).

## 7. Method and limits

Read: cmd/receiver/*.go (cited lines were compared with the files at 9c57a4e; the
citation check found and fixed one wrong line number), parts of internal/authorization/appliance/appliance.go, docs/DECISIONS.md, docs/requests/T-080.md and T-150.md
(first sections), parts of internal/api/api.go. Not read: internal/crypto,
internal/receipts, internal/storage, internal/authorization, mtls and the
acceptance tests. No test was run. Statements about those packages are
pointers, not findings.
