# Review dossier: cmd/source (with cmd/source/internal/journal)

**This is NOT a review.** It is a map of facts, with file:line, to help a human
cryptographic reviewer. It claims nothing is secure, and records no judgement of faults. Every
line number is at origin/main commit 9c57a4e0a89a76e191ebc2e338a25860a419e478.
Paths are relative to the repository root. `cmd/source/*.go` is shortened to
`src/*.go` below, and `cmd/source/internal/journal/journal.go` to `jrnl`.

Files: src/main.go (179 lines), arguments.go (141), checks.go (294), send.go
(283), retry.go (185), status.go (78), jrnl (515). The tests are listed in
section 5.

## 1. What it does

`source` is the SOURCE appliance's command (src/main.go:1-39). Three commands:
`send`, `retry`, `status` (arguments.go:14-18).

- `send` (send.go:55-115): reads one authorization envelope and verifies it
  (send.go:41-52, via `authorization.Verifier.Verify`); checks the transfer id
  is unused (send.go:120-138); applies the policy (send.go:64); selects
  recipient keys for the signed route (send.go:69); reads one file from the
  ingest directory (send.go:75); asks the CDS adapter whether the flow can take
  a package (send.go:80); builds the package (`seal`, send.go:161-208); records
  it durably in the journal (send.go:107); writes it into the flow through
  `sys.submit` (send.go:230), which `theSystem` sets to `cds.Submit` (src/main.go:78).
- `seal` (send.go:161-208): `manifest.Seal(envelope, content)` -> `crypto.Encrypt`
  to the selected recipients -> `manifest.Build` with the manifest signed by the
  signing key -> size check -> `manifest.Open` of what was just built, held to
  the authorization's transfer id, route and digest (send.go:199-206).
- `retry` (retry.go:32-93): sends the stored package byte for byte. It
  encrypts nothing and signs nothing (retry.go:25-28). It refuses a package
  that is not what the present appliance file and policy would make
  (`current`, retry.go:124-161), without rebuilding it.
- `status` (status.go:36-64): lists the journal's records and records a rejection or
  a file in `sent/` that it sees. It states no "delivered" state (status.go:12-19
  constants: TRANSFER_FAILED, PENDING, CDS_SUBMITTED, UNKNOWN).
- The journal (jrnl:1-30) is the state directory: one directory per transfer id
  holding `record` (JSON) and `package`. Its comment calls it the only memory
  there is of what was sent (jrnl:4-9); `unused` also looks at the spool (send.go:128-136).
- Exit codes: 0 accepted, 1 fault, 2 usage, 3 refused (src/main.go:54-59).

The code states that this surface is provisional (src/main.go:14-20) and rests
on docs/ACCEPTANCE.md section 10 and docs/requests/T-006.md, T-050.md.

## 2. Where it handles keys, nonces, signatures or untrusted input

### 2.1 Keys

| What | file:line |
| --- | --- |
| Appliance file is read (limit `appliance.Limit`) and parsed | src/checks.go:116-121 |
| Appliance record's authorization-signing key passed to `NewVerifier`; the code comment says it refuses a key `internal/crypto` does not accept (not read here) | checks.go:124-128 |
| Recipient public keys read from the appliance file: `routing.ReadKeys` | checks.go:129 (code in internal/routing/recipients.go:36) |
| Recipient selection by route: HIGH -> HIGH keys; LOW -> LOW keys; LOW and `promotable` -> LOW and HIGH keys; a level with no key -> NO_RECIPIENT | internal/routing/recipients.go:89-130 (called at send.go:69 and retry.go:144) |
| Own manifest-signing public keys, built into a `KeySet`; an entry `NewVerifyKey` refuses is skipped silently | checks.go:146-159 |
| Signing key seed read from a file, limit `crypto.SeedSize` (32), `NewSigningKey` | checks.go:163-170 |
| Seed's public key must equal one of the appliance's `manifest-signing` entries (byte compare, not constant time) | checks.go:172-177 |
| `crypto.SigningKey` held in `setup.signer`, used only by `send` | checks.go:45-46, send.go:190 |
| Recipient public keys stored raw, sorted, in the journal record | send.go:102, jrnl:76-77, jrnl:117-124 |
| Seed file is read with `readFile` (no check of file mode or owner) | checks.go:275-294 |

A grep of cmd/source for `identity` and `Decrypt` outside tests finds nothing.

### 2.2 Nonces and randomness

- This package generates no nonce and calls no random source itself. The only
  randomness is inside `crypto.Encrypt` (send.go:175): internal/crypto/encrypt.go
  says "The randomness cannot be injected: filippo.io/age reads crypto/rand
  itself" (encrypt.go:228). `age.Encrypt` is called at encrypt.go:244.
- Ed25519 signing is deterministic (internal/crypto/sign.go, `Sign` comment).
- The transfer id comes from the signed authorization; SOURCE does not make it
  (send.go:56-60). jrnl:214-230 (`parseID`) accepts only lowercase UUIDv7 text
  form.
- The only time source is `sys.now` (src/main.go:78), or `--now` (checks.go:60-63).
  `--now` is accepted only where `authorization.Clock{Test: true}` allows it
  (checks.go:64); a production appliance refuses it (comment at checks.go:58-59;
  the logic lives in internal/authorization, not here).
- `ProcessedAt` in the manifest is the run's clock (send.go:179-188).

### 2.3 Signatures

| What | file:line |
| --- | --- |
| Authorization envelope verified (steps 1-3) | send.go:41-52 |
| Authorization verified again after the encryption, before the record is made | send.go:92-96 (the call is at 94) |
| Authorization verified again in `retry` before the attempt is counted | retry.go:82-85 |
| Manifest signed by `manifest.Build(..., s.signer)` | send.go:183-190 |
| Package opened and the manifest verified under `s.own` just after it is built | send.go:199-206 |
| `retry` verifies the stored package's manifest under `s.own`; UntrustedKey and IssuerMismatch become PACKAGE_STALE; any other error is a fault | retry.go:128-137 |
| Digest of the package (`crypto.Sum` at send.go:88; `crypto.CheckDigest` at jrnl:377, jrnl:510) | send.go:88, jrnl:377, jrnl:510 |

### 2.4 Untrusted input

| Input | file:line |
| --- | --- |
| Command line: strict parser, flags in pairs, none twice, none unknown | arguments.go:77-130 (`parseArguments`) |
| `--now`: plain decimal, 0 to `wire.MaxTime` | arguments.go:134-141 (`plainDecimal`) |
| `--crash-at`: only `recorded` or `written`; a production appliance refuses it | arguments.go:115-119, checks.go:69-71 |
| Appliance, policy, authorization, signing-key files: `readFile` opens with O_NONBLOCK, requires a regular file (links followed), reads limit+1 bytes | checks.go:275-294 |
| Authorization envelope, limit `authorization.Limit` | send.go:43 |
| Policy file, limit `policy.Limit`, parsed by `policy.Parse` | checks.go:182-188 |
| File to send: `ingestion.Take(ingest, item, MaxPackageSize)` (root-confined, O_NOFOLLOW, regular file, size bounds) | send.go:75; internal/ingestion/ingestion.go:59-104 |
| Spool contents: `routing.Look`, `routing.OpenFlow`, `flow.Look` | send.go:129, retry.go:169-174, status.go |
| State directory contents: `Journal.Load`, `List`, `Package` read files that a person or another process may have changed; `decode` accepts only the exact form `encode` writes | jrnl:157-201, 282-306, 341-371, 504-515 |
| Directory relationships (state vs spool vs ingest), via stat and SameFile | checks.go:211-265 |
| What the adapter answers: compared to what was asked (id, flow, size) | send.go:251-254 |

## 3. Invariants the code relies on

Taken from comments and code; none is verified here.

1. The code puts a package into the flow of the authorization's signed route
   (src/main.go:22-25; send.go:223-233 uses `entry.Route`; the record's route is
   immutable in `Save`, jrnl:447-449). A route whose `Flow` lookup fails ends
   the run (send.go:223-226).
2. The journal's comment says a used transfer id stays used: it says nothing removes a record (jrnl:4-5), and the
   only removals found by grep are of staging and `.record.new` files (jrnl:396,
   407, 456, 463).
   `unused` refuses on a record, and on the spool showing the id in either flow
   (send.go:120-138). Something unreadable under an id is an error, never "no
   record" (jrnl:27-29, 291-292).
3. The code orders the record before anything is created in the spool (send.go:105-109;
   retry.go:87-91); power-loss durability is untested (section 5). `Create` writes package and record into a staging
   directory, syncs, renames, then syncs the state directory (jrnl:394-427).
   After a kill, the staging directory counts for nothing (jrnl:15-16, 394-398).
4. Attempts are recorded before the write, and are bounded by the policy's
   `MaxAttempts` and `journal.MaxAttempts` = 16 (retry.go:70, jrnl:53-55).
   `Save` never lowers `Attempts` or `Written` and never clears `Failed` or
   `Submitted` (jrnl:450-452), and never changes route, authorization digest,
   package digest or recipients (jrnl:447-449).
5. One run at a time per state directory: `flock(LOCK_EX)` on the directory,
   advisory only ("binds only those who take it", jrnl:23-25, 263-272).
6. `retry` reads the stored bytes: `Package` re-checks the SHA-256 against the
   record (jrnl:510) and `current` re-checks the manifest signature, source,
   recipient sets, recipient keys and size (retry.go:124-161).
7. A HIGH package is meant to be encrypted only to HIGH keys, which the code
   and its comments say is checked twice: by `Select` and by
   `crypto.Encrypt(level, ...)`, "The wrapper refuses a recipient that does not
   fit the signed route" (send.go:174-175). Not verified here. The wrapper's own
   comment says it cannot notice a LOW key configured as HIGH
   (internal/crypto/encrypt.go:224-226).
8. The record and the package hold no clear content or provenance: "the package's
   contents are encrypted before they get here" (jrnl:19-21).
9. Standard error is said to hold no content, provenance or private key
   (src/main.go:38-39).
   Error text that wraps lower-level errors is built with `%v` or `err.Error()`
   in places so that codes are not inherited (send.go:168, 201; checks.go:111-114).
10. "Submitted" is not delivered: no state says delivered. A send or retry
    answers `PENDING` (send.go:263; comment send.go:25-27); `status` can print
    `TRANSFER_FAILED`, `PENDING`, `CDS_SUBMITTED` or `UNKNOWN` (status.go:66-78).
11. The state directory must outlive reimaging; nothing detects a lost or
    older copy put back (jrnl:6-9, src/main.go:27-30). Anything about key
    material at rest is outside this package (docs/requests/T-006.md item 5).
12. The state directory is kept apart from the spool, each flow with its `sent/`
    and `rejected/`, and (for `send`) the ingest directory, "as the system
    resolves their names"; it speaks of this moment only (checks.go:203-210,
    95-99).
13. `s.clock` is `sys.now` (checks.go:120), a function called at each use, unless
    `--now` fixes it (checks.go:60-63). `seal` calls `s.clock()` at send.go:179,
    and the authorization is verified at send.go:47 (via `authorized`, called at
    send.go:56) and again at send.go:94, so the times can differ within one run.
14. The comment says the CDS adapter checks the flow again when it writes
    (send.go:143-144; the adapter was not read here); `flowReady` is called an early check.

## 4. Choices the code itself says need a person

- send.go:159-160: "How the package is built is a cryptographic choice that a
  person has to confirm (docs/requests/T-006.md, item 3)".
- retry.go:30-31: what a retry sends (T-006 item 4).
- checks.go:108-109: which keys SOURCE accepts (T-006 items 3 and 5).
- src/main.go:18-20: which keys a package is encrypted to, what a retry sends and
  which signing key is taken.

## 5. What the tests cover, and what they do not

### 5.1 Fuzz tests found (grep `func Fuzz`)

| Fuzz test | Target |
| --- | --- |
| src/checks_test.go:347 `FuzzParseArguments` | the command line parser |
| jrnl `journal_test.go:410` `FuzzDecode` | the record decoder |
| jrnl `quality_test.go:15` `FuzzOpen` | `Open` with arbitrary paths |
| jrnl `quality_test.go:52` `FuzzLoad` | `Load` |
| jrnl `quality_test.go:93` `FuzzCreate` | `Create` (record whole or nothing) |

No fuzz test exists in cmd/source for `readFile`, `authorized`, `seal`,
`current`, `ownKeys`, `signingKey`, `stateApart` or `within` (by grep of
`cmd/source`). Whatever those pass to internal packages is fuzzed, if at all,
in those packages' own tests, which this dossier did not inspect.

### 5.2 Unit and integration tests found, by topic (names only, not read in full)

- Send: `TestSendSealsForTheRouteOnly` (send_test.go:24) decrypts with the
  intended identities, compares the recipient sets and the sealed envelope and
  content, and checks that another identity fails to decrypt (lines seen at
  send_test.go ~64-115). `TestSendRechecksTheWindowBeforeItRecords` (138),
  `TestSendRefusals` (163), `TestSendRefusesAnIDTheSpoolShows` (293),
  `TestSendWithAnUnreadableMemory` (260), `TestSendUsesTheSystemClockWithoutNow`
  (125).
- Retry: `TestRetryWritesTheSameBytes` (retry_test.go:29),
  `TestRetryRefusesAStalePackage` (61: replaced HIGH key, swapped LOW keys and
  other cases), `TestRetryRechecksTheWindow` (140), `TestRejectionIsRemembered`
  (162), `TestFreeFindsALateRejection` (188), flow_test.go cases,
  quality_test.go:11, 24 (retry of a never-sent transfer; another authorization
  of the same transfer).
- Crash and faults: `TestCrashPointKillsTheProcess` (checks_test.go:51),
  `TestCrashPoints` (route_test.go:334), `TestFaultsAfterTheRecordNeverFallBack`
  (278), `TestFaultyFlowNeverFallsBack` (164), `TestStateFaults` (397).
- Whole-run checks: `TestChecksRunInOrder` (checks_test.go:128),
  `TestUnusableConfiguration` (182), `TestStateIsApart` (380).
- Journal: `TestCreateLoadAndPackage` (60), `TestCreateRefuses` (95),
  `TestCreateAfterAKilledRun` (151), `TestSaveForgetsNothing` (200),
  `TestDamagedRecordsAreFaults` (261), `TestPackageMustStillBeTheRecorded` (328),
  `TestOpenLocksUntilClose` (367).
- Benchmarks and bench setup: bench_test.go (463 lines) builds a synthetic
  appliance with development keys.

### 5.3 What the tests do not show (by what this dossier found; not exhaustive)

- Nothing was run for this dossier: no test result is claimed.
- Randomness of `age` is not injected, so a test cannot fix a nonce, and two
  encryptions of one input differ (T-006 item 4 says "checked").
- No test of a real crash that cuts power between a write and an `fsync`: the
  crash points are a SIGKILL of the process (src/main.go:81-89), which leaves
  the kernel's page cache intact. Durability across power loss rests on the
  `Sync` calls at jrnl:485, 499, 424.
- The flock is advisory; a test of concurrent runs is `TestOpenLocksUntilClose`
  only for the lock held by one `Journal`.
- No test is known (by grep of names) that puts an older copy of the state
  directory back, or a state directory on a network or union filesystem.
- A signing key file's permission and ownership are not checked, and no test
  is known on it.
- The cmd/source tests import the `internal/crypto` wrappers (bench_test.go:25,
  send_test.go:16) and decrypt with `crypto.Decrypt` (send_test.go:90, 114);
  they import neither `crypto/*` nor `filippo.io/age`.

## 6. Decisions it rests on (docs/DECISIONS.md)

| ID | Status in the register | How this package depends on it |
| --- | --- | --- |
| D-06 | Decided: file spool, clapet contract 1 | Writes only through `sys.submit`, which is `cds.Submit` (send.go:230, src/main.go:78) |
| D-07 | Provisional: watched local directory, synthetic files | `ingestion.Take` of one named item (send.go:75) |
| D-08 | Provisional: 64 MiB | `MaxPackageSize`, `wire.ParserCeiling` (send.go:194, jrnl:380) |
| D-11 | Provisional: each transfer sent twice, no acknowledgement path | what a retry is and how many attempts (retry.go:70; src/main.go:17) |
| D-13 | Open: HIGH and LOW handling policies, incl. provenance on the label | The only policy form is a test form; a production appliance refuses it (checks.go:76-80) |
| D-14 | Provisional: SOURCE's local policy file, changed only by reimaging | `policy.Release` decides `Promotable` and `MaxAttempts` (send.go:64, retry.go:57) |
| D-15 | Decided: logical only | The wording of messages (AGENTS.md rule 10) |
| D-16 | Provisional: promotable LOW is encrypted to both sets | `Select` (internal/routing/recipients.go:89-130) |
| D-19 | Provisional: hybrid post-quantum direction; X25519 stays what the code does; also a request of 2026-12-14 on naming the key in the label (docs/requests/D-19.md:60) | The recipient and signing key kinds; key rotation and protection of the signing seed at rest (T-006 item 5 says D-19) |
| D-26 | Open: retention, deletion, backup | The journal keeps every record and package for ever (jrnl:4-5) |
| D-12 | Provisional: SD card for development | The state directory's storage and its durability |
| D-39 | Provisional | Applies to judged tests of SOURCE's stdout/stderr and secrets (register text; this dossier did not read the test that enforces it) |

## 7. Questions for the reviewer

Keys and encryption
1. Is it right that every trusted entry of a level is a recipient
   (T-006 item 3), and that a LOW package that is `promotable` is also readable
   by every HIGH key (D-16)? What does the HIGH key holder gain, and what does
   a key retired from the appliance file still decrypt?
2. `ownKeys` skips a manifest-signing entry that `NewVerifyKey` refuses
   (checks.go:152-155) and does not report it. Is silence the right behaviour
   for a key a person put in the file?
3. The signing key must equal one of the file's manifest-signing public keys
   (checks.go:173-177) using `bytes.Equal`. The values are public; is a plain
   compare acceptable here?
4. Nothing in this package checks the mode, owner or location of the signing
   seed file, nor wipes the seed from memory (checks.go:163-179). Is that for
   the deployment, D-19?
5. With D-19's hybrid direction, which parts here assume X25519-sized keys?
   Known: `[crypto.PublicKeySize]byte` in the record (jrnl:77, 188), and
   `crypto.MaxRecipients` = 64 (internal/crypto/encrypt.go:25) against
   `RecordLimit` = 16 KiB (jrnl:52).
6. The D-19 request (docs/requests/D-19.md:60-100) proposes the label name the
   recipient key. A retry is already refused when the recipient keys changed
   (retry.go:151-156). Does the reviewer want the record to hold a key
   identifier rather than raw keys?

Nonces and randomness
7. `age` reads `crypto/rand` itself (internal/crypto/encrypt.go:228). Is that
   acceptable for the appliance, given retries re-send stored bytes and never
   re-encrypt (retry.go:25-28)?
8. A `send` that fails after `seal` but before `Create` leaves nothing; the
   id is not used (send.go:92-109). A `send` that fails after `Create` leaves
   a record and package, and the run says "run status" (src/main.go:36-37).
   Can the same plaintext ever be encrypted twice under one id? (`Create` checks
   for an existing id, jrnl:388-393, and `unused` runs before `seal`; nothing was
   tested for this here. Please confirm.)

Signatures
9. `seal` opens its own package with `s.own` (send.go:199). Does that prove
   anything beyond a self-check, given the same keys sign and verify?
10. The manifest carries `Recipients: to.Sets` (the level names), not the keys
    (send.go:189). What binds the actual recipient keys to the signature?
    (`entry.Recipients` is in the journal only, jrnl:76-77.)
11. `current` accepts a package whose manifest verifies under any of the
    appliance's own keys (retry.go:128), not only the one that is the signing
    key now. Is that the intended rotation behaviour?
12. The authorization is verified twice in `send` (send.go:47, 94) and twice in
    `retry` (via `authorized` at retry.go:33, and retry.go:83).
    The checks use the clock `s.clock`, which can be `--now` in a test
    appliance. Is every path where `--now` is refused for a production
    appliance covered? (The code is in internal/authorization, outside this
    package.)

Untrusted input and the journal
13. `readFile` follows symbolic links (checks.go:272-273 comment) and does not
    check the size beforehand; the cap is limit+1 read. Does following links
    matter for the signing-key file, the policy or the authorization?
14. `Journal.Load` uses `Lstat` and then reads under `os.Root`
    (jrnl:284-294). Is there a time-of-check/time-of-use gap that matters if
    the state directory is writable by someone else? `Package` returns a path
    (jrnl:514) that `cds.Submit` opens later (given at send.go:234): the digest was
    checked on a read of the same file earlier, not on what the adapter opens.
15. `Save` replaces the record by rename of `.record.new`
    (jrnl:454-468); the directory sync is after the rename (jrnl:465). A
    crash between the two: which of old or new is read, and is each safe?
    `Save` also does `Load` then writes, with no check that the lock is held
    beyond `Open`.
16. `stateApart` and `within` walk `..` upwards by name (checks.go:248-264).
    Bind mounts and the moment of checking are named as limits (checks.go:209-210).
    Does the reviewer accept that?
17. A lost or older state directory cannot be told from the right one
    (jrnl:6-9). Which replay is possible then? The spool check in `unused`
    (send.go:128-136) covers only ids still visible in the flow directories.

Scope
18. Where `send` fails after `Create` (for instance the adapter refuses at
    send.go:239-249), the record remains with one attempt and no write. Is a
    later `retry` the only route, and does it need a new authorization with the
    same transfer id (retry.go:33-51)?
19. Which of the statements in the package comments about "provisional" items
    (T-006 items 3, 4, 5, 11; T-050) has the reviewer been asked to confirm
    that is not listed in section 4 above?

## 8. Limits of this dossier

- Files read through, with no verdict on them: every non-test file in cmd/source and cmd/source/internal/journal.
- Read in part: internal/crypto (encrypt.go, sign.go), internal/routing
  (recipients.go), internal/ingestion, internal/manifest (sealed.go head). The
  behaviour of `manifest.Build`, `manifest.Open`, `authorization.Verifier`,
  `policy.Parse`, `cds.Submit` and `appliance.Parse` was not read; their lines
  are named only where this package calls them.
- Test files: names and a few bodies seen; not read in full. No test was run.
- `age.Encrypt` is at internal/crypto/encrypt.go:244.
