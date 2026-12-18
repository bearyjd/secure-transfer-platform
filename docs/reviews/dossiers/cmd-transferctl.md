# Review dossier: cmd/transferctl

**This is not a review.** It is a map of facts for a human cryptographic
reviewer. It does not say the code is correct or secure, and it did not
exercise the code. Basis: origin/main at 9c57a4e (the files cmd/transferctl, internal/authorization,
internal/crypto, internal/receipts and the cited docs show no diff between 9c57a4e and
origin/main 266b6eb, checked by git diff). Paths are relative to the
repo. Line numbers are in `cmd/transferctl/` unless a path is given; all are
for 9c57a4e. Synthetic data only.

## 1. What it does

`transferctl` is the development and administration CLI (`main.go:1-4`; the
`## transferctl` heading at docs/HANDOFF.md:963, a subsection of
`# 20. Software services` at docs/HANDOFF.md:902; `main.go:2` calls it
"section 20"). Six commands (`main.go:93-124`):

| Command | Where | Effect |
|---|---|---|
| `dev init` | `devinit.go:86` | Makes a new directory with 6 appliance files, 5 Ed25519 signing seeds, SOURCE's policy and 2 recipient identities |
| `authorization create` | `create.go:31` | Signs a synthetic authorization with a CONTROL key |
| `authorization verify` | `verify.go:40` | Verifies a signed authorization as its comment says SOURCE does (signature, issuer, window); no replay check, no policy (`verify.go:36-39`) |
| `package inspect` | `verify.go:81` | Verifies a package (record 4) under trusted manifest keys; decrypts nothing |
| `receipt verify` | `verify.go:137` | Verifies a signed receipt (record 7) under trusted receipt keys |
| `config check` | `config.go:118` | Parses an appliance file, optionally a signing key and a policy |

Stated limits: it opens no connection, sends no package, decrypts nothing, and
records nothing (`main.go:20-22`). Its interface is provisional and fixed by no
contract (`main.go:14`; docs/requests/T-110.md). Output form: one JSON line;
exit 0 accepted, 3 refused, 1 fault, 2 usage (`main.go:15-18`, status constants
`main.go:41-44`, `run` at `main.go:148-174`). Verification and signing are
delegated to `internal/authorization`, `internal/receipts`, `internal/crypto`;
the cmd files read call them and define no primitive of their own.

## 2. Where it handles keys, nonces, signatures or untrusted input

### Keys
- Signing seed read: `config.go:76` (`readFile(path, crypto.SeedSize)`), then
  `crypto.NewSigningKey(seed)` at `config.go:80`. Seed is raw 32 bytes; no mode
  or ownership check on the file.
- Own-key binding: the seed's public key must equal an own key entry of
  Ed25519 algorithm and, if one is required, the required purpose
  (`config.go:84-92`). A recipient key is not accepted (comment `config.go:86`;
  the Ed25519 test is `config.go:87`).
- Purpose uniqueness: `onePurposePerKey` (`config.go:38-51`), run in
  `loadAppliance` (`config.go:27`) and again in `devinit.go:236`. Same key twice
  for one purpose is allowed (`config.go:36-37`).
- Trusted key construction: `trustedKeys` (`config.go:55-68`) via
  `crypto.NewVerifyKey`. `usableKeys` (`config.go:153-176`) builds a recipient
  and encrypts one byte to it (`config.go:161-168`) to detect keys refused only
  on use; other purposes are checked with `NewVerifyKey` (`config.go:170`).
- Key generation, dev init: signing seeds from `env.random` via
  `crypto.GenerateSigningKey` (`devinit.go:138`), written raw
  (`devinit.go:142`). Recipient identities via `crypto.GenerateIdentity()`
  (`devinit.go:146`); parsed back and public key compared (`devinit.go:151-158`);
  private key text written unencrypted (`devinit.go:159`). Own/trusted key
  layout per appliance: `devinit.go:163-183`. `promoting` and `lowReceipts` are
  separate keys for LOW-DROP (`devinit.go:166-167`, `devinit.go:183`).
- Key ids: `crypto.KeyIDOf` (`devinit.go:50`); printed as hex `kid`
  (`config.go:131`, `config.go:135`, `verify.go:32`).
- Files written: `writeNewFile` mode 0600 (before umask), `O_EXCL`, fsync
  (`files.go:55-71`; open at `:56`, sync at `:65`); dirs `os.Mkdir` 0700
  (`devinit.go:109`, `devinit.go:114`). A file that could not be written whole is
  removed (`files.go:68`); a directory left by a failed `dev init` is reported
  incomplete, not removed (`devinit.go:114-120`).

### Nonces and randomness
- Transfer id: `authorization.New(..., env.random)` (`create.go:67-72`); id
  built by `NewTransferID` (`internal/authorization/create.go:21-39`): 6 bytes of
  millisecond time, then `io.ReadFull(random, id[6:])` for 10 bytes (`:31`),
  of which 6 bits are then overwritten by the UUIDv7 version and variant
  (`:37-38`), leaving 74 random bits. `env.random` is `crypto.Random()`
  (`main.go:84`), which is `crypto/rand.Reader` (`internal/crypto/random.go:14`).
- `GenerateIdentity` cannot take an injected source: age reads `crypto/rand`
  itself (`internal/crypto/encrypt.go:140-144`). This differs from the
  repository convention "randomness injected" (AGENTS.md), and `env.random`
  does not govern the recipient keys. The one-byte probe (`config.go:166`)
  calls `crypto.Encrypt`, which also takes no random source
  (comment at `internal/crypto/encrypt.go:228`; `func Encrypt` at `:232`).
- This package makes no AEAD nonce; the only encryption is that probe, whose
  output is discarded.

### Signatures
- Sign: `authorization.Sign(a, key)` (`create.go:76`). Then re-verified before
  writing, under a one-key set built from the same key (`create.go:80-89`).
  This checks the key against itself, not against the appliance's trusted set.
- Verify authorization: `authorization.NewVerifier(data, Clock{Now, Test})`
  (`verify.go:49`) then `verifier.Verify` (`verify.go:57`). Trusted issuers
  are the record's `authorization-signing` trusted entries
  (`internal/authorization/verify.go:115-124`). Requires the appliance to be a
  SOURCE (`internal/authorization/verify.go:112-114`).
- Verify package: `receipts.OpenPackage(data, keys)` (`verify.go:102`), keys are
  manifest-signing trusted entries (`verify.go:86-93`).
- Verify receipt: `receipts.OpenReceipt` (`verify.go:158`), keys from
  `NewReceiptKeys(high, low)` (`verify.go:142-153`).
- Output includes digests (`crypto.Sum`, `verify.go:106`) and key id.

### Untrusted input (files and flags)
- `readFile` (`files.go:14-37`): opens with `O_NONBLOCK` (`:16`), rejects
  non-regular files (`:29`), reads at most `limit+1` bytes (`:32`). It follows
  symlinks (it opens by path). Callers' limits: appliance `appliance.Limit`
  65536 (`config.go:18`); seed 32 (`config.go:76`); policy `policy.Limit` 65536
  (`config.go:184`); authorization `authorization.Limit` 1024 (`verify.go:53`);
  package `wire.ParserCeiling` 67108864 (`verify.go:94`); receipt
  `receipts.ReceiptLimit` 1024 (`verify.go:154`). Note: the seed read passes
  limit 32, so a 33rd byte is what shows a seed too long.
- Package size check against the appliance limit comes after the whole file
  (up to 64 MiB + 1) has been read into memory (`verify.go:94`, `verify.go:98-101`).
- Flags: `parseFlags` (`main.go:200-221`) rejects unknown, repeated, empty and
  `--`-prefixed values (so a value, such as a path, cannot begin with `--`).
  Numbers: `decimal` (`main.go:225-231`) rejects signs, leading zeros and range.
  `--now` limited to `wire.MaxTime` (`main.go:240`). `--route` exact `HIGH` or
  `LOW` (`create.go:50-53`). `--valid-for` range at `create.go:59-62`.
- Output path: `checkNewPath` uses `Lstat` (`files.go:41-50`) then
  `writeNewFile` uses `O_EXCL` (`files.go:56`); a time-of-check gap exists
  between them, and the `O_EXCL` open is what refuses a path that appeared in
  it (`files.go:57-59`). `dev init` also calls `checkNewPath` (`devinit.go:100`)
  and then relies on `os.Mkdir` failing (`devinit.go:107-113`).
- Test clock: `--now` marks `Clock.Test` (`main.go:233-245`, `verify.go:49`); a
  production appliance refuses it (`internal/authorization/verify.go:133-134`,
  code `TEST_CLOCK_REFUSED`).

## 3. Invariants the code relies on

1. Every appliance read passes `appliance.Parse` and `onePurposePerKey`
   (`config.go:22-29`); `authorization verify` parses the same `data` again in
   `NewVerifier` (`verify.go:45-49`).
2. A key is listed for one purpose only (`config.go:33-51`); this rule is not in
   the contract: docs/requests/T-110.md section 6 says other programs read
   records with `appliance.Parse` alone.
3. As read in the code (`TestAuthorizationCreateRefusals`, `main_test.go:274`, has refusal cases for
   not-CONTROL, production and another key or purpose; not run here), `authorization create` signs only if the appliance is CONTROL
   (`create.go:40`), the environment is not production (`create.go:43`), and the
   seed matches an own `authorization-signing` key (`create.go:46`). All
   provenance fields are fixed synthetic text (`create.go:13-23`).
4. A written authorization is checked to verify under the signing key
   (`create.go:80-89`); that check does not cover the trusted set of any SOURCE.
5. As read in the code, `dev init` writes into a directory this run made (`devinit.go:107-113`);
   recipient keys are written only under `recipients/` (docs/ACCEPTANCE.md
   13.5, `devinit.go:159`); the appliance records and the policy are parsed back
   in memory before anything is written (`devinit.go:126-127`, `:232-237`,
   `:264`), and the recipient identities are parsed back (`devinit.go:152-158`).
   Seeds are not read back, and nothing is re-read from disk after writing.
6. A comment says no error holds key bytes (`config.go:73`; `refuse` doc
   `main.go:140-141`); this dossier did not check every error path.
   Of the five stdout answer types named here, none has a field for a seed or identity: `checked`
   (`config.go:101-112`), `initialized` (`devinit.go:73-76`),
   `verifiedAuthorization` (`verify.go:18-26`), `inspected` (`verify.go:64-76`),
   `verifiedReceipt` (`verify.go:119-132`). They do carry ids, digests, key ids,
   routes, times, appliance names, recipients and a receipt `reason` text taken
   from the signed record.
7. A refusal is code only on stdout; reason goes to stderr (`main.go:160-165`).
   The reason text can quote a wrapped error (`%v`, e.g. `config.go:25`,
   `config.go:82`).
8. `readFile` bounds memory by the limit passed and returns an error for
   non-regular files (fifos, devices) after opening with `O_NONBLOCK`
   (`files.go:16`, `:29`, `:32`).
9. The age, `crypto` and `wire` packages are assumed to do what they document;
   this package relies on it (for instance that `NewVerifyKey` rejects bad keys,
   `config.go:61`).
10. Receipt or authorization verification here is not reconciliation: "only
    CONTROL reconciles a transfer" (`main.go:21-22`). The cmd code files read contain no claim of delivery (not grepped string by string).

## 4. What the tests and fuzz tests cover, and what they do not

Files: `main_test.go` (628 lines), `recipients_test.go`, `fuzz_test.go`,
`quality_test.go`, `helpers_test.go`. Test names and what they pin (read, not
run):

- `TestDevInitMakesAConfiguration` (`main_test.go:31`): file set, modes 0700/0600.
- `TestDevInitAnswerHoldsNoKey` (`main_test.go:134`): output holds no seed
  (raw or hex).
- `TestDevInitReplacesNothing` (`main_test.go:159`, includes a dangling
  symlink at `:167`), `TestDevInitRefusals` (`main_test.go:178`: bad sizes,
  failing and missing random source, missing parent),
  `TestWriteNewFileReplacesNothing` (`main_test.go:321`).
- `TestAuthorizationCreateAndVerify` (`:201`),
  `TestAuthorizationVerifyRefusals` (`:243`; includes a fifo at `:268`),
  `TestAuthorizationCreateRefusals` (`:274`): not-CONTROL, production,
  other's key, other purpose, short/long seed, route case, validity bounds,
  failing random source.
- `TestPackageInspect` (`:334`), `TestReceiptVerify` (`:385`),
  `TestOneKeyOnePurpose` (`:489`, seven records, three commands each),
  `TestConfigCheckRefusals` (`:538`), `TestUsage` (`:580`),
  `TestAnAnswerThatCannotBeWritten` (`:609`),
  `TestSystemReadsTheSystemSources` (`:622`).
- `TestDevInitKeepsTheRecipientKeys` (`recipients_test.go:25`): mode 0700
  directory, 0600 files, identity form. `TestDevInitPutsNoRecipientKeyElsewhere`
  (`:83`): no identity text in stdout, stderr or any other file.
- `TestCreateWithoutAnApplianceFile` (`quality_test.go:10`).

Fuzz tests (both drive the whole `run` through `invoke`; `answered`,
`fuzz_test.go:16-23`, requires exit 0 or 3 and one line starting `{`):
- `FuzzSignedInput` (`fuzz_test.go:27`): authorization, package and receipt
  files; fails if bytes other than the exact signed seeds are accepted
  (`fuzz_test.go:71-75`). Seeds include a receipt signed with each of three
  wrong-purpose keys (`fuzz_test.go:39-44`), bit-flips and truncations.
- `FuzzApplianceAndKeyFiles` (`fuzz_test.go:81`): the same input as appliance
  file, signing key and policy file under `config check`; only `answered` is
  checked.

Not covered, as read from the files (not run here):
- No test or fuzz of `parseFlags`, `decimal` or `clockOf` by themselves (they
  are exercised through `TestUsage` and refusals; no fuzz on flag values).
- `readFile` races, and symlinked targets (only a dangling `--out` link is
  tested); `O_NONBLOCK` is exercised by the fifo at `main_test.go:268`.
- Fuzz of the appliance file checks only that an answer is given; it does not
  check that a mutated record is accepted or refused correctly.
- No test is named for two `dev init` runs giving different keys (tests use
  `crypto.Random()`, `helpers_test.go:34`, and some tests, e.g. the
  `UNTRUSTED_KEY` ones, assume two deployments differ); no test of the quality
  of randomness; `GenerateIdentity` randomness is not injectable.
- No test that mode 0600 is checked on reading a seed (the code does not).
- A failure part-way through the writes of `dev init` (`devinit.go:117-122`)
  leaves a partial directory; no test is named for it.
- Cryptographic behaviour is tested only through `internal/crypto`,
  `internal/authorization` and `internal/receipts` tests, outside this package.
- AGENTS.md: "every exported function that parses untrusted input has a fuzz
  test": the package has no exported functions (package main).

## 5. Provisional or open decisions it rests on (docs/DECISIONS.md)

- **D-19** (Provisional, DECISIONS.md:33): production key scheme not designed;
  hybrid post-quantum age is the chosen direction, nothing on main uses it,
  X25519 is what this code does. `dev init` keeps recipient keys unencrypted
  (`devinit.go:83-85`; docs/ARCHITECTURE.md:134-136, which says "The production scheme is
  D-19, which is open" at :136; ACCEPTANCE.md 13.5). `GenerateIdentity` carries a deprecation
  suppression (`internal/crypto/encrypt.go:144`). Branch
  `request/D-19-key-id-in-label` holds a request on naming the recipient key in
  the label (not read in detail).
- **D-13** (Open): handling policies. `checkPolicy` accepts only a synthetic
  test form and refuses it in production with `TEST_POLICY_REFUSED`
  (`config.go:191-193`); `releasePolicy` says "D-13 is open"
  (`devinit.go:242-244`).
- **D-14** (Provisional): release policy file local to SOURCE
  (`config.go:178-183`; the decision text is not quoted in the code).
- **D-16** (Provisional): promotable LOW encrypted to both recipient sets
  (`devinit.go:242-244`, `devinit.go:259`).
- **D-08** (Provisional): `--max-package-size` bounded by the parser ceiling
  (`devinit.go:91`; ceiling 64 MiB, `internal/authorization/wire/record.go:17`).
- Not decision ids but provisional in the code: the whole CLI interface
  (`main.go:14`), one public key one purpose (docs/requests/T-110.md section 6),
  authorized issuers as trusted authorization-signing entries
  (`internal/authorization/verify.go:115-124`, docs/requests/T-004.md item 3),
  recipient keys under `recipients/` (docs/ACCEPTANCE.md 13.5, docs/requests/T-154.md, T-150).
- tasks.toml T-154 says "the choice of how they are kept is reviewed by a
  person" (`tasks/tasks.toml`, T-154 `done`).

## 6. Questions for the reviewer

1. Seeds and identities are plain files, mode 0600 at creation, with no check of
   mode or owner on read (`files.go:14-37`, `config.go:76`). Is that acceptable
   for synthetic data only, and what must change before D-19 is decided?
2. `GenerateIdentity` reads `crypto/rand` inside age, outside `env.random`
   (`encrypt.go:140-144`). Is this a concern for tests that expect injected
   randomness, and for the planned hybrid recipient move?
3. Are the 32-byte seed form and purpose-per-key binding (`config.go:84-92`)
   right? Is the one-key-one-purpose rule (`config.go:38`) enough, given that
   the contract does not state it and other programs do not enforce it
   (docs/requests/T-110.md section 6)?
4. `usableKeys` encrypts a byte to each recipient key (`config.go:166`) as a
   probe. Is any side effect or key-validity gap possible there?
5. The self-verification at `create.go:80-89` uses the signing key's own
   public key, not the appliance's trusted set. Is that the right check?
6. `authorization verify` uses `Clock.Test` for `--now` and only a production
   appliance refuses it (`internal/authorization/verify.go:133`).
   `authorization create` takes `--now` and refuses production outright
   (`create.go:43`). Do the two treat the clock consistently enough?
7. Transfer id layout: 48-bit time plus 74 random bits
   (`internal/authorization/create.go:21-39`). Is that uniqueness argument
   adequate, and what happens if the clock is chosen by `--now`?
8. `dev init` writes recipient private keys in the same tree as signing seeds
   (`recipients/` subdirectory only separates them by path, `devinit.go:30-34`).
   Is separation by directory enough for the stated threat model?
9. Output of key ids and digests on stdout (`config.go:131`, `verify.go:32`):
   any case where these identify something that should not be shown?
10. A failed `dev init` can leave an incomplete directory containing seeds
    (`devinit.go:114-120`). Should it clean up?
11. What review is wanted of the unmeasured parts: flag parsing and file reading
    have no dedicated fuzz test (see section 4).
12. `package inspect` reads up to 64 MiB into memory before the appliance's
    own size limit is applied (`verify.go:94-101`). Is that acceptable?
