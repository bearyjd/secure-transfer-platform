# Review dossier: cmd/control

**This is NOT a review.** It is a map for a human cryptographic reviewer. It
makes no judgement of the code. Facts below are from the source at
origin/main commit 9c57a4e0a89a (all paths relative to `cmd/control/` unless
stated; line numbers are of that commit). Go is not installed in the working
environment, so no test, fuzz or coverage run was made for this dossier:
statements about tests come from reading the test files, not from running them.

## 0. Scope note: the package does not match its one-line description

The task described the package as "key provisioning, label, sync of keys and
recipient setup". The code does something different:

- It provisions no keys, generates no keys, and handles no recipient (age)
  keys. It only loads keys given to it (section 2).
- `sync` fetches signed receipts from HIGH-DROP; it does not sync keys.
- Subcommands (main.go:78-88, 193-236): `issue`, `label`, `sync`, `status`,
  `import`, `retire`.
- Key provisioning and rotation is D-19 (provisional); docs/ACCEPTANCE.md
  (section 5.1, near line 686) says how production keys are made, rotated and
  revoked is D-19. The reviewer should confirm the package description rather
  than assume the scope above.

## 1. What it does

CONTROL appliance program (main.go:1-53; docs/ACCEPTANCE.md section 9).

- `issue` (issue.go:41-142): runs the section 9.1 checks in order, makes an
  `authorization.Authorization` (transfer id, issuer, issued/expires, route
  HIGH or LOW, five Ws, optional operator), signs it with the appliance's
  Ed25519 key, re-verifies it, creates the empty `--out` file (issue.go:125),
  records the signed bytes in the state directory (issue.go:129), then writes
  them to `--out` (issue.go:132).
- `label` (label.go:45-114): draws a PNG label of a recorded authorization
  using `internal/printer`; it also refuses a record outside its validity
  window (label.go:80). Prints nothing on paper. Refuses any production
  appliance (label.go:54-56). Provisional (docs/requests/T-060.md). Note
  docs/ACCEPTANCE.md:1455-1456 says "Rendering and printing the label are not
  part of this interface", while the code has the subcommand.
- `sync` (sync.go:82-128): one mutual-TLS GET of `/v1/receipts` from HIGH-DROP;
  each returned receipt is judged by `audit` and the accepted ones recorded in
  `<state>/receipts` (which for sync is the inbox, per F1, ACCEPTANCE section 9).
- `status` (status.go:25-55): re-verifies the whole state and prints the state
  of each issued transfer. No clock.
- `import` (import.go:64-130): offline; moves receipts from an inbox into the
  authoritative state after checking each as sync does.
- `retire` (retire.go:61-122): offline; moves inbox batches whose receipts the
  state already holds into an archive. Records and judges no receipt itself
  (the state it consults is read through `state.accounts`, retire.go:109).
- Exit codes and output: 0 done, 3 refused, 1 fault, 2 usage; one JSON line on
  stdout; answers of 1 MiB or more are a fault (main.go:68-76, 159-254).

## 2. Where it handles keys, nonces, signatures, untrusted input

### 2.1 Keys

- Appliance file (record 10) read with limit `appliance.Limit` = 65536 and
  parsed by `appliance.Parse`; role must be CONTROL: config.go:35-47.
- Trusted receipt-signing keys (HIGH and LOW purposes) each turned into a
  `crypto.NewVerifyKey(entry.Algorithm, ...)` and given to
  `receipts.NewReceiptKeys(high, low)`: config.go:49-68. Other purposes in
  `Trusted` hit a `continue` (config.go:50-52). The test "a purpose CONTROL may
  not trust" (issue_test.go:252-253, inside `TestIssueRefusesTheConfiguration`)
  expects CONFIG_INVALID; that rejection is made inside `appliance.Parse`:
  `Config.consistent` refuses a trusted or own purpose the role may not have
  (internal/authorization/appliance/appliance.go:249-270, called at :158; the
  CONTROL role is at :73). So the `continue` branches (config.go:50-52, 71-73)
  follow from `consistent` refusing such purposes; this was read, not run.
- Own authorization-signing public keys: `crypto.NewVerifyKey`, kept as
  `ownKeys` (raw bytes) and as `wire.KeySet` (`issuers`): config.go:69-84.
- Signing key file: read with limit `crypto.SeedSize` (32), accepted only as a
  raw 32-byte Ed25519 seed via `crypto.NewSigningKey`; its public half must be
  byte-equal to one of the appliance's own keys: config.go:92-106. A comment
  says no error holds a byte of the file (config.go:89-91); one test
  (issue_test.go:272-278) checks that the seed, hex and base64 forms of the
  other key's seed are absent from stderr for the wrong-key case.
- mTLS material (server CA, server cert, client cert, client key) read up to
  `crypto.ParserCeiling` (64 MiB) each and passed to
  `mtls.NewClient(url, mtls.HighDropName, files)`: sync.go:140-162. Where the
  length over the limit is checked for these files was not traced. The drop
  name is fixed in code, "never taken from the URL, a file or an answer"
  (sync.go:80-81 comment).
- Test clock (`--now`) refused when `environment` is production:
  config.go:115-122.
- The signing key's use: `authorization.Sign(made, key)` issue.go:112.
- No recipient/age keys, no encryption, no key generation, no key wrapping in
  this package. No import of `filippo.io/age`. The crypto-related imports
  are `internal/crypto`, `internal/crypto/mtls`, `internal/authorization`,
  `internal/receipts`, `internal/audit`; the package also imports
  `internal/printer` and `internal/provenance`. Whether this meets AGENTS.md
  rule 7 is for the reviewer.

### 2.2 Nonces and randomness

- The only randomness is the transfer id: `authorization.NewTransferID(now,
  env.random)` issue.go:99, a UUIDv7 with the low 74 bits (after the 6-byte
  timestamp) from `env.random` (internal/authorization/create.go:21-40; 10 random bytes at id[6:], of which
  4 bits of byte 6 and 6 bits of byte 8 are kept: 74 random bits). Not a
  cryptographic nonce, but it names a record file, and a duplicate id makes
  `store.record` fail (state.go:96 uses `os.Link`, which fails if the name
  exists).
- `env.random` is `crypto.Random()` in the shipped program (main.go:121-129);
  nil means nothing is issued (test `TestIssueFailsClosedWithoutRandomness`,
  issue_test.go:401).
- No AEAD, IV or nonce is made or checked here.

### 2.3 Signatures

- Made: issue.go:112 (`authorization.Sign`), then verified under `issuers` at
  issue.go:117 and compared as a whole value at issue.go:121.
- Verified: records in the state at state.go:174 (`authorization.VerifyRecord`
  with the own keys), also checking that the record's transfer id equals the
  file name (state.go:181). Receipts verified inside `audit` and `receipts`
  (ledger open: state.go:128; record: sync.go:107, import.go:94). Label: the
  record is verified by `printer.Render` (label.go:69).
- Which key may sign which receipt collection (HIGH vs LOW) is enforced inside
  `receipts.ReceiptKeys`, not in this package (config.go:65). The package
  doc says each is trusted "for the one collection its purpose names"
  (config.go:24-25 comment).

### 2.4 Untrusted input (file:line)

| Input | Where read | Bound / check |
| --- | --- | --- |
| Command line | args.go:20-47 `parseFlags`; args.go:188 `parseNow` | pairs only, unknown or repeated flag refused; path flags must be non-empty; `--now` plain decimal <= `wire.MaxTime` (args.go:188-199, 203-210) |
| `--valid-for`, `--now`, other numbers | `plainDecimal` args.go:203 | ParseUint then re-format must equal the text (no sign, space, leading zero) |
| `--route` | issue.go:62-65 | exactly "HIGH" or "LOW" |
| `--operator` | issue.go:88-93 | `wire.ValidOperatorID` |
| `--transfer-id` | `parseTransferID` state.go:202-217; used label.go:61 | exactly the 36-char lowercase UUIDv7 form; round-trip equal; version and variant bits |
| Provenance file | issue.go:78-85; `parseProvenance` provenance.go:28 | max 4096 bytes (provenance.go:16), UTF-8, valid JSON, exactly the 5 members once, `when` plain integer, texts `wire.ValidText128`, lone UTF-16 surrogate escapes refused (provenance.go:89, 114) |
| Appliance file | config.go:35-47 | limit 65536; `appliance.Parse` |
| Signing key file | config.go:92-106 | 32 bytes exactly |
| mTLS files | sync.go:151-155 | up to 64 MiB each; parsed by `mtls.NewClient` |
| Any file read | files.go:19-38 `readFile` | opens with O_NONBLOCK, must be a regular file (links followed), `io.LimitReader(limit+1)`; caller checks length |
| State directory records | state.go:143-192 `issued` | every non-dot entry must be `<uuidv7>.authorization`, a regular file, verify under own keys, id equals name; anything else is STATE_INVALID; names beginning with a dot are skipped (state.go:162) |
| State record by id | state.go:108-117 | limit `authorization.Limit` = 1024 |
| HIGH-DROP answer | sync.go:166-200 | 5-minute timeout (sync.go:167); status 200; exactly one `Content-Type: application/json`; body read at most `audit.MaxListBytes+1`; `audit.ParseList`; peer untrusted -> SERVER_UNTRUSTED |
| Inbox contents | import.go:91-94 via `audit.WalkInbox`, `Ledger.RecordAll` | up to `audit.MaxInboxEntries` = 256 entries (audit/inbox.go:27); per-entry refusal does not invalidate the state |
| Paths for retire | retire.go:61-122, 151-191 | `..` elements refused (retire.go:75-77); `filepath.Clean`; Lstat so a link is refused (import.go:143-155 `plainDirectory`); `apart` checks same file / ancestry through `EvalSymlinks` and `os.SameFile`; `audit.CheckMarkers` |
| Output path | files.go:42 `checkNewFile` (Lstat), files.go:61 `createFile` (`O_EXCL`, mode 0600) | an existing name of any kind is OUTPUT_EXISTS |
| Terminal output | main.go:261 `printable` | every non-printable-ASCII byte in a message shown as `\xNN` |

### 2.5 Writes and durability (relevant to authorization records)

- `store.record` (state.go:59-103): temp file in `issued/` (0700 directory),
  write, fsync, close, `os.Link` to the final name, fsync the directory, remove
  the temp file. `os.Link` fails if the final name exists. Issue records before `--out` is
  written (issue.go:125-137). The comment at issue.go:34-37 states the aim as
  "CONTROL knows of an authorization that was not handed out, never the other
  way round"; issue.go:125 creates the empty `--out` file before the record is
  written, so the comment concerns the written bytes, not the file.
- `newFile.finish` (files.go:74-89): write, fsync, close, fsync parent; on
  error removes the file.

## 3. Invariants the code relies on

Each is stated by a comment or visible in the code; none is proven here.

1. The signing key file is exactly a 32-byte Ed25519 seed (config.go:94-98)
   and the key it makes is one of the appliance's own
   `authorization-signing` keys (config.go:100-105). The raw-seed format is
   provisional (docs/requests/T-005.md, section 3 "Key files", table at lines 79-83, row A at line 81).
2. `internal/crypto` rejects bad public keys (small order etc.; tests supply
   `smallOrder` in issue_test.go:246-251, defined at :222). This package does no point
   validation of its own.
3. Every record and receipt in the state must verify under keys still in the
   appliance file, or the whole state is unreadable. Rotation, which would
   break this, is D-19 (state.go:119-125 comment, which calls D-19 "open"; docs/DECISIONS.md lists it
   as Provisional). Removing a key from the
   appliance file makes `status`, `sync`, `import` and `retire` fail with
   STATE_INVALID.
4. The route in a record (HIGH or LOW) is taken from the signed record and
   the drop for `sync` is always HIGH-DROP, fixed in the program
   (sync.go:80-81, 157). A receipt is judged against the authorization CONTROL
   issued (via `audit.Issued`, state.go:184).
5. The comment at main.go:25-30 says "RECONCILED" only follows a valid signed
   HIGH collection receipt; the logic is in `audit`, which was not read for
   this dossier. The same comment says no state is called delivered.
6. The comment at state.go:194-197 says the transfer id text has no path
   separator, so file names made from it stay in the directory.
   `FuzzParseTransferID` (label_test.go:320) checks no `/`, `.` or NUL in an
   accepted text.
7. The clock is read once per issue (issue.go:66-67). A production appliance
   reads the system clock only (config.go:115-122); `status`/`sync` take no
   clock argument, but TLS certificate validity is judged by the system clock
   (docs/ACCEPTANCE.md near lines 683-684).
8. Entries in the inbox come from a networked `sync` and are not trusted
   (main.go:32-36); `import` reads no signing key and opens no connection.
9. `sync` writes only new files in its `receipts` directory and never changes
   or removes one (docs/ACCEPTANCE.md section 9, F1). The package does not
   itself enforce a separate directory: the same `state.accounts` call opens
   the ledger in all commands (state.go:126-139; sync.go:98). Check whether the
   separation depends on deployment layout.
10. Environment injection: `now`, `random`, `connect` come from `environment`
    (main.go:92-106); the tests replace them. Nothing here uses globals.
11. The refusal path relies on `wire.CodeOf` (label.go:70-72, state.go:176):
    an error with a code from another package is a fault, unless a check here
    turns it into a refusal (main.go:189-192 comment).

## 4. What tests and fuzz tests cover, and what they do not

### Tests present (names from reading `*_test.go`)

- issue_test.go: `TestIssue`, clock and production, distinct ids, same-second
  issue, refusing bad configuration (many malformed appliance files, wrong role,
  no own key, another own key, small-order keys, bad seed forms including
  hex, 64-byte expanded, trailing newline), bad route/validity/provenance/
  operator, check order, failing closed without randomness, fault cases,
  unwritable output, usage.
- label_test.go: `TestIssueThenLabel`, refusals, faults, usage,
  `TestParseTransferID`.
- sync_test.go: reconcile, refused receipts, refused answers, answer too long,
  checks before connecting, mTLS file handling, state invalid cases (including
  through a link), unfinished writes ignored, cannot record, usage.
- import_test.go, retire_*.go: bad entries, limits, whole-run refusal, links
  with endings and dots, directories nested in each other, markers, archive
  conflicts, faults, "sync retires nothing", "sync writes only its receipts",
  error text quoting names.
- files_test.go: new name only, unfinished output removed.
- main_test.go: shipped program issues and labels (re-runs the test binary as a separate process with a helper variable, main_test.go:19-50,
  `TestShippedProgramIssuesAndLabels` main_test.go:71); `TestSystemEnvironment`.
- Memory tests: `import_memory_test.go`, `sync_memory_test.go`.
- Acceptance judging from outside: AT-18 and AT-25 (tests/acceptance/at18_test.go,
  at25_test.go) per the matrix row at docs/ACCEPTANCE.md:27. AT-18 includes "payload
  byte changed -> BAD_SIGNATURE" and "key not trusted -> UNTRUSTED_KEY"
  (docs/ACCEPTANCE.md:1627-1628).

### Fuzz tests in this package

- `FuzzParseTransferID` (label_test.go:320): accepted text equals
  `id.String()`, 36 long, no `/`, `.` or NUL.
- `FuzzParseProvenance` (provenance_test.go:124): an accepted file is <= 4096
  bytes, UTF-8, yields a valid record 2, matches the members, re-encodes to
  the same value.

### Fuzz tests in packages it calls (not in this package)

`audit`: FuzzParseList, FuzzParseEntry, FuzzReadInbox, FuzzWalkInbox,
FuzzRecordAll, FuzzRecord, FuzzRetire, FuzzCheck. `authorization`: FuzzSign,
FuzzVerifyRecord, FuzzNewTransferID, FuzzDecodeLabel. `wire`: FuzzDecode,
FuzzOpenSigned. `appliance`: FuzzParse. `printer`: FuzzRender.
`mtls`: FuzzNewClient, FuzzClientDo.

### What the reading did not find covered (gaps, not defects)

- No fuzz test for `parseFlags`, `parseNow`, `plainDecimal`, `readFile`,
  `fetchReceipts` (the HTTP answer is only fuzzed through `audit.ParseList`),
  `loadConfig`, `loadSigningKey`, `apart`, `printable`. AGENTS.md says each
  exported function that parses untrusted input needs a fuzz test; these are
  unexported, so the rule may not apply, but the reviewer may want to decide.
- No test seen that checks the order of byte comparison, i.e. there is none
  for timing; `bytes.Equal` is used on public keys (config.go:103), which are
  not secret.
- The signing seed is held in memory as a byte slice read from the file;
  nothing in the package zeroes it (readFile returns the slice, config.go:94).
  No test addresses memory handling of the seed.
- Race and crash behavior of `store.record` is not simulated beyond tests
  named "unfinished writes" and "cannot record"; real power-loss durability
  is not tested.
- `label` renders a QR/PNG from a record (printer package); this package's
  tests check files and codes, not QR content.
- Rule 6 of AGENTS.md (synthetic keys only in tests) was not checked beyond reading.
- The rejection of a purpose CONTROL may not trust is made in `appliance.Parse`
  (see section 2.1); this package has no separate test of its `continue`
  branches (config.go:50-52, 71-73). That they are unreached is from reading
  `consistent`, not from a run.

## 5. Provisional or open decisions it rests on (docs/DECISIONS.md)

- D-19 provisional: key provisioning and rotation. Owner 2026-12-12 chose
  hybrid post-quantum age recipients as direction; nothing on main uses them;
  X25519/Ed25519 remain the code. Package consequences: raw Ed25519 seed file;
  state unreadable if a key is removed; certificate-to-drop binding
  (ACCEPTANCE section 5.1, near lines 689-701 and 742-747) names "synthetic.invalid".
  A branch `request/D-19-key-id-in-label` exists locally; its content was not
  read.
- D-13 open: handling policies and how provenance appears on a printed label.
  The five Ws are stored and drawn in clear; production labels refused
  (label.go:54-56, main.go:51-52, state.go:33-34).
- D-18 provisional: CONTROL may not view HIGH content; receipts and status
  only.
- D-26 open: retention; nothing removes a record (state.go:33-35).
- D-33 decided: sync writes only an inbox; offline import into the state.
- D-39 provisional: judged tests should fail a run that prints a secret. The
  contract changes first and D-39 says "nothing on main judges this yet" (docs/
  DECISIONS.md D-39 text).
- D-40 provisional: HIGH and LOW stay separate paths (rule 8).
- D-15 decided: promotion enforcement is logical only (not used here).
- D-02/D-06 decided but not used directly by this package.
- Provisional request records the code cites: docs/requests/T-060.md (label,
  state layout, codes), T-100.md (sync, status, import limits), F1.md (inbox
  split, names in messages), T-005.md (items 3, 4, 21, 24, 25: signing seed format,
  certificate naming, retire), T-011.md (one key under two drops).

## 6. Questions for the reviewer

1. Is the raw 32-byte Ed25519 seed file an acceptable form for a production
   authorization signing key (config.go:92)? Who creates and protects it, and
   how does it rotate given that rotation would invalidate the whole state
   (state.go:119-125)?
2. Should `loadSigningKey` do more than compare public keys, for example
   check file permissions or ownership? It reads any regular file, links
   included (files.go:19-38).
3. Does `crypto.NewVerifyKey` reject every key the reviewer wants rejected
   (small-order, non-canonical encodings)? This package relies on it for all
   key checks (config.go:53, 74).
4. The transfer id carries 74 random bits plus millisecond time; is that
   enough as the identity under which records are named and receipts bound
   (issue.go:99)? What stops two issues in the same millisecond with the same
   random bits? (In code: `os.Link` fails if the name exists, state.go:96, and
   issue.go:129-131 returns an error.)
5. Does the signed record cover everything that determines the route and
   validity? What does `printer.Render` verify before drawing (label.go:69),
   and does the label ever show data that is not in the signature?
6. HIGH-DROP identity: the client binds `mtls.HighDropName` and the server
   certificate is checked by `mtls.NewClient`. Is one CA and one server cert
   file per run sufficient? What stops a LOW drop answering as HIGH-DROP
   (T-011 request; "one key under two drops")?
7. Is receipt trust per collection enforced where the reviewer expects,
   inside `receipts.ReceiptKeys` (config.go:65)? This package passes the keys
   but does not itself check which purpose signed which receipt.
8. A refused receipt in `sync` makes exit 3 but others are recorded
   (main.go:45-47). Is partial recording acceptable? A withheld receipt is not
   detected (D-33: signed counts not decided).
9. Plain-text provenance in records and labels (D-13 open): is it acceptable
   even for synthetic data, and what is the rule for production beyond
   refusing to draw?
10. The `--now` flag lets a non-production appliance choose its clock. Is
    "environment" in the appliance file trustworthy as the switch
    (config.go:115-122)? Who can edit it?
11. `retire` moves files and depends on directory identity (`os.SameFile`,
    retire.go:151-191) and markers. Are time-of-check/time-of-use races
    between those checks and `audit.Retire` in the reviewer's concern (an
    attacker able to swap a directory for a link in between)?
12. Does the label subcommand belong in the interface when ACCEPTANCE
    section 9 says the label is not part of it (docs/ACCEPTANCE.md:1455)?
13. Seed memory: should the signing seed be cleared after use?
14. Output files are mode 0600 but the `issued/` directory is created 0700
    (state.go:61) only if absent; an existing state directory's permissions
    are not checked.
