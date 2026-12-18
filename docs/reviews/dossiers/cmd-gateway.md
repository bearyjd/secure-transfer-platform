# Review dossier: cmd/gateway

**This is NOT a review.** It is a list of facts with file:line, made to help a
human cryptographic reviewer. It makes no claim that anything is secure, and
none of it has been judged. Base: origin/main at 9c57a4e (a worktree
of it was read; nothing was changed). Line numbers are of that commit.

Files: `cmd/gateway/main.go` (282 lines), `cmd/gateway/config.go` (120),
`cmd/gateway/main_test.go` (490). The package holds argument handling,
configuration and output only (main.go:13-14); intake, signature
verification, queue and upload are in other packages (listed under
"Where the real checks are").

## 1. What it does

- Two subcommands: `run-once` and `status` (main.go:3-6, 57-60).
- `run-once` takes packages from a CDS egress spool, verifies them, queues
  them, and gives each one upload attempt over mutual TLS to one receiver
  (main.go:8-10). It calls `queue.Run` (main.go:272).
- The appliance record's role fixes the route (HIGH/LOW) and the drop name
  the receiver's certificate must carry (config.go:47-54, main.go:9-11).
  No flag changes it.
- Exit codes: 0 done, 3 refused (one JSON line on stdout), 1 fault and 2
  usage (nothing on stdout) (main.go:16-18, 37-41). Exit 3 also when a run
  quarantined or held anything (main.go:196-198).
- The code says an acknowledgement is the receiver's word and not a receipt;
  nothing printed says delivered (main.go:17-19).
- Order of whole-run checks (main.go:231-233, 236-272): appliance record
  (CONFIG_INVALID) -> four TLS files (CONFIG_INVALID) -> client made
  (CONFIG_INVALID) -> `--now` on production (TEST_CLOCK_REFUSED) ->
  `--crash-at` on production (TEST_HOOK_REFUSED) -> `queue.Run`. A comment
  says the client constructor opens no connection (main.go:68); the NewClient
  doc says trust of the server certificate is judged at each connection, not
  in the constructor (mtls/client.go:152-153); its body was not read for
  whether it dials.
- `status` reads the appliance file and the state dir only (main.go:224-229).

## 2. Where keys, nonces, signatures and untrusted input are handled

Nonces: none in this package. No randomness, no clock reads are in it
(main.go:248-250 says no check reads `--now`).

Keys and signatures:
- Trusted verification keys are built from the appliance record's `trusted`
  entries with purpose `manifest-signing` only; other purposes are skipped
  in this code (config.go:55-65). `appliance.Parse` refuses a trusted purpose
  the role may not have (appliance.go:75-76, 266-267), and a gateway role may
  trust `manifest-signing` only; whether every path of Parse does so was not
  traced here. The test "a purpose a gateway has not"
  (main_test.go:316-319) expects CONFIG_INVALID; which check produces it was
  not traced.
  `crypto.NewVerifyKey(entry.Algorithm, entry.PublicKey[:])` is at
  config.go:60 (defined internal/crypto/sign.go:117). It refuses any
  algorithm but `AlgEd25519`, any length but `PublicKeySize` and small-order
  points (sign.go:118-126: algorithm 118-120, length 121-123, small order
  124-126); the test names a small-order key as refused
  (main_test.go:312-315).
- Key set built by `wire.NewKeySet` (config.go:66; internal/authorization/wire/signed.go:41),
  which refuses a bad appliance id and a duplicate key id (signed.go:44-54).
  Its doc says the keys must be trusted configuration, never the data being
  verified (signed.go:37-40). The comment on the type says the zero value
  trusts nobody (signed.go:30).
- The set is handed to `queue.Config.Signers` (main.go:258). The signature
  check itself is `pkgrecord.Verify(data, r.config.Signers)` at
  internal/queue/intake.go:449, followed by transfer-id and route checks
  (intake.go:457-462). This package does not verify signatures itself.
- An appliance file with no `manifest-signing` entry: the code path builds an
  empty key list and calls NewKeySet (config.go:55-66). In the lines read,
  `appliance.Parse` marks the trusted list required (appliance.go:145) but
  I did not find a minimum count; what `wire.OpenSigned` then does with an
  empty set was not read (see questions).
- TLS private key: `--client-key` read by `readFile` through `loadClientFiles`
  (config.go:74-90, key at 81 and 83), passed unparsed in
  `mtls.ClientFiles.ClientKey` (config.go:87, main.go:244).
  Parsing and the TLS config are in internal/crypto/mtls/client.go:154-190
  (TLS 1.3 only, line 175-176; `ServerName` = URL host, 177; client cert
  always sent, 179-184; session tickets off, 186; `VerifyConnection` is set to
  `pinned(server.Raw, drop)`, 189; `pinned` starts at 223 and its body was
  not read here).
- The test at main_test.go:339-349 checks stderr does not contain a
  credential file's content.

Untrusted or semi-trusted input:
- Command line: `parseArguments` main.go:116-148. Requires odd arg count,
  known flags, no repeats, no empty values, all required flags present
  (117-140). `--now` must be plain decimal <= `wire.MaxTime`, no sign, space
  or leading zero (141-143, 152-156). `--crash-at` must be a known
  `queue.Point` (144-146). `--receiver` URL is not validated here; it goes to
  `mtls.NewClient` (main.go:244; parse at mtls/client.go:155).
- Files: `readFile` config.go:94-120. Opens `O_RDONLY|O_NONBLOCK` (96),
  follows symlinks (comment 92-93), requires a regular file (109), reads at
  most limit+1 bytes and refuses longer (112-118). Limits: appliance
  `appliance.Limit` (config.go:35), TLS files 1 MiB (config.go:18, 83). The
  type check is `Stat` on the opened descriptor (105), not on the path; the
  read is length-bounded.
- Appliance record: `appliance.Parse(data)` config.go:39
  (internal/authorization/appliance/appliance.go:117). Fields used:
  Environment, MaxPackageSize, Role, Trusted entries (config.go:43-65).
  `maxPackageSize` is passed to the queue (main.go:259).
- Spool entries (packages): read in internal/queue/intake.go (size limits at
  421-422, read bounded at 424; digest 435-439; conflict on same id with a
  different digest 440-442; line 356 is a size check in a different
  function). Not in this package.
- Receiver answers: `queue.ParseAnswer` internal/queue/answer.go:41. Not in
  this package.

Test-only controls:
- `--now` and `--crash-at` are refused when `record.Environment ==
  appliance.Production` (main.go:251-253, 262-265; config.go:44). The
  production flag comes from the appliance file, not a flag.
- `--crash-at` installs a hook that sends SIGKILL to the process
  (main.go:83-88, 266-270).

## 3. Invariants the code relies on

(Stated from reading; not verified beyond the cited lines.)
- Route and drop name come only from the appliance role (config.go:47-54);
  an unknown role is refused (53). A package whose signed route differs from
  the gateway's gets the code WRONG_ROUTE (intake.go:460-461; the gateway test
  at main_test.go:253-256 sees that code and no upload). AGENTS.md rule 8
  says a HIGH transfer is never sent by a LOW path.
- The keys this package passes to the queue for package signatures come from
  the appliance file (config.go:20-21 comment; main.go has no key flag for
  them). Other inputs of the queue were not read.
- Callee `mtls.NewClient` must refuse a bad drop name and malformed TLS
  files; this package only reads bytes (config.go:72-73 comment;
  mtls/client.go:155-171).
- This package runs its whole-run checks before calling `queue.Run`
  (main.go:232-233) and the tests check nothing was done on refusal
  (main_test.go:290-295, 331-334). What `queue.Run` does was not read here.
- Two checks refuse `--now` and `--crash-at` when the appliance record's
  environment is production (main.go:251, 263); the value comes from the
  appliance file (see Question 7).
- A comment says TLS judges certificates by the system clock and `--now` goes
  no further (main.go:248-250); the tls.Config at mtls/client.go:174-190 sets
  no time field; no test of this was found.
- `refused` and `queue.Refusal` errors map to exit 3 and a code; any other
  error is a fault with exit 1 and empty stdout (main.go:207-214).
- Output is one JSON line; a write failure is a fault (main.go:277-282).

## 4. What tests and fuzz tests cover, and what they do not

Covered (cmd/gateway/main_test.go):
- Full run and status with synthetic data (205-237); role selects route and
  drop name, and TLS files reach the client unchanged (240-270, via a fake
  `connect`); order of whole-run checks (272-301); thirteen configuration
  refusals including small-order key, wrong role, wrong purpose, long files,
  missing files (303-336); the real `mtls.NewClient` refuses stand-in files
  (339-349); status needs only the appliance file (351-361); five crash
  points are tried, and only "taken" and "queued" reach the kill hook (the
  test's comment at 376; 363-382); fault prints nothing on stdout (384-393); unwritable
  stdout/stderr (398-410); usage cases including odd `--now` forms
  (412-449); example YAML files name real flags and the right drop
  (451-479).
- Fuzz: `FuzzParseArguments` (main_test.go:481-490) only checks that when
  parsing succeeds the command is `status` with two flags set.
- Acceptance (judged, outside this package): `Test_AT_09`, `_11`, `_16`,
  `_17`, `_28` build the gateway (tests/acceptance/at09_test.go:14,
  at11_test.go:16, at16_test.go:22, at17_test.go:22, at28_test.go:16).
  Test_AT_14 (conflicting ids) builds the receiver, not the gateway
  (at14_test.go:21). The bench is
  tests/acceptance/gateway_test.go.
- Callee fuzz tests exist: `FuzzParseAnswer` (queue/answer_test.go:85),
  `FuzzStoredPackage` (:116), `FuzzRunSpoolEntry` (queue/recovery_test.go:219),
  `FuzzStatus` (queue/quality_test.go:62), `FuzzNewClient`, `FuzzClientDo`
  (mtls/fuzz_test.go:36, 209).

Not covered, as far as read:
- No fuzz test of `loadAppliance`, `readFile` or `loadClientFiles` in this
  package, though they parse untrusted-form files (AGENTS.md: exported
  parsers of untrusted input need fuzz tests; these are unexported, and
  `appliance.Parse` is exercised in its own package, not checked here).
- `FuzzParseArguments` uses a fixed length of five arguments, so the odd/even
  length rule, repeated flags and `--now` bounds are reached only in the
  table test.
- The real TLS handshake with a real receiver is not run in this package's
  tests; `connect` is faked (main_test.go:153-164). The loopback acceptance
  tests do cover it, not read here.
- Symlink, pipe and device cases of `readFile`: the pipe/regular-file check
  at config.go:96-111 is not named in a test I found for a pipe, device
  or symlink; "a directory" cases exist (main_test.go:307, 321).
- The `kill` function and `--crash-at` on a real process are covered through a
  fake that panics (main_test.go:363-382); the SIGKILL call (main.go:84) is not.
- Nothing here tests TLS clock behaviour, certificate expiry, or
  revocation (no revocation code was seen in this package).

## 5. Provisional or open decisions it rests on (docs/DECISIONS.md)

Ids below are from the table; statuses as written there.
- D-06 Decided: file spool, clapet contract version 1 (the spool the gateway reads).
- D-08 Provisional: 64 MiB maximum transfer; the gateway's limit comes from
  the appliance record (config.go:45, main.go:259).
- D-10, D-11 Provisional: throughput and "each transfer sent twice; no
  acknowledgement path" (the gateway handles acknowledgements from the
  receiver; the relation was not worked out here).
- D-13 Open: handling policies for HIGH and LOW, owner to write before real data.
- D-16 Provisional: LOW-to-HIGH encryption compatibility.
- D-19 Provisional: key provisioning and rotation (direction: hybrid
  post-quantum age recipients). The gateway's trusted signing keys are
  provisioned by the appliance file; how and when they rotate is not in
  this package.
- D-26 Open: retention, deletion and backup (the queue state under `--state`).
- D-39 Provisional: judged tests fail a run whose stdout/stderr holds a
  secret; "nothing on `main` judges this yet" per the record.
- D-40 Provisional: Design 1; whether a HIGH transfer may go through LOW
  infrastructure as ciphertext. The code answers a route mismatch with
  WRONG_ROUTE (intake.go:460-461); the code does not name D-40. Whether this
  meets AGENTS.md rule 8 was not judged here.
- D-01..D-05 concern the CDS and are only context here; D-15 (logical
  enforcement of cloud promotion) is not about this package.

## 6. Questions for the reviewer

1. `NewKeySet` is called with possibly zero keys (config.go:55-66). Should
   an appliance with no `manifest-signing` key be refused at load, or does
   `pkgrecord.Verify` reject everything? (The type comment says the zero
   value trusts nobody, signed.go:30; the verifier was not read to the end.)
2. `entry.Algorithm` is taken from the record (config.go:60) and
   `NewVerifyKey` accepts only `AlgEd25519` (sign.go:118-120). Is that
   single-algorithm rule compatible with D-19's direction? (D-19's record
   speaks of age recipients; whether it touches manifest-signing keys is not
   stated there.)
3. `readFile` follows symlinks (config.go:92-93) and checks type after open.
   Is that acceptable for a private key and trust-anchor file path given as a
   flag? Are file permissions on `--client-key` ever checked? (None seen here.)
4. The receiver URL is unvalidated in this package (main.go:244); do
   `parseServerURL` and `pinned` (mtls/client.go) bind the server
   certificate to exactly one drop name, with the pinned `--server-cert` as
   the only acceptable leaf? Check mtls/client.go:189 onward.
5. The TLS library checks certificate validity against the system clock while
   `--now` exists for tests only (main.go:248-250). Is a gateway with a wrong
   clock a concern for chain or pin checks?
6. Where in `queue` is replay or reuse of an already-acknowledged transfer id
   handled, given a conflict check by digest (intake.go:440-442)?
7. `--crash-at` is gated by the appliance's `production` flag (main.go:262-265).
   What stops a production device from running with a test-environment
   appliance record? (The environment value is read from the same file as the
   trust anchors.)
8. The refusal line holds only a code (main.go:158-161, 218) and stderr holds
   the error text (main.go:215). Can an error from `appliance.Parse` or the
   TLS loaders echo file contents? (A test checks one case, main_test.go:346-348, with stand-in files.)
9. `FuzzParseArguments` is thin; should `loadAppliance` and the TLS loaders
   have their own fuzz tests?
10. Which of D-19, D-39 and D-40 must be settled before the review can be
    final?
