# Review dossier: internal/audit

**THIS IS NOT A REVIEW.** It is a list of facts with file:line, made to help a
human cryptographic reviewer find where to look. It states no verdict and makes
no claim that anything is secure. Line numbers are of origin/main at 9c57a4e
(`internal/audit/`, 1,419 non-test lines in 8 files; `internal/` is
byte-identical at origin/main ea7ede5, so each line also holds there).
Synthetic data only.

Naming note: the task text calls this "Audit log with signing or chaining of
records". The code is not that. It has no hash chain, no log signing key and
no sequence numbers. It is a ledger of already-signed collection receipts
(record 7) made by other parties, plus a reader for an untrusted inbox of
batches of them and a command to move imported batches to an archive
(doc.go:1-20). Its own comment says "It writes no audit event (record 9)"
(doc.go:16). No audit event is written here at all.

## 1. What it does

- Check (check.go:40-59): open one receipt envelope with the receipts package,
  then compare it to an `Issued` map of authorizations CONTROL issued: transfer
  id known, authorization digest equal, original route equal. Returns a code on
  refusal.
- stateOf (state.go:28-56): from receipts of one transfer that passed Check,
  yields CONFLICT / RECONCILED / QUARANTINED / LOW_COLLECTED / AWAITING_RECEIPT.
  Table is "provisional" per docs/requests/T-005.md item 16 (state.go:6-7).
- ParseList (list.go:23-81): parse the body of a drop's GET /v1/receipts: one
  JSON object with only member "receipts", an array of padded-base64 strings.
  Max 8 MiB (list.go:15).
- Ledger (ledger.go): content-addressed, append-only files
  `<state>/receipts/<sha256 hex>.receipts`, each a CBOR array of envelopes
  (ledger.go:20-37). Open re-verifies everything on disk (ledger.go:68-116,
  138-181). Record/RecordEach/RecordAll judge then write a batch (its comment says all or none; see section 3)
  (ledger.go:208-302, 336-398). Holds (307-321). State (325-333).
- Inbox (inbox.go): read a directory written by a networked part, bounded to 256
  entries / 64 MiB (inbox.go:27-29), one entry at a time, no links, no writes.
  ParseEntry (74-105) checks name, size, digest-of-bytes equals name, shape.
- Retire (retire.go:82-162): move inbox batches the ledger already holds into
  an archive, under marker files (marker.go) and an exclusive flock on the
  archive (retire.go:197-206).
- Not a hash chain: the only integrity link between files is the file name
  being the SHA-256 of the content (ledger.go:151, inbox.go:82). Nothing links
  one batch to another or orders them.

## 2. Where it handles keys, nonces, signatures, untrusted input

Keys / signatures (none are done in this package; it calls others):
- check.go:42 `receipts.OpenReceipt(envelope, keys)` is the only signature
  verification in this package. Defined internal/receipts/receipt.go:79-113, which calls
  `wire.OpenSigned` (internal/authorization/wire/signed.go:76-101: decode, key
  lookup by kid, `signer.Key.Verify`, then decode payload) and checks that the
  receiver is the signing key's appliance and the collection is the key's
  collection (receipt.go:108).
- The trusted `receipts.ReceiptKeys` are passed in by the caller: ledger.go:49,
  68 (Open), check.go:40. This package never loads, generates or stores keys.
- The `Issued` map (check.go:29-31) is taken on trust: comment "The caller has
  verified each under CONTROL's own keys: nothing here does" (check.go:29-30).
  Ledger.Open takes a func to read it (ledger.go:68) and clones it (99).
- crypto.Sum (SHA-256 wrapper) used at ledger.go:147,171,275,312,345;
  inbox.go:81. crypto.SignatureSize used as MinEnvelopeBytes (inbox.go:36).
- Nonces: none are generated or checked in this package. No randomness, no
  clock (check.go:39: "does not look at any time"). The only duplicate
  handling is dedupe on envelope digest (ledger.go:176, 279-282) and the state
  table; no time window exists (see question 9).

Untrusted input (file:line of first handling):
- Network body: ParseList list.go:31 (size 35, UTF-8/JSON validity 38, token
  walk 41-73, canonical-base64 re-encode check 66-70, trailing data 74-79).
- Envelope bytes: Check check.go:40; ledger Record judge ledger.go:263.
- Inbox directory (written by a networked part): WalkInbox inbox.go:203,
  openInbox 227-248 (Lstat, OpenRoot, SameFile), listNames 276-308, readEntry
  313-369 (Lstat, O_NOFOLLOW|O_NONBLOCK open 330, size 352, bounded read 360),
  ParseEntry 74, plausibleList 112-130 (reads heads before decode),
  cborHead 135-155 (hand-written CBOR head parser).
- State directory contents on Open: list ledger.go:120-136, readBatch 402-428,
  loadBatch 138-181 (name-vs-digest 151, wire.Decode 154, Check each 167).
- Archive contents: store retire.go:213-252, archived 257-299.
- Paths: caller-supplied `state`, `inbox`, `archive` strings (ledger.go:82-88
  "nothing is tidied"; retire.go:89 filepath.Clean; inbox.go:231).

Filesystem write steps the code takes (not crypto; durability and atomicity are claimed in comments, not shown here):
- write: temp file, fsync, `os.Link` to final name (fails if taken), dir fsync
  (ledger.go:363-397). store similarly (retire.go:219-251).
- Permissions: ledger dir 0700 (ledger.go:36), archive files 0600
  (retire.go:44). Temp file mode is os.CreateTemp default (ledger.go:363).

## 3. Invariants the code relies on

Stated in comments or implied by structure; not verified by this dossier. Read
each as what the code or comment says, not as a shown property.
- Per the code, a receipt passes Check only if OpenReceipt passes and its transfer, digest and
  route match an issued authorization (check.go:49-57).
- stateOf is only called on receipts that passed Check (state.go:25-27; the
  `r.Collection != receipts.High` branch relies on this, state.go:39-40).
- Ledger.Open returns an error for a ledger holding anything it cannot
  re-verify under the keys trusted now (doc.go:12-14; ledger.go:57-62), so rotating or removing a
  receipt key can make an existing ledger unopenable (test:
  TestOpenAfterTrustChanged ledger_test.go:401).
- Authorizations are recorded before any receipt for them (ledger.go:64-67), and
  `issued` is read once after listing batches (ledger.go:90-99).
- A batch file name equals SHA-256 of its bytes (ledger.go:151-153,
  inbox.go:82). It is a digest check on the bytes, not a keyed integrity
  check; no test cited here covers every path. So a writer to the state dir can add a new valid
  name for new content, which Open then re-verifies per receipt.
- Files are never rewritten or removed (ledger.go:28-29). Names beginning with
  "." are skipped, not verified (ledger.go:105; inbox.go:293).
- Record is atomic per batch: all or none (ledger.go:23-27). RecordAll refuses
  the whole list on the first refusal (ledger.go:238-251).
- A Ledger is single-goroutine; multiple processes may record concurrently
  (ledger.go:43-46). There is no lock on the ledger (a flock exists only on the
  archive, retire.go:112).
- Ledger.Holds compares SHA-256 of whole envelopes (ledger.go:307-321); Retire
  relies on it saying "held" before removing from the inbox (retire.go:124,145).
- Retire calls checkMarkers on both directories before locking or writing
  (retire.go:109; marker.go:44-75); the archive is not the inbox (retire.go:180).
- Reconciled needs a HIGH COLLECTED receipt under a trusted HIGH key
  (doc.go:6-10; state.go:37-39, 48-49). No state is named "delivered"
  (state.go:11-23; doc.go:10).
- Conflict is raised only for HIGH COLLECTED receipts that differ in manifest
  or ciphertext digest (state.go:43); other fields (ReceivedAt, promotion
  digest, ingest) may differ without conflict (test case at audit_test.go
  "HIGH that differ in time").
- MinEnvelopeBytes = signature size is described in its comment as a memory bound (inbox.go:32-36) and
  also a refusal threshold: an element shorter than it makes the entry
  EntryMalformed (inbox.go:68, 118, 124).

## 4. What tests and fuzz tests cover, and what they do not

Test files: audit_test.go, ledger_test.go, inbox_test.go,
inbox_memory_test.go, list_test.go, list_room_test.go, retire_test.go,
quality_test.go, fuzz_test.go.

Fuzz tests (func:file:line):
- FuzzCheck fuzz_test.go:29: asserts that an envelope passes Check only if
  it is byte-equal to a seed that the test signed.
- FuzzRecord fuzz_test.go:44: asserts that a non-seed envelope gets a verdict
  with a refusal code, and that nothing is written to the state directory.
- FuzzRecordAll quality_test.go:19.
- FuzzWalkInbox quality_test.go:78.
- FuzzParseEntry inbox_test.go:100; FuzzReadInbox inbox_test.go:382.
- FuzzParseList list_test.go:91; FuzzParseListAsBefore list_room_test.go:115.
- FuzzRetire retire_test.go:560.

Covered by unit tests (names): Check accepts/refuses/default-trust
(audit_test.go:145,168,183); state table incl. all rotations/reversals
(audit_test.go:196); Record, damaged ledger, trust change, concurrent runs,
failures, large batch (ledger_test.go:65,325,401,217,422,504); inbox limits and
link refusal (inbox_test.go:251,334,357); memory bounds
(inbox_memory_test.go:44-166); retire incl. faults, markers, archive conflicts
(retire_test.go:111-531).

Not covered, as far as this dossier found (a reader should confirm):
- No fuzz test targets Ledger.Open on a mutated state directory, loadBatch, or
  CheckMarkers (no test file names CheckMarkers; it is reached through Retire). FuzzRecord (fuzz_test.go:50-54) and
  FuzzRecordAll (quality_test.go:39) start from a fresh empty ledger; FuzzCheck
  (fuzz_test.go:29-41) opens no ledger. No fuzz test opens a non-empty state
  directory.
- No direct test of cborHead or plausibleList (no test file names them); they
  are reached through ParseEntry and its fuzz test.
- FuzzCheck's oracle is "only seeded bytes pass" (fuzz_test.go:33-36): it
  can only flag acceptance of an envelope that is not a seed, and depends on
  the seeds; signature
  verification itself is in other packages and their tests.
- No test found that exercises two different signing keys trusted for the same
  appliance, or key rotation beyond TestOpenAfterTrustChanged.
- No test of ledger-level rollback/truncation: deleting a whole batch file (or
  not delivering a receipt) is undetected by design; D-33 states a withheld
  receipt is not detected without signed receipt counts.
- TestTwoRunsAtOnce (ledger_test.go:217-235) opens three Ledger values in one
  process and records with them one after another; no test runs real processes
  at once, and none injects crashes in all orders; TestRetireFaults/TestRecordFails cover
  injected faults (retire_test.go:387, ledger_test.go:422).
- Tests use synthetic keys made at test time (newWorld, audit_test.go).
- Acceptance tests under tests/acceptance are outside this package and were not
  examined.

## 5. Provisional or open decisions it rests on

From docs/DECISIONS.md (status as written there):
- D-33 Decided: sync writes only an inbox; an offline import verifies receipts
  into records sync cannot write (the structure of inbox.go / ledger.go). Signed
  receipt counts (option D) are not decided; "a withheld receipt is not
  detected".
- D-19 Provisional: key provisioning and rotation; hybrid PQ age recipients
  chosen as direction, nothing on main uses them. Receipt-signing key
  provisioning and rotation rest on it.
- D-18 Provisional: CONTROL may not view HIGH content; receipts and status only.
- D-26 Open: retention, deletion and backup. The ledger never removes files
  (ledger.go:28-29); archive/inbox lifecycle (retire.go) is tied to it.
- D-13 Open: HIGH and LOW handling policies.
- D-15 Decided / D-40 Provisional: logical separation of routes (D-15 text:
  "Logical only"). LOW_COLLECTED is kept apart from RECONCILED (state.go:19-20,
  37-38, 48-53). The code does not cite AGENTS.md rule 8; tying them together
  is this dossier's inference.
- D-08 Provisional: 64 MiB maximum transfer; separate from the 8 MiB list/batch
  cap here (list.go:15, ledger.go:35). Those two carry no "provisional" mark in
  their comments; MaxInboxEntries, MaxInboxBytes and MinEnvelopeBytes do
  (inbox.go:26-36). MaxInboxBytes (64 MiB) equals D-08's value; whether that is
  deliberate is not stated.
- D-32 Decided, as written: until a harness is built, a passing gate "finds
  mistakes, not forgery, and a person reviews every change". This dossier does
  not say whether any review of this package has happened.
Non-D provisional items cited in the code: docs/requests/T-005.md items 15, 16,
24 (codes, states, retire markers: check.go:11-13, state.go:6-7, marker.go:10-13,
retire.go:17-18); docs/requests/T-100.md (ledger layout, MinEnvelopeBytes:
ledger.go:20, inbox.go:32); docs/requests/F1.md (inbox, inbox.go:23);
MaxInboxEntries and MaxInboxBytes "(provisional)" (inbox.go:26-29). Receipt wire
format is record 7 of docs/ACCEPTANCE.md (sections 9.2-9.6 cited in comments).

## 6. Questions for the reviewer

1. Check relies on the caller to have verified `Issued` (check.go:29-30). Who
   builds it, from what store, and is that store covered by a review?
2. Ledger.Open trusts the filesystem for completeness but not content. Is
   undetected deletion or whole-batch rollback of the state directory acceptable
   given D-33's statement, and is "audit log with chaining" a requirement
   anywhere? The code has no ordering or chain.
3. Is the file name = SHA-256(content) (ledger.go:151) acceptable as the only
   binding between files, given that an attacker able to write the state
   directory can add any name-correct file whose receipts verify?
4. Replay/duplicate: dedupe is by envelope digest (ledger.go:176,279). Two
   differently encoded envelopes of the same signed receipt are rejected by the
   deterministic-encoding check in wire.Decode? Confirm in wire, not here.
5. Does OpenReceipt's step order (decode, kid lookup, verify, then decode
   payload; signed.go:76-101) meet the contract? Is `Verify` constant-time and
   domain-separated (signedMessage, signed.go:89)? Not examined here.
6. stateOf Conflict ignores ReceivedAt, Ingest and PromotionDigest
   (state.go:43). Is that the intended table (T-005 item 16)?
7. Does a receipt of outcome DUPLICATE or QUARANTINED under a HIGH key but for
   a different manifest ever need to raise Conflict? Today it does not
   (state.go:33-36, 43).
8. Key rotation: Open fails if a previously valid key is no longer trusted
   (ledger.go:57-62). Is the intended operational answer to keep old keys
   trusted forever, and how does D-19 address that?
9. No clock: receipts are not bound to a window (check.go:39). Is that
   intended for replay of old receipts of a known transfer?
10. Concurrency: no ledger lock; relies on link-fails-if-exists and re-reading
    (ledger.go:383-396). Retire locks only the archive (retire.go:112). Is a
    TOCTOU between held() and Remove (retire.go:124-145) acceptable? The
    code reads the archive copy back and compares bytes before removal
    (retire.go:244-251); whether that suffices is for the reviewer.
11. The hand-written cborHead (inbox.go:135-155) duplicates part of wire.Decode;
    is divergence between the two a concern? ParseEntry still runs wire.Decode
    after plausibleList (inbox.go:88).
12. Temp file permissions in the ledger use CreateTemp's default (0600 by Go
    doc) then Link; final mode is the temp's mode. TestLedgerFiles
    (ledger_test.go:298) asserts 0600 for the file and 0700 for the directory;
    other platforms were not looked at.
13. The code uses `syscall.O_NOFOLLOW`, `O_NONBLOCK` and `Flock`
    (ledger.go:13, 404; inbox.go:14, 330; retire.go:11, 202), which not every
    platform defines. Which platforms are meant, and whether it builds on
    them, was not checked here.
