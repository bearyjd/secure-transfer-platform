# Review dossier: tests/soak/ledger

**This is NOT a review.** It is a list of facts with file:line, made to help a
human cryptographic reviewer. It claims nothing about security. Source:
origin/main at 9c57a4e (line numbers are for that commit; checked identical
at origin/main ea7ede5 for ledger.go, ledger_test.go and tests/soak/*_test.go). Paths are in tests/soak/ledger/ (ledger.go, 581 lines;
ledger_test.go, 306 lines) unless stated.

## 1. What it does

- Package comment (ledger.go:1-11): the soak suite's account of every synthetic
  transfer. It reads no file, runs no program, uses no clock; the harness gives
  it observations.
- `Book.Expect` (ledger.go:227) records what is expected of a transfer (id,
  route, authorization digest, package digest, fate, allowed attempt and repeat
  ranges, expected quarantine codes).
- `Book.Audit` (ledger.go:256) compares an `Observation` (SOURCE, both
  gateways, both drops' receipts, CONTROL, directory sightings) with the
  expectations and returns `Finding`s (LOST, DUPLICATED, WRONG_ROUTE, UNKNOWN,
  MISMATCH, WITHDRAWN, UNEXPECTED; ledger.go:41-56), sorted (ledger.go:273).
- `Book.keep` (ledger.go:291) remembers every receipt a drop ever served, and
  reports WITHDRAWN when one is no longer served.
- It imports only the standard library (cmp, fmt, maps, slices, strings;
  ledger.go:13-19). It does not import internal/crypto.
- The package states that no finding, and no lack of one, says anything was
  delivered (ledger.go:9-10).
- Used by tests/soak: world_test.go:121 (NewBook), steps_test.go:142 and
  disk_test.go:200 (Expect), canary_test.go:66 and soak_test.go:100 (Audit).
  tasks/tasks.toml:249-256 (T-140) lists tests/soak/ as the path, role tests.

## 2. Where it handles keys, nonces, signatures or untrusted input

**Keys, nonces, signatures: none in this package.** A grep of ledger.go finds
no key, nonce, signing or verification call. It does handle values that came
from signed objects, as plain strings:

- `Receipt` struct (ledger.go:104-117): fields Envelope (digest of the
  envelope), TransferID, Collection, Outcome, Ingest, OriginalRoute,
  Authorization, Manifest, Ciphertext (digests), ReceivedAt. Doc comment at
  ledger.go:102-103 says it is "what a receipt that passed verification says".
  Nothing in the package checks that. The package takes the caller's word.
- `Transfer.Authorization` (ledger.go:86-87) and `Transfer.Package`
  (ledger.go:88-90): digests, compared as strings (ledger.go:476, 550).
- The call to `receipts.OpenReceipt` is in the caller, outside this package:
  tests/soak/observe_test.go:47-98 (`world.served`). It base64-decodes
  (observe_test.go:74, strict), calls `receipts.OpenReceipt(envelope, keys)`
  (observe_test.go:79) and, when that returns an error, records a MISMATCH
  finding with an empty transfer id and moves to the next receipt
  (observe_test.go:80-82). OpenReceipt itself was not read for this dossier. The
  envelope digest is `crypto.Sum(envelope)` (observe_test.go:84-87), hex-encoded
  (observe_test.go:89). Trusted
  keys come from CONTROL's appliance record (observe_test.go:25-45).
- Authorization digest and transfer id enter the book from CONTROL's own issue
  output: steps_test.go:142-145 (`a.text("authorization_digest")`).
- `Receipt.Envelope` is the identity key for `copyOf` (ledger.go:212-215,
  295). Two receipts with equal envelope digests are counted as two by an
  occurrence number (ledger.go:293-296).

**Untrusted input.** The observations are produced by the harness from the
programs under test (whose output may be wrong, which is the point). Places
where those strings are used:

- `idOf` (ledger.go:326-328): trims ".pkg" then ".promote" from a file name to
  get a transfer id. No other validation of the name.
- Names and ids from SOURCE, CONTROL, gateways, quarantine, drops and
  directory sightings are compared by equality or looked up in a map
  (ledger.go:331-364); unknown ones become UNKNOWN findings.
- Strings are placed in finding text with `fmt.Sprintf` (ledger.go:246) and
  `%q` in places (ledger.go:405, 579); no escaping of others (e.g. ledger.go:
  301, 477). A finding is deduplicated by exact equality (ledger.go:247).
- `Expect` checks id non-empty, route and fate in the allowed sets, and
  uniqueness (ledger.go:228-233). It does not check format of id or digests.
- This package has no function that takes bytes; `idOf` (ledger.go:326-328)
  takes a name string. Whether any of this counts as parsing is for the reviewer.

## 3. Invariants the code relies on

- Caller passes only receipts that verified against trusted keys
  (ledger.go:102-103; observe_test.go:79). Not enforced here.
- Receipt `Envelope` is a digest that tells two different signed receipts apart
  (ledger.go:102-103). A caller that fills it wrongly changes how duplicates
  are counted.
- Audit is called only after every fault is mended and every stage has run
  (ledger.go:252-255). Earlier, in-flight transfers read as LOST.
- Book is not safe for concurrent use (ledger.go:202-203).
- `Expect` returns a pointer to the book's own record that the harness mutates
  later (ledger.go:225-226, 234-236); Audit reads the live values.
- A receipt once seen stays in `served` forever (ledger.go:288-290, 304);
  there is no removal.
- Fixed states: SOURCE "CDS_SUBMITTED" (ledger.go:439); CONTROL "RECONCILED",
  "CONFLICT", and for never-sent "AWAITING_RECEIPT" (ledger.go:404, 520-523).
  A change of those names in other packages is not detected by the compiler.
- Route rules: a HIGH transfer must have no receipt at LOW-DROP
  (ledger.go:455-459), none of its names on the LOW path or LOW gateway
  (ledger.go:370-372, 534-542); a LOW transfer is expected PROMOTED at HIGH-DROP
  (ledger.go:461-464). These are the rules the audit applies; the package does
  not itself stop anything. The tests (ledger_test.go:89-232) show only that each
  listed difference is found; completeness of the rules was not examined.
- Place-to-route map (ledger.go:167-174): any place not listed as HIGH is LOW
  (default branch), including an unknown `Place` value.
- Resting places (ledger.go:178): sent-high, sent-low and outbox are allowed to
  keep names.
- Receipt `ReceivedAt` is stored, not judged (ledger.go:114-116); the time check
  is in the caller (observe_test.go:111).
- Manifest and ciphertext are compared across receipts of one transfer using
  the first receipt seen as reference (the variables are declared once at
  ledger.go:452, so the first receipt is per transfer: the first LOW-DROP one for
  a LOW transfer, the first HIGH-DROP one for a HIGH transfer) (ledger.go:480-484); this relies on the
  order from `copies` (ledger.go:308-312), which is sorted by envelope digest.
  Empty Manifest and empty Ciphertext on the first receipt would be replaced by
  the next (ledger.go:480 tests only manifest == "").

## 4. What tests and fuzz tests cover, and do not

Covered (ledger_test.go):
- Clean observation yields no finding, twice (77-87).
- A table of 52 single differences, each expected to give a given kind
  for a given id (89-232; names begin at line 99): SOURCE, drops, CONTROL,
  gateways, places, never-sent, strangers.
- A receipt seen once and then replaced is WITHDRAWN and DUPLICATED (234-245).
- Same envelope twice counts as two (247-258).
- Injected fault ranges explain counts (260-288).
- `Expect` refuses duplicate id, empty id, bad route, no fate (290-306).

Not covered, as read from the file:
- No fuzz test (grep "Fuzz" gives 0 in ledger_test.go). AGENTS.md says every
  exported function that parses untrusted input has a fuzz test; the package
  has no parser, so whether this applies is a question for the reviewer.
- The table test checks kind and id of a finding (helper `has`, line 70), not
  the absence of other findings or the detail text.
- No test that a missing or empty Manifest/Ciphertext on the first receipt is
  handled (ledger.go:480-484).
- No test of an unknown `Place` value (ledger.go:167-174).
- No test of the sorting order (ledger.go:273) or of deduplication (ledger.go:
  247) beyond what other cases touch.
- No test that Audit sees changes to a `Transfer` after `Expect` beyond
  TestInjectedFaultsExplainTheirCounts.
- No test of concurrent use (stated as unsupported).
- No test checks that the package never claims delivery in findings.
- The tests use short fake strings ("e1", "ml", "al"), not real digests, and no
  real signature, key or receipt envelope. The cryptographic checks of
  receipts are exercised only by the soak suite itself (tests/soak/observe_test.go),
  which this dossier did not run.

## 5. Decisions it rests on (docs/DECISIONS.md)

The package has no decision named in it (grep of tests/soak/ledger finds no
D-id). Records related by subject, stated as such:
- D-01 Provisional: software CDS first; evaluated after the first milestone and
  the soak suite (the soak suite is T-140).
- D-11 Provisional: each transfer sent twice, no acknowledgement path. The
  ledger's duplicate and repeat ranges (ledger.go:92-96) relate to repeats.
- D-15 Decided: cloud promotion is logical only. Relates to the PROMOTED ingest
  and the HIGH-DROP receipt for a LOW transfer (ledger.go:461-464).
- D-18 Provisional: CONTROL sees receipts and status only. The ledger's CONTROL
  type holds ID, Route and State (ledger.go, `ControlEntry`, ledger.go:145-146). Whether this
  matches D-18 was not examined.
- D-32 Decided: results judged from outside the change's process; "not yet
  built"; until then a passing gate finds mistakes, not forgery.
- D-33 Decided: CONTROL's sync and records are separated; signed receipt counts
  (option D) not decided, so "a withheld receipt is not detected". The ledger's
  WITHDRAWN (ledger.go:52-53, 301) detects only a receipt a drop served before
  and no longer serves.
- D-19 Provisional (key provisioning): nothing here handles keys. The soak
  suite takes trusted keys from CONTROL's appliance record
  (observe_test.go:25-45); how that relates to D-19 was not examined.
- D-13 Open: handling policies; not used by this package.

## 6. Questions for the reviewer

1. The package trusts `Receipt` fields as verified (ledger.go:102-103). Is it
   acceptable that this is only a comment, with verification in
   observe_test.go:79?
2. Does the choice of `Envelope` = digest of the envelope bytes
   (observe_test.go:84-89) tell two signatures over the same body apart as
   intended? What if a signature scheme is randomized or malleable?
3. The `copyOf` number (ledger.go:293-296) treats byte-equal envelopes as
   distinct collections. Is that the right reading of two uploads signed in the
   same second (comment ledger.go:209-211)?
4. A receipt that fails verification is dropped by the caller, giving a
   MISMATCH with no transfer id (observe_test.go:81). The transfer then
   probably reads LOST. Is this the finding wanted?
5. Authorization and package digests are compared as plain strings
   (ledger.go:476, 550). Are the string forms (hex, observe_test.go:91-93) the
   same across the producers? Case or length differences are not normalized.
6. Manifest/ciphertext consistency uses "first receipt seen" (ledger.go:
   480-484). Is the comparison complete if the first has empty fields?
7. Is a Withdrawn finding (ledger.go:301) enough given D-33 says a withheld
   receipt is otherwise not detected?
8. `Place.Route` defaults to LOW (ledger.go:171-172). Should an unknown place
   fail closed instead (AGENTS.md rule 8 speaks of failing closed on doubt)?
9. Is a fuzz test required for `Audit` or `idOf` under the AGENTS.md
   convention, since observations come from programs under test?
10. Finding text embeds strings from observations (ledger.go:301, 477). Could
    any such string carry a secret (D-39 concerns secrets in output)? Finding
    text also embeds states and codes supplied by the programs (ledger.go:301,
    390, 405, 440, 524, 579) and names via `idOf`; nothing here shows what those
    can contain.
11. The task confirms "touches signing or keys": this dossier finds no signing
    or key operation in the package itself, only the use of verified receipt
    data. Confirm whether the scope should include
    tests/soak/observe_test.go:25-98 instead.
