# Review dossier: cmd/promotion

**THIS IS NOT A REVIEW.** It is a list of facts, with file:line, to help a human cryptographic reviewer. It makes no claim that anything here is secure, correct or complete. Where it says "tests cover X" it means a test exists that runs X, not that X is proven.

- Base: origin/main at 9c57a4e. Package: `cmd/promotion` (Promotion and send path). All paths below are relative to `cmd/promotion/` unless they start with `internal/` or `docs/`.
- Sources read: all non-test files of the package, `fuzz_test.go`, the list of test names, `docs/ACCEPTANCE.md` section 8, `docs/requests/T-090.md`, `docs/DECISIONS.md`. I did not read the bodies of `internal/receipts`, `internal/crypto` or `internal/crypto/mtls` beyond the few lines cited (receipts/bundle.go `CheckBundle`, crypto/mtls/client.go `NewClient` and `pinned`); they are named as dependencies with entry-point lines only. I ran no tests.

## 1. What it does

`promotion run-once` runs once, beside LOW-DROP, and sends each eligible collected package to HIGH-DROP (main.go:1-25, docs/ACCEPTANCE.md section 8).

1. Parses flags (main.go:98-130). All of `--appliance --signing-key --outbox --state --destination --mode --high-drop --server-ca --server-cert --client-cert --client-key` are required (config.go:44); `--now` is optional.
2. Whole-run checks in the order of ACCEPTANCE 8.2 (promote.go:49-71): configure (step 1), `--now` refused on a production appliance (promote.go:55), outbox listed (step 3), state directory apart from outbox (promote.go:63, 173-221; ACCEPTANCE 8.2 step 4 itself says only that `--state` is an existing directory, the apart check is the program's own addition per T-090.md), state opened.
3. For each outbox entry in ascending name order (promote.go:73-97) `examine` (outbox.go:107) runs the eligibility checks of ACCEPTANCE 8.3: name, shape, package verify, receipt verify, route/receiver/id/digest binding, outcome COLLECTED, size, state conflict, then recipients must include HIGH.
4. For an eligible entry not yet acknowledged, `forward` (promote.go:101) signs a promotion record once (promote.go:145-161), stores it durably before the first attempt (promote.go:113, state.go:192), builds the bundle from the package bytes, receipt bytes and promotion bytes (promote.go:117; what `Bundle.Encode` does with them was not read), runs `receipts.CheckBundle` locally (promote.go:120), and POSTs it once to `<high-drop>/v1/ingest/promotion` (send.go:57-86).
5. Marks the transfer acknowledged only if the answer is exactly the expected JSON (send.go:93-102, promote.go:136, state.go:221).
6. Prints one JSON line (acknowledged, pending, ineligible, refused). Exit 0 done, 3 refused, 1 fault, 2 usage (main.go:43-47). The package says an acknowledgement is not a receipt (main.go:21-25, send.go:88-92).

Only `--mode AUTOMATIC` is implemented (config.go:69-72).

## 2. Every place it handles keys, nonces, signatures or untrusted input

### Keys

| Where | What |
| --- | --- |
| config.go:49-59 | Reads `--appliance` (record 10) up to `appliance.Limit`, parses with `appliance.Parse`, requires role LOW-DROP. |
| config.go:104-113 | `crypto.NewVerifyKey(algorithm, public key)` for every key taken from the record. Failure makes the run `CONFIG_INVALID` (promote.go:51-54). |
| config.go:114-121 | Manifest-signing keys come from the record's `Trusted` entries (any appliance id attached). |
| config.go:122-135 | The record's own `Keys`: `receipt-signing-low` goes to the LOW receipt set, `promotion-signing` to the promotion set; other purposes are skipped. |
| config.go:136-146 | `wire.NewKeySet` for manifest and promotion keys; `receipts.NewReceiptKeys(nil, lowReceipts)` (no HIGH receipt keys). |
| config.go:148-154 | `--signing-key` is read as a raw seed of at most `crypto.SeedSize` bytes and passed to `crypto.NewSigningKey`. |
| config.go:155-168 | The signing key's `KeyID()` must equal the id of one own `promotion-signing` key, else the run is refused. |
| config.go:76-92 | TLS files (server CA, server cert, client cert, client key) read up to `maxPEM` = 64 KiB (config.go:18) and handed to `mtls.NewClient` via `env.connect` (main.go:75-86), with the drop name fixed to `mtls.HighDropName` (config.go:90). The package sets no TLS parameter itself. |
| config.go:171-195 | `readFile` opens key and config files with `O_NONBLOCK`, requires a regular file (links to one are followed), reads limit+1 bytes and rejects longer. |

### Nonces and randomness

- The package draws no random bytes and does not construct nonces. Grep for `rand` in the non-test files finds none. `docs/requests/T-090.md` states the same ("The program draws no random bytes of its own"). Any nonce in signing or in TLS is inside `internal/crypto`, `internal/receipts` or `internal/crypto/mtls`, which this dossier does not cover.
- Time is injected: `env.clock` (main.go:70, 77) or `--now` (promote.go:145-155).

### Signatures

| Where | What |
| --- | --- |
| promote.go:156-160 | `receipts.SignPromotion(Promotion{...}, c.signing)`: transfer id, promoter (own appliance id), destination (from flag), mode AUTOMATIC, `PromotedAt`, the authorization/manifest/LOW-receipt digests; `Approver` unset. |
| promote.go:145-155 | `PromotedAt` is `--now` (bounded at main.go:124, `n > wire.MaxTime`) or `env.clock().Unix()` (refused if negative or above `wire.MaxTime`, promote.go:151, clock path only). |
| outbox.go:118 | `receipts.OpenPackage(pkg, c.manifest)`: verifies the package (record 4) under the manifest-signing keys. |
| outbox.go:123 | `receipts.OpenReceipt(receipt, c.lowReceipts)`: verifies the LOW receipt (record 7) under own LOW receipt keys. |
| config.go:96-99 / state.go:142-151 | `OpenPromotion` (via `c.openRecord`) verifies every stored promotion record under the current own promotion keys; `check` also requires `TransferID == id`, `Mode == AUTOMATIC`, `Approver == ""`. |
| promote.go:120 | `receipts.CheckBundle(bundle, c.trust())` (internal/receipts/bundle.go:99, which runs steps P1 to P9 of PROTOCOL.md section 8a per its comment and T-090.md) before every attempt; failure is a fault and nothing is sent. `trust()` is built at promote.go:163-168 from `destination`, manifest, promotion and LOW receipt key sets. |
| outbox.go:145-150 | `crypto.Sum` digests of the package and the receipt (SHA-256 per T-090.md), used in the record and in the state-conflict check. |
| send.go:93-102 | The acknowledgement is not signed. It is an exact-match JSON body over mutual TLS. |
| state.go:274-288 and 221-236 | Acknowledgement marks are empty, unsigned files (T-090.md item 8). |

### Untrusted input

| Input | Where | Bound / handling |
| --- | --- | --- |
| Command-line arguments | main.go:98-130 | Fixed flag set, no repeats, `--now` plain decimal checked by re-formatting (main.go:122-125). |
| Outbox directory listing | outbox.go:38-55 | Directory opened with `O_NOFOLLOW|O_DIRECTORY|O_NONBLOCK` (outbox.go:58-60). Names starting with `.` or ending `.tmp` skipped. |
| Entry name | outbox.go:109-113 | Must be `<ParseID>.promote`, else `BAD_NAME`. |
| Entry directory | outbox.go:196-233 | Opened without following links; at most 3 names read, must be exactly `package.pkg` and `receipt.cose`; files opened with `openat`, `O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC` (outbox.go:237-256) and checked regular. |
| Package and receipt bytes | outbox.go:226-231, 258-262 | Read to `wire.ParserCeiling`+1 and `receipts.ReceiptLimit`+1; length enforcement is left to the record checks in order. Then `OpenPackage` / `OpenReceipt`. |
| HIGH-DROP's HTTP answer | send.go:75-102, 104-142 | Body read to 4097 bytes; status, `Content-Type`, `Content-Encoding`, UTF-8 and JSON validity, object of exactly 3 string members, none repeated, exact values. A failed read is `SERVER_UNAVAILABLE`. |
| TLS peer | send.go:66-74, internal/crypto/mtls/client.go:154 (`NewClient`) and 223-240 (`pinned`; doc comment 220-222) | `ErrPeerUntrusted` gives `SERVER_UNTRUSTED` and the transfer stays queued; `ErrRequest` is a fault; any other transport error is `SERVER_UNAVAILABLE`. |
| State directory contents | state.go:65-174, 238-271 | Lock file with `O_NOFOLLOW`; every file in `records/` must be named `<id>.cose`, verify and be a record of that id; every file in `acknowledged/` must be named for an id with a record and be empty; any other name there, or a link, fails the open (T-090.md: whole run `STATE_UNAVAILABLE`). Files directly in the state directory other than the three directories and `lock` are not looked at (state.go:80-115), and the modes of existing directories and files are not checked (`dirMode`/`fileMode` at state.go:38-39 apply only to what this program creates, subject to the umask). `tmp/` leftovers are deleted only after the state is accepted (state.go:104-114). |
| State vs outbox paths | promote.go:173-221 | `apart`/`contains` compare by `os.SameFile` after `EvalSymlinks`. |

## 3. Invariants the code relies on

Each is stated in the code or comments; I have not proved any of them.

1. Keys are trusted only from the appliance record; manifest keys from `Trusted`, receipt and promotion keys from the appliance's own `Keys` (config.go:20-21, 104-146).
2. `--signing-key` is one of the record's own promotion keys (config.go:155-169).
3. `candidate.pkg` and `candidate.receipt` come from `readEntry` and the same byte slices are placed in the `Bundle` struct (promote.go:117, outbox.go:94-101). What `Bundle.Encode` does with them was not read.
4. `examine` requires `m.Route == LOW` and receipt `Collection == LOW` with `Receiver == own appliance id` (outbox.go:130-133). Note the code reports this as `BUNDLE_MISMATCH`.
5. The promotion record is created and stored durably before the first attempt and this program does not replace it (state.go:192-218 uses `os.Link`, which does not overwrite an existing name; T-090.md item 8 says whoever can write the state can remove a record, after which a new one is signed; `acknowledge` fails if no record, state.go:221-224). A later attempt sends the stored bytes, not a re-signed record (promote.go:105-117).
6. At the start of every run each stored record, acknowledged ones too, must verify under a current own promotion key (state.go:117-139). T-090.md item 5 says removing a key from record 10 therefore makes the state unopenable.
7. A stored, not yet acknowledged record naming another destination than this run's makes `matches` return `CONFLICT` (outbox.go:170-178). The comment on it says the stored bytes are then neither sent to a HIGH-DROP they do not name nor replaced (outbox.go:167-169); that is the comment's statement, and only the condition `!s.acknowledged && p.Destination != c.destination` is shown by this check. The HIGH-DROP side was not read (section 3 item 13, question 7).
8. Only an exact answer acknowledges, and the mark is made after the answer (send.go:93-102, promote.go:136, state.go:10-14 header).
9. One run per state at a time, by `flock` (state.go:80-82).
10. The code refuses a run whose state and outbox are the same directory or one inside the other (promote.go:173-190); the outbox is opened read-only and nothing in outbox.go writes to it (dependencies not read).
11. Order of steps: nothing is sent if storing the record, `CheckBundle`, or encoding failed (promote.go:105-130); a state or send fault ends the run, a per-entry fault does not stop other entries (promote.go:73-97). When any fault ends the run, the report of that run is discarded and nothing is printed on standard output (promote.go:89, 94; main.go:179-180), while error text goes to standard error; what was acknowledged is in the state.
12. The HIGH-DROP identity is fixed in code: `mtls.HighDropName` (config.go:90), not chosen by flag, file or answer.
13. The code relies on dependencies that this dossier did not read: `OpenPackage`, `OpenReceipt`, `OpenPromotion`, `SignPromotion`, `CheckBundle`, `crypto.*`, `mtls.NewClient` (not read for this dossier).
14. The clock and `--now`: a production appliance takes no `--now` (promote.go:55). Whether the system clock is trustworthy is not checked.
15. Filesystem durability: `fsync` on files and directories (state.go:274-300) is assumed to mean durable.

## 4. What tests and fuzz tests cover, and what they do not

### Covered (a test exists that runs it)

Fuzz tests (fuzz_test.go):
- `FuzzParseArguments` (:20): any `\x00`-split argument list is refused or yields exactly the flags given; `--now` presence matches.
- `FuzzAcknowledges` (:79): an answer is accepted only for status 200, `application/json`, no encoding, body at most 4096 bytes and exactly the three expected members; it does not acknowledge another id or digest. The oracle `eachMemberOnce` (fuzz_test.go:46) is the test's own reader.
- `FuzzEntry` (:115): for random package and receipt bytes `examine` either returns exactly the good pair or a `*rejected` with a code.
- `FuzzStateRecord` (:148): the good record must open; if a fuzzed record file opens, it is held under its id with that transfer id, is not marked acknowledged, and verifies under `openRecord`. The test does not assert that only the good bytes open (another record validly signed for the same id would also pass).

Unit tests, by name (promote_test.go, state_test.go, main_test.go, quality_test.go): originals unchanged in the bundle; record stored before first attempt and re-sent unchanged; every check failing entry refused with nothing sent; a package exactly at the limit is sent; bad names and entries; temporary names skipped; LOW-only entries listed every run and never sent; one attempt per transfer in ascending order; queued transfer sent only while its entry passes; only the exact answer acknowledges; nothing sent that could not be stored; an answer that cannot be marked is not reported; a per-entry fault does not stop others; the clock without `--now`; states that are not as they were left are not opened; leftovers removed; a killed run sends the stored bytes again; one record per transfer; a record is never replaced; configuration refusals; one run holds the state; output that cannot be written; usage and flags; `TestTheRealClientRefusesWhatIsNotItsForm`.

Keys are made by tests when they run (T-090.md item 9).

### Not covered, or only partly (stated by the code or T-090.md, or visible from the test list)

- No test in this package runs the real TLS path to a live server: the unit tests use a stand-in for HIGH-DROP; the real client is exercised by AT-19 only (T-090.md "Not done, not shown"). AT-20 and AT-21 are L4 and need a cloud run.
- No power loss was simulated and no process killed at a chosen moment; the path on which a directory sync fails has no test (T-090.md).
- The fault test relies on removing read permission and fails under root (T-090.md).
- Memory use was not measured (T-090.md).
- Audit events are not recorded; the requirement of HANDOFF section 13 is not met (T-090.md).
- Key rotation: T-090.md item 5 says removing a promotion key from record 10 makes the state unopenable. Tests I found that touch it: promote_test.go:98-112 (a newer own promotion key added next to the old one; the stored record is sent again unchanged) and state_test.go:47 (a stored record signed by a key not in record 10 makes the state refuse to open). I did not look for a test that removes the old key from the record itself, so that is "not seen", not "absent".
- Fuzz tests do not cover `readFile`, the TLS file contents, `appliance.Parse` input, `apart`/`contains`, or `stringObject` directly (only via `acknowledges`).
- `FuzzEntry` replaces only whole files; it does not mutate the directory shape, names or links. Those are covered by named unit tests only.
- D-39 (secrets in standard output/error) is provisional; nothing on `main` judges it yet per DECISIONS.md.
- No mutation, coverage or timing figures were run for this dossier.

## 5. Provisional or open decisions it rests on (docs/DECISIONS.md)

| Id | Status | Relevance |
| --- | --- | --- |
| D-08 | Provisional | Maximum transfer size 64 MiB; `wire.ParserCeiling` equals it (outbox.go:226); `max_package_size` from the record (outbox.go:141). |
| D-13 | Open | Exact HIGH and LOW handling policies; T-090.md says no release policy beyond ACCEPTANCE 8.3 is applied. |
| D-16 | Provisional | LOW packages are encrypted to both recipient sets; "eligible" means the manifest names HIGH among recipients (outbox.go:89-92, 156). |
| D-17 | Provisional | Automatic promotion only; manual and selective modes not implemented (config.go:69-72). |
| D-19 | Provisional (direction chosen; request on file at docs/requests/D-19.md) | Key provisioning and rotation; the stored-record verification against current keys (state.go:117-139) depends on how old keys are kept. |
| D-26 | Open | Retention; the outbox only grows and each run re-verifies every entry (T-090.md). |
| D-39 | Provisional | Secret-in-output rule for judged tests; not yet judged on `main`. |
| D-11, D-40 | Provisional | Not named in the code; D-11's text is "Each transfer sent twice; no acknowledgement path"; this program uses an acknowledgement from HIGH-DROP. Whether D-11 applies to it is my reading, not stated in the code or T-090.md; listed so the reviewer can decide. |

Other provisional items named in this package: the bundle frame (ACCEPTANCE 8.1, requests/T-005.md item 13); outcome COLLECTED (8.3 step 6, item 11); the answer form (8.4, item 5); attempt timeout 30 s + 1 s per 256 KiB (send.go:45-51, docs/requests/T-090.md); the state layout (state.go header); and the `CONFLICT` for a changed destination, which T-090.md says a lead should write into section 8.3 or reject.

## 6. Questions the reviewer should ask

1. Keys: which `Trusted` entries may sign manifests? config.go:115-121 uses any trusted `manifest-signing` entry regardless of which appliance it names. Is that what record 10 intends?
2. The signing key is a raw seed in a file (config.go:148-154). How is the file protected, and is the seed ever copied or logged? (I saw no code in the package that writes the seed to output; I did not audit error causes; D-39 is not yet judged.)
3. A record stays signed with the key of the day it was made, even after the key changes, and HIGH-DROP must still trust the earlier key (T-090.md item 4). Is that acceptable, and what does D-19 require?
4. Because every stored record must verify under a current key (state.go:117-139), rotating a promotion key out of record 10 stops the program. Is stopping the run the wanted outcome?
5. The state's acknowledgement marks are unsigned and empty. Anyone who can write the state can suppress a send or force a re-send (T-090.md item 8). The modes 0700/0600 (state.go:38-39) are applied only to what the program creates and are not checked when an existing state is opened. Is that enough?
6. `PromotedAt` comes from the system clock or `--now` (promote.go:145-155). Does anything downstream rely on its accuracy, and is it intended that a `--now` flag is accepted on a non-production appliance (promote.go:55)?
7. The record is checked locally with `CheckBundle` against own keys only (promote.go:120). Does that equal HIGH-DROP's check, and which part of HIGH-DROP's check is not reproduced?
8. Route check: `m.Route != LOW` returns `BUNDLE_MISMATCH` (outbox.go:130-131). Is that the intended code and is every other path to sending a HIGH-route package closed?
9. Time of check versus time of use: the outbox is read and verified in this run, but the directory belongs to another program. Between `examine` and the POST, are only the in-memory bytes used? (promote.go:117 uses `found.pkg` and `found.receipt`.)
10. Links: `readFile` follows links for configuration files (config.go:173-195), but not for outbox or state files. Is that distinction right for keys?
11. The TLS and answer handling: the answer body is checked in send.go:75-102 for the peer the connection reached; how `mtls` pins that peer was read only at `pinned`. `pinned` returns `ErrPeerUntrusted` for four conditions (internal/crypto/mtls/client.go:225-237) and `handshakeError` wraps it only for `*tls.CertificateVerificationError` (client.go:275-281; doc comment 272-274); other handshake errors fall to `SERVER_UNAVAILABLE` (send.go:72-73). What else does `ErrPeerUntrusted` cover and is a non-TLS fault ever mapped to `SERVER_UNAVAILABLE` where it should be a fault?
12. Concurrency: `flock` is advisory (state.go:80-82). Does any other program write the state?
13. Output: the standard-output line carries transfer ids, package digests and codes, and the names of ineligible and refused outbox entries (promote.go:17-40; T-090.md says the line holds every such name). Those names are directory names in an outbox that another program writes, so they are untrusted text, and main.go:178 prints only a code for a refused run. Error text goes to standard error (main.go:162, 175, 180) with causes wrapped from the operating system and the dependencies, including file paths and entry names; I did not audit what any cause can contain. Does the reviewer agree that nothing printed is sensitive under D-13 and D-39?
14. Which of the dependencies named in section 2 does the reviewer need read as part of this review? This package delegates every primitive to them.
