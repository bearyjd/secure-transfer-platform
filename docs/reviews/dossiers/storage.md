# Review dossier: internal/storage

**THIS IS NOT A REVIEW.** It is a list of facts, with file:line, to help a human
cryptographic reviewer. It makes no claim that anything is secure, correct or
fit for real data. Source: origin/main at 9c57a4e, files
`internal/storage/{storage,entry,outbox,source}.go` (839 lines: 549, 79, 97, 114) plus tests.
Line numbers are in the named file at commit 9c57a4e (the cited files in internal/storage, cmd/receiver, internal/api and tests/acceptance are identical on main at ea7ede5). (An earlier draft of this
dossier counted the four files as one concatenated text; those numbers were
converted to per-file lines.) I could not run the tests or
coverage: `go` is not installed in this environment. Everything below about
tests is from reading them.

## 1. What it does

Package doc: storage.go:1-17. It keeps, as files under a state directory, what a
receiver must remember: collected packages (`packages/<id>.pkg`), held packages
(`held/<sha256>.pkg`), signed receipts numbered in signing order
(`receipts/<20 digits>.cose`), audit records (`audit/<20 digits>.cbor`), a
`lock` file, and a `tmp/` directory (storage.go:36-43, 56-58). Also:

- `Open` (storage.go:145) takes an exclusive non-blocking flock (164), creates
  and checks the subdirectories (167-180), re-reads every receipt in order, runs
  the caller's `inspect` on each, rebuilds the in-memory `collected` map and
  checks every collected package file exists (193-215), then clears `tmp/` (217).
- `Commit` (240) decides Collected / Duplicate / Conflict for a package against
  what is collected under its id, asks the caller's `sign` for a receipt, writes
  the package, then appends the receipt. The receipt file is the commit point
  (doc 6-10; code 273-282).
- `Hold` (295) stores a package under its digest and appends a caller-supplied
  receipt; never marks it collected.
- `Receipts` (312), `Audit` (329): list receipts; append an audit record.
- `write` (379): temp file, fsync, then `rename` (replace) or `link` (no-replace),
  then fsync of the directory; sets `broken` if the directory sync fails (394-397).
- `Reader`/`OpenReader` (source.go:36) is a read-only, lock-free view returning
  a collected package and its COLLECTED receipt (source.go:101).
- `Export` (entry.go:30) and `Outbox.Put` (outbox.go:48) make a directory with
  exactly `package.pkg` and `receipt.cose` by one rename (`makeEntry`,
  entry.go:50-79).

The package never parses, verifies or signs records itself (storage.go:16). The
caller supplies `inspect` (verify and describe a receipt) and `sign`.

Callers: `cmd/receiver/main.go:204,215,375-385`, `cmd/receiver/export.go:63,166,207`,
`internal/api/api.go:261,319,335,385,457` (calls to `Receipts`, `Commit`,
`Outbox.Put`, `Hold`, `Audit`; 276 and 297 are the `storage.Package` field and
its construction).

## 2. Where it handles keys, nonces, signatures or untrusted input

**Keys, nonces:** none. The package holds no key material and generates no
nonce or random value. Signing keys live in the caller (`cmd/receiver/main.go:375`
`inspectReceipts` passes the receipt keys to `receipts.OpenReceipt`).
Digests are not computed here; `Package.Digest` and `Package.Manifest` are
supplied by the caller (storage.go:86-91, api.go:297-299).

**Signatures:** the package never checks one. It trusts the closure `inspect`
(storage.go:145, 198; source.go:56) to verify a receipt's signature and report
`TransferID`, `Collected`, `Manifest`. It trusts `sign` (storage.go:265) to
return a receipt matching the outcome; it does not check the envelope against
the outcome or package. `Hold` stores whatever `envelope` it is given
(storage.go:307) without calling `inspect`; a later `Open` does call it.

**Untrusted or semi-trusted input:**

| Input | Where | Handling |
| --- | --- | --- |
| Transfer id, becomes a file name | storage.go:63, 94, 407; outbox.go:49 | Regexp `^[0-9a-f]{8}-...-7...-[89ab]...-[0-9a-f]{12}$` before use. `Receipts(id)` (312-324) only compares, makes no path. `Reader.Collected(id)` (source.go:101) looks up a map, so a path is only made from an id that came from a verified receipt. |
| Digest, becomes a file name | storage.go:65, 95, 411 | `^[0-9a-f]{64}$`. |
| Package bytes | storage.go:94 | length 1..64 MiB (`maxPackage`, 52). Content is opaque; not parsed. |
| Receipt / audit bytes | storage.go:356, 343, 194; source.go:52; outbox.go:49 | length 1..1024 at write (`Outbox.Put` checks the package is non-empty and sets no maximum, outbox.go:49); reads capped at 1024. |
| Receipt files on disk at open | storage.go:194-214; source.go:52-70 | each must pass `inspect`; id and manifest forms rechecked; numbering without gap (420-434); at most one COLLECTED per id. |
| Directory names and symlinks | storage.go:472-493, 500; source.go:77 | `requireDir`/`requireFile` use Lstat, refuse links; `readFile` opens `O_NOFOLLOW|O_NONBLOCK`, requires a regular file, reads at most limit+1 bytes. The lock file is opened `O_NOFOLLOW` (152). |
| Stray files in `receipts/` | storage.go:426-431; source.go:87-92 | any name not 20 digits plus suffix fails the open. `audit/` gets the same numbering check at `Open` (storage.go:184, 426-431) but `Reader` never looks at it. `packages/`, `held/` and the outbox are not scanned for strangers. |
| Export target path | entry.go:30-45 | trims trailing separators, splits with `filepath.Split` (comment, entry.go:32-33: `filepath.Dir` or `Join` would drop `..`), refuses `""`, `.`, `..`; no containment check against a base directory, by design: "Whoever may write beside out is trusted" (entry.go:28). |
| `build`/`sign` callbacks | storage.go:265, 339 | called while the store mutex is held. |

Comparisons of package bytes use `bytes.Equal` (256), not constant time; all
compared data is non-secret as far as this package knows.

## 3. Invariants the code relies on

1. One process holds the state: flock (164) is released only by `Close`/exit.
   `Reader` takes no lock (source.go:22-24) and relies on receipts being
   append-only and numbered, "every one below a number that is there is there
   too" (source.go:48-49).
2. A package is stored before its receipt is named (storage.go:269-282); a
   package file without a receipt is not collected and is overwritten by the
   next attempt (271-273, `replace=true`).
3. Receipts and audit records are written with `link` (no overwrite) under
   `len(receipts)+1` / `audits+1` (362, 338-346); file names are the sequence.
4. A receipt whose exact bytes were seen is not appended again (359-361).
5. At most one COLLECTED receipt per id (206, source.go:66); a collected
   package must exist at `Store` open (209); `OpenReader` does not check that
   (it reads the package only in `Collected`, source.go:106-112).
6. After a failed directory sync the store sets `broken` and refuses use
   (394-397, 246). A failed temp write or rename does not set `broken`.
7. Collected package file is never rewritten once collected: Duplicate and
   Conflict take no `Collected` branch (269-276). Held files are keyed by digest
   and written with `replace=true`.
8. `Package.Digest` is the SHA-256 of `Bytes` and `Manifest` that of the signed
   manifest in them: stated in the comment (86-90) but **not checked here**;
   the caller (api.go:297) computes them. A held package path depends on the
   caller's `Digest`.
9. `Commit`: equal bytes means Duplicate; unequal bytes with the same manifest
   digest is reported as damage; unequal with another manifest is Conflict
   (256-263).
10. The outbox directory is only ever added to; a present entry must match
    byte for byte or `Put` errors (outbox.go:55-65, 88-94).
11. The file system honours fsync, atomic rename and `link` semantics. D-12 is
    SD card for development.
12. The `tmp` counter (`s.temps`, 380) is per process; leftover temps are
    removed at open (217), so names do not collide after a restart.
13. Mode bits 0700/0600 are requested (46-47); the umask can only clear bits,
    so the result is the same or narrower (`Mkdir`, 169; `writeSynced`, 524).
    `makeEntry` chmods explicitly (entry.go:57, 65). The mode of the state
    directory itself is not checked (`requireDir`, 472-481).

## 4. What tests and fuzz tests cover, and do not

Test files: `storage_test.go` (380 lines), `source_test.go` (232),
`quality_test.go` (219). Tests use a fake `inspect` that parses plain text
`"<id> collected|... <manifest> <n>"` (storage_test.go:30-43), **not real COSE
receipts**; from reading the test files, no real signature is exercised in them.

Tests that exist, by name (bodies not all read; nothing run):
- Commit and reopen, Duplicate listed once (TestCommitAndReopen); second store
  refused (TestSecondStoreIsRefused); package without receipt is not collected
  (TestPackageWithoutReceiptIsNotCollected); a failing sign claims nothing
  (TestFaultClaimsNothing); no receipt when the package cannot be written
  (TestNoReceiptWithoutThePackage, uses chmod 0500 directories); damaged
  collected package is a fault (TestDamagedPackageIsAFault); Hold never collects
  (TestHoldNeverCollects); bad arguments; refused states: gap, second COLLECTED,
  unverified receipt, a receipt over 1024 bytes, stray file, missing package, symlinked
  directory, absent directory, nil inspect (TestStateThatIsRefused);
  audit numbering; outbox put/repeat/different entry/missing file/bad name/absent
  outbox (TestOutbox).
- Reader: success, refusals (gap, bad receipt, long receipt, second COLLECTED,
  stray name, receipts as file, link as state), package none/link/over ceiling,
  Export once and not replaced (source_test.go).
- Fuzz tests: FuzzOpenOutbox, FuzzOutboxPut, FuzzOpen, FuzzHold, FuzzReceipts
  (quality_test.go:22,61,105,156,189), FuzzOpenReader and FuzzExport
  (source_test.go:160,207). Each asserts invariants listed in its comment (e.g.
  Open accepts only what the verifier accepts; Hold never makes anything
  collected; Put leaves exactly one entry).

Not covered, or not visible in the tests (to confirm by running them):
- Real crash behaviour. There is no SIGKILL or power-loss test in this package.
  `tests/acceptance/receiver_test.go:507-528` (`killedAfter`) kills a receiver
  with SIGKILL after an answer and checks the receipt is served after a restart;
  I did not read the rest of that harness or run it. A SIGKILL is not a power
  loss (see tests/acceptance/at17_test.go:18 for the same remark): durability
  against power loss rests on code order and fsync calls.
- fsync actually reaching media; behaviour on SD-card or SSD failure (D-12).
- `broken` after directory-sync failure (394-397): no fault injection for it
  was seen.
- Concurrent use of Store methods (the doc says "may be called at once", 123)
  and of a Reader beside a writing Store: no race or concurrency test seen.
- `Audit` has no fuzz test and little direct negative testing (zero-length or
  over-length record, `build` error); use after `Close` except `Receipts`, which
  TestCommitAndReopen checks answers ErrBroken (storage_test.go:88-93); `Hold` of a package id
  that is already collected; `Hold` with an envelope longer than 1024 (checked
  in `append`, but after the package is written).
- Digest/Manifest consistency with `Bytes` (not checked here, so not tested).
- Export: path edge cases are fuzzed but a swapped-in symlink or directory
  between the caller's check and the rename is only described in the comment.
- Coverage figure: not measured (no Go toolchain here). The gate's thresholds
  are D-28 (90% of changed lines) and D-29 (mutation, 70%).

## 5. Decisions it rests on (status as in docs/DECISIONS.md)

- **D-12** Persistent storage: Provisional (SD card for development; SSD
  decision after soak results). The fsync/rename/link sequence assumes honest
  file system semantics.
- **D-26** Retention, deletion and backup: Open. This package never deletes a
  collected package, held package, receipt, audit record or outbox entry
  (only `tmp/` and half-made entries are removed). No retention policy exists.
- **D-08 / D-09** Max transfer size 64 MiB and volume: Provisional; `maxPackage`
  (storage.go:52) equals the parser ceiling.
- **D-19** Key provisioning and rotation: Provisional. This package holds no keys,
  but `inspect` verifies under whatever receipt keys the caller trusts, so
  rotation affects whether old receipts still open (storage.go:198).
- **D-13** Handling policies: Open (HIGH/LOW). The outbox is the LOW-DROP
  promotion path (outbox.go:22); that docs/ACCEPTANCE.md 7.6 section is marked
  provisional (requests/T-005.md item 10), as is 7.2 (item 7).
- **D-15** (Decided) Physical enforcement of cloud promotion is logical only,
  "described as such everywhere"; the outbox is a directory (outbox.go), nothing
  more.
- **D-32** (Decided) Until the harness is built, a passing gate finds mistakes,
  not forgery, and a person reviews every change.
- D-33, D-39, D-40 not referenced by this package (not searched for beyond this
  directory's text).

## 6. Questions for the reviewer

1. `Hold` (storage.go:295-308) stores any envelope without `inspect`. Should it
   be verified before it is listed, given `Open` will then refuse the whole
   state if `inspect` rejects it? What should a receiver do on that refusal?
2. `Package.Digest`/`Manifest` are trusted (storage.go:86-95). Is it right that
   `Commit` and `Hold` derive file names and the Duplicate/damage decision from
   caller-supplied values without recomputing the digest? (api.go:297 is the
   only production constructor seen.)
3. The sign callback runs under the store lock before the package is written
   (265-273). If signing succeeds and the package write fails, a receipt may
   have been issued by the callback but not stored. Does the signer keep any
   counter or state that would diverge?
4. The `signed` de-duplication (359-361) skips appending a repeated envelope;
   is byte-equal repetition the right test for "the same receipt"? Do receipts
   carry a timestamp (api.go:305 `ReceivedAt`) so that it rarely triggers?
5. `Commit` Collected/Conflict branches vs a fault between package rename (273)
   and receipt link (280): a Collected package file is later overwritten
   (`replace=true`) by a different package with the same id. Is that acceptable
   given no receipt exists? What if a held-by-digest file already exists?
6. `write` sets `broken` only when the directory sync fails (394). After a
   failed rename or link the code removes the temp and continues. Is that a
   complete treatment of "outcome unknown"? (a `link` error that actually
   succeeded?)
7. `Reader` takes no lock and reads the highest number it finds, not a listing
   (source.go:48-51, 93). `write` syncs the temp file before `link` gives it its
    name (storage.go:382, 389), so a visible name should already have its full
    data; what `OpenReader` does if it still meets an unverifiable newest record
    is that it refuses the open (source.go:52-58). Intended?
8. Only `receipts/` is scanned for strangers; `packages/`, `held/`, `audit/`
   contents beyond sequence checks are not (storage.go:184; `audit/` names are
    checked by `sequence`). Is an unexpected
   file in `packages/` a concern, given the receipts decide what is collected?
9. File and directory modes depend on the umask for the state subdirectories
   (169); is 0700 enforced anywhere else (cmd/receiver)?
10. Exporting trusts the parent directory's writers (entry.go:28) and does not
    chmod/verify the parent. Is this acceptable for the offline export command
    (`cmd/receiver/export.go:207`)?
11. No retention or deletion exists (D-26 open): is unbounded growth of held
    packages, which are keyed by digest and writable by any Conflict or Hold, a
    concern to record?
12. Receipt bounds: 1024 bytes (storage.go:50). Does that match the receipt
    format's actual maximum (contract, `internal/receipts`)? The doc comment
    says "the contract's limit"; the reviewer should confirm the contract text.
