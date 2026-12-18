# Review dossier: integration/cds

**This is NOT a review.** It is a list of facts with file:line, made to help a human cryptographic reviewer. It makes no claim that anything is secure, correct or fit for use. Source: origin/main at 9c57a4e (the cited lines are identical on origin/main ea7ede5). Paths are under `integration/cds/` unless stated. Line numbers are from that commit.

## 0. A correction to the brief

The brief calls this package "CDS integration with mTLS and signed records". The code does not match that description:

- No file in the package imports `crypto/*`, `crypto/tls`, `filippo.io/age` or `internal/crypto`. A grep for tls, crypto, nonce, signature and rand finds only comments and unrelated words.
- There is no network code. All I/O is file-system I/O on a spool (directories).
- `doc.go:9-13` says: "A package is opaque bytes. This package reads no record, verifies no signature and uses no clock."
- `docs/requests/T-030.md` says: "No choice here is a cryptographic one: the adapter reads no record's contents beyond the mock's environment field, and verifies and encrypts nothing."
- The one parser of a signed-record format is `internal/appliance/environment.go`. It reads record 10 (appliance configuration, CBOR) and is not a verifier (`environment.go:5-7`). It checks no signature.

No mTLS and no signature or MAC check exists in this package. A reviewer looking for those should look at the callers (SOURCE, T-050, and the gateways), and at `clapet/`. I did not review them.

## 1. What it does

`doc.go:1-3`: the platform's client of the cross-domain device's file spool. It has three operations and two commands.

- `Submit` (`submit.go:69`) copies one package file into the flow directory of the chosen route (`route-high/` or `route-low/`) of an ingress spool. It writes under a temporary name, syncs, renames to `<transfer id>.pkg`, and syncs the directory (`submit.go:57-60`, `102-117`).
- `CheckSubmissionFlow` (`submit.go:163`) makes the route and flow-directory checks of Submit without changing anything.
- `TransferStatus` (`status.go:38`) reads the status of one transfer from `<flow>/`, `<flow>/rejected/` and `<flow>/sent/`. It returns PENDING, CDS_SUBMITTED, TRANSFER_FAILED or UNKNOWN (`status.go:17-29`). Its comments say that CDS_SUBMITTED never means delivered (`status.go:17-18`, `doc.go:12-13`).
- `Receive` (`receive.go:82`) takes entries from an egress spool. A complete new package goes to the destination, a byte-identical duplicate is removed, and anything else is renamed into a quarantine directory (`receive.go:67-74`).
- `check/main.go` is a command-line wrapper around those three, with JSON output and exit codes 0, 1, 2 and 3 (`check/main.go:31-37`).
- `mock/main.go` has build tag `cdsmock` (`mock/main.go:1`). It copies packages from a flow directory to an egress spool, once. It first reads a record-10 configuration and refuses to run unless the environment is `development` or `test` (`mock/main.go:96-113`).
- `internal/appliance/environment.go` is a strict CBOR reader that extracts the environment from record 10 (`environment.go:66`).

Size limit: the caller gives it. There is no default (`doc.go:15`). The ceiling is 64 MiB (`input.go:11`).

## 2. Where it handles keys, nonces, signatures or untrusted input

### Keys, nonces, signatures

None. See section 0. A grep of this package's files finds no key, nonce or signature handling; callers and `clapet/` were not read.

The nearest things, none of them keys or nonces:

- The transfer id is a UUIDv7 text used as a file name and as an idempotency key (`input.go:56-95`). The package does not generate it and does not check that it matches anything inside the package. The matching of the signed route and the inner id to the file name is left to gateways (`doc.go:9-13`; `docs/CDS-INTEGRATION.md` rule 4).
- The package bytes are copied unread (`fsys.go:164`, `submit.go:102`).

### Untrusted input (file:line)

Caller-supplied values:

| Input | Where handled |
| --- | --- |
| Route text, which must be exactly "HIGH" or "LOW" | `input.go:48-54`. Used again as the switch in `Route.flow` (`input.go:27-36`). |
| Transfer id: 36 chars, lowercase hex, version 7, variant 8-b | `input.go:59-95`. As the code's own comment at `input.go:56-58` puts it, an accepted value is safe as part of a file name; no test or analysis of that claim was read for this dossier. |
| Spool entry name `<id>.pkg` | `input.go:99-105` |
| Size limit, plain decimal, 1 to 64 MiB | `input.go:111-124` |
| Declared package size, compared with the bytes actually read | `submit.go:407-416` (`checkLength`); `submit.go:124` re-checks after the copy; the temporary file is copied through a LimitReader of limit+1 bytes at `fsys.go:164` |
| Package path: Lstat, regular-file check, open with O_NOFOLLOW and O_NONBLOCK, same-file check | `submit.go:382-403` (O_NOFOLLOW and O_NONBLOCK at `submit.go:395`), `fsys.go:105-115` (`sameFileStill`) |
| Spool and destination paths | `fsys.go:24-44` (OpenRoot with a "/." suffix so that a non-directory is refused and a pipe is not waited for) |
| Command-line flags | `check/main.go:125-146` (flags), `150-160` (plainDecimal), `164-170` (limit); `mock/main.go` uses the `flag` package at `:69-80` |

Untrusted files and directory entries:

| Input | Where handled |
| --- | --- |
| Entry names in the egress spool (any file name) | `receive.go:240-243`. A bad name is quarantined under the fixed stem "entry" (`receive.go:436-440`) because a name may be hostile or too long. |
| Entry type (symlink, directory, pipe) | `receive.go:248-250` (it calls Lstat, which does not follow a link; not tested for this dossier); `receive.go:425` renames the entry itself |
| Entry length (empty, over limit) | `receive.go:251-253`, `receive.go:274-283`; the bytes copied are re-counted at `receive.go:294`, `305-308` and `311-313` |
| Entry changing while it is read | `fsys.go:119-129` (`unchanged`: same file, size, mtime), used at `receive.go:314`, `356`, `406` |
| Existing destination file under the same name | `receive.go:254-271`. Byte comparison is at `receive.go:364-380`. It is a direct byte compare, not a hash. |
| Flow directories and their `sent/` and `rejected/` (link or mount sharing between HIGH and LOW) | `submit.go:181-224` (openFlow, openSubmissionFlow), `submit.go:248-289` (`apart`), `submit.go:294-308` (`leadsInto`), `submit.go:320-352` (`placeAt`, `target`) |
| A flow directory replaced between check and rename | `submit.go:128-138`, comparing with os.SameFile |
| Receive's three directories overlapping | `receive.go:140-157`; `receive.go:178-213` (`overlapping`, `lies`) |
| Record 10 bytes (mock only) | `mock/main.go:117-139` (a regular file, at most 65536 bytes) then `environment.go:66-122` |

Record-10 parser (`internal/appliance/environment.go`) details, for a CBOR-aware reviewer:

- Size limit 65536 (`:19`, `:67`).
- Shortest-form integers are required, and indefinite lengths and reserved values are refused (`:134-158`).
- A map must have exactly keys 0 to 8, in order, each once (`:74-95`).
- Type must be 10 and version 1 (`:97-104`).
- Environment text must be one of three strings (`:110-115`).
- `skip` bounds nesting at 8 (`:51`, `:167`), requires map keys to be strictly ascending by encoded bytes (`:197-207`), requires UTF-8 in text (`:177`) and allows only tag 18 (`:213-217`).
- The remaining fields (keys 2, 3 and 5 to 8) are only skipped over as well-formed items. They are not interpreted (`:5-7`, `:88-95`).

Concurrency and locking:

- flock is taken on the flow directory by Submit (`submit.go:88`, `fsys.go:53-64`) and on all three directories by Receive in dev/ino order (`receive.go:91`, `218-237`).
- The lock is advisory. It binds only callers of this package (`doc.go:43-44`).

## 3. Invariants the code relies on

Facts the code states or depends on, each with the place:

1. HIGH and LOW flow trees are separate directories. Submit looks for links or mounts that join them from the caller's view and refuses with FLOW_UNAVAILABLE (`doc.go:19-34`, `submit.go:226-289`). The code does not see a mount only the device has, a change made later, a deeper directory, or one directory shown as two (`doc.go:30-32`).
2. `TransferStatus` does not run the `apart` check (`doc.go:32-34`). In a spool where the routes are joined, an entry it reads may belong to the other flow (the same `doc.go` lines).
3. A HIGH transfer must not reach `route-low`. `openFlow` refuses a route that is neither of the two (`submit.go:181-185`) and opens the flow directory that the route names (`submit.go:200-209`). There is one asymmetric case: for HIGH, a link inside the HIGH flow's own sent/ or rejected/ that leads out to the LOW flow is left to Submit, and `CheckSubmissionFlow` does not report it (`submit.go:233-241`, `272-284`).
4. Submit publishes only after re-checking: the bytes read (`submit.go:124`), the flow directory identity (`:128-138`) and that the name is still free (`:139`).
5. Pending, rejected and sent names are looked at in a set order, flow directory first, because the device moves entries from there (`submit.go:354-379`, `status.go:53-54`).
6. Resubmission defaults to refusal. `AllowSent` and `AllowRejected` are separate fields (`submit.go:29-35`, `submit.go:366-368`). The check command sets both to true (`check/main.go:194-195`). This is PROVISIONAL (`refusal.go:27-34`, `docs/requests/T-030.md` item 1).
7. A received file is a fresh copy created with O_EXCL and mode 0600, then published with a hard link so that, as its comment says, it does not replace an existing file (the claim was not tested here) (`fsys.go:153`, `receive.go:62`, `318`). The spool entry is removed only after the destination is synced (`receive.go:322-328`).
8. The quarantine is on the same file system as the egress spool and entries are renamed with renameat, not copied, as the comments say (`doc.go:39-41`, `receive.go:425`). Otherwise the entry stays and a fault is reported.
9. A leftover `.<id>.pkg.stp.tmp` is replaced by the next call (`doc.go:46-49`, `fsys.go:150`). Names that start with "." or end in ".tmp" are ignored by Receive (`input.go:128-130`).
10. The size limit is bounded by 64 MiB (`input.go:11`), which D-08 ties to the wire parser ceiling.
11. Submitted files get mode 0640 less umask. The device must be that user or in the group (`submit.go:54-55`, `doc.go:35-37`).
12. Nothing here may say "delivered". Comments say so at `doc.go:12-13`, `status.go:17-18`, `receive.go:34-36` and `check/main.go:14-15`.
13. No non-test file in the package imports `time` or a random-number package (grep). `doc.go:9-10` says it uses no clock. `clapet_test.go:23` and `mock/mock_test.go:17` import `time`; both are test files.
14. The mock copies wherever it is pointed and enforces no boundary (`mock/main.go:10-12`). Its production-refusal reads the config's environment field only.

## 4. What the tests and fuzz tests cover, and what they do not

### Present

This lists tests that exist. It does not say they pass (none was run) or what they cover beyond their names and the cited lines.

- Real device: `clapet_test.go:159` (TestAgainstClapet) builds `clapet-sim` from `clapet/` with a policy edited to give route-low a 2048-byte limit (`:27-62`). No Skip calls exist in the package (grep). The package's tests need a working `make` and build tooling.
- Submit: `submit_test.go` (TestSubmit, ...BesideAnyOtherFlow, ...Sizes, ...Refuses, ...Faults, ...OverLeftovers, ...Once, ...ThroughLinks), `retry_test.go`, `linked_test.go` (routes linked by links, five cases), `internal_test.go` (TestPublishChecksAgain, TestLockExcludes, TestPublishAllowsOnlyWhatWasNamed, TestWriteTemporary).
- Receive: `receive_test.go` (outcomes, limit, unavailable directories, stopped runs, other file systems, concurrent runs "AtOnce" and "Crosswise"), `internal_test.go` (TestMoveOfAChangedFile, TestMoveRefusesWhatItRead, TestMoveReplacesNothing, TestDuplicateOf...).
- Parsers: table tests and fuzz tests for each exported untrusted-input parser: `FuzzParseRoute`, `FuzzParseTransferID`, `FuzzParsePackageName`, `FuzzParseMaxPackageSize` (`input_test.go:140`, `159`, `179`, `198`; the last runs to the end of the file at line 225).
- Other fuzz tests:
  - `FuzzReceive` (`receive_test.go:603`): arbitrary entry name, content, and an existing destination file.
  - `FuzzTransferStatus` (`quality_test.go:46`): arbitrary route, id, spool path and a planted-tree bitmask. `FuzzCheckSubmissionFlow` (`quality_test.go:92`): arbitrary route, spool path and bitmask, with no id. Both check that nothing in the tree changed.
  - `FuzzRunArguments` and `FuzzPlainDecimal` (`check/main_test.go:210`, `225`).
  - `FuzzEnvironment` (`internal/appliance/environment_test.go:277`): seeded from the golden vectors `tests/fixtures/vectors/appliance.json` (`:32-38`). For an accepted input it checks that the first byte is 0xa9, that the bytes hold 0x04 followed by the environment as a text item (a substring test, not a position test), and that the input is refused if cut by one byte or extended by one zero byte.
- The mock: `mock/mock_test.go` (TestBuiltOnlyUnderTheTag `:39`, TestMock `:123`).
- `bench_test.go` exists (not examined).

### Not covered, as far as I could find

- There is no `FuzzSubmit`. `Submit` is exercised only by table tests and by the two flow fuzz tests above, which do not call it. There is no fuzz test of `Submission` fields (package path, declared size, limits) taken together.
- No test uses real signed packages, a signature, or TLS. The package does not handle them (section 0). Nothing here shows that a package is genuine.
- The fuzz tests build their trees on one file system in a temp dir. Behaviour on a second mount is tested only by the named "AnotherFileSystem" tests (`receive_test.go:495`, `509`). I did not check how they obtain a second file system, or whether they skip when it is not available (the Skip grep found none).
- Tests run as one user. The mode 0640 group-read assumption (invariant 11) is not shown to hold for a real device user and group beyond what clapet_test exercises.
- `TransferStatus` is tested against one flow joined to the other (`status_test.go:155`), which shows what it answers there. It still does not refuse.
- Races (a file replaced after a look) are exercised through hooks in `internal_test.go` and by concurrent runs. Which gaps between check and use they reach was not mapped here.
- Mock: no fuzz test. Its production refusal is tested through `TestMock`, not fuzzed.
- The gate also has coverage and mutation thresholds (D-28, D-29, both Provisional). I did not run the gate or any test for this dossier.

## 5. Decisions it rests on (docs/DECISIONS.md)

| Id | Status | Subject, and where it touches this package |
| --- | --- | --- |
| D-06 | Decided | CDS integration contract: file spool, clapet contract version 1. The whole package. |
| D-01 | Provisional | Final physical CDS architecture. A software device (clapet) first. The clapet tests run against a software device. |
| D-02 | Decided | One device, two egress interfaces. This explains the two flows and two routes. |
| D-15 | Decided | Cloud promotion enforced logically only. Doc comments here make no claim of physical separation. |
| D-08 | Provisional | 64 MiB maximum. `input.go:11` has it as the ceiling. |
| D-11 | Provisional | Each transfer sent twice, no acknowledgement path. This bears on the retry/resubmission fields (`AllowSent`, `AllowRejected`). |
| D-40 | Provisional | Design 1 (separate paths) stays; whether a HIGH transfer may go through LOW infrastructure as ciphertext is open to evaluation. The `apart` check and the HIGH/LOW separation encode Design 1. |
| D-03, D-04, D-05 | Provisional | Diode hardware, switches, interfaces. Not touched by the code. My reading is that the "separate directories" assumption stands in for them; no file says so. |
| D-12 | Provisional | Persistent storage (SD card for dev). The sync calls assume the storage honours fsync. |
| D-13 | Open | Exact HIGH and LOW handling policies. |
| D-28, D-29 | Provisional | Coverage and mutation thresholds that the gate applies to this code. |

Choices made in this package that are PROVISIONAL and listed in `docs/requests/T-030.md`:

- Refusal by default for `sent/` and `rejected/` (items 1; `refusal.go:27-34`).
- The two codes ALREADY_REJECTED and ALREADY_SUBMITTED, which are not in ACCEPTANCE.md.
- The refusal of a HIGH submission when a link cannot be followed (`doc.go:24-25`, `submit.go:243-247`).
- `TransferStatus` not running the `apart` check.
- "A person's review of the code is still needed" (T-030 request).

I did not read D-19 (key provisioning and rotation) in full. It has a request at `docs/requests/D-19.md`. No code here uses a key.

## 6. Questions the reviewer might ask

1. Where in the platform are the mTLS and the signature or MAC checks that the brief mentions? Does a caller of `Submit` or `Receive` do them (T-050 SOURCE; the gateways), and is there any test that a package received here is verified before use?
2. `Receive` says "Nothing about them has been verified" (`receive.go:34-36`). What stops a caller from treating a Received entry as authentic?
3. The check command sets AllowSent and AllowRejected to true (`check/main.go:194-195`). Is it acceptable that this command, and so any script that wraps it, can resubmit a transfer the device already rejected?
4. Does the HIGH-side case at `submit.go:272-284` (left to Submit, not reported by CheckSubmissionFlow) leave a path where SOURCE records a transfer before the fault shows?
5. `apart` looks at six names from the caller's view only. Is that enough given that the device may make directories on start, or a mount may exist that only the device sees (`doc.go:30-32`)?
6. `TransferStatus` does not run `apart`. Could a status read of the wrong flow let SOURCE report CDS_SUBMITTED for a transfer that went by the other route?
7. Duplicate detection in Receive compares bytes with the destination's file of the same name (`receive.go:364-380`). It does not compare with what a signed record inside the package says. Is a same-name, different-bytes package (CONFLICT) handled right by quarantine alone?
8. The 0640 and 0600 modes, and the flock lock, depend on the device and the receiver being the right users. Where is that set up and checked?
9. The mock's refusal rests on a file the caller names (`mock/main.go:96-113`). It does not check any signature on that record. Is it enough that the file parses, given that its only purpose is a test-time guard?
10. `internal/appliance` skips fields 2, 3 and 5 to 8 without interpreting them (`environment.go:88-95`). Is it acceptable that a record with any values there, and no signature check, is accepted by the mock's start-up?
11. The tests use temporary directories and a built `clapet-sim`. Do they run in the gate with the same file-system features (hard links, renameat, a second mount) as the target system?
12. There is no Submit fuzz test. Should the reviewer ask for one?
