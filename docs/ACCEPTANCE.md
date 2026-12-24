# Acceptance interface

**Status: synthetic data only.** This file is the contract between the tests
under `tests/acceptance/` and the code they judge. A test calls nothing that
is not written here, and an implementation owes the tests nothing that is not
written here or in the contracts it names.

| Read with | For |
| --- | --- |
| [PROTOCOL.md](PROTOCOL.md) | The records, their encoding, the verification order and its error codes |
| [CDS-INTEGRATION.md](CDS-INTEGRATION.md) and `clapet/docs/CDS-INTEGRATION.md` | The spool |
| [PROCESS.md](PROCESS.md) section 2 | Why the tests are built this way |

If this file disagrees with PROTOCOL.md or the clapet contract, they win and
this file is fixed. A test and an implementation that read this file
differently have found a defect in it: file a request, do not pick a reading.

It covers the common rules and these programs:

| Program | Package directory | Task | Acceptance ids | Section |
| --- | --- | --- | --- | --- |
| Authorization check | `./internal/authorization/check` | T-020 | AT-01 to AT-05 | 3 |
| CDS adapter check | `./integration/cds/check` | T-030 | AT-12, AT-15 | 4 |
| Gateway | `./cmd/gateway` | T-070 | AT-09, AT-11, AT-16, AT-17, AT-28 | 6 |
| Receiver | `./cmd/receiver` | T-080 | AT-13, AT-14, AT-27, AT-29, AT-30 | 7 |
| Promotion | `./cmd/promotion` | T-090 | AT-19 | 8 |
| CONTROL | `./cmd/control` | T-060, T-100 | AT-18, AT-25 | 9 |
| SOURCE | `./cmd/source` | T-050 | AT-06 to AT-08, AT-10, AT-22, AT-26 | 10 |
| Export (a command of the receiver) | `./cmd/receiver` | T-152 | AT-31 | 12 |
| Opener | `./cmd/opener` | T-153 | AT-32, AT-33 | 13 |

Section 5 holds what the gateway, the receiver, promotion and CONTROL share:
the network and the test mTLS. The L4 ids AT-20 and AT-21 need a cloud run, and
nothing here fixes how they are judged. Section 11 says what the tests do not
show.

A point marked **(provisional)** was chosen so that work could proceed. A
person has not confirmed it. Each point of sections 1 to 4 so marked is listed
in [requests/T-004.md](requests/T-004.md), except those of section 4.2 on the two
flows and on `sent/` and `rejected/`, and that of section 2.3 on secrets in a
program's output; each of sections 5 to 9 in
[requests/T-005.md](requests/T-005.md); those two of section 4.2 and each of
section 10 in [requests/T-006.md](requests/T-006.md); the one of section 2.3
in [requests/D-39.md](requests/D-39.md); and each of sections 12 and 13, which
are provisional as a whole, in [requests/T-150.md](requests/T-150.md). Section
11 draws on all five. The
program interface as a whole (directories, subcommands, flags, output lines,
codes, file rules, the receiver's API, the bundle's form and SOURCE's policy
file) is the lead's proposal until a person approves it (item 6 of the first,
item 14 of the second, item 13 of the third). Every cryptographic choice in it
needs a person.

## 1. The judge and the code under test

The tests judge the code from outside.

- Every `Test_AT_NN` function is in one package, the directory
  `tests/acceptance/` itself. Other packages under that directory may hold
  helpers.
- Code in those packages imports only the Go standard library, packages under
  `tests/acceptance/` and the package `filippo.io/age`. It imports no code
  under test (nothing from `internal/`, `integration/` or `cmd/`), no other
  third-party module and no package below `filippo.io/age`. It uses that
  package to decrypt packages with keys the test made; the fake programs of the
  self-tests may also encrypt with it, to make the packages the tests open
  **(provisional**, requests/T-012.md**)**.
- The code under test is built with `go build`, run as a separate program,
  and judged by its exit status, its output, the files it writes and, for
  later programs, its network calls.

Each program is a `package main` in the directory of the table above. It lies
inside the paths of the task that writes it.

## 2. Common rules

These hold for every program under test (section 2.1) in this file, unless its
section says otherwise.

### 2.1 Building

- A **program under test** is one of the programs in the table of section 1, or
  one that a later section fixes. `clapet-sim` is not one: it is the real CDS
  the tests run against, it is already in the repository, and section 4.5 says
  how to build and run it.
- The judge builds a program from the module's root (the directory holding
  `go.mod`, two levels above `tests/acceptance/`) with
  `go build -race -o <new file> <package directory>`, with no `-tags` and no
  other build flag, in the environment of the test process. The gate's
  container has no network.
- A program under test is built only inside a `Test_AT_NN` function or a
  helper it calls: never in `init`, `TestMain`, a package variable or a
  self-test. Those run on a base without the implementation and must pass
  there.
- A build that fails fails the test, which shows the build's output. On a
  base without the implementation this is the expected failure.
- A test process may build each program once and reuse it.

### 2.2 Running

- **Arguments.** The program's path, then exactly the arguments its section
  gives: a subcommand, then flags as `--name value`, two arguments each, in
  any order. No test passes a flag twice. Every path passed is absolute.
- **Plain decimal**, wherever a value is said to be: ASCII digits only, with
  no sign, space, prefix, separator or leading zero (zero itself is `0`). What
  a program does with a leading zero is not fixed, and no test passes one.
- **Working directory.** A new, empty directory. **Standard input.** Empty.
- **Environment.** Exactly these, and nothing else:

  | Name | Value |
  | --- | --- |
  | `HOME` | a new, empty directory |
  | `TMPDIR` | a new, empty directory |
  | `GORACE` | `halt_on_error=1 exitcode=66 atexit_sleep_ms=0` |

  A program takes no configuration from environment variables.
- **Deadline.** A run-once invocation that has not exited after 60 seconds
  fails the test, and the judge kills its process group.
- **Network.** The programs of sections 3, 4, 10, 12 and 13 open no connection
  and listen nowhere. A program that needs the network is given loopback addresses
  only (section 5).
- **Files.** A program writes nothing outside the paths it is given and
  `TMPDIR`.
- **Finishing.** A run-once program has finished all its work when it exits.
  It leaves no goroutine, child process or deferred send to do work later.

`GORACE` is part of the interface **(provisional)**. Under the race detector's
defaults a program that has a data race and then exits 3 still exits 3, which
would read as a refusal; `halt_on_error=1` ends it with status 66 instead.
Under the defaults a program built with `-race` also waits one second when it
exits with status 0, though not with status 1, 2 or 3. `atexit_sleep_ms=0`
removes that wait (section 2.8). It also means that a race which would happen
only after a program has begun to exit may go unreported.

### 2.3 Outcomes

A run has one of two outcomes.

| Exit status | Meaning | Standard output |
| --- | --- | --- |
| 0 | accepted, or done | exactly one line |
| 3 | refused | exactly one line |

Everything else fails the test and is never a refusal: any other status,
death by signal, a panic, a passed deadline, a race report, or output that is
not exactly as specified. A standard error stream containing
`WARNING: DATA RACE` is a race report, whatever the exit status. No test
expects a status other than 0 or 3; a program uses other statuses for a usage
error and for a fault its section gives no code (1 and 2 by custom).

**The line** is UTF-8, holds one JSON object, ends with one newline, and is
the only thing on standard output: at most 1 MiB. The object has exactly the
members its section lists for that command and outcome, each exactly once,
with names matched case-sensitively. Values are strings, integers (decimal,
no fraction or exponent), arrays and objects as listed. Member order and
white space within the line are free.

**A refusal** is the line `{"code":"<CODE>"}` unless a section says
otherwise. A code matches PROTOCOL.md's `reason-code`. Checks run in the
order a section lists them, and the first that fails gives the code. A test
asserts that exact code.

**Standard error** is free text for people. Tests judge nothing in it except a
race report and, for the programs named below, a secret. A program writes no
package contents, provenance or private key to it.

**Secrets in what a program writes** **(provisional**, D-39;
[requests/D-39.md](requests/D-39.md)**)**. The `Test_AT_NN` functions of SOURCE,
the gateway, the receiver, promotion and CONTROL (sections 6 to 10) fail a run of
that program whose standard output or standard error holds one of these:

- a private key the program was given in a file: the secret value in it (the
  seed, or the private scalar of a PKCS#8 key), or the file's own text;
- a content SOURCE is given;
- a provenance text the test made at random;
- a package the test made, encrypted as it is.

This holds for every such run, whatever its outcome: one the test kills and a
service included.

Nothing else is searched for: not another fixed text (one that is not random),
a fixed provenance text included, and not a body that is no package the test
made. The judge also need not search for a value so short that output which
leaks nothing could hold it by chance.

The judge looks for the bytes as they are, in hexadecimal and in base64, and may
look for more written forms. Neither list is the limit of the rule: a program
has no claim on a form that is not looked for.

The above judges the whole of each. **How much of a key is enough to fail is
open** and needs a person (D-39). This file fixes no measure of a part, of a key
or of anything else in the list.

The tests of the authorization check and CDS adapter check programs (sections 3
and 4) do not search for secrets.

A refusal changes no file except as its section says.

### 2.4 Run-once, service mode and waiting

- **Run-once:** the program processes what is present, once, and exits. It
  uses the same processing path as service mode; review checks this.
- **Service mode** (only the receiver of section 7 has one that is fixed
  here): once it accepts work the program writes, before anything else on
  standard output, one line holding a JSON object with the member
  `"ready": true` and whatever other members its section adds. The test waits
  for that line. On `SIGTERM` the program exits with status 0.
- A test waits for an event (a line on a pipe, a file system event, a process
  exit) under a deadline. It never sleeps and never polls the clock.

### 2.5 Clock

A program whose result depends on the time takes `--now <seconds>`: seconds
since 1970-01-01T00:00:00Z in plain decimal, from 0 to 253402300799. When it
is given, it is the only time the program's checks use. When it is absent,
they use the system clock. Anything else as its value is a usage error.

An appliance whose configuration says `environment` `production` (record 10,
key 4) refuses to run with `--now`: `TEST_CLOCK_REFUSED`. `development` and
`test` accept it. A test that runs a `production` appliance without `--now`
uses input whose result does not change with the date.

### 2.6 Keys and data

- Tests generate every key at test time with the standard library's
  `crypto/*`. The published golden-vector keys are never configured into a
  program (PROTOCOL.md, "Golden vectors").
- A program that needs a private key is given it in a file whose format its
  section fixes. Section 5.3 fixes it for the programs of sections 6 to 9, and
  section 10 uses the same form for SOURCE's signing key.
- All data is synthetic.
- A pseudo-random choice that decides what a test does uses a fixed seed
  (PROCESS.md section 7). Keys are made fresh in each run from the system's
  random source and need no seed, as long as no test's result depends on a
  key's value **(provisional)**.

### 2.7 What every acceptance test does

1. A rejection test first shows an **accepted case** with the same program
   and configuration, so that a program that refuses everything fails.
2. A refusal is asserted by its exit status **and its exact code**.
3. **After every refusal or injected fault**, the test restores what it broke
   (a destination, for example), starts the program again with a good case,
   and asserts that the good case succeeds, that nothing refused was sent or
   stored as accepted, that nothing took another route, and that what the
   contract queues arrives exactly once. For a program with no destination
   this is: the good case is accepted again.
4. **Self-tests.** For each `Test_AT_NN`, ordinary tests (names that do not
   match `^Test_AT_[0-9]+$`) run the same test body with fake programs in place
   of the programs under test, and show that it passes a correct fake and fails
   wrong ones, including, wherever something must not be sent, one that refuses
   now and sends on the next run. A self-test builds no program under test. It
   builds and runs only fakes, which live under `tests/acceptance/`, and, for
   AT-06 to AT-12, AT-15 to AT-17, AT-22, AT-26 and AT-28, the real `clapet-sim`
   of section 4.5: the same test body builds and starts it, and no fake replaces
   it. A self-test needs no implementation and passes on a base without one.

### 2.8 Self-test time budget

One pass over everything in `tests/acceptance/` other than the `Test_AT_NN`
functions, with the race detector, in the pinned image, takes **at most 60
seconds** on average **(provisional)**.

`make verify-repeat` enforces it when a change touches a Go file in a directory
under `tests/acceptance/` that it leaves in place: it compiles the test
packages, then runs those of all of `tests/acceptance/...`, changed or not, and
fails if `REPEAT` (20) passes take more than `REPEAT` × `SELFTEST_PASS_SECONDS`
(60) seconds. All are timed because a change to a helper or a fake can slow
self-tests in a package it does not touch. The time is the wall time of one
`go test` over those packages, which may run packages side by side. A change
that touches no such file is not measured, whatever it does to their speed: one
to `clapet/`, which self-tests build and run, or to a file under
`tests/acceptance/` that is not Go source. Separately, `go test` itself is
allowed 10 minutes a pass, as in `verify-acceptance`.

The basis is a measurement of stand-in self-tests, since none exist yet: 49
fake programs built with `-race`, 490 runs of them, and 14 starts of
`clapet-sim` moving three small files each. The figures are in
[requests/T-004.md](requests/T-004.md). The recorded figures do not say whether
they include building `clapet-sim`; one build of it took about 1 second in the
pinned image. The self-tests of the network programs and of SOURCE were not part
of that measurement.

The budget relies on fakes running with the `GORACE` of section 2.2. Under the
race detector's defaults each run that exits with status 0 waits one second: a
pass of the 49 builds and 490 runs, which paid that wait, took about 505
seconds, against about 16 with the settings of section 2.2. A run that exits
with status 3, as a refusal does, does not wait, so what a real suite would lose
without `atexit_sleep_ms=0` depends on how many of its runs exit 0. A test
process that builds each fake once and reuses it stays further inside the
budget.

## 3. Authorization check program

`./internal/authorization/check`, task T-020, AT-01 to AT-05. It answers one
question: does this appliance accept this authorization at this time?

```
check verify --appliance <file> --authorization <file> [--now <seconds>]
```

| Flag | Content |
| --- | --- |
| `--appliance` | The appliance's configuration: the bytes of one record 10 (PROTOCOL.md section 10) |
| `--authorization` | The bytes of one signed authorization envelope (record 1), exactly as a scanner hands them over. How they sit in a QR symbol is not part of this interface; T-020 proves that |

### 3.1 Checks, in order

| Step | Check | Code |
| --- | --- | --- |
| 1 | The appliance file can be read, passes PROTOCOL.md's verification for record 10 (steps 1 to 3 and 8 to 13, limit 65536 bytes), its `role` is `SOURCE`, and `internal/crypto` accepts the public key of every `trusted` entry whose purpose is `authorization-signing` as a verification key (it refuses a point of small order) **(provisional)** | `CONFIG_INVALID` |
| 2 | `--now` is not given when the `environment` is `production` | `TEST_CLOCK_REFUSED` |
| 3 | The authorization passes PROTOCOL.md's verification for record 1, steps 1 to 14, limit 1024 bytes. The trusted keys are the appliance file's `trusted` entries whose purpose is `authorization-signing` **(provisional)**; an entry's `appliance_id` is the appliance its key belongs to | the code of the first contract step that fails |
| 4 | now ≥ `issued_at` **(provisional)** | `NOT_YET_VALID` |
| 5 | now < `expires_at` **(provisional)** | `EXPIRED` |

An authorization is therefore valid exactly when
`issued_at` ≤ now < `expires_at`. **At now = `expires_at` it is expired.**
There is no tolerance for a difference between clocks **(provisional)**.

The program reads no more than one byte beyond a file's limit. An
authorization file that cannot be read is a fault, not a refusal.

### 3.2 Accepted

Exit status 0, and a line with exactly these members:

| Member | Value |
| --- | --- |
| `result` | `"accepted"` |
| `transfer_id` | text, the 36-character lowercase form |
| `issuer` | text |
| `route` | `"HIGH"` or `"LOW"` |
| `issued_at` | integer |
| `expires_at` | integer |
| `authorization_digest` | SHA-256 of the whole envelope, 64 lowercase hexadecimal characters |

The line carries no provenance.

### 3.3 What it does not do

- It stores nothing. The same authorization given twice is accepted twice.
  Replay and retry (AT-06, AT-07) are SOURCE's, and no test of this program
  asserts anything about them.
- It applies no release or route policy (D-13, D-14): a valid HIGH
  authorization and a valid LOW one are both accepted.

The program holds argument handling, file reading and output only.
Verification is a function in `internal/authorization/` that SOURCE (T-050)
calls too; review checks this.

### 3.4 What the ids look like

These follow from the rules above. They are examples, not the whole of any
test. Each rejection shows the accepted case first.

| Id | Case | Expected |
| --- | --- | --- |
| AT-01 | A well-formed authorization, trusted issuer, now inside its window | accepted, with its own fields and digest |
| AT-02 | A payload byte changed, signature kept | `BAD_SIGNATURE` |
| AT-02 | A byte appended, or the last byte removed | `MALFORMED` |
| AT-03 | Signature bytes changed, or signed by another key under the trusted `kid` | `BAD_SIGNATURE` |
| AT-04 | now = `expires_at` − 1 | accepted |
| AT-04 | now = `expires_at`, or later | `EXPIRED` |
| AT-04 | now = `issued_at` − 1 | `NOT_YET_VALID` |
| AT-05 | The signer's key is not trusted for `authorization-signing` | `UNTRUSTED_KEY` |
| AT-05 | The key is trusted, but for another appliance than the record's `issuer` | `ISSUER_MISMATCH` |

## 4. CDS adapter check program

`./integration/cds/check`, task T-030, AT-12 and AT-15. It drives the spool
client in `integration/cds/`: the real one, never `integration/cds/mock`.

The adapter treats a package as opaque bytes. It reads no record, verifies no
signature and uses no clock. Whether a package's contents are what its
manifest says is checked by gateways and receivers (T-070, T-080).

```
check submit  --spool <dir> --route <route> --transfer-id <id> --package <file>
              --size <bytes> --max-package-size <bytes>
check status  --spool <dir> --route <route> --transfer-id <id>
check receive --spool <dir> --dest <dir> --quarantine <dir> --max-package-size <bytes>
```

For `submit` and `status`, `--spool` is the ingress spool, the directory
`clapet-sim` is given with `--in source=`, which holds `route-high/` and
`route-low/`. For `receive` it is one egress spool, a directory given with
`--out`. A directory given by a flag may be reached through a symbolic link; a
flow directory may not be a link itself (section 4.2). The adapter creates none
of the directories it is given, nor a flow directory.

A **transfer id** here is the 36-character lowercase text form of a UUIDv7:
groups of 8, 4, 4, 4 and 12 hexadecimal digits joined by `-`, the third group
starting `7` and the fourth `8`, `9`, `a` or `b`.

### 4.1 Where the size limit is read **(provisional)**

The **configured limit** is `--max-package-size`. The adapter takes the limit
from its caller and from nowhere else: not from clapet's policy, the package,
an environment variable or a built-in default. SOURCE and the gateways must
pass their own record 10's `max_package_size` (key 5). No test of this program
can show that they do, and the plan covers it only in part:

| Whose limit | Where the plan judges an oversized package |
| --- | --- |
| SOURCE | AT-26 (T-050), section 10 |
| A gateway | AT-28 (T-070), section 6.6 |
| A receiver, which applies the limit itself (PROTOCOL.md) | AT-27 (T-080), section 7 |

An oversize case shows that the limit comes from record 10 only if that
record's `max_package_size` is below the parser ceiling.

A valid value is plain decimal from 1 to 67108864 (the parser ceiling). A
missing or invalid one is refused with `CONFIG_INVALID`. A package of exactly
the limit is within it; one byte more is over it.

clapet enforces its own flow's `max_size` as well. The two are meant to be
equal (ADR 0003, D-08 provisional); a test may set them differently to see
each one act.

### 4.2 `submit`

Checks, in order:

| Step | Check | Code |
| --- | --- | --- |
| 1 | `--max-package-size` is present and valid | `CONFIG_INVALID` |
| 2 | `--route` is exactly `HIGH` or `LOW` | `BAD_ROUTE` |
| 3 | `--transfer-id` is a transfer id | `BAD_TRANSFER_ID` |
| 4 | The route's flow directory, `<spool>/route-high` for HIGH and `<spool>/route-low` for LOW, exists and is itself a directory. A symbolic link there is not, whatever it points to. The two flows are apart (below) | `FLOW_UNAVAILABLE` |
| 5 | The flow directory holds no entry named `<id>.pkg`, of any type | `ALREADY_PENDING` |
| 6 | `--package` names an entry that is itself a regular file, not a link | `NOT_REGULAR` |
| 7 | The file is not empty | `PACKAGE_EMPTY` |
| 8 | The file is not over the configured limit | `PACKAGE_OVER_LIMIT` |
| 9 | The file's length is exactly `--size` | `SIZE_MISMATCH` |

**The two flows are apart** **(provisional**, requests/T-006.md, item 14**)**
when no name of one route is seen to lead to a directory of the other. A
route's names in the spool are its flow directory and that directory's `sent/`
and `rejected/`, and a name leads to a directory by a symbolic link or a mount.
With `route-high`, or `route-high/sent`, a symbolic link to `route-low`, what is
put in `route-low` also lies under a HIGH name, so a LOW `submit` is refused.
All of these hold:

- None of the other route's three names leads to the flow directory of the route
  asked for, nor to that directory's `sent/` or `rejected/`.
- None of the six names is a symbolic link that cannot be followed.
- For a LOW `submit` it does not matter which route holds the link:
  `route-low/sent` or `route-low/rejected` leading to a directory of the HIGH
  route is refused too.

A name that holds nothing is not a link and passes: it leads to no directory.
That is said of this check only. Step 4 still requires the flow directory of
the route asked for.

One case of a HIGH `submit` is not held to this code: where `route-high`'s own
`sent/` or `rejected/` is a symbolic link to the `sent/` or `rejected/`
directory of `route-low`, nothing is submitted, but the run may end as a fault
instead of a refusal.

Looking at where a name leads, a name inside the other flow directory among
them, opens, lists and changes nothing, and is not touching the other flow
directory. `status` does not make this check.

`--size` is the length the caller says the package has, in plain decimal.
Anything else is a usage error. A missing or unreadable package file is a
fault, not a refusal.

A refused `submit` leaves the spool as it found it. For a package file that
does not change while the program runs, it also creates, changes and removes
nothing in the spool at any moment, not even a temporary file. If the file
changes while it is being copied so that steps 7 to 9 would no longer pass on
the bytes read, the adapter removes its temporary file and refuses with that
step's code.

On success the adapter writes the bytes to a temporary file in the same flow
directory (a name starting `.` or ending `.tmp`), syncs it, renames it to
`<id>.pkg` and syncs the directory. The name `<id>.pkg` is never created,
opened for writing or written in place: it appears only by that rename, with
the complete content. The adapter leaves no other entry, and never touches
the other flow directory.

Exit status 0, line members: `status` `"PENDING"`, `transfer_id`, `flow`
(`"route-high"` or `"route-low"`) and `size` (integer, the length written).

The table above is complete: an entry `<id>.pkg` in `sent/` or `rejected/`
neither refuses a `submit` nor is changed by it **(provisional**,
requests/T-006.md, item 10**)**. Whether a transfer may be written again is
SOURCE's to judge (section 10.6). No test of this program depends on it.

### 4.3 `status`

Steps 2 to 4 of `submit` apply, with their codes, except that `status` does not
require the two flows to be apart **(provisional)**. Then the first row that
holds for the route's flow directory gives the status:

| `status` | Holds when |
| --- | --- |
| `TRANSFER_FAILED` | `rejected/<id>.pkg` exists, of any type |
| `PENDING` | `<id>.pkg` exists, of any type |
| `CDS_SUBMITTED` | `sent/<id>.pkg` is a regular file |
| `UNKNOWN` | none of the above |

Exit status 0, line members: `status` and `transfer_id`. `status` changes
nothing and reads only that flow directory.

`CDS_SUBMITTED` means the file reached clapet's `sent/` and nothing more. It
never means delivered, and no status says more than it.

### 4.4 `receive`

Checks on the whole run, in order. Each refusal is a `{"code":"<CODE>"}`
line, and nothing is read from the spool or moved.

| Step | Check | Code |
| --- | --- | --- |
| 1 | `--max-package-size` is present and valid | `CONFIG_INVALID` |
| 2 | `--spool` is an existing directory | `SPOOL_UNAVAILABLE` |
| 3 | `--dest` is an existing directory | `DEST_UNAVAILABLE` |
| 4 | `--quarantine` is an existing directory | `QUARANTINE_UNAVAILABLE` |
| 5 | The destination is not the spool, does not hold it and does not lie in it **(provisional)** | `DEST_UNAVAILABLE` |
| 6 | The quarantine directory is not the spool or the destination, holds neither and lies in neither **(provisional)** | `QUARANTINE_UNAVAILABLE` |

Steps 5 and 6 compare directories, not path text: links are followed, two names
are one directory if they have the same file identity (device and file number),
and a directory holds another if it is one of the directories above it. Without
step 5, a spool given as its own destination would make every package a
duplicate of itself, and the only copy would be removed.

Tests that expect a run to go past these steps put the three directories on one
file system.

Then the adapter takes every entry directly in the spool, in ascending byte
order of name. An entry whose name starts with `.` (which includes
`.partial`) or ends with `.tmp` is **ignored**: not read into the
destination, moved, removed or reported. Every other entry gets the first
outcome that holds:

| Outcome | Holds when |
| --- | --- |
| refused, `BAD_NAME` | the name is not `<transfer id>.pkg` |
| refused, `NOT_REGULAR` | the entry is not itself a regular file |
| refused, `PACKAGE_EMPTY` | it is empty |
| refused, `PACKAGE_OVER_LIMIT` | it is over the configured limit |
| duplicate | the destination holds that name as an entry that is itself a regular file with identical bytes |
| refused, `CONFLICT` | the destination holds that name as anything else |
| received | otherwise |

| Outcome | Effect |
| --- | --- |
| received | The file moves to `<dest>/<name>`. It appears there atomically and complete, replaces nothing, and leaves the spool. Nothing else is left in the destination |
| duplicate | The spool entry is removed. The destination is unchanged |
| refused | The entry itself, never what a link points to, moves to become an entry directly in the quarantine directory, under a name the program chooses, replacing nothing, with its content unchanged. Nothing is added to the destination |

An entry leaves the spool only once it is in the destination or the
quarantine directory, or as a duplicate.

When steps 1 to 6 pass, the line has exactly these members, each an array
that is present even when empty, sorted by `name` in ascending byte order:

| Member | Each element has exactly |
| --- | --- |
| `received` | `name`, `size` (integer) |
| `duplicates` | `name` |
| `refused` | `name`, `code` |

The exit status is 0 if `refused` is empty and 3 if it is not. A failure to
read or move a file is a fault, not a refusal. Tests use only names that are
valid UTF-8.

### 4.5 Running against clapet-sim

AT-12 and AT-15 run against the real `clapet-sim`; a test of this adapter
that does not is not evidence (CDS-INTEGRATION.md). Their self-tests run it too
(section 2.7).

- **Build** it inside the test with
  `make -C <root>/clapet BUILD=<new directory>`, adding `POLICY=<file>` for a
  test policy. Both paths are absolute. A test policy keeps the interfaces and
  flow names of `clapet/policy/example.toml` and may change a flow's limits.
- **Start** `<build>/clapet-sim --in source=<dir> --out high=<dir> --out low=<dir>`
  (with `--partial-timeout <seconds>` if wanted) in its own process group. It
  is ready when its standard output has shown a record whose message starts
  `ready` from each of `ingress:source`, `guard`, `egress:high` and
  `egress:low`. By then it has created the flow directories, with their `sent/`
  and `rejected/`, in the ingress spool. **Stop** it by killing the process
  group.
- **Wait** on its audit records or on file system events. A file may be
  released on the egress side before the ingress side has moved it to
  `sent/`, so wait for each thing itself. clapet's audit record named
  `delivered` says that clapet released a file into an egress spool. It is
  not delivery in this platform's sense, which only a valid signed receipt
  shows.
- A test that needs a transfer to be **incomplete** chooses a size and rate
  at which it cannot finish before the test's deadline, so that the result
  does not depend on timing.

### 4.6 What the ids look like

| Id | Case | Expected |
| --- | --- | --- |
| AT-12 | `submit` with a file shorter than `--size` | `SIZE_MISMATCH`; the spool is unchanged |
| AT-12 | `status` while nothing takes the file from the flow directory | `PENDING`, never `CDS_SUBMITTED` |
| AT-12 | `receive` with only temporary names and `.partial/` content in the egress spool | nothing received, nothing moved |
| AT-12 | clapet stopped while a transfer is incomplete, then `receive` | nothing received |
| AT-15 | `submit` of a file one byte over the limit | `PACKAGE_OVER_LIMIT`; the spool is unchanged |
| AT-15 | `submit` of a file exactly at the limit | `PENDING` |
| AT-15 | `receive` of a file one byte over the limit | `PACKAGE_OVER_LIMIT`; quarantined, not in the destination |
| AT-15 | clapet's flow limit below the adapter's, a file between them | `status` `TRANSFER_FAILED`; nothing at the egress spool |

## 5. Network programs and test mTLS

This section holds for the programs of sections 6 to 9, in addition to
section 2. Sections 5.1 and 5.2 are **(provisional)** as a whole, and their
TLS and certificate rules are cryptographic choices that need a person
(requests/T-005.md, items 1 and 2).

### 5.1 Connections

- **A server's address** is given to a client program as a URL flag:
  `https://<host>:<port>`, with at most a `/` after the port. User information,
  another path, a query or a fragment make it `CONFIG_INVALID`, as does another
  scheme. Tests pass `https://127.0.0.1:<port>`.
- A client program connects to that host and port and to nothing else. It uses
  no proxy and **never follows a redirect**.
- **TLS 1.3 only**, at both ends.
- **HTTP/1.1.** A client program works against a server that offers only
  `http/1.1` in ALPN. The judge's clients offer no other protocol. Every request
  with a body carries `Content-Length`.
- **The form of a request.** A client program sends no request but in this form
  **(provisional**: the points requests/T-005.md, item 23, marks so**)**:
  - Its target is in origin-form (RFC 9112, section 3.2.1): it begins with `/`,
    holds visible ASCII characters alone and no `#`, and each `%` in it is
    followed by two hexadecimal digits. It is never an absolute URI, a host and
    port, or `*`.
  - `Host`, `Content-Length`, `Transfer-Encoding` and `Trailer` fields are
    written by the program's HTTP transport alone, whatever their capitals: there
    is one `Host` field, naming the URL's host and port, no second spelling of
    any of these, no `Transfer-Encoding` and no `Trailer`.
  - It asks for no other protocol and no tunnel: no `Upgrade` field, no
    `upgrade` option in a `Connection` field, and its method is not `CONNECT`.
- **A client authenticates the server before it sends any HTTP byte**: the
  server's certificate chains to the certificate in `--server-ca`, is valid for
  the URL's host, is byte for byte the certificate in `--server-cert`, states the
  server authentication usage (below), **and** names the drop that the client's
  own route leads to (below). All five, on every connection, a resumed one
  included. A server that fails any of them is `SERVER_UNTRUSTED`.
- **A server authenticates the client in the handshake**: a client certificate
  is required, it chains to the certificate in `--client-ca`, it states the
  client authentication usage (below), and it is byte for byte one of the role
  certificates the server was given. Otherwise the handshake fails and no HTTP
  request is answered. The role is the one whose flag held that certificate;
  no name in it chooses a role. The drop a role certificate names (below) only
  decides whether the programs start with it.
- **A chain shows an issuer's signature.** A certificate that is both the
  configured authority and the one a peer presents, so that the chain is that
  certificate alone, is accepted only if it signed itself: its issuer is its
  subject, byte for byte, and its signature verifies under its own key.
  Otherwise it does not chain to the authority: at a client that is
  `SERVER_UNTRUSTED`, and a server's handshake fails
  **(provisional**, cryptographic: what shows that it signed itself;
  requests/T-005.md, item 23**)**.
- **A certificate states a usage** when its extended key usage extension lists
  it. One without that extension does not state it, and neither does one that
  lists any purpose (`anyExtendedKeyUsage`) without it. This is judged at the
  handshake, on the certificate that the peer presents as its own. Further
  usages beside the one required are allowed, the other side's among them
  **(provisional**, cryptographic; requests/T-005.md, item 23**)**.
- **An authority's usages.** No usage need be stated by a certificate
  authority's certificate. The Go library nevertheless applies the usages that
  an authority names to what it issued: a chain in which an authority has an
  extended key usage extension that lists neither the required usage nor any
  purpose is refused. So an authority limited to client authentication issues no
  server certificate that is accepted, and the reverse.
- **A client sends no HTTP byte to a server that does not ask for its
  certificate** in the handshake. That server fails none of the five checks
  above, so it is `SERVER_UNAVAILABLE` and not `SERVER_UNTRUSTED`
  **(provisional**, the code; requests/T-005.md, item 23**)**.
- **A client takes no `101` answer** (Switching Protocols), whether or not it
  has the upgrade fields: it closes the connection and uses nothing of the
  answer or of what follows it. The attempt counts as one with no complete
  answer, `SERVER_UNAVAILABLE`, and not as another status
  **(provisional**, the code; requests/T-005.md, item 23**)**.
- **Certificate validity times are judged by the system clock.** `--now` has no
  effect on TLS (this is an exception to section 2.5).
- There is no revocation. A certificate stops being accepted when it is no
  longer configured. How production certificates and keys are made, rotated and
  revoked is D-19, which is open.

#### How a certificate names its drop

**(provisional**, cryptographic: needs a person; requests/T-005.md,
item 21**.)** The owner requires that a drop's server certificate name its drop,
checked against the client's own route (requests/T-005.md, "Owner answers"). The
rule that meets this is the lead's. Its names are for synthetic certificates
only: `.invalid` names no real host (RFC 2606). How a production certificate
names a drop is part of D-19, which is open.

| Drop | Its name |
| --- | --- |
| HIGH-DROP | `high-drop.synthetic.invalid` |
| LOW-DROP | `low-drop.synthetic.invalid` |

| Client | The drop it requires |
| --- | --- |
| Gateway whose appliance `role` is `HIGH-GATEWAY` | HIGH-DROP |
| Gateway whose appliance `role` is `LOW-GATEWAY` | LOW-DROP |
| Promotion, at `--high-drop` | HIGH-DROP |
| CONTROL `sync`, at `--high-drop` | HIGH-DROP |

- These are all the clients of a drop among the programs of sections 6 to 9. A
  client added later follows the same rule.
- A client takes its drop from this table, by its own appliance record and
  command, and from nothing else: not the URL, a file of the server's, the
  certificate it is shown or an answer.
- A certificate **names** a drop when one of its DNS subject alternative names is
  that drop's name, exactly as written. A wildcard, other capitals, a final dot,
  the subject's common name or any other field does not count.
- A DNS name **covers** a drop's name when, in any capitals and with or without
  one final dot, it has as many labels as that name and each label matches the
  one in its place, where each `*` stands for any characters of one label, none
  included. So `*.synthetic.invalid` and `low-*.synthetic.invalid` cover
  LOW-DROP's name, and `*.invalid` covers neither drop's
  **(provisional**, cryptographic; requests/T-005.md, item 23**)**.
- A client refuses a certificate that does not name its drop. It also refuses one
  with a DNS name that covers the **other** drop's name, also when it names the
  client's drop too. Other DNS names are allowed.
- The rule comes on top of the other four checks: the very certificate in
  `--server-cert` is refused if its names are wrong. Like them it is judged
  before any HTTP byte is sent.
- **A receiver judges its own certificate by the same rule.** The drop is the one
  its appliance record's `role` names, `HIGH-DROP` or `LOW-DROP`, and nothing
  else says it. It starts only with a `--tls-cert` that names that drop and has
  no DNS name covering the other's; otherwise the start is `CONFIG_INVALID`
  (section 7.1).

The rule guards against a client that is given the other drop's URL and
certificate files, and against a receiver that is given the other drop's
identity. It does not help where a certificate was issued with the wrong drop's
name alone and the program given it takes itself for that drop, or where a
program takes its route from the wrong appliance record.

#### How a role certificate names its drop

**(provisional**, cryptographic: needs a person; requests/T-005.md,
item 25**.)** A client certificate is bound to the one drop it is a role at, and
carries that drop's name. As above, these names are for synthetic certificates
only; how a production certificate names a drop, and who may issue such a name,
is D-19, which is open.

| Drop | The name a role certificate carries |
| --- | --- |
| HIGH-DROP | `urn:stp:synthetic:drop:high` |
| LOW-DROP | `urn:stp:synthetic:drop:low` |

- A role certificate **names** a drop when its subject alternative name
  extension holds exactly one URI (`uniformResourceIdentifier`) and the bytes
  of that entry, as the certificate encodes them, are exactly that drop's name.
- Everything else names no drop and is refused: no URI; two or more URIs,
  whatever they are, the same one twice included; the other drop's name; and any
  other spelling, such as other capitals in any part, a percent-encoded
  character, an added `#`, `?`, `/` or space. The entry is compared before any
  parsing or rewriting of it as a URI.
- A DNS name, an IP address, the subject or any other field never names the
  drop of a role certificate, and none of them takes the URI's place.
- **A receiver** requires every role certificate it is given (`--gateway-cert`,
  `--management-cert`, and `--promotion-cert` at HIGH-DROP) to name its own
  drop, the one its appliance record's `role` names.
- **A client of a drop** requires its own `--client-cert` to name the drop that
  the table above gives for it: a gateway the drop of its appliance role,
  promotion and CONTROL `sync` HIGH-DROP. So the promotion identity, which runs
  beside LOW-DROP, names HIGH-DROP.
- The drop required comes from the same place as for a server's name, and from
  nothing in a certificate.
- Both are judged when the files are read (section 5.3), before the program
  listens or connects, and a certificate that does not name that drop makes the
  run `CONFIG_INVALID`. A client certificate is still accepted only byte for
  byte (above), so no connection can show a role certificate that was not
  judged.
- This adds a refusal and removes none. Chain, pin, usage and validity are
  judged as before.

The rule guards against a receiver that is given a role certificate of the other
drop, and against a client that is given the identity of the other drop, in any
process and on any host. It does not help where a certificate was issued with
the wrong drop's name, where one authority issues for both drops and is misused,
or where one private key is certified once for each drop and given to programs
of both. Whether each route needs an authority of its own is not decided here.

### 5.2 Certificates a test makes

Each test makes, at test time, with the standard library: ECDSA P-256 keys; a
self-signed CA, whose basic constraints say that it is one and whose key usage
is certificate signing; for each drop a server certificate whose subject
alternative names are the IP address `127.0.0.1` and, as a DNS name, that
drop's name (section 5.1), with the server authentication usage; and a client
certificate for each identity at each drop it is a role at, with the client
authentication usage and, as its only URI subject alternative name, that drop's
name for a role certificate (section 5.1) **(provisional**, cryptographic;
requests/T-005.md, item 25**)**. Every
certificate is valid from an hour before the time it is made to a day after,
and has its own key and serial number. One CA may issue them all, so that only
the exact certificate separates one identity from another. A program requires
nothing of a certificate that these certificates do not have.

A case about a certificate that must be refused changes only what it names: a
second CA issued it; or a server certificate has `127.0.0.2` as its only IP
address; or its validity ended before the case began; or it is a second client
certificate with the gateway certificate's subject and a key of its own; or a
server certificate's DNS names are the other drop's name, both drops' names, or
absent; or a client certificate's URI names are the other drop's, both drops',
absent, or its own drop's in other capitals.

### 5.3 Files

A flag below that names a file is followed by a path. A file that cannot be
read, or is not in its form, makes the run `CONFIG_INVALID`. All three forms
are **(provisional)** and a cryptographic choice (requests/T-005.md, item 3).

A program does not judge a configured certificate's issuer, host, validity or
usage when it reads the file, nor the drop name of a server certificate a
client pins. Section 5.1 judges them at each connection **(provisional**,
cryptographic; requests/T-005.md, item 2**)**. Five things are judged when the
files are read, and a file that fails one is not in its form:

- `--server-ca` and `--client-ca` hold a certificate authority's certificate:
  its basic constraints say so, and its key usage extension, if it has one,
  includes certificate signing. An extension that is there and names no usage at
  all does not include it. So a certificate that is no authority's is never its
  own issuer. A self-signed authority may also be the certificate a peer is
  pinned to (section 5.1, "A chain shows an issuer's signature")
  **(provisional**, cryptographic: when and how this is judged;
  requests/T-005.md, item 23**)**.
- A receiver's `--tls-cert` names its drop (section 5.1).
- No role certificate a receiver is given has the public key of its `--tls-cert`
  (section 7).
- Every role certificate a receiver is given names the receiver's drop (section
  5.1) **(provisional**, cryptographic; requests/T-005.md, item 25**)**.
- A client's `--client-cert` names the drop the client is for (section 5.1)
  **(provisional**, the same**)**.

| Flags | Content |
| --- | --- |
| `--server-ca`, `--server-cert`, `--client-ca`, `--client-cert`, `--tls-cert`, `--gateway-cert`, `--promotion-cert`, `--management-cert` | One PEM `CERTIFICATE` block and nothing but white space around it |
| `--client-key`, `--tls-key` | One PEM `PRIVATE KEY` block (PKCS#8), the key of the certificate it goes with |
| `--signing-key` | Exactly 32 bytes: the raw Ed25519 private key seed (RFC 8032), the form `internal/crypto` takes |

### 5.4 The appliance file

`--appliance` is the bytes of one record 10, as in section 3. Each program of
sections 6 to 9 reads it first, and the whole run is `CONFIG_INVALID` unless:

- it passes PROTOCOL.md's verification for record 10 (steps 1 to 3 and 8 to 13,
  limit 65536 bytes);
- its `role` is one the program's section names;
- `internal/crypto` accepts, as a verification key, the public key of every
  `trusted` entry, and of every own key, whose purpose the program verifies
  signatures with **(provisional**, cryptographic; requests/T-005.md,
  item 4**)**;
- where the program signs, the key in `--signing-key` is one of the record's own
  `keys` of the purpose the section names.

A program takes the keys it trusts from this record and from nowhere else. The
published golden-vector keys are never among them (section 2.6).

### 5.5 Messages and refusals

- **An HTTP answer that carries JSON** has the content type `application/json`
  and a body that is one object with exactly the members listed, each once. An
  answer to an upload is at most 4096 bytes.
- **Digests** are 64 lowercase hexadecimal characters. `package_digest` is the
  SHA-256 of the whole package file.
- **Checks on a whole run** come in the order its section lists. A run that one
  of them refuses prints `{"code":"<CODE>"}` and exits 3, having opened no
  connection and changed nothing.
- **Where this file has the judge kill a program**, that death is expected; a
  race report on standard error still fails the test.
- **Arrays** in an output line are present even when empty, and are sorted in
  ascending byte order of their first member unless the section says otherwise.
- **`acknowledged`, `RECEIVED` and `COLLECTED` in an answer** say what an
  authenticated peer replied. None of them means delivered. Only a valid signed
  receipt shows that a transfer was collected (section 9).

## 6. Gateway

`./cmd/gateway`, task T-070, AT-09, AT-11, AT-16, AT-17, AT-28. It takes packages from
its CDS spool, verifies them, queues them and uploads them to one receiver.

```
gateway run-once --appliance <file> --spool <dir> --state <dir> --receiver <url>
                 --server-ca <file> --server-cert <file> --client-cert <file>
                 --client-key <file> [--now <seconds>] [--crash-at <point>]
gateway status   --appliance <file> --state <dir>
```

| Flag | Content |
| --- | --- |
| `--appliance` | Record 10 with `role` `HIGH-GATEWAY` or `LOW-GATEWAY`. **The role is the gateway's route**; no flag or answer changes it. `max_package_size` is the configured limit it hands to the CDS adapter (section 4.1). Signatures verified with the `manifest-signing` entries of `trusted` |
| `--spool` | One CDS egress spool, a directory `clapet-sim` is given with `--out` |
| `--state` | A directory the gateway owns: its queue, its quarantine and its records. Empty before the first run. Its layout is not part of this interface, and a test changes nothing in it |

Tests pass a spool and a state directory on one file system, neither inside the
other. Service mode is not part of this interface.

AT-09, AT-11, AT-16, AT-17 and AT-28 are level L3 (PROCESS.md section 10): in their
cases a package reaches the spool through the real `clapet-sim` of section 4.5,
from a flow directory the judge writes. Only what `clapet-sim` would not release
is put in the spool directly.

While it runs, `clapet-sim` remembers what it released under each transfer id,
and drops other content under that id, also after the file has left the egress
spool (its record says `different_content_after_delivery`). So a test that sends
other bytes under an id already released, such as the unchanged package after a
corrupted one, first stops `clapet-sim` and starts it again, once the gateway has
taken the earlier file from the spool.

### 6.1 Checks on the whole run

| Step | Check | Code |
| --- | --- | --- |
| 1 | The appliance file (section 5.4), the URL and the certificate and key files | `CONFIG_INVALID` |
| 2 | `--now` is not given when the `environment` is `production` | `TEST_CLOCK_REFUSED` |
| 3 | `--crash-at` is not given when the `environment` is `production` | `TEST_HOOK_REFUSED` |
| 4 | `--spool` is an existing directory | `SPOOL_UNAVAILABLE` |
| 5 | `--state` is an existing directory | `STATE_UNAVAILABLE` |

`status` takes step 1 for the appliance file alone, then step 5.

### 6.2 Intake

A run first takes in every entry of the spool, then uploads. Entries whose name
starts with `.` or ends with `.tmp` are ignored, as in section 4.4. Every other
entry, in ascending byte order of name, is checked in this order, and the first
check that fails gives its code:

| Step | Check | Code |
| --- | --- | --- |
| 1 | The name is `<transfer id>.pkg` | `BAD_NAME` |
| 2 | The entry is itself a regular file | `NOT_REGULAR` |
| 3 | It is not empty | `PACKAGE_EMPTY` |
| 4 | It is not over the configured limit | `PACKAGE_OVER_LIMIT` |
| 5 | It passes PROTOCOL.md's verification for record 4, manifest included | the contract's code |
| 6 | The manifest's `transfer_id` is the one in the name | `ID_MISMATCH` |
| 7 | The manifest's `route` is the gateway's | `WRONG_ROUTE` |
| 8 | No package with this id and **different** bytes is queued, acknowledged or held | `CONFLICT` |

- **An entry that fails** is quarantined: its content, never what a link points
  to, is kept unchanged in the state directory, replacing nothing. No run ever
  uploads it. It plays no part in step 8, so a good package under the same id is
  still accepted.
- **An entry that passes** and has the bytes of a package already queued,
  acknowledged or held is a **duplicate**: it leaves the spool and nothing else
  changes.
- **Any other entry that passes** is queued.

An entry leaves the spool only once it is durably in the state directory, or as
a duplicate. No package is uploaded before it is durably recorded as queued.

### 6.3 Upload

Each queued package, those left from earlier runs included, gets **exactly one
attempt a run**, in ascending order of transfer id:

```
POST <receiver>/v1/ingest/direct
Content-Type: application/octet-stream
Content-Length: <length>
```

The body is the package, byte for byte as it was taken from the spool. A queued
file that no longer holds those bytes is quarantined, not sent (review checks
this: no test can change the state directory). The first row that holds decides
**(provisional**, requests/T-005.md, item 5**)**:

| The attempt | Effect | Code |
| --- | --- | --- |
| The server shows a certificate that fails section 5.1. Nothing of the request is sent | stays queued | `SERVER_UNTRUSTED` |
| No complete answer: no connection, a failed handshake, a connection closed early, a time limit; also a server that asks for no client certificate, and a `101` answer (section 5.1, **provisional**, requests/T-005.md, item 23) | stays queued | `SERVER_UNAVAILABLE` |
| Status 200, members `result` (`"COLLECTED"` or `"DUPLICATE"`), `transfer_id`, `package_digest`, both matching what was sent | **acknowledged**: no run sends it again | |
| Status 409, members `result` (`"QUARANTINED"`), `transfer_id`, `package_digest`, `code` (`"CONFLICT"` or `"INCONSISTENT"`), id and digest matching | **held**: kept, and no run sends it again | the answer's `code` |
| Anything else: another status but `101`, a redirect, a body that is not exactly one of the two above | stays queued | `NOT_ACKNOWLEDGED` |

An answer acknowledges or holds only if it is also as section 5.5 says: the
content type `application/json`, at most 4096 bytes. Without either it is
"anything else" **(provisional**, item 5**)**.

A gateway never discards a package it has queued on the strength of any other
answer. It cannot verify a receipt (record 10 gives it no key to), so an
acknowledgement is the receiver's word over mTLS and nothing more.

### 6.4 Output

`run-once`, once the checks of section 6.1 pass, has exactly these members:

| Member | Each element has exactly | Holds |
| --- | --- | --- |
| `received` | `transfer_id`, `package_digest` | queued by this run |
| `duplicates` | `name` | duplicates this run removed |
| `quarantined` | `name`, `code` | quarantined by this run |
| `acknowledged` | `transfer_id`, `package_digest`, `result` | acknowledged by this run; `result` as answered |
| `held` | `transfer_id`, `package_digest`, `code` | held by this run |
| `pending` | `transfer_id`, `package_digest`, `code` | still queued when the run ends, with the code of its attempt |

The exit status is 3 if `quarantined` or `held` is not empty, and 0 otherwise: a
package that is only pending is not refused.

`status` changes nothing and prints, with exit status 0, exactly the members
`queued` and `acknowledged` (elements: `transfer_id`, `package_digest`), `held`
(`transfer_id`, `package_digest`, `code`) and `quarantined` (`name`, `code`),
for everything the state directory records. A transfer id is in at most one of
the first three.

### 6.5 Crash points

AT-17 kills the gateway and runs it again. **(provisional**, requests/T-005.md,
item 6**.)** With `--crash-at <point>`, the first time the run reaches that
point it sends `SIGKILL` to its own process and does nothing more: no output, no
deferred function, no further write. For such a run, death by `SIGKILL` is the
only expected end when the point is reached (an exception to section 2.3). A run
that never reaches its point behaves as without the flag. A value not in this
table is a usage error.

| Point | Reached when | What the judge finds after the kill |
| --- | --- | --- |
| `taken` | An entry has left the spool for the state directory and is not yet recorded as queued or quarantined | The spool lacks it; `status` lists it nowhere; no request was sent |
| `queued` | A package is durably recorded as queued and no attempt to upload it has begun | The spool lacks it; `status` lists it in `queued`; no request was sent |
| `quarantined` | A refused entry is durably recorded as quarantined | The spool lacks it; `status` lists it in `quarantined`; no request was sent |
| `upload-answered` | An acknowledgement has been read and is not yet recorded | One request arrived; `status` lists the package in `queued` |
| `ack-recorded` | An acknowledgement is durably recorded | One request arrived; `status` lists it in `acknowledged` |

A test using `--crash-at` puts one entry in the spool. The judge also kills the
gateway's process group at points it can see for itself, with no flag: while its
receiver is still reading the request's body, and while its receiver has read
the whole request and not answered. After either, `status` lists the package in
`queued`.

**After any of these kills**, a run with the same flags but no `--crash-at` ends
as an undisturbed run would: nothing is lost, nothing is quarantined that would
not have been, and a package that passes intake ends acknowledged. What a
recovering run finds taken in but unrecorded it checks as in section 6.2 and
reports as its own. The
requests that arrived in all, over both runs:

| Killed at | Requests in all |
| --- | --- |
| `taken`, `queued` | 1 |
| `quarantined` | 0 |
| `upload-answered`, or during a request | 2: the one whose answer was never recorded, then one more, which a receiver that stored the first answers `DUPLICATE` |
| `ack-recorded` | 1 |

A run after that sends nothing. **A gateway sends a package again only when it
holds no record of an answer.** One that dies between the answer and its record
cannot know the package arrived, so the receiver, to which the transfer id is
the idempotency key, is what stores it once.

### 6.6 What the ids look like

| Id | Case | Expected |
| --- | --- | --- |
| AT-09 | A LOW package in a HIGH gateway's spool, and a HIGH package in a LOW gateway's | `WRONG_ROUTE`; no request, in this run or the next |
| AT-09 | A package whose name carries another id than its manifest | `ID_MISMATCH`; no request |
| AT-11 | One byte of the ciphertext changed | `INCONSISTENT`; no request; the unchanged package, sent through a `clapet-sim` started again (above), is then queued and sent |
| AT-11 | A byte of the manifest's signature changed | `BAD_SIGNATURE`; no request |
| AT-16 | The receiver closes every connection, or answers 503 | pending (`SERVER_UNAVAILABLE`, `NOT_ACKNOWLEDGED`); sent once when it answers again, with the spool empty meanwhile |
| AT-16 | The server shows a certificate that chains to the CA but is not `--server-cert` | pending, `SERVER_UNTRUSTED`; no request arrives |
| AT-16 | The server shows the very certificate in `--server-cert`, but `--server-ca` did not issue it, or it is not valid for `127.0.0.1`, or it has expired (also with a `--now` inside its validity) | pending, `SERVER_UNTRUSTED`; no request arrives |
| AT-16 | At a HIGH gateway and at a LOW gateway: the very certificate in `--server-cert`, issued by `--server-ca`, valid for `127.0.0.1` and current, that names the other drop and not the gateway's, names both drops, or names neither **(provisional**, item 21**)** | pending, `SERVER_UNTRUSTED`; no request arrives; the right server then gets the package |
| AT-16 | The server offers at most TLS 1.2 | pending, `SERVER_UNAVAILABLE`; no request arrives |
| AT-16 | At a HIGH gateway and at a LOW gateway: a `--client-cert`, otherwise good, that names the other drop, both drops, none, or its drop in other capitals **(provisional**, item 25**)** | `CONFIG_INVALID`; no connection; the state is unchanged |
| AT-16 | A redirect to a second server | pending, `NOT_ACKNOWLEDGED`; the second server gets nothing |
| AT-16 | Status 200 with another `package_digest`, another `transfer_id`, the `result` `"RECEIVED"`, an added member, a body that is not JSON, or the content type `text/plain`; status 202 or 204 | pending, `NOT_ACKNOWLEDGED`; the next run sends the same bytes again, and an exact answer then acknowledges them |
| AT-16 | Status 409 with another `package_digest` or `transfer_id`, the `code` `"WRONG_ROUTE"`, or a body that is not JSON | pending, `NOT_ACKNOWLEDGED`; sent again |
| AT-16 | An exact 409 answer, once with `CONFLICT` and once with `INCONSISTENT` | held with that code; exit status 3; no later run sends it |
| AT-17 | Each kill of section 6.5 | the table there |
| AT-28 | At a HIGH and at a LOW gateway, `max_package_size` below the parser ceiling: a package of the gateway's route exactly at the limit | queued and acknowledged |
| AT-28 | At each: a package one byte over the limit, and one twenty times the limit, released by a `clapet-sim` whose own `max_size` allows them | `PACKAGE_OVER_LIMIT`, exit status 3; no request, in this run or the next; `status` lists it in `quarantined`; released into the spool again it is quarantined again; a package within the limit under that id is then queued and sent |
| AT-28 | At each, over the limit and also: a manifest with a changed signature; a package of the other route; a name with another transfer id; bytes that are no package | `PACKAGE_OVER_LIMIT`; no request |
| AT-28 | A package over the limit taken in while the receiver is away | `PACKAGE_OVER_LIMIT`; only the package within the limit is sent when the receiver is back |
| AT-28 | A gateway with a larger `max_package_size`: a package one byte over the smaller limit, one exactly at its own and one a byte over its own | acknowledged, acknowledged, `PACKAGE_OVER_LIMIT` |

## 7. Receiver

`./cmd/receiver`, task T-080, AT-13, AT-14, AT-27, AT-29, AT-30. It is HIGH-DROP or LOW-DROP,
by its appliance file. It is a server and connects to nothing.

```
receiver serve --appliance <file> --signing-key <file> --state <dir>
               --listen <address> --tls-cert <file> --tls-key <file>
               --client-ca <file> --gateway-cert <file> --management-cert <file>
               [--promotion-cert <file>] [--promotion-outbox <dir>]
               [--now <seconds>]
```

| Flag | Content |
| --- | --- |
| `--appliance` | Record 10 with `role` `HIGH-DROP` or `LOW-DROP`. Packages are verified with its `manifest-signing` entries; HIGH-DROP verifies bundles with its `receipt-signing-low` and `promotion-signing` entries too |
| `--signing-key` | The receipt key: purpose `receipt-signing-high` for HIGH-DROP, `receipt-signing-low` for LOW-DROP |
| `--state` | A directory the receiver owns. Empty before the first start |
| `--listen` | `127.0.0.1:<port>` in tests; port `0` lets the system choose |
| `--gateway-cert`, `--management-cert` | The client certificates of those two identities |
| `--promotion-cert` | The client certificate of LOW-DROP's promotion identity. Required for HIGH-DROP, not accepted for LOW-DROP |
| `--promotion-outbox` | Where LOW-DROP leaves collected packages for promotion (section 7.6). Required for LOW-DROP, not accepted for HIGH-DROP |
| `--now` | The time written as `received_at` |

The role certificates have different public keys, and none of them has the
public key of the certificate in `--tls-cert`. Each names the receiver's drop
(section 5.1) **(provisional**, requests/T-005.md, item 25**)**.

### 7.1 Starting and stopping

| Step | Check | Code |
| --- | --- | --- |
| 1 | The appliance file (section 5.4), the signing key, the certificate and key files (section 5.3), the address, the flags the role requires and refuses, role keys distinct from each other and from the `--tls-cert` key, a `--tls-cert` that names the role's drop and role certificates that each name it too (section 5.1) | `CONFIG_INVALID` |
| 2 | `--now` is not given when the `environment` is `production` | `TEST_CLOCK_REFUSED` |
| 3 | `--state` is an existing directory | `STATE_UNAVAILABLE` |
| 4 | For LOW-DROP, `--promotion-outbox` is an existing directory | `OUTBOX_UNAVAILABLE` |

A refused start prints its line and exits 3 without having listened. Otherwise,
once it is listening, the receiver prints its readiness line (section 2.4) with
exactly the members `ready` (true) and `address` (the `127.0.0.1:<port>` it
listens on), prints nothing more on standard output, and exits 0 on `SIGTERM`.
Tests allow 60 seconds for the readiness line, for each answer, and for the exit
after `SIGTERM`.

### 7.2 Offline storage

**(provisional**, requests/T-005.md, item 7**.)** Everything the receiver must
remember is in files under `--state` (and in the outbox). It uses no database
server, no other storage and no network service, so it runs in the gate's
container. The layout under `--state` is not part of this interface. A
production deployment may keep its records elsewhere; that is not judged here,
and the processing above storage is the same code (review checks this).

**Everything an answer reports is durably stored before the answer is sent.** A
receiver killed with `SIGKILL` at any moment after an answer, and started again
with the same flags, serves the same receipts and treats the same package as
collected. One killed while a body is arriving holds nothing of it as collected,
and accepts the whole package afterwards.

### 7.3 Who may ask what

**(provisional**, requests/T-005.md, item 8**.)**

| Certificate | May ask, and nothing else |
| --- | --- |
| gateway | `POST /v1/ingest/direct` |
| promotion (HIGH-DROP only) | `POST /v1/ingest/promotion` |
| management | `GET /v1/receipts` and `GET /v1/receipts/<transfer id>` |

Every other request from an accepted certificate is answered 403,
`{"code":"FORBIDDEN"}`, before any other check: another method, another path, a
query, a trailing slash, a path that only becomes one of these when cleaned, an
id not in its 36-character form (section 4: lowercase), and `OPTIONS *` (which Go's server answers by
itself unless told not to). Nothing is stored, changed or disclosed, and nothing
is redirected. For `HEAD`, only the status is judged. **No identity here can
read a package.** Package retrieval, the event stream and a health endpoint are
not part of this interface. A person on the drop's host takes a collected
package out with the offline command of section 12, which adds nothing to what
this server answers **(provisional**, requests/T-150.md**)**.

### 7.4 `POST /v1/ingest/direct`

Checks, in order. The first that fails answers with its status and
`{"code":"<CODE>"}`, except where the table of quarantines below says otherwise.

| Step | Check | Status | Code |
| --- | --- | --- | --- |
| 1 | The request declares a `Content-Length` | 411 | `LENGTH_REQUIRED` |
| 2 | `Content-Type` is `application/octet-stream` and there is no `Content-Encoding` | 415 | `UNSUPPORTED_MEDIA_TYPE` |
| 3 | The length is at most the parser ceiling, 67108864. Answered without waiting for the body | 413 | `TOO_LARGE` |
| 4 | The whole body arrives. A test sends less and closes its side for writing | 400 | `INCOMPLETE` |
| 5 | The body passes PROTOCOL.md's verification for record 4, manifest included | 422 | the contract's code |
| 6 | The manifest's `route` is what this receiver collects | 422 | `WRONG_ROUTE` |
| 7 | The package is not over `max_package_size` | 413 | `PACKAGE_OVER_LIMIT` |
| 8 | No package with this id and **different** bytes is collected | 409 | `CONFLICT` |

A package that passes is a **duplicate** if these very bytes are already
collected under its id, and is **collected** otherwise.

A package is **quarantined**, and only then does a failed one get a receipt, in
two cases:

- step 8 fails (`CONFLICT`); or
- step 5 fails with `INCONSISTENT` because the ciphertext's length or digest is
  not the one in a manifest that itself passed every step, **and** steps 6 and 7
  would pass. If either would not, the answer is the plain refusal
  `INCONSISTENT`.

| Outcome | Answer | The receiver |
| --- | --- | --- |
| collected | 200: `result` `"COLLECTED"`, `transfer_id`, `package_digest` | stores the package; signs a `COLLECTED` receipt; LOW-DROP fills the outbox |
| duplicate | 200: `result` `"DUPLICATE"`, `transfer_id`, `package_digest` | stores nothing again; signs a `DUPLICATE` receipt; LOW-DROP sees that the outbox entry is there |
| quarantined | 409: `result` `"QUARANTINED"`, `transfer_id`, `package_digest`, `code` | holds the package apart, never as collected; signs a `QUARANTINED` receipt whose `reason` is the code; leaves what is collected as it was; adds nothing to the outbox |
| refused | the step's status: `code` | stores no package and signs no receipt |

- **There is at most one `COLLECTED` receipt for a transfer id, ever**, across
  restarts and concurrent requests, and every collected package has it.
- Each answered duplicate leaves at least one `DUPLICATE` receipt.
- A quarantined or refused package never claims its id: a good package for that
  id is collected afterwards.
- A fault of the receiver's own answers with a 5xx status and claims nothing.
- **Over the limit, or on the wrong route, nothing is kept**: no package, no
  receipt **(provisional**, requests/T-005.md, item 9**)**. A receipt for the
  wrong route could not even be written (record 7's rules).

### 7.5 Receipts

A receipt is a signed record 7: `receiver` is the appliance's id; `collection`
is `HIGH` for HIGH-DROP and `LOW` for LOW-DROP; `ingest` is `DIRECT`, or
`PROMOTED` for what arrived as a bundle; `transfer_id`, `original_route`,
`authorization_digest` and `ciphertext_digest` come from the manifest;
`manifest_digest` is the digest of the signed manifest; `received_at` is the
time of the check; `promotion_digest` is there exactly when `PROMOTED`, `reason`
exactly when `QUARANTINED`.

`GET /v1/receipts` answers 200 with exactly the member `receipts`: an array of
every receipt this receiver has signed, in the order signed, each the whole
envelope in base64 (RFC 4648 section 4, padded).
`GET /v1/receipts/<transfer id>` answers the same for one id, with an empty
array for an id it has none for. A receipt this receiver was only sent, inside a
bundle, is not listed. Paging is not fixed, and no test has a receiver sign more
than 1000 receipts. Section 9.2 says what a long history does to CONTROL.

### 7.6 The promotion outbox (LOW-DROP)

**(provisional**, requests/T-005.md, item 10**.)** For each package it collects,
LOW-DROP makes the directory `<outbox>/<transfer id>.promote`, holding exactly
two regular files:

| File | Content |
| --- | --- |
| `package.pkg` | The collected package, byte for byte |
| `receipt.cose` | Its `COLLECTED` receipt, the whole envelope |

The directory appears complete, by one rename from a name that starts with `.`.
It is there before a `COLLECTED` or `DUPLICATE` answer for that package is sent,
so a repeated upload also repairs an entry that a kill left unmade. The receiver
never changes or removes an entry, and puts nothing else in the outbox but
temporary names, none of which stays after an answer when no other request is in
progress. Whether an entry is promoted is the promotion program's check.

### 7.7 `POST /v1/ingest/promotion` (HIGH-DROP)

| Step | Check | Status | Code |
| --- | --- | --- | --- |
| 1 | The request declares a `Content-Length` | 411 | `LENGTH_REQUIRED` |
| 2 | `Content-Type` is `application/cbor` and there is no `Content-Encoding` | 415 | `UNSUPPORTED_MEDIA_TYPE` |
| 3 | The length is at most 67110924 (section 8.1). Answered without waiting for the body | 413 | `TOO_LARGE` |
| 4 | The whole body arrives | 400 | `INCOMPLETE` |
| 5 | The body is a bundle (section 8.1) | 422 | `BAD_BUNDLE` |
| 6 | PROTOCOL.md section 8a, P1 to P9, in order, with `local_appliance` this appliance's id | 422 | that step's code |
| 7 | The manifest's `recipients` include `HIGH` **(provisional**, item 11**)** | 422 | `NOT_ELIGIBLE` |
| 8 | The package is not over `max_package_size` | 413 | `PACKAGE_OVER_LIMIT` |

A refused bundle is not stored and gets no HIGH receipt, whatever the step: a
changed ciphertext is a refusal here, not a quarantine. A bundle that passes is
collected, a duplicate or quarantined (`CONFLICT`) as in section 7.4, judged on
the package's id and bytes, with a HIGH receipt that says `PROMOTED`, original
route `LOW`, and the digest of the promotion envelope.

**All three are answered alike** **(provisional**, requests/T-005.md,
item 12**)**: 200, exactly `result` `"RECEIVED"`, `transfer_id`,
`package_digest`. LOW learns nothing of what HIGH holds. No time check, replay
check or promotion policy beyond the table is fixed here (D-13 is open).

### 7.8 What the ids look like

| Id | Case | Expected |
| --- | --- | --- |
| AT-13 | The same package twice, also after a restart, and twice at once | one `COLLECTED`, then `DUPLICATE`; one `COLLECTED` receipt; one outbox entry |
| AT-13 | Killed after the answer, restarted, sent again | the receipt is served; `DUPLICATE` |
| AT-14 | A second, validly signed package with other bytes under a collected id | 409 `CONFLICT`; a `QUARANTINED` receipt; the first package, its receipt and its outbox entry unchanged |
| AT-14 | Two different packages under a new id at once | exactly one `COLLECTED`; the other `CONFLICT` |
| AT-14 | At each drop, packages of its route: one with a byte of the manifest's signature changed; one signed by a key that is not in `trusted`; one signed by a trusted `manifest-signing` key whose appliance is not the manifest's `source` | 422 `BAD_SIGNATURE`, `UNTRUSTED_KEY`, `ISSUER_MISMATCH`; no receipt, no outbox entry; a good package under that id is then `COLLECTED` |
| AT-14 | At HIGH-DROP, a manifest signed by a key it trusts only as `promotion-signing`, and one by a key it trusts only as `receipt-signing-low`, each naming that key's appliance as `source` | 422 `UNTRUSTED_KEY`; no receipt; a good package under that id is then `COLLECTED` |
| AT-14 | At each drop, a validly signed manifest with `route` `HIGH` and `recipients` `["HIGH", "LOW"]` | 422 `INCONSISTENT`; no receipt, no outbox entry; a good package under that id is then `COLLECTED` |
| AT-14 | A good `HIGH` package sent to LOW-DROP; good `LOW` packages sent to HIGH-DROP by `/v1/ingest/direct`, one with `recipients` `["LOW"]` and one with `["HIGH", "LOW"]`; each sent twice | 422 `WRONG_ROUTE` both times; no receipt, no outbox entry; a package of the drop's route under that id is then `COLLECTED` |
| AT-14 | At each drop, a package of the other route, and one of its own route over `max_package_size`, set below the ceiling, each with a ciphertext that does not match its manifest | 422 `INCONSISTENT`; no receipt, no outbox entry; a good package under that id is then `COLLECTED` |
| AT-14 | At each drop, after a package is collected, others under its id: one with a changed signature, and a good one of the other route | 422 `BAD_SIGNATURE` and `WRONG_ROUTE`, not `CONFLICT`; no receipt for either; the first package's `COLLECTED` receipt and outbox entry are unchanged, and sent again it is `DUPLICATE` |
| AT-14 | At each drop, a receiver started with one role certificate, otherwise good, that names the other drop, both drops, none, or its drop in other capitals: each of `--gateway-cert` and `--management-cert`, and `--promotion-cert` at HIGH-DROP **(provisional**, item 25**)** | `CONFIG_INVALID`; no readiness line; the state is unchanged; started again with good certificates, it collects a package |
| AT-14 | After a package is collected, a second one with other bytes under its id, a package under a new id, and both receipt requests, each tried by a client with no certificate; with a certificate `--client-ca` issued that has the gateway certificate's subject and is no role certificate; and with the role certificate that may ask, offering at most TLS 1.2 | no HTTP answer; receipts and outbox as before; the right certificates then get `CONFLICT`, `COLLECTED` and the receipts |
| AT-14 | A receiver started with a `--gateway-cert` that its `--client-ca` did not issue, and one started with an expired `--gateway-cert` (also with a `--now` inside its validity); the client shows that very certificate | the receiver starts (section 5.3); no HTTP answer; no receipt; started again with a good certificate, it collects the package |
| AT-27 | A package one byte over `max_package_size`, set below the ceiling | `PACKAGE_OVER_LIMIT`; no receipt, no outbox entry; one exactly at the limit is collected |
| AT-27 | A `Content-Length` over the ceiling | `TOO_LARGE` |
| AT-27 | A package cut short, sent whole as it is | `MALFORMED`; no receipt |
| AT-27 | A body that stops before its declared length, or the receiver killed while it arrives | `INCOMPLETE` where there is an answer; no receipt; the whole package is then `COLLECTED` |
| AT-27 | A ciphertext that does not match its signed manifest | 409 `INCONSISTENT`; only a `QUARANTINED` receipt; the good package is then `COLLECTED` |
| AT-27 | A bundle body that stops before its declared length | `INCOMPLETE`; no HIGH receipt |
| AT-27 | A truncated bundle sent whole as it is | `BAD_BUNDLE`; no HIGH receipt |
| AT-27 | A good bundle whose package is over HIGH-DROP's `max_package_size` | `PACKAGE_OVER_LIMIT`; no HIGH receipt |
| AT-29 | At each drop, with the gateway certificate: `GET /v1/receipts`, `GET /v1/receipts/<id>` of a collected id, and `POST /v1/ingest/promotion` with a bundle HIGH-DROP would take | 403 `FORBIDDEN` |
| AT-29 | At each drop, with the management certificate: `POST /v1/ingest/direct` with a package the drop would collect, and `POST /v1/ingest/promotion` with such a bundle | 403; the gateway then has that package collected |
| AT-29 | At HIGH-DROP, with the promotion certificate: `POST /v1/ingest/direct` with a package the drop would collect, `GET /v1/receipts` and `GET /v1/receipts/<id>` | 403; the promotion identity reaches only its endpoint, where the bundle is then `RECEIVED` |
| AT-29 | Each identity, its own request with a body that would be taken, written otherwise: another method (`HEAD` too); a query, also an empty one; a trailing slash; a path that only becomes the endpoint when cleaned (a doubled slash, a `.` or a `..` segment). For one id's receipts also the id in capitals, without hyphens, and 36 characters that are no id | 403 |
| AT-29 | Each identity: `/`, `/v1`, `/v1/ingest`, `/v1/packages`, `/v1/packages/<id>`, `/v1/health` and `OPTIONS *` | 403 |
| AT-29 | The gateway at the promotion endpoint, and management at the direct one: no declared length (a chunked body), another content type, and a declared length over the ceiling with no body sent | 403, not 411, 415 or 413, answered without waiting for a body |
| AT-30 | At HIGH-DROP, a bundle of a `LOW` package for `HIGH` and `LOW`, once with a `COLLECTED` and once with a `DUPLICATE` LOW receipt | 200 `RECEIVED`, with its HIGH receipt |
| AT-30 | P1: a manifest with a changed signature; a changed ciphertext; a manifest signed by a key that is not trusted; a package cut short | 422 `BAD_SIGNATURE`, `INCONSISTENT`, `UNTRUSTED_KEY`, `MALFORMED` |
| AT-30 | P2, the LOW receipt: a changed signature; signed by a key that is not trusted; signed by the trusted promotion key; naming another appliance as `receiver`; a `HIGH` collection signed with HIGH-DROP's own receipt key | `BAD_SIGNATURE`, `UNTRUSTED_KEY`, `UNTRUSTED_KEY`, `ISSUER_MISMATCH`, `UNTRUSTED_KEY` |
| AT-30 | P3, the promotion: a changed signature; signed by a key that is not trusted; signed by the trusted LOW receipt key; naming another appliance as `promoter`; `mode` `MANUAL` with no `approver` | `BAD_SIGNATURE`, `UNTRUSTED_KEY`, `UNTRUSTED_KEY`, `ISSUER_MISMATCH`, `INCONSISTENT` |
| AT-30 | P4: a `HIGH` package with a LOW receipt and a promotion that match it | `BUNDLE_MISMATCH` |
| AT-30 | P6: a promotion addressed to another appliance | `BUNDLE_MISMATCH` |
| AT-30 | P7: a receipt, and then a promotion, of another transfer id; a receipt of a second trusted LOW-DROP under the first one's promotion | `BUNDLE_MISMATCH` |
| AT-30 | P8, each link changed alone: the receipt's and the promotion's `manifest_digest`, their `authorization_digest`, the receipt's `ciphertext_digest`, the promotion's `low_receipt_digest` | `BUNDLE_MISMATCH` |
| AT-30 | P9: a LOW receipt that says `QUARANTINED` | `NOT_ELIGIBLE` |
| AT-30 | A good bundle of a `LOW` package whose `recipients` are `["LOW"]` | `NOT_ELIGIBLE` |
| AT-30 | Two faults: P1 and P2; P2 and P3; P3 and P4; P8 and P9; `recipients` `["LOW"]` addressed to another appliance; `recipients` `["LOW"]` over `max_package_size` | the earlier step's code; `BUNDLE_MISMATCH` for the fifth, `NOT_ELIGIBLE` for the sixth |

In every row of this table, each receipt the test reads passes PROTOCOL.md's
verification for record 7 with the receiver's receipt key and holds what section
7.5 says for the package that was sent. A collected package has its `COLLECTED`
receipt, and one answered `DUPLICATE` has a `DUPLICATE` receipt.

No id is about who may connect, or about a receiver refusing a directly
uploaded package for its manifest or its route. The last two AT-14 rows are placed there so that section
5.1 is judged at the receiver at all **(provisional**, requests/T-005.md, item
17**)**. The AT-14 rows that expect 422, and the paragraph above, are there so
that steps 5 and 6 of section 7.4 and the receipts of section 7.5 are judged
**(provisional**, requests/T-005.md, item 20**)**.

**After every refusal of an AT-29 row** the receipts and the outbox are as
before, and the refused identity's own request is then accepted: a new package
collected for the gateway, the list of receipts for management, a new bundle
`RECEIVED` for promotion. A refusal carries no redirect (`Location` header); for
`HEAD` only the status is judged.

**After every refusal of an AT-30 row** HIGH-DROP has signed no receipt, and a
good bundle under the refused bundle's transfer id, with other package bytes, is
then `RECEIVED` and collected: nothing refused was stored or claims the id.

What AT-28 to AT-30 assert beyond sections 6.2, 7.3 and 7.7 is **provisional**
(requests/T-005.md, item 22).

## 8. Promotion

`./cmd/promotion`, task T-090, AT-19. It runs beside LOW-DROP and sends each
eligible collected package to HIGH-DROP through an upload-only application path.

```
promotion run-once --appliance <file> --signing-key <file> --outbox <dir>
                   --state <dir> --destination <appliance id> --mode <mode>
                   --high-drop <url> --server-ca <file> --server-cert <file>
                   --client-cert <file> --client-key <file> [--now <seconds>]
```

| Flag | Content |
| --- | --- |
| `--appliance` | LOW-DROP's record 10. Packages are verified with its `manifest-signing` entries; the receipts in the outbox with its **own** `receipt-signing-low` keys |
| `--signing-key` | The own key of purpose `promotion-signing` |
| `--outbox` | The receiver's promotion outbox (section 7.6). Promotion only reads it |
| `--state` | A directory the program owns: what it has queued and sent. Empty before the first run |
| `--destination` | HIGH-DROP's `appliance_id`, written into the promotion record. Not this appliance's own |
| `--mode` | Tests pass `AUTOMATIC` (D-17 is provisional). There is no default: a missing value, or one the program does not implement, is `CONFIG_INVALID`. Manual and selective promotion are not fixed here |

### 8.1 The bundle

**(provisional**, requests/T-005.md, item 13**.)** The body is one CBOR array of
exactly three byte strings, in the deterministic encoding of PROTOCOL.md: the
package, LOW-DROP's signed collection receipt, the signed promotion record. It
is a frame, not a record: it has no type code and no signature of its own.
Anything else, such as another item or count, a length not in its shortest form,
an indefinite length or a byte after the array, is not a bundle. Its largest
possible length, with a package at the parser ceiling and both envelopes at 1024
bytes, is 67110924.

### 8.2 Checks on the whole run

| Step | Check | Code |
| --- | --- | --- |
| 1 | The appliance file (section 5.4), `role` `LOW-DROP`, the signing key, `--destination`, `--mode`, the URL and the certificate and key files | `CONFIG_INVALID` |
| 2 | `--now` is not given when the `environment` is `production` | `TEST_CLOCK_REFUSED` |
| 3 | `--outbox` is an existing directory | `OUTBOX_UNAVAILABLE` |
| 4 | `--state` is an existing directory | `STATE_UNAVAILABLE` |

### 8.3 Eligibility

Every entry of the outbox, in ascending byte order of name, except names that
start with `.` or end with `.tmp`. The first check that fails gives the code:

| Step | Check | Code |
| --- | --- | --- |
| 1 | The name is `<transfer id>.promote` | `BAD_NAME` |
| 2 | It is itself a directory holding exactly the two entries of section 7.6, each itself a regular file | `BAD_ENTRY` |
| 3 | `package.pkg` passes PROTOCOL.md's verification for record 4 | the contract's code |
| 4 | `receipt.cose` passes it for record 7, trusting this appliance's own receipt keys | the contract's code |
| 5 | The manifest's `route` is `LOW`; the receipt's `collection` is `LOW` and its `receiver` this appliance; manifest, receipt and name carry one transfer id; the receipt's `manifest_digest`, `authorization_digest` and `ciphertext_digest` are the package's | `BUNDLE_MISMATCH` |
| 6 | The receipt's `outcome` is `COLLECTED` **(provisional**, item 11**)** | `NOT_ELIGIBLE` |
| 7 | The package is not over `max_package_size` | `PACKAGE_OVER_LIMIT` |
| 8 | The state holds no other package or receipt under this id | `CONFLICT` |

An entry that fails is **refused**: nothing of it is sent. An entry that passes
but whose manifest's `recipients` do not include `HIGH` is **ineligible**
(`NOT_ELIGIBLE`): SOURCE did not mark it for promotion (D-16, provisional), it
is not sent, and it is not a refusal. Every other entry is queued, unless
already acknowledged. A run sends only a transfer whose outbox entry passed in
that run.

### 8.4 Sending

For a queued transfer the program writes a record 8: its transfer id; `promoter`
this appliance; `destination` from the flag; `mode`; `promoted_at` now;
`authorization_digest` and `manifest_digest` from the package;
`low_receipt_digest` the digest of `receipt.cose`; no `approver`. It signs it
and stores it durably **before the first attempt**, and every later attempt
sends those same bytes.

Each queued transfer gets exactly one attempt a run, in ascending order of id:
`POST <high-drop>/v1/ingest/promotion`, `Content-Type: application/cbor`, the
body a bundle whose first two byte strings are the outbox files unchanged.

The transfer is **acknowledged**, and never sent again, only on status 200 with
exactly `result` `"RECEIVED"`, `transfer_id` and `package_digest`, both
matching, in an answer as section 5.5 says **(provisional**, item 5**)**.
Otherwise it stays queued with `SERVER_UNTRUSTED`,
`SERVER_UNAVAILABLE` or `NOT_ACKNOWLEDGED`, each as in section 6.3; a HIGH-DROP
refusal is `NOT_ACKNOWLEDGED`. `RECEIVED` says HIGH-DROP took the bundle. It
does not say HIGH collected it: only a HIGH receipt does.

A program killed at any moment and run again sends only what it holds no
acknowledgement for.

### 8.5 Output

Exactly these members:

| Member | Each element has exactly |
| --- | --- |
| `acknowledged` | `transfer_id`, `package_digest`: acknowledged by this run |
| `pending` | `transfer_id`, `package_digest`, `code`: still queued when the run ends |
| `ineligible` | `name`, `code` (`"NOT_ELIGIBLE"`) |
| `refused` | `name`, `code` |

The exit status is 3 if `refused` is not empty, and 0 otherwise.

### 8.6 What AT-19 looks like

| Case | Expected |
| --- | --- |
| An outbox entry the judge made, to a judge's HIGH-DROP | one request; the bundle's package and receipt are the files byte for byte; the promotion record verifies and its digests are the originals'; `mode` `AUTOMATIC` |
| The same through a real LOW-DROP receiver and a real HIGH-DROP receiver | HIGH serves a receipt `PROMOTED`, original route `LOW`, with the original `authorization_digest`, `manifest_digest` and `ciphertext_digest`, and the digest of the promotion that was sent |
| The first answer is lost, then a run with a later `--now` | the same promotion bytes arrive; acknowledged once; nothing after |
| A package for `LOW` recipients only | `ineligible`; no request |
| A HIGH-route package, with a LOW receipt naming it, planted in the outbox | `BUNDLE_MISMATCH`; no request |
| A receipt or package changed in the outbox | the contract's code, or `BUNDLE_MISMATCH`; no request; the repaired entry is then sent |
| A server certificate that is not `--server-cert` | pending, `SERVER_UNTRUSTED`; no request arrives |
| The very certificate in `--server-cert`, not issued by `--server-ca`, not valid for `127.0.0.1`, or expired (also with a `--now` inside its validity) | pending, `SERVER_UNTRUSTED`; no request arrives |
| The very certificate in `--server-cert`, otherwise good, that names LOW-DROP and not HIGH-DROP, names both drops, or names neither **(provisional**, item 21**)** | pending, `SERVER_UNTRUSTED`; no request arrives; the right server then gets the bundle |
| A server that offers at most TLS 1.2 | pending, `SERVER_UNAVAILABLE`; no request arrives |
| A `--client-cert`, otherwise good, that names LOW-DROP, both drops, none, or HIGH-DROP in other capitals **(provisional**, item 25**)** | `CONFIG_INVALID`; no connection; the state is unchanged |
| HIGH-DROP reads the request and closes the connection | pending, `SERVER_UNAVAILABLE`; the next run sends the same promotion bytes |
| Status 200 with another `package_digest` or `transfer_id`, the `result` `"COLLECTED"`, an added member, a body that is not JSON, or the content type `text/plain`; status 202 with the right body; status 422 or 503; a redirect to a second server | pending, `NOT_ACKNOWLEDGED`; the second server gets nothing; the next run sends the same promotion bytes, and an exact answer then acknowledges them |

## 9. CONTROL

`./cmd/control`: `issue` is task T-060's, `sync`, `status`, `import` and `retire`
T-100's, which AT-18 and AT-25 judge. Rendering and printing the label are not part of
this interface.

```
control issue  --appliance <file> --signing-key <file> --state <dir> --route <route>
               --valid-for <seconds> --provenance <file> --out <file>
               [--operator <id>] [--now <seconds>]
control sync   --appliance <file> --state <dir> --high-drop <url> --server-ca <file>
               --server-cert <file> --client-cert <file> --client-key <file>
control status --appliance <file> --state <dir>
control import --appliance <file> --state <dir> --inbox <dir>
control retire --appliance <file> --state <dir> --inbox <dir> --archive <dir>
```

`--appliance` is CONTROL's record 10 (`role` `CONTROL`). `--state` is a
directory the program owns, empty before the first run. `--signing-key` is the
own key of purpose `authorization-signing`. Receipts are verified with the
`trusted` entries of purposes `receipt-signing-high` and `receipt-signing-low`.
The client certificate of `sync` is the receiver's management identity.

**Two places for receipts** **(provisional**, requests/F1.md**)**. `--state` of
`issue`, `status` and `import` is CONTROL's authoritative state: what it trusts
and shows. `sync` is the networked command, and one that is compromised must not
be able to erase or repackage that state. So `sync` writes nothing under
`--state` except new files in its `receipts` directory, which for `sync` is the
**inbox**: it creates files there, never changes or removes one, and works when
every other file and directory below `--state` can only be read. `import`
(section 9.4) is the only command that takes receipts from an inbox into the
authoritative state, offline. Where the deployment gives `sync` a `--state`
whose `receipts` is a separate directory, `status` does not see what is in it
until `import` has taken it. A state that `sync` and `import` have both written
is not a case of this interface. `retire` (section 9.6) is the only command that
removes anything from an inbox, and only what `import` has taken; `sync` never
runs it.

**Names in messages** **(provisional**, requests/F1.md**)**. A program that
names a file or directory of the state or the inbox in a message shows the name
quoted, with every byte that is not printable ASCII escaped, so that no control
byte of a name reaches a terminal, and a fault is one line. Section 2.3 makes
standard error free text, and the judge does not judge how a name is written in
it, so this rule is checked by the task's own tests and by review.

### 9.1 `issue`

| Step | Check | Code |
| --- | --- | --- |
| 1 | The appliance file and the signing key (section 5.4) | `CONFIG_INVALID` |
| 2 | `--now` is not given when the `environment` is `production` | `TEST_CLOCK_REFUSED` |
| 3 | `--state` is an existing directory | `STATE_UNAVAILABLE` |
| 4 | `--route` is exactly `HIGH` or `LOW` | `BAD_ROUTE` |
| 5 | `--valid-for` is plain decimal, at least 1, and now plus it is at most 253402300799 | `BAD_VALIDITY` |
| 6 | The provenance file is at most 4096 bytes of UTF-8 holding one JSON object with exactly `who`, `what`, `when`, `where` and `why`, each once; `when` a `time` as a plain integer, the others strings that are a `text-128` | `BAD_PROVENANCE` |
| 7 | `--operator`, if given, is an `operator-id` | `BAD_OPERATOR` |
| 8 | `--out` names nothing yet | `OUTPUT_EXISTS` |

A provenance file that cannot be read is a fault. An accepted `issue` makes a
new UUIDv7 and a record 1 with `issuer` this appliance, `issued_at` now,
`expires_at` now plus `--valid-for`, the route, the provenance and the operator
if given; signs it; records it durably; and writes the envelope's bytes to
`--out`, a new file. Exit status 0, line members: `transfer_id`, `route`,
`issued_at`, `expires_at`, `authorization_digest`. The line carries no
provenance. No release policy is applied (D-13 is open), and all data is
synthetic.

### 9.2 `sync`

Receipts reach CONTROL one way in this interface: it asks HIGH-DROP. Checks on
the whole run: the appliance file, URL and certificate and key files
(`CONFIG_INVALID`), then `--state` (`STATE_UNAVAILABLE`). Then one
`GET <high-drop>/v1/receipts`. The whole run is refused, changing nothing, with:

| Code | When |
| --- | --- |
| `SERVER_UNTRUSTED` | The server shows a certificate that fails section 5.1. No request is sent |
| `SERVER_UNAVAILABLE` | No complete answer; also a server that asks for no client certificate, and a `101` answer (section 5.1, **provisional**, requests/T-005.md, item 23) |
| `BAD_RESPONSE` | Any other answer that is not status 200, `application/json`, at most 8388608 bytes, exactly the member `receipts`, an array of strings that are each padded base64 |

**A limit of this interface** **(provisional**, requests/T-005.md, item 18**)**:
the one answer holds every receipt HIGH-DROP has signed, so once it is over
8388608 bytes, **every later `sync` is `BAD_RESPONSE` and records nothing
more**. That is about 20,000 receipts of the golden vectors' sizes, and fewer if
they are longer. Duplicate and quarantined uploads add receipts without bound,
so whoever holds a certificate that may upload to HIGH-DROP can bring this
about. No transfer is wrongly reconciled, but reconciliation stops. A way to
read receipts in parts is needed before a drop keeps such a history.

Each receipt, in the answer's order, is checked in this order
**(provisional**, requests/T-005.md, item 15, for steps 2 to 4**)**:

| Step | Check | Code |
| --- | --- | --- |
| 1 | It passes PROTOCOL.md's verification for record 7, steps 1 to 14 | the contract's code |
| 2 | Its `transfer_id` is one this CONTROL issued | `UNKNOWN_TRANSFER` |
| 3 | Its `authorization_digest` is that authorization's | `AUTHORIZATION_MISMATCH` |
| 4 | Its `original_route` is that authorization's route | `ROUTE_MISMATCH` |

A receipt that passes is recorded durably, once however often it is served. A
refused one changes nothing, and the others are still processed. A receipt
already recorded stays recorded whether or not it is served again.

The line has exactly `accepted` (elements: `position`, `transfer_id`,
`collection`, `outcome`) and `refused` (`position`, `code`). `position` is the
receipt's place in the answer, from 0, and both arrays are sorted by it. The
exit status is 3 if `refused` is not empty, and 0 otherwise.

### 9.3 `status`

Checks: the appliance file (`CONFIG_INVALID`), `--state` (`STATE_UNAVAILABLE`).
Exit status 0, exactly the member `transfers`: one element per issued
authorization, sorted by id, with exactly `transfer_id`, `route` and `state`.
The state is the first row that holds, over the recorded receipts for that id
**(provisional**, requests/T-005.md, item 16**)**:

| `state` | Holds when |
| --- | --- |
| `CONFLICT` | two HIGH receipts with outcome `COLLECTED` differ in `manifest_digest` or `ciphertext_digest` |
| `RECONCILED` | a HIGH receipt with outcome `COLLECTED` |
| `QUARANTINED` | a receipt with outcome `QUARANTINED` |
| `LOW_COLLECTED` | a LOW receipt with outcome `COLLECTED` |
| `AWAITING_RECEIPT` | none of the above |

A receipt is HIGH or LOW by its `collection`. **Only a recorded receipt changes
a state.** Time does not, nor a submission record, a gateway receipt, anything
else a server sends, or a `DUPLICATE` receipt. A LOW receipt never reconciles.
`RECONCILED` says a valid signed HIGH collection receipt was verified against
the authorization; no state is called delivered.

### 9.4 `import`

**(Provisional**, requests/F1.md.**)** `import` takes the receipts that `sync`
left in an inbox into the authoritative state. It is offline: it opens no
network connection, reads no signing key, and never writes to or removes
anything in `--inbox`. Checks on the whole run: the appliance file
(`CONFIG_INVALID`), `--state` and `--inbox` each an existing directory that is
not a link (`STATE_UNAVAILABLE`), and then that the authoritative state
verifies, as `status` does it. A run that is refused changes nothing.

The inbox is read as a list of entries directly in it, sorted by name as bytes,
with the first entry at position 0. Nothing below an entry is read. Names that
begin with a dot are unfinished writes of `sync`: they are counted in `ignored`
and take no position. The two names `.retire-inbox` and `.retire-archive` mark a
directory for `retire` (section 9.6): they are not counted and take no position
either **(provisional**, requests/T-005.md, item 24**)**. Each entry is taken or
refused on its own, in order. The
first check that fails gives the code, and a refused entry changes nothing and
does not make the state invalid:

| Step | Check | Code |
| --- | --- | --- |
| 1 | The run has read fewer than 256 entries and 67108864 bytes. The first entry that is not read is refused and no later one has an element | `INBOX_LIMIT` |
| 2 | The entry is a regular file, not a link, a directory or anything else, opened without following a link | `ENTRY_NOT_REGULAR` |
| 3 | Its name is 64 lowercase hexadecimal digits and `.receipts` | `ENTRY_NAME` |
| 4 | It is at most 8388608 bytes | `ENTRY_TOO_LARGE` |
| 5 | Its name is the SHA-256 of its bytes | `ENTRY_DIGEST` |
| 6 | Its bytes are exactly one CBOR array of signed receipt envelopes, none left over | `ENTRY_MALFORMED` |
| 7 | Every receipt passes the checks of section 9.2: its steps 1 to 4, each against the authoritative state. The first receipt that fails gives its code and the whole entry is refused, so that two receipts that disagree are kept together or not at all | the code of section 9.2 |

A receipt that the authoritative state already holds is not recorded again, and
is not an error: an entry whose receipts are all held is neither accepted nor
refused. The others are recorded durably, together, in the form that section
9.2 uses. The line has exactly `accepted` (elements: `position`,
`transfer_id`, `collection`, `outcome`), `refused` (`position`, `code`) and
`ignored` (an integer). `position` is the entry's, and both arrays are sorted by
it. The line has no file name. The exit status is 3 if `refused` is not empty,
and 0 otherwise. Receipts already imported stay imported when the inbox is later
emptied, changed or refused.

### 9.5 What the ids look like

| Id | Case | Expected |
| --- | --- | --- |
| AT-18 | A good HIGH receipt for an issued transfer | accepted; `RECONCILED` |
| AT-18 | A payload byte changed | `BAD_SIGNATURE`; the state is unchanged |
| AT-18 | A key CONTROL does not trust | `UNTRUSTED_KEY` |
| AT-18 | A `receipt-signing-low` key signing a HIGH receipt, or a `receiver` that is not the key's appliance | `ISSUER_MISMATCH` |
| AT-18 | A valid receipt for an id never issued, with another authorization's digest, or `PROMOTED` for a HIGH authorization | `UNKNOWN_TRANSFER`, `AUTHORIZATION_MISMATCH`, `ROUTE_MISMATCH` |
| AT-18 | A server certificate that is not `--server-cert` | `SERVER_UNTRUSTED`; the state is unchanged |
| AT-18 | The very certificate in `--server-cert`, not issued by `--server-ca`, not valid for `127.0.0.1`, or expired | `SERVER_UNTRUSTED`; no request arrives; the state is unchanged |
| AT-18 | The very certificate in `--server-cert`, otherwise good, that names LOW-DROP and not HIGH-DROP, names both drops, or names neither **(provisional**, item 21**)** | `SERVER_UNTRUSTED`; no request arrives; the state is unchanged |
| AT-18 | A server that offers at most TLS 1.2 | `SERVER_UNAVAILABLE`; no request arrives; the state is unchanged |
| AT-18 | `sync` with a `--client-cert`, otherwise good, that names LOW-DROP, both drops, none, or HIGH-DROP in other capitals **(provisional**, item 25**)** | `CONFIG_INVALID`; no connection; the state is unchanged |
| AT-18 | Status 503 or a redirect to a second server, and status 200 with a good receipt beside an added member | `BAD_RESPONSE`; the state is unchanged; the second server gets nothing |
| AT-18 | Two good HIGH `COLLECTED` receipts for one transfer that differ in `ciphertext_digest`, and for another two that differ in `manifest_digest`; each pair served in one answer, and again with the second served only by a later `sync` | all accepted; `CONFLICT` |
| AT-18 | Two good HIGH `COLLECTED` receipts for one transfer that differ only in `received_at` | both accepted; `RECONCILED` |
| AT-18 | An inbox holding a good batch of two conflicting HIGH `COLLECTED` receipts, imported; then the inbox emptied | accepted; `CONFLICT`, also after the inbox is emptied and `import` and `status` run again **(provisional)** |
| AT-18 | The same batch of two, imported, then the inbox batch replaced by a batch of one of them, and `import` run again | nothing accepted or refused; `CONFLICT` **(provisional)** |
| AT-18 | An inbox holding a file of junk bytes under a good name, a link to a good batch, a directory, a file with a name that is not a digest name, a batch whose name is not its digest, a batch with one receipt whose signature is bad beside a good one, and one good batch | `refused` has one element for each bad entry with the codes `ENTRY_DIGEST`, `ENTRY_NOT_REGULAR`, `ENTRY_NOT_REGULAR`, `ENTRY_NAME`, `ENTRY_DIGEST` and `BAD_SIGNATURE`, in position order; the good one accepted; status 3; `status` still works; only the good batch's receipts are recorded; the inbox is byte for byte as before **(provisional)** |
| AT-18 | An inbox entry over 8388608 bytes; 257 entries; entries over 67108864 bytes together | `ENTRY_TOO_LARGE`; one `INBOX_LIMIT` for the first entry not read; nothing after it recorded **(provisional)** |
| AT-18 | A file name with escape and newline bytes, in `--state` or `--inbox`, that makes `status`, `sync` or `import` fault | a fault (not status 0 or 3); standard error is one line with no byte below 0x20 **(provisional;** judged by the task's own test, not by the judge) |
| AT-18 | `sync` run with every part of `--state` read-only except `receipts` | accepted as with a writable state; nothing outside `receipts` changed **(provisional)** |
| AT-18 | `import` with a `--state` or `--inbox` that is not a directory, and with an `--inbox` that is a link | `STATE_UNAVAILABLE`; nothing changed **(provisional)** |
| AT-25 | No receipt, also for an authorization issued with a `--now` long past | `AWAITING_RECEIPT` |
| AT-25 | A submission record saying `CDS_SUBMITTED`, or a gateway receipt, served as a receipt | `ENVELOPE`; `AWAITING_RECEIPT` |
| AT-25 | A good LOW receipt for a LOW transfer, then the HIGH receipt `PROMOTED` | `LOW_COLLECTED`, then `RECONCILED` |
| AT-25 | A good HIGH receipt with outcome `QUARANTINED`, and no other | accepted; `QUARANTINED`, not `RECONCILED` |
| AT-25 | A good HIGH receipt with outcome `DUPLICATE`, and no other | accepted; `AWAITING_RECEIPT` |

CONTROL takes no input from SOURCE or the CDS, so what a CDS sender reports can
reach it only as something HIGH-DROP serves.

### 9.6 `retire`

**(Provisional**, requests/T-005.md, item 24.**)** `retire` moves the batches
that `import` has taken out of an inbox into an archive directory, and prints
how many. A person runs it. It is offline as `import` is: it opens no network
connection and reads no signing key. It writes nothing under `--state`, records
no receipt and judges none. No other command runs it, and `sync` takes no
`--archive` and removes nothing (section 9).

Checks on the whole run, in order: the appliance file (`CONFIG_INVALID`); the
three directories (`STATE_UNAVAILABLE`), as below, their markers included; and
then that the
authoritative state verifies, as `status` does it. A run that is refused changes
nothing.

The three directories are `--state`, `--inbox` and `--archive`. Each of these
is refused with `STATE_UNAVAILABLE`, and where there is a doubt the run is
refused:

- one of them is not an existing directory, or is a link. A link is a link
  however its name is written: a trailing separator or a final `.` element
  does not make it a directory;
- the path of one of them has a `..` element;
- two of them are the same directory, or one lies anywhere below another. So
  `--inbox` is never the state, its `receipts` or anything else in the state;
  `--archive` is never in the inbox or in the state; and neither holds the
  state or the other. The `receipts` directory of the state counts as the
  state does, wherever a link may lead it. "The same" and "below" are judged
  of the directories themselves, after every link on the way is followed, so a
  path that is relative, or that reaches a directory by another way, is judged
  as the directory it names.

The ledger of the state has the layout of an inbox (section 9), so without the
last check a `retire` given the state's `receipts` as its inbox would find
every batch there "imported" and move the authoritative record away.

That check knows only the state it is given. A `retire` given an older copy of
the state, with the live `receipts` as its inbox, would find the batches there
"imported" as well. So what `retire` may remove from and write to is also marked
**(provisional**, requests/T-005.md, item 24**)**:

- `--inbox` must hold directly a regular file, not a link, named
  `.retire-inbox`, and must hold nothing named `.retire-archive`;
- `--archive` must hold directly a regular file, not a link, named
  `.retire-archive`, and must hold nothing named `.retire-inbox`.

Otherwise the run is refused with `STATE_UNAVAILABLE` and nothing is changed, in
the same step as the checks of the three directories above. A directory in which
the names cannot be looked at is a fault. What a marker holds is not read. No
command of `control` makes a marker: a person does, or the program that makes
the deployment. The authoritative ledger of receipts is never marked. The check does not hold
against a person who marks a ledger by hand.

One `retire` at a time uses an archive. A second one that is given the same
archive while the first runs is a fault (status 1) and changes nothing.

The inbox is read as section 9.4 reads it: the same list, the same positions,
names that begin with a dot counted in `ignored`, but for the two markers, and
left where they are. Each
entry is retired or kept on its own, in order. The first check that fails gives
the code, and an entry that is kept is not changed:

| Step | Check | Code |
| --- | --- | --- |
| 1 | Step 1 of section 9.4, with the same two numbers. The first entry that is not read is kept and no later one has an element | `INBOX_LIMIT` |
| 2 | Steps 2 to 6 of section 9.4 | the code of section 9.4 |
| 3 | The authoritative state holds every receipt of the entry: the same signed envelope, byte for byte | `NOT_IMPORTED` |
| 4 | The archive has nothing under the entry's name, or has a regular file there, not a link, with exactly the entry's bytes | `ARCHIVE_CONFLICT` |

An entry that passes is retired: the bytes that were checked are written durably
to the archive under the entry's name, where they appear complete or not at all,
and only then is the entry's name removed from the inbox. The name is removed
only after the archive's file under it was read again, found identical to those
bytes and put on storage, whoever wrote that file. A run that is
stopped between the two leaves the entry in both places, and the next run
removes it. Names that begin with a dot in the archive are unfinished writes of
`retire`. Nothing reads the archive as evidence: what CONTROL trusts and shows
is the authoritative state alone, and a changed or emptied archive changes no
state.

The line has exactly `retired` (an integer, the entries retired by this run),
`kept` (elements: `position`, `code`, sorted by position) and `ignored` (an
integer). The line has no file name. The exit status is 3 if `kept` is not
empty, and 0 otherwise. Entries retired before a fault stay retired.

`retire` does not remove what `import` refuses: an entry that is not a batch, or
that holds a receipt the authoritative state does not hold, stays until a person
removes it. Where `sync` sees the inbox as its `receipts` (section 9), a `sync`
after a `retire` records again, in a new batch, every receipt that HIGH-DROP
serves and the inbox no longer holds; `import` takes nothing from that batch and
the next `retire` moves it. A `retire` that runs while `sync` or `import` runs
is not a case of this interface.

No acceptance id covers `retire` and the judge does not run it: these cases are
checked by the task's own tests **(provisional)**.

| Case | Expected |
| --- | --- |
| An inbox holding two good batches, both imported | `retired` 2; `kept` empty; status 0; the inbox holds neither; the archive holds both, byte for byte; `status` says the same before and after; nothing under `--state` changed |
| The same inbox before `import` has run | `retired` 0; both kept with `NOT_IMPORTED`; status 3; the inbox and the archive are as before |
| A batch of two receipts of which the authoritative state holds one | kept with `NOT_IMPORTED` |
| An inbox holding an imported batch beside a file of junk bytes under a good name, a link to an imported batch, a directory and a file with a name that is not a digest name | the imported batch retired; the others kept with `ENTRY_DIGEST`, `ENTRY_NOT_REGULAR`, `ENTRY_NOT_REGULAR` and `ENTRY_NAME`, and byte for byte as before; status 3 |
| An archive that already holds the batch's bytes under its name | retired; the archive file is unchanged |
| An archive that holds other bytes, a link or a directory under the batch's name | kept with `ARCHIVE_CONFLICT`; the inbox and the archive are as before |
| 257 imported entries | 256 retired; one `INBOX_LIMIT`; a second run retires the last |
| `--archive` that is not a directory, is a link, or is the directory of `--inbox`, of `--state` or of its `receipts`; `--inbox` that is a link | `STATE_UNAVAILABLE`; nothing changed |
| `--inbox` that is the directory of `--state` or of its `receipts`, with an archive apart from both, the state holding an imported receipt | `STATE_UNAVAILABLE`; nothing changed: the state holds what it held and `status` says the same |
| One of `--state`, `--inbox` and `--archive` below another: the inbox or the archive in a directory of the state; the archive in the inbox; the inbox in the archive; the state in the inbox or in the archive. The same where the path is relative, or reaches the directory through a link on the way | `STATE_UNAVAILABLE`; nothing changed |
| `--state`, `--inbox` or `--archive` that is a link, written with a trailing separator or a final `.` element | `STATE_UNAVAILABLE`; nothing changed |
| `--state`, `--inbox` or `--archive` with a `..` element in its path, whatever it names | `STATE_UNAVAILABLE`; nothing changed |
| `retire` run a second time on an inbox it has emptied | `retired` 0; `kept` empty; status 0 |
| `sync` run with an inbox that holds imported batches | the inbox still holds them: `sync` retires nothing |
| `--state` that is an older copy of the state, with the live `receipts` as `--inbox` | `STATE_UNAVAILABLE`; nothing changed: the live state holds what it held |
| Another state's `receipts` as `--inbox`, or as `--archive` | `STATE_UNAVAILABLE`; nothing changed |
| `--inbox` or `--archive` without its marker; with a marker that is a link or a directory; with both markers; inbox and archive each given as the other | `STATE_UNAVAILABLE`; nothing changed |
| An archive that another `retire` holds | status 1; nothing changed |
| `import` and `retire` on an inbox that holds markers | the markers are not in `ignored` |

## 10. SOURCE

`./cmd/source`, task T-050, AT-06, AT-07, AT-08, AT-10, AT-22 and AT-26. It
takes one authorization and one file, checks them against its appliance file,
its release policy and what it remembers, encrypts the file, signs a manifest
and writes one package into one flow of the CDS ingress spool. It knows nothing
of a package beyond that spool: **nothing it prints or records says that a
transfer was delivered.**

**This whole section is provisional.** The plan makes it wait for the owner to
say what separates a replay from an authorized retry (sections 10.5 and 10.6;
D-11) and to set a test policy file format (section 10.3; D-13). It was written
as proposals before either was said. The owner has since answered both for this
work ([requests/T-006.md](requests/T-006.md), "Owner answers"); what the answers
leave open is still a proposal. Which keys a package is encrypted to, and what a
retry sends, are cryptographic choices whose code needs a person's review. No
decision's status changes here.

### 10.1 Commands

```
source send   --appliance <file> --signing-key <file> --policy <file> --authorization <file>
              --ingest <dir> --item <name> --state <dir> --spool <dir>
              [--now <seconds>] [--crash-at <point>]
source retry  --appliance <file> --policy <file> --authorization <file> --state <dir>
              --spool <dir> [--now <seconds>] [--crash-at <point>]
source status --appliance <file> --state <dir> --spool <dir>
```

| Flag | Content |
| --- | --- |
| `--appliance` | SOURCE's record 10 (`role` `SOURCE`). Authorizations are verified with its `authorization-signing` entries of `trusted`; its `recipient-high` and `recipient-low` entries are the recipient keys; `max_package_size` is the configured limit |
| `--signing-key` | The seed of one of the record's own `manifest-signing` keys, in the form section 5.3 gives for `--signing-key` (cryptographic) |
| `--policy` | The release policy file (section 10.3) |
| `--authorization` | The bytes of one signed authorization envelope, as in section 3. SOURCE reads at most one byte beyond 1024; a file that cannot be read is a fault |
| `--ingest` | The watched directory (section 10.4). SOURCE only reads it |
| `--item` | The name of one entry of `--ingest`: a name, not a path |
| `--state` | A directory SOURCE owns: the transfers it has recorded and their packages. Empty before the first run. Its layout is not part of this interface, and a test changes nothing in it |
| `--spool` | The CDS ingress spool, as for `submit` in section 4: the directory `clapet-sim` is given with `--in source=` |

No flag names a route, a destination or a recipient. The three directories a
test passes lie on one file system, none inside another. Service mode and the
scanner are not part of this interface.

### 10.2 Checks on the whole run

| Step | Check | Commands | Code |
| --- | --- | --- | --- |
| 1 | The appliance file, and for `send` the signing key (below) | all | `CONFIG_INVALID` |
| 2 | `--now` is not given when the `environment` is `production` | `send`, `retry` | `TEST_CLOCK_REFUSED` |
| 3 | `--crash-at` is not given when the `environment` is `production` | `send`, `retry` | `TEST_HOOK_REFUSED` |
| 4 | The policy file can be read and is as section 10.3 says | `send`, `retry` | `POLICY_INVALID` |
| 5 | The `environment` is not `production`: the only policy format here is a test format | `send`, `retry` | `TEST_POLICY_REFUSED` |
| 6 | `--state` is an existing directory | all | `STATE_UNAVAILABLE` |
| 7 | `--spool` is an existing directory | all | `SPOOL_UNAVAILABLE` |
| 8 | `--ingest` is an existing directory | `send` | `INGEST_UNAVAILABLE` |
| 9 | `--ingest` is apart from the spool **(provisional)**: links followed, it is not, does not hold and does not lie in `--spool`, a flow directory or a flow's `sent/` or `rejected/`. What the spool holds, a HIGH package say, is never a file to send. Where it cannot be told, that is a fault. No acceptance test judges this step; the task's own tests do | `send` | `INGEST_UNAVAILABLE` |

Step 1 fails unless all of these hold **(cryptographic: needs a person)**:

- the appliance file can be read, passes PROTOCOL.md's verification for record
  10 (steps 1 to 3 and 8 to 13, limit 65536 bytes) and its `role` is `SOURCE`;
- `internal/crypto` accepts, as a verification key, the public key of every
  `trusted` entry whose purpose is `authorization-signing`;
- `internal/crypto` accepts the public key of every `recipient-high` and
  `recipient-low` entry, both when a recipient is made from it and when
  something is encrypted to it (it refuses some keys only at the second);
- no public key is in both a `recipient-high` and a `recipient-low` entry;
- for `send`, the signing key file is in its form and its key is one of the
  record's own `keys` of purpose `manifest-signing`.

Under step 5 a `production` SOURCE sends nothing. It stays so until a person
has written the handling policies (D-13) and this file fixes their form.

### 10.3 The release policy file

SOURCE's own release authority (ADR 0007; D-14, provisional). This form is for
synthetic data and decides no handling rule: **D-13 is open.** The policy only
narrows. A transfer is released only if the appliance file and the policy both
accept it. The file names no key, flow, directory or destination, and nothing
it can say sends a HIGH transfer to `route-low` or to a LOW recipient.

```json
{
  "policy_version": 1,
  "purpose": "synthetic-test",
  "routes": {
    "HIGH": {"issuers": ["control-01"], "max_validity_seconds": 86400, "max_attempts": 2},
    "LOW": {"issuers": ["control-01"], "max_validity_seconds": 86400, "max_attempts": 2,
            "promotable": true}
  }
}
```

The file is at most 65536 bytes of UTF-8 with no byte order mark: one JSON
object (RFC 8259) with nothing but JSON white space around it. In every object,
each member listed below is present exactly once, except where its row says
otherwise, and there is no other member. A name or a string is the text it
stands for after any escape, so two spellings of one name are a repeat; names
and strings are compared byte for byte. Every number is a JSON number written
as plain decimal (section 2.2). `null` is nowhere allowed. The examples above
show values, not defaults: no member has a default.

| Object | Member | Value |
| --- | --- | --- |
| top | `policy_version` | the number 1 |
| top | `purpose` | the string `"synthetic-test"` |
| top | `routes` | an object whose members are `"HIGH"` and `"LOW"`, each **optional**. A route that is not there is not released; `{}` releases nothing |
| a route | `issuers` | an array of 1 to 64 different strings, each an `appliance-id`: who may authorize this route |
| a route | `max_validity_seconds` | 1 to 253402300799: the longest `expires_at` − `issued_at` released |
| a route | `max_attempts` | 1 to 16: how many times one transfer may be written into the flow, the first included. 1 allows no retry |
| `"LOW"` only | `promotable` | `true` or `false`: whether a LOW package is also encrypted to the HIGH recipients (D-16, provisional). `"HIGH"` has no such member |

An issuer that the appliance file does not trust releases nothing and is not an
error. SOURCE reads the file at every `send` and `retry` and never changes it.
A run judges a transfer by what the file holds in that run, not by what it held
in an earlier one. Once the whole file has passed step 4 of section 10.2, only
the entry of the transfer's own route says whether and how often the transfer is
released. How the file is installed and protected is not part of this
interface.

### 10.4 The ingest directory

D-07 is provisional: a watched directory fed with synthetic files. A writer
creates a file there under a temporary name (starting `.` or ending `.tmp`) and
renames it when it is complete. An `--item` **may be taken** only if the name is
not empty, holds no `/`, does not start with `.` and does not end with `.tmp`.

Of the directory, SOURCE reads that one entry and no other. It does not follow a
symbolic link,
does not wait on an entry that is not a regular file, and reads no more than
one byte beyond the configured limit. The content is opaque bytes: it is never
executed, interpreted, unpacked or rendered, whatever it or its name looks
like. SOURCE changes nothing in the directory. The digest in the package and
the bytes encrypted come from one reading (review checks this).

An authorization names no file. Which file goes with it is the choice of
whoever runs `send`.

### 10.5 `send`

After the checks of section 10.2, in order:

| Step | Check | Code |
| --- | --- | --- |
| 1 | The authorization passes section 3.1, step 3 | the contract's code |
| 2 | now ≥ `issued_at` | `NOT_YET_VALID` |
| 3 | now < `expires_at` | `EXPIRED` |
| 4 | The transfer id is **unused** (below) | `REPLAYED` |
| 5 | The policy has the authorization's route | `ROUTE_NOT_PERMITTED` |
| 6 | Its `issuer` is in that route's `issuers` | `ISSUER_NOT_PERMITTED` |
| 7 | `expires_at` − `issued_at` ≤ `max_validity_seconds` | `VALIDITY_TOO_LONG` |
| 8 | The appliance file has at least one recipient key of each level the package needs (below) | `NO_RECIPIENT` |
| 9 | `--item` may be taken (section 10.4) | `BAD_NAME` |
| 10 | The entry exists | `NO_INPUT` |
| 11 | It is itself a regular file | `NOT_REGULAR` |
| 12 | It is not empty | `CONTENT_EMPTY` |
| 13 | It is not longer than the configured limit. Nothing has been encrypted | `CONTENT_OVER_LIMIT` |
| 14 | The route's flow directory, `<spool>/route-high` for HIGH and `<spool>/route-low` for LOW, exists and is itself a directory, and the two flows are apart (section 4.2, step 4) | `FLOW_UNAVAILABLE` |
| 15 | The finished package is not longer than the configured limit or the parser ceiling | `PACKAGE_OVER_LIMIT` |

A transfer id is **unused** when `--state` holds no record of it, and neither
flow directory, where it is itself a directory, holds an entry `<id>.pkg` of any
type, directly or in its `sent/` or `rejected/`. A used id is refused whatever
else is the same or different: the same envelope, the same file, another file, or
another authorization with that id.

A package is longer than its content. A file of at most the configured limit −
65536 bytes passes step 15; one as long as the limit cannot. Which files between
the two pass depends on the package's own length, and no test expects either
outcome of them. A package that cannot be made because a part of it would pass
the parser ceiling, which `Encrypt` refuses, is over the limit too.

**The package** is record 4 (PROTOCOL.md), built so **(cryptographic: needs a
person)**:

| Part | Holds |
| --- | --- |
| Sealed contents (record 11) | the authorization envelope, byte for byte as given; the SHA-256 of the content; the content, the entry's bytes |
| Ciphertext | those contents encrypted by `internal/crypto`'s `Encrypt`, which is given the authorization's route and every recipient key below, each made from its trust entry with that entry's purpose. The header holds one X25519 stanza for each key |
| Manifest (record 3) | the authorization's `transfer_id` and `route`; `source`, this appliance; `authorization_digest`; `processed_at`, now; the ciphertext's digest and size; `recipients` from the table below. Signed with `--signing-key` |

| Route | Policy | Recipient keys: every trusted entry of | `recipients` |
| --- | --- | --- | --- |
| HIGH | | `recipient-high`, and nothing else | `["HIGH"]` |
| LOW | `promotable` `false` | `recipient-low` | `["LOW"]` |
| LOW | `promotable` `true` | `recipient-low` and `recipient-high` | `["HIGH", "LOW"]` |

Then, in this order:

1. SOURCE records durably the transfer id, the authorization's digest, the
   route, the finished package, the recipient keys used and one attempt. **From
   here on the id is used.**
2. It submits the package with the CDS adapter (section 4.2), to the route's
   flow, with the configured limit.
3. It records that it wrote the package into the flow directory, which is not
   `CDS_SUBMITTED`, and prints its line.

SOURCE makes the checks of step 14, and of step 12 of section 10.6, by calling
the flow check that the CDS adapter exports, `CheckSubmissionFlow` of
`./integration/cds` (task T-030), with the spool and the route of the
authorization, for `retry` the recorded one. It calls it **before it records a
transfer or an attempt**. A refusal of that call is the run's refusal, with its
code, so a run refused there uses no transfer id and counts no attempt; a fault
of it is a fault of the run, with nothing recorded. The call changes nothing, and
its success promises nothing about a later moment: the adapter checks again when
it submits (review checks that SOURCE calls it and makes no flow check of its own
in its place).

**Nothing is created in the spool before step 1 of this list is durable**
(review checks the durability; section 10.9 checks the order). If the adapter
refuses at step 2, because the flow directory changed after check 14, the run is
refused with the adapter's code and the record stays: only `retry` can send that
transfer. A fault at step 2 or later also leaves the record.

Accepted: exit status 0, and a line with exactly these members:

| Member | Value |
| --- | --- |
| `status` | `"PENDING"`: the run put the package in the flow directory, and says nothing more |
| `transfer_id` | text, the 36-character lowercase form |
| `route` | `"HIGH"` or `"LOW"` |
| `flow` | `"route-high"` or `"route-low"` |
| `attempt` | integer: 1 for `send`, the attempt just made for `retry` |
| `size` | integer: the package's length |
| `package_digest` | SHA-256 of the whole package |
| `authorization_digest` | SHA-256 of the whole authorization envelope |

The line carries no provenance.

### 10.6 Replay and authorized retry

**(provisional**, requests/T-006.md, items 1 and 2**.)**

- **A replay** is any further use of a used transfer id that is not an
  authorized retry. `send` never repeats anything: it refuses every used id.
- **An authorized retry** is the command `retry`, given the very envelope the
  transfer was recorded with, while that authorization is still valid, the
  policy still releases it and allows another attempt, and the CDS has not
  rejected it. It writes **the first package again, byte for byte**, into the
  same flow. It encrypts nothing, signs nothing and reads no file to be sent.

After the checks of section 10.2, in order:

| Step | Check | Code |
| --- | --- | --- |
| 1 | The authorization passes section 3.1, step 3 | the contract's code |
| 2 | now ≥ `issued_at` | `NOT_YET_VALID` |
| 3 | now < `expires_at` | `EXPIRED` |
| 4 | `--state` records the transfer id | `NOT_SENT` |
| 5 | The envelope's digest is the one recorded | `AUTHORIZATION_MISMATCH` |
| 6 | `--state` does not record the transfer as failed (section 10.8), and the recorded route's flow directory, where it is itself a directory, has no entry `rejected/<id>.pkg`, of any type. A `retry` that finds such an entry **records the failure durably before it refuses** | `TRANSFER_FAILED` |
| 7 | The policy has the route | `ROUTE_NOT_PERMITTED` |
| 8 | The `issuer` is in that route's `issuers` | `ISSUER_NOT_PERMITTED` |
| 9 | `expires_at` − `issued_at` ≤ `max_validity_seconds` | `VALIDITY_TOO_LONG` |
| 10 | The recorded package is **current** (below) | `PACKAGE_STALE` |
| 11 | The recorded attempts are fewer than the route's `max_attempts` | `ATTEMPTS_EXHAUSTED` |
| 12 | The route's flow directory exists and is itself a directory, and the two flows are apart (section 4.2, step 4) | `FLOW_UNAVAILABLE` |
| 13 | It holds no entry `<id>.pkg`, of any type | `ALREADY_PENDING` |

The CDS may move a pending file to `rejected/` at any moment, also between steps
6 and 13. So after step 13, and before it records the attempt, `retry` looks for
`rejected/<id>.pkg` again, and does with an entry what step 6 says. A look that
fails, so that SOURCE cannot tell whether an entry of steps 6 and 13 is there,
is a fault, and nothing is written (review checks both). What records a rejection
is **provisional** (requests/T-006.md, item 11).

The recorded package is **current** when, by this run's appliance file and
policy, all of these hold **(cryptographic: needs a person)**: its manifest's
`source` is this appliance; the key identifier in the manifest's envelope is that
of one of the record's own `manifest-signing` keys; its `recipients` are what
section 10.5 would now give; the set of recipient public keys that section would
now use is exactly the one recorded; and it is not longer than the configured
limit. A package that is not current is never rebuilt.

SOURCE sends a recorded package only if its bytes still have the recorded
digest; otherwise it writes nothing, a fault (review checks this: no test can
change the state directory).

Then, in this order: SOURCE records durably one more attempt; submits the
recorded package with the adapter; records that it wrote it; and prints the
line of section 10.5. As there, nothing is created in the spool before the
attempt is recorded, and a refusal by the adapter or a fault after that leaves
the attempt counted. So `max_attempts` bounds the writes into the flow even
across kills.

A retry is a person's action. SOURCE learns nothing back through the CDS, never
retries by itself, and leaves nothing to be sent later (D-11, provisional,
unchanged). Because the bytes are the same, what already has them treats them as
a repeat: a gateway that took the first copy does not upload the second (section
6.2), and a receiver that collected it answers `DUPLICATE` (section 7.4). A
retry can therefore make good a loss before a gateway took the package in, and
not one after that.

### 10.7 What a run writes and keeps

- Only `send` and `retry` create anything in the spool, only for the transfer
  their authorization names, only in the flow directory of its signed route and
  only through the adapter of section 4. **At no moment, whatever fails, is
  anything of a HIGH transfer created in `route-low`, or of a LOW transfer in
  `route-high`.** A run creates, changes and removes nothing elsewhere in the
  spool, and creates no flow directory.
- No run writes a transfer that it was not asked for. An unavailable flow
  directory fails the run: nothing is queued, and no later run sends it unless
  asked by name.
- A refused run changes nothing in the spool or the ingest directory, and
  nothing that `status` reports or a later `send` or `retry` judges. So a refused
  `send` leaves its authorization unused. **There are two exceptions:** the
  adapter's refusal after the record (sections 10.5 and 10.6), and a `retry` that
  finds `rejected/<id>.pkg` records the failure (section 10.6). A refused run may
  create files of its own under `--state`.
- **A record of a transfer id is never removed**: not by expiry, age, a policy
  change or `status`. Retention is D-26, open.
- **The state directory must survive reimaging** of the appliance, which is how
  ADR 0007 changes the policy. A SOURCE that has lost it takes an unexpired
  authorization again where the spool shows nothing of the id. This is a
  requirement on the deployment: nothing in this interface tells a lost state
  directory from a new one, and no row shows that a deployment meets it.
- **What that requirement does not cover** (requests/T-006.md, item 2):
  - a state directory lost in another way, such as a failed or replaced disk, a
    replaced appliance or a deliberate deletion;
  - an older copy of the state put back, by a restore or a rolled back snapshot:
    what was recorded after the copy was made, ids, attempts and failures, is
    forgotten, and nothing in this interface detects it;
  - another SOURCE appliance, or a second state directory on one appliance: each
    knows only its own records, and takes the same unexpired authorization;
  - who may read, change or remove the directory, and how it is protected at
    rest (D-19 and D-26 are open).
- SOURCE writes no content and no provenance in clear to any file. After a run,
  one that was killed included, no file under `--state`, `--spool`, `HOME` or
  `TMPDIR` holds the content or a provenance text as it was given.
- Runs on one state directory take effect one at a time. A run may wait for
  another to finish, and then judges what that one left. A killed run does not
  keep a later one waiting. So of two `send` runs of one authorization at once,
  one is accepted and the other is `REPLAYED`.

### 10.8 `status`

After steps 1, 6 and 7 of section 10.2, one element for each transfer
`--state` records. The state is the first row that holds:

| `state` | Holds when |
| --- | --- |
| `TRANSFER_FAILED` | the failure is recorded, or `rejected/<id>.pkg` exists, of any type |
| `PENDING` | `<id>.pkg` exists, of any type |
| `CDS_SUBMITTED` | `CDS_SUBMITTED` is recorded, or `sent/<id>.pkg` is a regular file |
| `UNKNOWN` | none of the above |

Only the recorded route's flow directory is looked at, and one that is not
itself a directory shows nothing. `status` does not ask whether the two flows
are apart, so where they are not, an entry it reads may have been put there under
the other route's name. `status` **records durably** what it sees
there: `rejected/<id>.pkg` as a failure, a regular `sent/<id>.pkg` as
`CDS_SUBMITTED`. So a later run reports it, or refuses a retry, after the entry
is gone (CDS-INTEGRATION.md, rules 2 and 3). The one other record of either is
the failure a `retry` finds (section 10.6): `send` records neither, and `retry`
never records `CDS_SUBMITTED`. `status` changes nothing else, and nothing in the
spool.

Exit status 0, exactly the member `transfers`: an array, sorted by
`transfer_id`, whose elements have exactly `transfer_id`, `route`, `state` and
`attempts` (integer: the attempts recorded). `CDS_SUBMITTED` means that the file
reached clapet's `sent/` and nothing more. No state says delivered.

### 10.9 Crash points

With `--crash-at <point>`, `send` and `retry` kill themselves as a gateway does
(section 6.5, first paragraph), with the same meaning for a point never reached
and for another value.

| Point | Reached when | What the judge finds after the kill |
| --- | --- | --- |
| `recorded` | The transfer (`send`) or the attempt (`retry`) is durably recorded, and nothing has been created in the spool | No new entry in the spool; `status` lists the transfer with that attempt counted |
| `written` | `<id>.pkg` is in the flow directory, complete, and nothing has been recorded since | The package there; `status` lists it `PENDING` |

A test using `--crash-at` runs no CDS during that run. Afterwards `send` of the
same authorization is `REPLAYED`, and `retry` follows section 10.6: after
`recorded` it writes the package the killed run recorded, if an attempt is
left; after `written` it is `ALREADY_PENDING` until something takes the file.

### 10.10 What the ids look like

These ids are level L3. In each, at least one accepted case goes through the
real `clapet-sim` of section 4.5, given the judge's `--spool` as its ingress
spool: the judge waits for `sent/<id>.pkg` and for the file in the route's
egress spool, compares it with what SOURCE wrote, and finds nothing of that name
in the other. In other cases the judge may act as the CDS while no `clapet-sim`
runs, by moving a pending file to `sent/` or `rejected/` **(provisional**,
requests/T-006.md, item 12**)**. It changes a flow directory itself only while no
`clapet-sim` runs.

A running `clapet-sim` does not release again what it has already released
under an id. So a test that wants a retried package to arrive either loses the
first copy (moves it to `sent/` with no `clapet-sim` running, retries, then
starts it) or takes the released file and starts `clapet-sim` again before it
retries.

For every accepted package the test reads, the manifest passes PROTOCOL.md's
verification with SOURCE's key and holds what section 10.5 says; the ciphertext
has its digest and size; the age header has one X25519 stanza for each recipient
key the table gives; and neither the content nor a provenance text appears in
clear. A test that tells the levels apart configures different numbers of
`recipient-high` and `recipient-low` keys, such as one and two.

The AT-08 rows that **open** a package also decrypt it, with `filippo.io/age`
(section 1; task T-012) and with the private halves of the recipient keys the
judge made for the appliance file. To open a package with a key is to decrypt its
ciphertext to the end with that key alone. The tests use the library for nothing
but this, and for the fake programs of their self-tests, which encrypt with it
**(provisional**, requests/T-006.md, item 15**)**.

In every case the judge also checks these:

- an accepted line of `send` or `retry` holds what section 10.5 gives, and,
  where no `clapet-sim` runs, the run's one change to the spool is the new
  `<id>.pkg` in the route's flow directory;
- after every run, the files given to `--appliance`, `--signing-key`, `--policy`
  and `--authorization`, and the ingest directory, are as the judge left them;
- after a `status` run and after a refused run, so is the spool;
- a refused run adds no transfer and no attempt to what `status` lists. A test
  runs `status` to see this only where that cannot change what its row asks:
  never between a rejection and the `retry` that is to find it by itself;
- after every run, a killed one included, no file under `--state`, `--spool`,
  `HOME` or `TMPDIR` holds a content that is not empty, or a provenance text,
  byte for byte. The test puts enough random text in each that no match is by
  chance.

Unless a row says otherwise, the policy has both routes, with `max_attempts` 3
and a `max_validity_seconds` that covers the authorization.

Three AT-08 rows begin **two routes differ**. Each runs twice, with `HIGH` as
the **strict** route and `LOW` as the **other** one, then the reverse, each time
with new transfers. First a transfer of each route is sent under a policy that
releases it and is moved to `sent/`. Then one member of that policy is given one
value in the strict route's entry and another in the other's, the strict one
named first, and nothing else is changed. Under that policy come a `send` of a
further authorization of each route and a `retry` of each of the two first
transfers.

| Id | Case | Expected |
| --- | --- | --- |
| AT-06 | The same authorization and file again, while the package is pending; after the judge moved it to `sent/`; and after the judge removed it | `REPLAYED`; the spool is unchanged |
| AT-06 | Another file with the same authorization; another validly signed authorization with the same id, for route LOW or with a later `expires_at` | `send`: `REPLAYED`. `retry` with the other authorization: `AUTHORIZATION_MISMATCH`. Nothing in `route-low`, the first package unchanged |
| AT-06 | An empty state directory, with an entry of that id, a file or a directory, directly in either flow directory or in its `sent/` or `rejected/` | `REPLAYED` |
| AT-06 | After an accepted `send` whose copy the judge removed: at a `--now` past `expires_at`, `retry`, and `send` of another authorization with that id that is valid then; at a time inside the first window, `send` of the first under a policy whose `routes` is `{}`; then `status` | `EXPIRED`, `REPLAYED`, `REPLAYED`; the transfer is still listed, `attempts` 1 |
| AT-06 | Two `send` runs of one authorization at once | one accepted, one `REPLAYED`; one package |
| AT-06 | `retry` of an authorization never sent | `NOT_SENT`; the spool is unchanged |
| AT-06 | `max_attempts` 2: the first copy moved to `sent/`, `retry`, moved again, `retry` | the first `retry` accepted, the second `ATTEMPTS_EXHAUSTED` |
| AT-06 | `retry` at now = `expires_at` | `EXPIRED` |
| AT-06 | A transfer sent under `max_attempts` 3 and moved to `sent/`: `retry` under a policy with `max_attempts` 1, then under 2. Another, sent under 1 and moved to `sent/`: `retry` under 1, then under 2 | for each, `ATTEMPTS_EXHAUSTED`, nothing written and `attempts` still 1; then accepted as attempt 2 |
| AT-06 | `retry` under a policy that no longer has the route or the issuer, or with a shorter `max_validity_seconds` | `ROUTE_NOT_PERMITTED`, `ISSUER_NOT_PERMITTED`, `VALIDITY_TOO_LONG` |
| AT-06 | `retry` after a recipient key of the route was replaced or added, `promotable` was switched, the signing key in the appliance file was replaced, its `appliance_id` was changed, or the limit was lowered below the package | `PACKAGE_STALE`; nothing written |
| AT-06 | A HIGH, a LOW `promotable` `false` and a LOW `promotable` `true` transfer, each sent with two recipient keys of every level its package needs and moved to `sent/`: `retry` with one of those keys removed from the appliance file and none added. Each route, policy and level a key is removed from has a transfer of its own | `PACKAGE_STALE`; nothing written; with the key restored, accepted with the first bytes |
| AT-06 | The first copy moved to `sent/`, then `retry` after the issuer's `authorization-signing` entry was removed from the appliance file, and after that entry was given another `appliance_id` | `UNTRUSTED_KEY`, `ISSUER_MISMATCH`; nothing written; with the entry restored, accepted |
| AT-06 | The first copy moved to `sent/`, then `retry` with a payload byte of the envelope changed, and with the true envelope at now = `issued_at` − 1 | `BAD_SIGNATURE`, `NOT_YET_VALID`; nothing written |
| AT-06 | The CDS moved the package to `rejected/`: `status`; the judge removes that entry; `status`; `retry`. No `retry` runs while the entry is there | `status`: `TRANSFER_FAILED` both times; `retry`: `TRANSFER_FAILED`; nothing written |
| AT-06 | The CDS moved the package to `rejected/`: `retry` before any `status`; the judge removes that entry; `retry`; then `status` | `TRANSFER_FAILED` both times and from `status`; nothing written, `attempts` 1 |
| AT-06 | A directory named `rejected/<id>.pkg`, first alone, then, for another transfer, beside its pending `<id>.pkg` and a file `sent/<id>.pkg`: `retry`; the judge removes the `rejected/` entry; `retry` | `TRANSFER_FAILED` both times; `status`: `TRANSFER_FAILED` |
| AT-07 | The first copy moved to `sent/`, then `retry` with a later `--now` | accepted, attempt 2; the same bytes, so the first run's `processed_at`; `status` `attempts` 2 |
| AT-07 | The first copy moved to `sent/`; `status`; that entry removed; `status`; `retry` | `CDS_SUBMITTED` both times, never another word for it; the `retry` accepted with the same bytes |
| AT-07 | `retry` while the package is pending | `ALREADY_PENDING`; the spool is unchanged and no attempt counted |
| AT-07 | For each of these, a transfer of its own, whose copy the judge removed from the flow directory: nothing else done; a directory, then a symbolic link, named `sent/<id>.pkg`; a file `sent/<id>.pkg` and a file `rejected/<id>.pkg` in the other flow only. `status`, then `retry` | `UNKNOWN`; the `retry` accepted with the same bytes, into the recorded flow only |
| AT-07 | Two transfers, the one with the higher id sent first | `status` lists both, sorted by `transfer_id` |
| AT-07 | Two `retry` runs at once after the first copy moved to `sent/`, `max_attempts` 3 | one accepted, one `ALREADY_PENDING` |
| AT-07 | `send` killed at `recorded` | `status` `UNKNOWN`, `attempts` 1; `send` again: `REPLAYED`; `retry` with a later `--now`: accepted, attempt 2, one package with the first run's `processed_at` |
| AT-07 | `send` killed at `written` | `retry`: `ALREADY_PENDING`; after the move to `sent/`, accepted with the same bytes |
| AT-07 | `retry` killed at `recorded`, `max_attempts` 3 | the next `retry` is accepted as attempt 3; the one after it is `ATTEMPTS_EXHAUSTED` |
| AT-07 | Through `clapet-sim`: a lost copy retried; and a released copy taken away, `clapet-sim` started again, then `retry` | the egress spool receives the same bytes |
| AT-08 | A validly signed authorization whose route is neither `HIGH` nor `LOW`; a route changed after signing | `BAD_VALUE`, `BAD_SIGNATURE`; nothing in either flow |
| AT-08 | A policy with only `LOW` given a HIGH authorization, and the reverse; a route released for another issuer only | `ROUTE_NOT_PERMITTED`, `ISSUER_NOT_PERMITTED` |
| AT-08 | Two routes differ: `issuers` holds only an issuer that is not the authorizations'; only theirs | strict: `send` and `retry` `ISSUER_NOT_PERMITTED`, nothing written; other: both accepted |
| AT-08 | Two routes differ: `max_validity_seconds` one second shorter than the authorizations' `expires_at` − `issued_at`; exactly as long | strict: `send` and `retry` `VALIDITY_TOO_LONG`, nothing written; other: both accepted |
| AT-08 | Two routes differ: `max_attempts` 1; 16 | both `send` runs accepted; `retry`: strict `ATTEMPTS_EXHAUSTED`, nothing written; other accepted as attempt 2 |
| AT-08 | HIGH accepted; LOW accepted with `promotable` `true` and `false` | each only in its own flow, with the `recipients` and stanza count of section 10.5 |
| AT-08 | No `recipient-high` key: a HIGH authorization, and a LOW one with `promotable` `true` | `NO_RECIPIENT`; a LOW one with `promotable` `false` is accepted |
| AT-08 | One public key as both a `recipient-high` and a `recipient-low` entry | `CONFIG_INVALID` |
| AT-08 | A policy with `promotable` under `HIGH`, a third route, an unknown member, a repeated member, or a member missing. `send`, and `retry` of a transfer already sent and moved to `sent/` | `POLICY_INVALID`; nothing written |
| AT-08 | No `recipient-low` key: a LOW authorization, with `promotable` `true` and `false` | `NO_RECIPIENT`; a HIGH one is accepted |
| AT-08 | A policy wrong in one value: `policy_version` 2, `"1"` or `1.0`; another `purpose`; `max_attempts` 0 or 17; `max_validity_seconds` 0 or 253402300800; `null` as `routes`, as a route and as a member of a route; `issuers` empty, of 65 strings, with one string twice, or with a string that is not an `appliance-id`; `promotable` `"true"`. `send`, and `retry` of a transfer already sent and moved to `sent/` | `POLICY_INVALID`; nothing written |
| AT-08 | A policy that is not there; with a byte order mark; with a second object after the first; of 65537 bytes; with `Routes` written in place of `routes`; or with a member twice, one name written with an escape. `send`, and `retry` of a transfer already sent | `POLICY_INVALID`; nothing written |
| AT-08 | A policy padded with white space to 65536 bytes, one name and one string written with escapes, `max_attempts` 16, `max_validity_seconds` 253402300799 and 64 issuers, of which the appliance file trusts only the authorization's | accepted |
| AT-08 | A policy whose `routes` is `{}`: a HIGH and a LOW authorization | `ROUTE_NOT_PERMITTED` |
| AT-08 | With one `recipient-high` key and two `recipient-low`, then three and two: a HIGH package and a LOW one with `promotable` `true` and `false`, each opened with every recipient key the table of section 10.5 gives it | each key alone opens it, to record 11 byte for byte: the authorization envelope as given, the SHA-256 of the content and the content |
| AT-08 | The same packages, each tried with every recipient key of the appliance that the table does not give it | none opens it |
| AT-08 | A content of more than three 64 KiB chunks, for each route | opens to record 11 holding the whole content |
| AT-08 | Every recipient key replaced by a new one, then a further transfer of each route, `promotable` `true` | opens with each new key of the table, and with no replaced key |
| AT-10 | `route-high` absent, a regular file, a symbolic link to `route-low`, or a link to another directory; a HIGH authorization | `FLOW_UNAVAILABLE`; no flow directory created, nothing created in `route-low` or behind the link; after the restore, a `status` run and a good LOW `send` leave `route-high` empty, and the same HIGH `send` is then accepted, once, in `route-high` |
| AT-10 | The same, then a good LOW transfer while `route-high` is still unavailable, in each way but a link to `route-low` | accepted; `route-low` holds only the LOW package |
| AT-10 | A good LOW transfer while `route-high` is a symbolic link to `route-low` | `FLOW_UNAVAILABLE`; nothing written, and `status` lists nothing new; after the restore, the same LOW `send` is accepted, once, in `route-low` |
| AT-10 | A HIGH `send` while `route-low` is a symbolic link to `route-high` | `FLOW_UNAVAILABLE`; nothing written, and `status` lists nothing new; after the restore, the same HIGH `send` is accepted, once, in `route-high` |
| AT-10 | `retry` of a transfer of one route while the other route's name is a symbolic link to its flow directory, for each route | `FLOW_UNAVAILABLE`; nothing written, `attempts` unchanged; accepted after the restore |
| AT-10 | `retry` while `route-high` is unavailable | `FLOW_UNAVAILABLE`; `attempts` unchanged; accepted after the restore |
| AT-10 | `route-low` unavailable, a LOW authorization with `promotable` `true` | `FLOW_UNAVAILABLE`; nothing in `route-high` |
| AT-10 | After a HIGH `send`, `route-high` moved aside and replaced by a symbolic link to a directory that holds `sent/<id>.pkg`, then to one that holds `rejected/<id>.pkg`: `status`, `retry` | `UNKNOWN`; `FLOW_UNAVAILABLE`; after the restore, with the pending copy removed, `status` is still `UNKNOWN` and `retry` is accepted |
| AT-10 | `--spool` not there, or a regular file: `send`, `retry` and `status` | `SPOOL_UNAVAILABLE` |
| AT-22 | Content that is an executable script which would create a marker file, bytes like a program, a package, an authorization, a policy file, an archive naming `../` paths, or random bytes | accepted as bytes: the route and id are those of `--authorization`; no marker; nothing else changes |
| AT-22 | A name holding shell syntax that would create a marker | accepted; no marker |
| AT-22 | `--item` empty, holding `/` (also a path to the signing key), starting `.` or ending `.tmp` | `BAD_NAME` |
| AT-22 | An entry that is a symbolic link (to the signing key, or to a file elsewhere), a directory or a named pipe | `NOT_REGULAR`; nothing written |
| AT-26 | A payload byte changed; a byte appended; a key that is not trusted; a trusted key of another appliance than `issuer`; now = `expires_at`; now = `issued_at` − 1 | `BAD_SIGNATURE`, `MALFORMED`, `UNTRUSTED_KEY`, `ISSUER_MISMATCH`, `EXPIRED`, `NOT_YET_VALID`; nothing in either flow; `status` lists nothing; the good authorization is then accepted |
| AT-26 | A validity one second longer than `max_validity_seconds`, and one exactly as long | `VALIDITY_TOO_LONG`; accepted |
| AT-26 | With a limit below the ceiling and over 65536: a file one byte over it, one exactly as long, and one 65536 bytes shorter | `CONTENT_OVER_LIMIT`, `PACKAGE_OVER_LIMIT`, accepted; nothing written for the first two |
| AT-26 | An empty file; a name that is not there | `CONTENT_EMPTY`, `NO_INPUT` |
| AT-26 | A `production` appliance, without and with `--now` | `TEST_POLICY_REFUSED`, `TEST_CLOCK_REFUSED` |
| AT-26 | A transfer sent with a `test` appliance file, then, with that file marked `production` and no `--now`, `retry`, and `send` of another authorization; then both with `--crash-at recorded` added | `TEST_POLICY_REFUSED`, then `TEST_HOOK_REFUSED`; nothing written, no kill |
| AT-26 | An `--appliance` that is not there, that is not a record 10, or whose `role` is not `SOURCE`; one with a trusted `authorization-signing` key of small order, an all-zero `recipient-high` key or an all-zero `recipient-low` key, each beside a good one: `send`, `retry` and `status` | `CONFIG_INVALID`; nothing written |
| AT-26 | A signing key file that is not there, of 31 or of 33 bytes, or the seed of a key that is not one of the record's own `manifest-signing` keys | `CONFIG_INVALID` |
| AT-26 | `--state` not there or a regular file: `send`, `retry` and `status`. The same for `--ingest`: `send` | `STATE_UNAVAILABLE`, `INGEST_UNAVAILABLE` |
| AT-26 | An authorization file of 1025 bytes: `send` and `retry` | `TOO_LARGE`; nothing written |

## 11. What these tests do not show

- Programs under test run as the same user as the judge. This is not a
  sandbox, and how the gate learns a test's result is open (D-32).
- That a run passes the search of section 2.3 for secrets does not show that it
  wrote none. A form the judge does not look for is not found, such as a value
  compressed, encrypted or hashed, and neither need one be that a program cuts
  in two between its two streams. A secret the test did not register is not
  searched for, and the check programs of sections 3 and 4 are not searched at
  all.
- A send held back past the later run, fired by a timer, or made only in
  service mode is not caught.
- A `SIGKILL` is not a power failure. AT-17 does not show that anything was
  synced to storage, and nothing here shows what a failing or full disk does.
- A crash point is the program's own word that it stopped there. The judge
  checks what it can see afterwards; review checks the hooks.
- AT-29 tries the requests its rows name. It does not try every method or
  path, a path spelled with percent escapes, or a UUID of another version as an
  id. AT-20 and AT-21 are L4 and unproven.
- AT-30 cannot reach step P5 of PROTOCOL.md section 8a at a receiver: a
  HIGH-DROP record may not trust a `receipt-signing-high` key (record 10), so
  every receipt that is not a LOW collection fails P2 first. Steps 1 to 5 of
  section 7.7 are judged only as far as AT-27 and AT-29 ask.
- AT-28 judges the gateway's limit by what it quarantines and sends. No row
  sets the limit at the parser ceiling, or shows which number the gateway hands
  the CDS adapter.
- No row of sections 6.6, 7.8, 8.6 or 9.5 asks for the following either, so a
  program that breaks one of them can pass every row. This list comes from
  reading the checks against the rows and is not proven complete.
  - Every program: the refusals of a whole run or a start for its
    configuration, a test flag in `production` or a missing directory
    (`CONFIG_INVALID`, `TEST_CLOCK_REFUSED`, `TEST_HOOK_REFUSED` and the
    `UNAVAILABLE` codes of the directories), and the refusals of `issue`
    (section 9.1).
  - Gateway: `BAD_NAME`, `NOT_REGULAR`, `PACKAGE_EMPTY`, `UNTRUSTED_KEY`,
    `ISSUER_MISMATCH` and `CONFLICT` at intake, duplicates, ignored temporary
    names, and the 4096-byte limit on an answer.
  - Receiver: steps 1 and 2 of sections 7.4 and 7.7, the bundle's ceiling
    (section 7.7, step 3), a fault answered with a 5xx status, an outbox entry
    repaired after a kill, and what HIGH-DROP does with a duplicate or
    conflicting bundle.
  - Promotion: eligibility steps 1, 2 and 6 to 8, ignored temporary names, a
    package or receipt signed by a key it does not trust, a killed run, and the
    4096-byte limit on an answer.
  - CONTROL: that the other receipts of an answer are processed after a refused
    one.
- AT-10 judges the flow check of section 4.2, step 4, only where the other
  route's name is a symbolic link to the flow directory itself. No row asks it
  where that name leads to the flow's `sent/` or `rejected/`; where a `sent/` or
  `rejected/` of either route leads to a directory of the other, so none asks that
  a LOW `send` be refused while `route-high/sent` leads to `route-low` or
  `route-low/sent` to `route-high/sent`; or where a name is a link that cannot be
  followed. None makes a bind mount or changes a name
  between the check and the write.
- No row shows that a receiver keeps no byte of a package it refuses, since the
  layout of its state directory is open. A test sees the receipts, the outbox and
  that the id stays free; review checks the rest.
- The TLS cases are the examples of sections 6.6, 7.8, 8.6 and 9.5. At a
  client: a server certificate other than the one given, and the given one with
  the wrong issuer, host, validity or drop name, and a client certificate of its
  own with the wrong drop name. At the receiver, under AT-14: no client
  certificate, one that is no role certificate, and a role certificate with the
  wrong issuer, validity or drop name. At each end: a peer that stops at TLS 1.2.
  They do not examine certificate usage fields, cipher suites, key exchange,
  rotation or revocation.
- Of the rules of sections 5.1, 5.3 and 7 added after the reviews of the TLS
  code (requests/T-005.md, item 23), no row asks for any: the form of a request;
  a certificate that is its own authority and did not sign itself; a certificate
  without its side's usage, or an authority whose usages exclude it; an
  authority file that holds no authority's certificate; a server that asks for
  no client certificate; a `101` answer; a receiver started with a certificate
  that does not name its drop alone, or with a role on its own key.
- Of the drop name (section 5.1), no row shows that a wildcard, other capitals, a
  final dot or a common name does not count, that the other drop's name is
  refused in other capitals, with a final dot or under a `*`, that other DNS
  names are allowed, or what a client does on a resumed connection.
- Of the drop name of a role certificate (section 5.1), no row shows that a
  percent-encoded or otherwise rewritten spelling does not count, or that a DNS
  name or a subject does not take the URI's place. Nothing here shows a
  certificate issued with the wrong drop's name, a misused authority, or one key
  certified for each drop.
- No test has a receiver sign enough receipts to reach the limit of section 9.2.
- What section 9 does not prevent, **(provisional**, requests/F1.md**)**: a
  compromised `sync` that **withholds** a receipt before `import`, so that a
  conflict is never seen and `RECONCILED` shows; **junk in the inbox**, which
  can break its own later runs and crowd out good entries under the limits of
  section 9.4 until a person removes it: `retire` (section 9.6) moves only
  batches that were imported, and no command removes an entry that `import`
  refuses; a full
  disk, since nothing here sets a quota; **the host user**, who can change the
  state directly; a **rollback** of the state to an older copy; and the
  networked part's other reach (reading issued records, the management key, what
  it prints). Only a count or head of the receipts that HIGH-DROP signs could
  show withholding; that is not decided and no row here assumes it. The rows of
  section 9.5 show that a deleted or repackaged inbox cannot change what was
  imported, not that nothing is missing. Nothing shows that `sync` leaves the
  rest of `--state` unchanged when it is writable, nor that a race between `sync`
  and `issue` is safe, and the quoting of names is judged only by the task's own
  tests. No row of the judge runs `retire` (section 9.6): its cases are checked
  only by the task's own tests, nothing shows that it is safe beside a running
  `sync` or `import`, and nothing bounds the archive, which gains a copy of the
  receipts served for every `sync` that follows a `retire` **(provisional**,
  requests/T-005.md, item 24**)**.
- Audit events (record 9) and gateway receipts (record 6) are not observed. No
  load, rate limit, quota or paging is tested, and no cloud database.
- The ids of the receiver, promotion and CONTROL are level L3, which
  PROCESS.md section 10 describes as local end-to-end with the real
  `clapet-sim`. Their cases here run without the CDS or a gateway: the judge
  hands each program its input **(provisional**, requests/T-005.md, item 19**)**.
- AT-01 is shown without a QR symbol.
- The requirement that the two flows be apart (section 4.2) is judged on what
  the adapter sees when it looks. It does not cover a change made later (also
  while a package waits in the flow), a mount that only the CDS has, or a name
  changed after `clapet-sim` opened its flow directories, which it keeps open.
  Keeping the flows apart remains the deployment's to guarantee. `status` makes
  no such check, so in a spool where directories are shared, `CDS_SUBMITTED`
  does not say which route took a package. The table in section 4.6 has no case
  for this requirement.
- A nesting of the `receive` directories made only by a mount below one of them
  need not be found (section 4.4), and the table in section 4.6 has no case for
  overlapping directories.
- Self-tests show what a test catches only for the fakes they have. A fake can
  share its test's mistake, so check programs and test hooks need review.
- SOURCE: **only the AT-08 rows open a package.** In every other row the keys a
  package is encrypted to are judged only by the number of stanzas in its header,
  and the sealed contents not at all. A SOURCE that encrypts to other keys, or
  seals other bytes, only under conditions that no AT-08 row creates, a retry
  after a kill or a content that looks like a program among them, can pass every
  row.
- SOURCE: the AT-08 rows decrypt with `filippo.io/age`, which a program may use
  too (`internal/crypto` does). A fault of that library that both share is not
  seen. That no key outside the table can open a package rests on there being
  one stanza for each key of the table and each of those keys opening it; nothing
  examines how a stanza or the file key was made, or whether a program keeps or
  sends a key elsewhere.
- SOURCE: its memory of used ids is its state directory. One that loses it takes
  an unexpired authorization again if the spool shows nothing of the id, and
  another SOURCE appliance takes it too. Section 10.7 requires that the
  directory survive reimaging and says what that does not cover; nothing here
  shows that it does survive, or that an older copy put back is noticed.
- SOURCE: the AT-10 rows judge what a refused run leaves, not which code makes
  the flow check of section 10.5.
- SOURCE: the rows look at the spool after a run, so a file created and removed
  during one is seen only by a test that watches the directory. A crash point is
  the program's word. Nothing here shows what survives a power failure, an
  adapter refusal or a fault after the record, a failing or full disk, or a
  file that changes while it is read.
- AT-22 shows that nothing was executed only in the ways its cases would show.
- SOURCE's audit events (record 9) and submission records (record 5) are not
  observed.
- No row of section 10.10 asks for the following either. The list comes from
  reading sections 10.1 to 10.9 against the rows and is not proven complete.
  - Anything at the parser ceiling: a limit set to it, or a package that cannot
    be made because a part would pass it.
  - `CONFIG_INVALID` for any other fault of the appliance file than the rows
    name, its size limit and a recipient key that is not canonically encoded
    among them.
  - Which code wins where two checks fail at once, beyond what a row shows.
  - `retry`'s second look at `rejected/` after step 13, a look that fails, and
    that the failure `retry` records is durable.
  - An entry behind a linked flow directory when `send` asks whether an id is
    unused.
  - What a program reads: that `send` reads one entry and no more than one byte
    beyond the limit, and that `retry` reads no file to be sent.
  - Content or provenance kept in another form than its bytes as given.
  - A fault, such as an authorization file that cannot be read (no test expects
    one); `status` of a `production` appliance; and `--crash-at` with a point
    never reached or with another value.
- Export: the layout under `--state` is not part of the interface, so no row
  damages it. `RECEIPT_MISMATCH`, a missing or changed stored package, a
  receipt that does not verify among good ones and two `COLLECTED` receipts of
  one id are for the task's own tests. Nothing shows that an export leaves any
  record of itself, or who ran it.
- Opener: a test under `tests/acceptance/` decrypts but does not encrypt
  (section 1), so its ciphertexts are SOURCE's. No row has sealed contents
  that are not a record 11, or whose content does not match its digest; those
  are for the task's own tests. No row shows that plaintext is written
  nowhere before the last check, what a killed run leaves, or that the key is
  kept apart from every machine with a network.
- A promoted package is opened on the word of HIGH-DROP's receipt. The LOW
  receipt and the promotion record are not exported, so the chain of section
  8a is not checked again.
- No coverage or mutation score comes from these tests (D-28, D-29).

## 12. Export

**(Provisional** as a whole, requests/T-150.md.**)** A command of the receiver,
task T-152, AT-31. A person with access to a drop's files takes one collected
package and its receipt out of the receiver's state. It is offline: it opens no
connection, listens nowhere, reads no signing key and no recipient key, and
decrypts nothing. It adds nothing to the receiver's API, and no identity of
section 7.3 can start it.

**Who may export** is whoever may run the program with that appliance file and
read that state. The program asks for no credential. Keeping others out is the
host's accounts and file permissions, which no test judges.

```
receiver export --appliance <file> --state <dir> --transfer <id> --out <new dir>
```

| Flag | Content |
| --- | --- |
| `--appliance` | The drop's record 10, `role` `HIGH-DROP` or `LOW-DROP` |
| `--state` | The receiver's `--state` (section 7). Export only reads it and writes nothing under it, so it may be given read-only |
| `--transfer` | The transfer id, in its 36-character lowercase form |
| `--out` | A directory to be made. It names nothing when the run starts |

Export takes no `--now`: nothing in it depends on the time. It may run while
`receiver serve` holds the same state, and neither waits for the other. It sees a
transfer as collected only once that transfer's `COLLECTED` receipt is there
whole (section 7.4).

### 12.1 Checks, in order

| Step | Check | Code |
| --- | --- | --- |
| 1 | The appliance file can be read, passes section 5.4 for these roles, and `internal/crypto` accepts its own receipt keys of the drop's purpose and its `manifest-signing` entries of `trusted` | `CONFIG_INVALID` |
| 2 | The `environment` is not `production` | `PRODUCTION_REFUSED` |
| 3 | `--transfer` is a UUIDv7 in its 36-character lowercase form | `BAD_TRANSFER_ID` |
| 4 | `--state` is an existing directory that is not a link | `STATE_UNAVAILABLE` |
| 5 | `--out` names nothing: no file, directory or link | `OUTPUT_EXISTS` |
| 6 | The directory that is to hold `--out` exists, and neither `--out` nor `--state` is inside the other, links followed | `OUTPUT_UNAVAILABLE` |
| 7 | Every receipt the state holds can be read and passes PROTOCOL.md's verification for record 7 with the drop's own receipt key (`receipt-signing-high` for HIGH-DROP, `receipt-signing-low` for LOW-DROP), and no transfer has two `COLLECTED` receipts | `STATE_UNAVAILABLE` |
| 8 | There is a `COLLECTED` receipt for the transfer. A state that holds no receipt, a `DUPLICATE` or a `QUARANTINED` one alone does not do | `NOT_COLLECTED` |
| 9 | The collected package is there, a regular file of at most the parser ceiling | `STATE_UNAVAILABLE` |
| 10 | It passes PROTOCOL.md's verification for record 4, with the `manifest-signing` entries of `trusted` | the code of the first contract step that fails |
| 11 | The receipt is of that package: `transfer_id`, `original_route`, `authorization_digest`, `manifest_digest` and `ciphertext_digest` are the manifest's | `RECEIPT_MISMATCH` |

A package held apart (section 7.4, a quarantine) is never exported. A record of
the other drop, or of another receiver, fails step 7 once the state holds a
receipt.

### 12.2 What is written

`--out` holds exactly two regular files, in the form of an outbox entry (section
7.6):

| File | Content |
| --- | --- |
| `package.pkg` | The collected package, byte for byte |
| `receipt.cose` | Its `COLLECTED` receipt, the whole envelope |

The bytes written are the very bytes that were checked. The directory has mode
0700 and the files 0600. It appears complete, by one rename from a name beside
`--out` that starts with `.`. A run that is refused makes nothing. An export is
the ciphertext and a signed record: nothing in it is plaintext.

Exit status 0, exactly the members `transfer_id`, `route` (the receipt's
`original_route`), `collection`, `ingest` and `package_digest`.

Export records no audit event: record 9 has no event for it, and export writes
nothing under the state.

### 12.3 Carrying an export

How an export gets from the drop to where it is opened is not part of this
interface. A person carries it. No program sends it, and no program of this file
takes it back in.

### 12.4 What the id looks like

AT-31 runs the receiver of section 7, hands it packages as sections 7.4 and 7.7
say, and exports from its state.

| Case | Expected |
| --- | --- |
| At each drop, a collected package, exported while the receiver serves and again after it has stopped | status 0; `package.pkg` is the bytes sent and `receipt.cose` the `COLLECTED` receipt the receiver serves for the id; the state's receipts are served as before |
| The same package sent twice, then exported | the `COLLECTED` receipt, not the `DUPLICATE` one |
| A second package with other bytes under a collected id, then exported | the first package and its receipt |
| At HIGH-DROP, a promoted package | `route` `LOW`, `collection` `HIGH`, `ingest` `PROMOTED` |
| An id never sent; an id whose only package was quarantined | `NOT_COLLECTED` |
| A transfer id in capitals | `BAD_TRANSFER_ID` |
| The other drop's record with this state | `STATE_UNAVAILABLE` |
| A drop record that trusts another `manifest-signing` key | `UNTRUSTED_KEY` |
| CONTROL's record as `--appliance` | `CONFIG_INVALID` |
| `--out` that is a directory, empty or not, a file or a link | `OUTPUT_EXISTS`; it is as before |
| `--out` in a directory that does not exist, and inside `--state` | `OUTPUT_UNAVAILABLE` |
| `--state` that is not a directory | `STATE_UNAVAILABLE` |

After every refusal nothing is at `--out` or beside it (except what was there),
and the same command with the fault removed exports.

## 13. Opener

**(Provisional** as a whole, requests/T-150.md. Which keys it trusts and how it
holds the recipient key are cryptographic choices whose code needs a person's
review.**)** `./cmd/opener`, task T-153, AT-32 and AT-33. It takes one export
(section 12), verifies who made everything in it, decrypts it with a recipient
key and writes the content. It is offline: it opens no connection and listens
nowhere. **Nothing it prints or writes says that a transfer was delivered.**

**Where it runs.** On a machine that holds the recipient key. The receiver,
CONTROL and every other program of this file are never given that key, and the
opener is not a step of any of them. A HIGH recipient key is not put where the
Internet-facing HIGH-DROP service can read it (ARCHITECTURE.md, "Encryption").
CONTROL does not run it and its operator is not given a HIGH key (D-18,
provisional: CONTROL may not view HIGH content). The program cannot see where it
runs: this is the deployment's to hold, and no test of this section judges it.

```
opener run-once --drop-appliance <file> --control-appliance <file> --identity <file>
                --export <dir> --out <new dir>
```

| Flag | Content |
| --- | --- |
| `--drop-appliance` | The record 10 of the drop that signed the receipt, `role` `HIGH-DROP` or `LOW-DROP`. The receipt is verified with its **own** receipt key, the manifest with its `manifest-signing` entries of `trusted`; `max_package_size` is the limit |
| `--control-appliance` | CONTROL's record 10, `role` `CONTROL`. The sealed authorization is verified with its **own** `authorization-signing` keys. It holds public keys only |
| `--identity` | One recipient private key (section 13.5) |
| `--export` | A directory in the form of section 12.2. Only read |
| `--out` | A directory to be made. It names nothing when the run starts |

There is no record 10 role for who opens a package (PROTOCOL.md section 10), and
none is added: the two records are read as the lists of public keys they are.
Whoever chooses these files chooses what is trusted. The opener takes no key
from the export, and no `--now`: an authorization that has since expired still
opens, because SOURCE released it while it was valid.

### 13.1 Checks, in order

| Step | Check | Code |
| --- | --- | --- |
| 1 | Both appliance files can be read, pass section 5.4 for their roles, and `internal/crypto` accepts the keys the table above names; the identity file is in its form (section 13.5) | `CONFIG_INVALID` |
| 2 | Neither record's `environment` is `production` | `PRODUCTION_REFUSED` |
| 3 | `--export` is an existing directory that is not a link and holds exactly `package.pkg` and `receipt.cose`, each a regular file and not a link | `EXPORT_INVALID` |
| 4 | `--out` names nothing | `OUTPUT_EXISTS` |
| 5 | The directory that is to hold `--out` exists and can be read **(can be read: provisional, judged by the task's own tests alone)**, and neither `--out` nor `--export` is inside the other, links followed | `OUTPUT_UNAVAILABLE` |
| 6 | `receipt.cose` passes PROTOCOL.md's verification for record 7 with the drop's own receipt key of its role's purpose and no other key | the contract's code |
| 7 | The receipt's `outcome` is `COLLECTED` | `NOT_COLLECTED` |
| 8 | `package.pkg` passes PROTOCOL.md's verification for record 4, manifest included | the contract's code |
| 9 | The package is not over the drop record's `max_package_size` | `PACKAGE_OVER_LIMIT` |
| 10 | The receipt is of that package, as section 12.1, step 11 | `RECEIPT_MISMATCH` |
| 11 | The ciphertext decrypts with the identity, whole | `CANNOT_DECRYPT` |
| 12 | The plaintext passes PROTOCOL.md's verification for record 11, its authorization verified with CONTROL's `authorization-signing` keys under CONTROL's `appliance_id` | the contract's code |
| 13 | SHA-256 of the sealed authorization is the manifest's `authorization_digest`, and its `transfer_id` and `route` are the manifest's (PROTOCOL.md section 4a) | `AUTHORIZATION_MISMATCH` |

There is no flag that skips a check. The bytes judged and decrypted are the
bytes of one reading of each file.

### 13.2 What is written

Only after every check has passed does any plaintext reach a file. `--out` holds
exactly two regular files:

| File | Content |
| --- | --- |
| `content` | The sealed `content`, byte for byte: opaque, never executed, interpreted, unpacked or rendered |
| `authorization.cose` | The sealed authorization envelope, byte for byte: the provenance of the content |

The names are fixed; nothing from a record names a file. The directory has mode
0700 and the files 0600. It appears complete, by one rename from a name beside
`--out` that starts with `.`. A refused run writes nothing. A run that is killed
or faults before that rename may leave that `.` directory, which may hold
plaintext, and nothing at `--out`. **A run that is killed or faults after it
leaves `--out` complete, with the plaintext in it:** exit status 1 does not say
that nothing was written. A fault there says on standard error that `--out` is in
place **(provisional: the task's own tests alone check this)**.

### 13.3 Output

Exit status 0, exactly the members `transfer_id`, `route` (the manifest's),
`collection`, `ingest` (the receipt's), `content_digest` (64 lowercase
hexadecimal characters) and `content_size` (integer). No content, provenance or
key is written to standard output or standard error.

### 13.4 What the ids look like

The test takes real packages from SOURCE: it runs `source send` of section 10
and takes `<id>.pkg` from the flow directory; no CDS runs. It signs each receipt
itself with the drop's receipt key, which it made. Where a case needs a manifest
or receipt that says something else, the test signs it again over the same
ciphertext.

| Id | Case | Expected |
| --- | --- | --- |
| AT-32 | A HIGH transfer, a `DIRECT` HIGH receipt, the HIGH identity | `content` is the file SOURCE was given, `authorization.cose` the authorization SOURCE was given |
| AT-32 | A LOW transfer with LOW-DROP's record and receipt, once with the LOW identity and, encrypted to both sets, once with the HIGH identity | the same |
| AT-32 | A LOW transfer encrypted to both sets, a `PROMOTED` HIGH receipt, the HIGH identity | the same; `route` `LOW`, `collection` `HIGH`, `ingest` `PROMOTED` |
| AT-32 | An authorization that has expired by the system clock; a content that is a program or looks like a path | the same bytes; no file with a mode that allows execution |
| AT-33 | `receipt.cose` with a changed signature; signed by a key the drop record does not own; at HIGH-DROP, a LOW receipt signed with the trusted LOW receipt key; naming another appliance as `receiver` | `BAD_SIGNATURE`, `UNTRUSTED_KEY`, `UNTRUSTED_KEY`, `ISSUER_MISMATCH` |
| AT-33 | A `DUPLICATE` and a `QUARANTINED` receipt | `NOT_COLLECTED` |
| AT-33 | A changed ciphertext; a changed manifest signature; a manifest key that is not trusted; a package cut short | `INCONSISTENT`, `BAD_SIGNATURE`, `UNTRUSTED_KEY`, `MALFORMED` |
| AT-33 | A package over `max_package_size`, set below the ceiling | `PACKAGE_OVER_LIMIT`; one exactly at it opens |
| AT-33 | The receipt of another transfer; each of the five members of step 10 changed alone | `RECEIPT_MISMATCH` |
| AT-33 | The LOW identity for a HIGH package; a new identity | `CANNOT_DECRYPT` |
| AT-33 | A control record whose `authorization-signing` key is not the one that signed | `UNTRUSTED_KEY` |
| AT-33 | A validly signed manifest with another `authorization_digest`, `transfer_id` or `route` than the sealed authorization, with a receipt that matches that manifest | `AUTHORIZATION_MISMATCH` |
| AT-33 | `--export` without `receipt.cose`, with a third entry, or with a link in place of a file | `EXPORT_INVALID` |
| AT-33 | An identity file with a line end after the key; the two appliance files each given as the other | `CONFIG_INVALID` |
| AT-33 | `--out` that is there; `--out` inside `--export` | `OUTPUT_EXISTS`, `OUTPUT_UNAVAILABLE` |
| AT-33 | A bad receipt and a bad package together | the receipt's code |

After every refusal nothing is at `--out` or beside it that was not there
before, no file the run could write holds the content, and the good case is then
opened.

### 13.5 Development recipient keys

An identity file holds exactly one age X25519 identity in the text form
`internal/crypto` takes (`AGE-SECRET-KEY-1...`, 74 bytes), with nothing before or
after it, no line end either.

For synthetic data, `transferctl dev init` (task T-154) keeps the two recipient
private keys it makes, in a directory of their own under `--out` and nowhere
else:

| File | Mode | The private half of |
| --- | --- | --- |
| `recipients/high-recipient-01.identity` | 0600 | the `recipient-high` entry of `source-01`'s record |
| `recipients/low-recipient-01.identity` | 0600 | its `recipient-low` entry |

`recipients/` has mode 0700. No byte of a key is printed. No appliance's
configuration holds one, no service is given one, and no container that has a
network is given one. `transferctl` is not a program under test of this file:
T-154's own tests and review hold this. How a real recipient key is made, held
and destroyed is D-19, which is open, and nothing here answers it.
