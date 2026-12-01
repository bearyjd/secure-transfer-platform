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

It covers the common rules and two programs:

| Program | Package directory | Task | Acceptance ids |
| --- | --- | --- | --- |
| Authorization check | `./internal/authorization/check` | T-020 | AT-01 to AT-05 |
| CDS adapter check | `./integration/cds/check` | T-030 | AT-12, AT-15 |

The gateway, receiver, promotion and CONTROL programs are not fixed yet
(T-005), nor is SOURCE (T-006).

A point marked **(provisional)** was chosen so that work could proceed. A
person has not confirmed it. Each is listed in
[requests/T-004.md](requests/T-004.md). The program interface as a whole
(directories, subcommands, flags, output lines, codes and the CDS adapter's
file rules) is the lead's proposal until a person approves it (item 6 there).

## 1. The judge and the code under test

The tests judge the code from outside.

- Every `Test_AT_NN` function is in one package, the directory
  `tests/acceptance/` itself. Other packages under that directory may hold
  helpers.
- Code in those packages imports only the Go standard library and packages
  under `tests/acceptance/`. It imports no code under test (nothing from
  `internal/`, `integration/` or `cmd/`) and no third-party module.
- The code under test is built with `go build`, run as a separate program,
  and judged by its exit status, its output, the files it writes and, for
  later programs, its network calls.

Each program is a `package main` in the directory of the table above. It lies
inside the paths of the task that writes it.

## 2. Common rules

These hold for every program under test (section 2.1) in this file, and for
those T-005 and T-006 add unless their section says otherwise.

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
- **Network.** The two programs here open no connection and listen nowhere.
  A later program that needs the network is given loopback addresses only.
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
race report. A program writes no package contents, provenance or private key to
it.

A refusal changes no file except as its section says.

### 2.4 Run-once, service mode and waiting

- **Run-once:** the program processes what is present, once, and exits. It
  uses the same processing path as service mode; review checks this.
- **Service mode** (neither program here has one): once it accepts work the
  program writes, before anything else on standard output, one line holding a
  JSON object with the member `"ready": true` and whatever other members its
  section adds. The test waits for that line. On `SIGTERM` the program exits
  with status 0.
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
  section fixes. Neither program here needs one.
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
   AT-12 and AT-15, the real `clapet-sim` of section 4.5: the same test body
   builds and starts it, and no fake replaces it. A self-test needs no
   implementation and passes on a base without one.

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
pinned image.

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
| SOURCE | AT-26 (T-050). The program is not fixed yet (T-006) |
| A gateway | Nowhere. **No acceptance id covers a gateway's size limit today:** T-070 owns AT-09, AT-11, AT-16 and AT-17, none about size, so none of them has to catch a gateway that passes another number (requests/T-004.md, item 2) |
| A receiver, which applies the limit itself (PROTOCOL.md) | AT-27 (T-080). The program is not fixed yet (T-005) |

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

**The two flows are apart** **(provisional)** when both of these hold:

- The other route's name in the spool does not lead to the flow directory of the
  route asked for, nor to that directory's `sent/` or `rejected/`.
- Neither the other route's name, nor that `sent/` or `rejected/`, is a symbolic
  link that cannot be followed.

A name that holds nothing is not a link and passes. With `route-low` a link to
`route-high/sent`, for example, a HIGH package moved to `sent/` would be sent
again by the LOW flow, so a HIGH `submit` is refused. Looking at where a name
leads opens, lists and changes nothing, and is not touching the other flow
directory.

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

What `submit` does when `sent/` or `rejected/` already holds `<id>.pkg` is
not fixed here: replay and retry are decided with SOURCE (T-006). No test of
this program depends on it.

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

## 5. What these tests do not show

- Programs under test run as the same user as the judge. This is not a
  sandbox, and how the gate learns a test's result is open (D-32).
- A send held back past the later run, fired by a timer, or made only in
  service mode is not caught.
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
- No coverage or mutation score comes from these tests (D-28, D-29).
