# Change log

All notable changes to this repository are listed here, in the form of
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

**There has been no release.** The repository has no version tag and no
GitHub release, so nothing here carries a version number or a release date.
Everything on `origin/main` is listed under Unreleased (it was brought up to
date with `origin/main` through #203). Which point
counts as the first release is the owner's to say (see
[docs/ROADMAP.md](docs/ROADMAP.md), "Waiting on the owner").

**Synthetic data only.** Nothing here is accredited or assessed. A transfer
is not delivered until a valid signed receipt says so; a package handed to
the cross-domain device is only submitted.

How to read an entry:

- `#NN` is the squash-merged pull request on `origin/main`; `T-NNN` is the
  task in [tasks/tasks.toml](tasks/tasks.toml); `D-NN` is a record in
  [docs/DECISIONS.md](docs/DECISIONS.md). An entry can be found with
  `git log --oneline --grep '(#NN)'`; some commit subjects carry no number
  (#127, #137 and #149 to #156 among them), and `gh pr view NN` gives their
  commit.
- **PROVISIONAL** means built on a recommended option that no person has
  confirmed. It is a default for synthetic-data development, not a decision.
  Many tasks marked provisional have their choices in `docs/requests/T-NNN.md`.
  Others have no file of their own, and their entry, contract or a related
  request says what is provisional: for example, the limits of T-281 are in
  `T-080.md`, and the one choice of T-283 is marked in `docs/MULTIHOST.md`.
- **Built** means code and tests are on `main`. **Specified** means a
  contract or document is on `main` and nothing yet implements or proves it.
- **Cryptographic code written by agents has had no review by a person.**
  The requests of T-004, T-005, T-006, T-011, T-012, T-020, T-040, T-041,
  T-042, T-050, T-060, T-070, T-080, T-090, T-100, T-110, T-120, T-130, T-140,
  T-150, T-154, T-222, T-240 and T-252 in `docs/requests/` say where one is
  still owed.
- **Open pull requests are not on `main`.** `gh pr list` shows them.

## [Unreleased]

### Project

- A project icon, `docs/assets/`. T-270, #133.
- The appliance images hold `LICENSE` and `THIRD-PARTY-NOTICES.md`. The notices
  hold the texts for the modules `go.mod` requires, the Go standard library and
  runtime, and the C library and compiler runtime linked statically into
  `clapet-sim`; `deploy/podman/tests/test_notices.py` fails when an image stage,
  the build context or the notices lack one. No person has reviewed the
  notices, and what the LGPL asks for the static glibc is left to a person.
  T-276, #165.

### SOURCE, CONTROL, gateway, receiver, promotion and transferctl

All six, and the opener below, are **built** in `cmd/` with their packages under `internal/`, and
each was merged as PROVISIONAL unless stated. They run on loopback and in
containers on one host, and have run on temporary servers with synthetic data
(`deploy/systemd/hosts/README.md`). None has run on separate appliances.

- Authorizations: create, sign, verify, expire, and the QR label payload; the
  authorization check program. T-020, #44, PROVISIONAL.
- SOURCE (`cmd/source`): validates an authorization, applies its own release
  policy, routes to exactly one flow, encrypts, writes the manifest and
  submits one package to the CDS spool; `send`, `retry`, `status`. T-050,
  #61. Its interface (ACCEPTANCE section 10) is still provisional.
- CONTROL (`cmd/control`): `issue` signs and records an authorization with a
  new transfer id; `label` draws the label as a PNG and prints nothing on
  paper. T-060, #53, PROVISIONAL.
- CONTROL receipt verification and reconciliation: `sync` collects receipts
  from HIGH-DROP, `import` takes them into CONTROL's state, `status` shows
  each transfer as `CONFLICT`, `RECONCILED`, `QUARANTINED`, `LOW_COLLECTED`
  or `AWAITING_RECEIPT`. T-100, #63, PROVISIONAL. A link given with a
  trailing slash is refused: #83.
- CONTROL `retire`: moves the batches that `import` took out of the inbox into
  an archive and says how to empty the inbox, refusing a directory not marked
  as an inbox. The contract (ACCEPTANCE, T-005, #97) and the code (T-100,
  #100), PROVISIONAL, with `docs/requests/T-005.md` and `T-100.md`.
- Gateway (`cmd/gateway`): verifies a package, enforces its route against its
  own, queues it persistently and gives it one upload attempt over mutual TLS.
  T-070, #59, PROVISIONAL. An acknowledgement it reads is not a receipt.
- Receiver (`cmd/receiver`, HIGH-DROP or LOW-DROP by its appliance file):
  ingest, storage, quarantine and signed receipts. T-080, #58, PROVISIONAL.
- Promotion (`cmd/promotion`): sends each eligible LOW package to HIGH-DROP
  unchanged, with a signed promotion record. T-090, #60, PROVISIONAL. This is
  an upload-only application path; it is not physically one-way.
- `transferctl` and the milestone demonstration: the command line tool for a
  development configuration, and `make demo`, which runs the sixteen steps
  and two rejection cases with no manual input. T-110, #65, PROVISIONAL; the
  `make demo` target is T-003, #72, PROVISIONAL. It shows loopback processes,
  not appliances: no printer, no scanner, no decryption. The demonstration in
  containers (`deploy/podman/demo.py`) goes further, see below.
- `transferctl dev init` keeps the synthetic recipient private keys in a
  directory of their own, as ACCEPTANCE section 13.5 says, and prints no byte
  of them. T-154, #116, PROVISIONAL; how the keys are kept is for a person to
  review (`docs/requests/T-154.md`).
- Known gaps: CONTROL has no screen, and the label has not been printed or
  scanned (T-901 is waiting for a person). Whether CONTROL's networked sync
  may be separated from its records is decided (D-33, option C) and built in
  `control sync` and `control import`; signed receipt counts (option D) are
  not decided, so a withheld receipt is not detected.

- Each role certificate names its drop, with one synthetic URI, and the mutual
  TLS wrapper refuses one that does not, at a server and at a client
  (ACCEPTANCE sections 5.1 to 5.3). The contract is T-005, #108; the code and
  the makers of certificates are T-272, #160. Certificates made before must be
  made again. PROVISIONAL, cryptographic, needs a person. The new acceptance
  rows for it in `docs/requests/T-005.md`, item 25, have no judged test yet.
- One bounded file reader and one directory sync (`internal/fileio`) in place of
  equal copies; the limits are unchanged, and readers of a program's own state
  that refuse links stay apart. The receiver and the opener
  now refuse a file argument that is not a regular file, a pipe among them, and
  code that only tests used is gone. T-279, #183.
- A receiver limits what each client that uploads to it (the gateway and, at
  HIGH-DROP, the promotion identity) can make it keep besides collected
  packages. By default that is 1 GiB of packages held apart (quarantined
  because they conflict with a collected package or do not match their
  manifest), 4 of them under one transfer id, 8 receipts that say the same of
  one package, and 10000 audit records. Nothing is removed to stay within a
  limit, so one that is reached stays reached until a person decides what may
  go (D-26). These limits never refuse a good package. A package that would be
  held apart but for a limit stays queued at its sender and is sent again. It
  gets no `QUARANTINED` receipt, so CONTROL does not see it. The receiver
  records only the first few refusals of it and counts the rest on standard
  error, without naming the transfer. Collected packages and authenticated
  connections are not limited in number. A receiver from before this change
  does not open a state that holds an audit record of the promotion identity.
  PROVISIONAL: the owner accepted 1 GiB and 10000 as starting values, and the
  other limits have not been put to the owner (`docs/requests/T-080.md`, which
  also says where ACCEPTANCE section 7.4 no longer holds). T-281, #187.
- In the same change: the contents of a sealed package are refused above the
  same number of CBOR items as the package, before they are decoded; SOURCE
  refuses an ingest directory that is not apart from the spool, syncs its state
  directory whenever it saves a record, and escapes names in its messages as
  CONTROL does; the opener refuses to
  start writing if it cannot read the directory that is to hold its output, and a
  fault after its rename says that the output is in place. ACCEPTANCE marks the
  new checks of the directories provisional, judged by no acceptance test.
  T-281, #187.
- The shared encoder writes the members of a map in place and moves them only
  when the keys are out of order; a test covers a map inside other items. The
  tests of `cmd/source` run in parallel, and the child process of the tests of
  `cmd/control` no longer waits at its exit. T-281, #197.

### Retrieval: export a package and open it, offline

Built, all PROVISIONAL (`docs/requests/T-150.md`), and nothing here has been
reviewed by a person. A package is "collected" at a drop; this is how a person
takes it out and reads it. It does not make a transfer delivered: that needs a
valid signed receipt.

- The contract for the receiver's offline export and the opener, with their
  checks, codes and refusal cases (ACCEPTANCE sections 12 and 13). T-150, #112
  (its plan, #110).
- Acceptance tests AT-31 to AT-33, with self-tests and fake programs
  (`tests/acceptance/fake/opener`, `fake/receiver`). T-151, #114.
- `receiver export`: writes the collected package's bytes and its signed
  receipt to a directory; it opens no connection and writes nothing under the
  state. T-152, #115.
- `opener run-once` (`cmd/opener`, `internal/retrieval`): verifies the export
  offline, then decrypts it with a recipient key and writes the content and
  the sealed authorization, and nothing if any check fails. T-153, #119.
- The architecture lists the export and opener paths, and the threat model has
  their threats (TM-39 to TM-44). T-156, #121, PROVISIONAL. AT-31 to AT-33
  cover those threats only in part.
- Known gaps: which keys the opener trusts and how it decrypts are
  cryptographic choices that no person has reviewed. No record says that a
  person has read the T-156 text, which its task asks for.

### Crypto and mutual TLS

- Wrappers in `internal/crypto`: Ed25519 signatures, age encryption to X25519
  recipients and SHA-256, the only place the services reach cryptography.
  T-010, #33. Cryptography is from the Go standard library and
  `filippo.io/age`.
- `filippo.io/age` v1.4.0, with the X25519 keys kept; every call it deprecates
  carries a `//nolint:staticcheck` with the reason. T-251, #113, PROVISIONAL
  (its plan, #109). Keys, wire format and golden vectors did not change.
- `internal/crypto/mtls` (pinned mutual TLS) and the random source. T-011,
  #52, PROVISIONAL. TLS 1.3 and HTTP/1.1 only; each end pins the one
  configured certificate.
- Hardening after an agent review (`docs/reviews/T-011-mtls-agent-review.md`,
  T-001, #80): at most 128 unauthenticated connections and a 10 second
  handshake deadline in `Serve`; a GODEBUG setting of crypto/tls or
  crypto/x509 is refused, and tests check that TLS 1.3 with X25519MLKEM768 is
  negotiated. T-011, #84, PROVISIONAL.
- `NewServer` refuses a server key that is a server's or a role's key under
  the other drop, and a role key that is a server's key there. A role key
  used as a role at both drops is not refused, so this is the first step only
  (`docs/requests/T-011.md` section 10). That was the state at #95. T-272
  (#160) added the second step, binding a role certificate to its drop, and now
  also refuses one role key under both drops in a process.
  T-011, #95, PROVISIONAL.
- Acceptance tests may import `filippo.io/age` to decrypt packages with keys
  the test made. T-012, #56, PROVISIONAL, cryptographic, needs a person.
- **Hybrid post-quantum recipients are the chosen direction (D-19,
  PROVISIONAL, #106 and #117) and nothing uses them.** X25519 is what runs
  and what the keys are.
- Sample modules for trying that choice, `internal/crypto/samples`: one
  seal/open and one sign/verify interface, a conformance suite, and example
  modules that call `internal/crypto`, `filippo.io/age` or the standard
  library. Examples only: no program imports the package. T-252, #122,
  PROVISIONAL, needs a person.
- Gateway `run-once`, receiver `serve`, promotion, CONTROL's `sync` and the
  demonstration tool's `receipts` refuse a `GODEBUG` setting whose name starts
  with `tls` or `x509`; `docs/requests/T-011.md` says what that does not see.
  T-279, #183.
- **No person has reviewed this code.** The T-011 review in
  `docs/reviews/` is an agent review and says it is not one.

### Clapet and the CDS

- clapet, the software cross-domain device, was in the first commit (`6a284fe`)
  and its README gives the status of each part. Changed since: the licence
  sentence in that README (T-269, #129) and the entries below. The network
  drivers and wire protocol between separate machines are not started (D-05).
- The egress of `clapet-sim` logs a write that fails, with the transfer, the step
  and whether the disk is full (`write_failed`). A failed sync or read-back now
  ends as `incomplete`, not `corrupt`. What is released does not change, and the
  submitting side is not told. T-278, #182.
- Each component of `clapet-sim` gives up, with Landlock, the files outside its
  own directory. **`clapet-sim` now needs Linux 5.19 or later with Landlock
  switched on, and does not start without it.** This does not cover everything:
  `clapet/docs/ASSURANCE.md` lists paths between components that are known to
  stay open, and says the list may not be complete. T-282, #188.
- The egress goes on reading its ring on a thread of its own while it finishes
  files, holding up to 32,768 cells; past that, what arrives is lost, possibly
  in both copies of a file, the egress logs `backlog=<name> lost=<cells>` and
  the submitting side is not told. Flows of one ingress that have files waiting
  take turns cell by cell. A file that takes the name of the one being sent
  stays in the spool and is sent later (the egress refuses it if its content
  differs from the first), except one that arrives at the very
  moment the first is moved away. T-282, #188.
- Ingress handles more of what can go wrong in a spool directory, and logs it:
  `not_kept` (a file that cannot be moved to `sent/` or `rejected/` is removed),
  `stuck` and `unstuck` (a file that can be neither moved nor removed holds its
  flow), `unreadable`, and `cut_short` (the end of a file could no longer be
  read). It does not use a `sent/` or `rejected/` that is a link, does not
  start if a flow directory is one, and no longer sends a file again on every
  scan when `sent/` or `rejected/` holds a link to it. The rules for a submitter
  are in `clapet/docs/CDS-INTEGRATION.md`; among them, a corrected file sent
  soon after one that was cut short should have a new transfer id. A change to
  `test_backlog` lets its sender wait while the ring is half full, so it may no
  longer fail for an egress that is held up only now and then. T-282, #190 to
  #194.
- CDS spool client in `integration/cds`, its check program and a build-tagged
  mock (`cdsmock`, refused under a production configuration), tested against
  the real `clapet-sim`. T-030, #45, PROVISIONAL.
- The sentence that a name holding nothing passes is back in ACCEPTANCE 4.2;
  the rule did not change. T-004, #89.
- No physical diode exists and none is ordered (D-03). D-40 (Design 1 stays,
  Design 3 to be evaluated after the first milestone and the soak suite) is
  PROVISIONAL.

### Containers and the single-host appliance

- Container images for every service and a single-host appliance definition
  with rootless podman: `deploy/podman/` (`appliance.py`, `demo.py`),
  systemd user units in `deploy/systemd/`. T-120, #67, PROVISIONAL.
- A podman baseline run, a note on Docker (probable, not tested) and a design
  note on keys and configuration in containers
  (`deploy/podman/KEYS-AND-CONFIG.md`; design only, sections 2 to 5 not built).
  T-120, #88.
- The appliance runs `control retire`, and its README says how to empty the
  inbox. T-120, #103, PROVISIONAL. The demonstration in containers also runs
  `source retry` and `control retire`, and shows an unreconciled LOW transfer.
  T-120, #111, PROVISIONAL.
- The demonstration in containers exports a HIGH and a LOW package, opens them
  in a container with no network and compares the bytes with what SOURCE was
  given; `appliance.py` has `export` and `open`. No service and no container
  with a network is given a recipient private key. T-155, #124, PROVISIONAL.
  It is not part of `make verify` or CI.
- The toolchain and appliance images build with Go 1.27.5, which fixes four
  standard library advisories reported by `govulncheck`. T-003, #105 (T-003 may
  change `deploy/podman/Containerfile`: plan, #104).
- A release build (`deploy/release/build.py`): builds the nine final images of
  the appliance with Docker or Podman on this machine, tagged with a version,
  from an allow list that stops on recognised key or certificate material, and
  writes a manifest of local image ids. It neither logs in nor pushes, and no
  image has been published; publishing needs a separate approval. Docker is
  tested with a stand-in only. T-277, #162. It also takes `LICENSE` and
  `THIRD-PARTY-NOTICES.md` of the repository root into the build context when
  the Containerfile copies them. T-277, #163.
- `init` refuses, with the reason, a host on which podman cannot start a
  container on a routed network (no `nft`, for example). T-263, #167.
- After a start with a full disk, the networks unit tries again until it
  succeeds, and the units that need it wait. A `source` or `control` run first
  removes the stopped container that a power cut left behind. T-120, #168.
- Smaller appliance images: the programs are linked without debug data, the
  symbol table stays, and a stack trace still names files and lines. Every
  container takes its restrictions from one list, so the one that makes
  certificates now has a process limit too. T-120, #179.
- `appliance.py` refuses to make, join or run a host on which a drop would be on
  a routed network; the topology loader still accepts such a file.
  PROVISIONAL. The lab runner prints no control characters of text that comes
  from a device, and `deploy/podman/README.md` names the kernel that
  `clapet-sim` needs. T-283, #189.
- Known gaps: the units have been enabled on temporary servers only;
  there is no published release in container images; Docker is untested.
  an appliance made before #202 has no marks for `control retire`, so a person
  makes both first; and a LOW transfer that is not promotable is never
  reconciled by CONTROL (`docs/requests/T-120.md`, sections 8 and 10).
- `init`, also with `--topology`, makes the two empty marks `control retire`
  needs, and the demonstration checks that they survive its transfers. No unit
  test judges that last check. T-120, #202.

### Roles on several hosts

- The topology contract, `docs/MULTIHOST.md` and `schemas/topology/`: one file
  names each role's host, and each drop's host holds no other role.
  PROVISIONAL, **specified**. T-260, #139.
- A loader and validator for a topology, with the single-host default and a
  three-host example (`deploy/hosts/`). PROVISIONAL, **built**; the loader
  itself starts nothing. T-261, #141.
- Development certificates and pins for a topology (`deploy/hosts/certs/`);
  `certs check` refuses a client directory whose `drop.pem` does not name its
  own drop alone, so a HIGH client pinned to the LOW drop's certificate is
  refused. PROVISIONAL, **built**; synthetic names, development keys only.
  T-262, #144. Since T-272 (#160) `certs check` reports both a changed pin and
  a directory that does not load.
- The appliance driven by a topology: one host's roles only
  (`deploy/podman/`). PROVISIONAL, **built**; run on temporary servers, see T-264
  below. T-263, #145.
- Per-host systemd user units generated from a topology
  (`deploy/systemd/hosts/`): one host's roles and `stp.target`, and no other
  host's. PROVISIONAL, **built**; the tests check the units as
  text; `deploy/systemd/hosts/README.md` says that they were enabled on three
  temporary servers. T-264, #146.
- A lab runner for devices (`deploy/lab/`): an inventory of devices, a `Host`
  interface (local or over ssh), one seeded synthetic workload through the
  single-host appliance, and a history per device. A transfer counts as
  delivered only if CONTROL shows it RECONCILED on a valid signed HIGH receipt.
  PROVISIONAL, **built**; it runs the single-host appliance, not roles on
  several hosts, and no run on a real device is recorded. T-265, #147.
- `make verify` now runs the topology loader's Python tests
  (`deploy/hosts/definition_test.go`). T-261, #149.
- Acceptance tests with each drop on its own loopback address, from a topology
  file: the gateway and CONTROL legs over pinned mutual TLS, and refusals of a
  wrong pin, a wrong name, an expired authorization and a HIGH transfer offered
  to a LOW path (`tests/acceptance/multihost/`). PROVISIONAL; one machine only.
  T-266, #151.

### Decision records

- Option papers for the open decision records, written by an agent and
  deciding nothing: new `docs/requests/` files for D-01, D-03, D-13, D-20,
  D-21, D-22, D-23 and D-26, and a marked section added to the D-19, D-39 and
  D-40 requests. `docs/DECISIONS.md` is not changed. #138.
- Dossiers to prepare a person's cryptographic review, written by agents:
  `docs/reviews/CRYPTO-REVIEW-DOSSIER.md` and 33 files under
  `docs/reviews/dossiers/`. They are not a review. Their line numbers are those
  of `9c57a4e`, before T-272, unless a later note in one says otherwise. T-001, #137.
- Requests: threat-model rows with no test or code behind them
  (`docs/requests/T-001.md`, T-001, #150), and a `Test_AT_16` run that failed
  once under the race detector (`docs/requests/T-070.md`, T-070, #140).

### Cloud test environment

- Local bench (`deploy/virtual/`), a DigitalOcean definition
  (`deploy/digitalocean/`, `infrastructure/`) and an expiry reaper. T-300,
  #29. A live run of the bench passed on 2026-12-01 and was destroyed.
- One command creates, deploys, probes and destroys a test environment
  (`l4.sh`). T-130, #69, PROVISIONAL; `deadline.py` waits for the killed group
  to stop, #82; a listing without `meta.total` is refused when the token is
  real, #85.
- Soak and fault-injection suite on loopback (`tests/soak/`). T-140, #70,
  PROVISIONAL. No scheduled soak has been run.
- Known gaps: **AT-20 and AT-21 are unproven.** A run of `l4.sh` from
  `main` (`bbe30be`, 2026-12-15) found every probe as expected, destroyed what
  it made and left the account as it was; an earlier run was from a commit not
  on `main`. The records are kept on the build host, not in the repository, the
  probes are provisional, and no judged test of either id is on `main`, so
  neither run is L4 evidence. The record of a cloud run is not
  authenticated (threat row TM-38, #86). `deploy/digitalocean/README.md`
  records the bench run of 2026-12-01, which was not an L4 run, and names the
  later run of `l4.sh`.
- The READMEs of `deploy/digitalocean/`, `deploy/virtual/` and
  `infrastructure/`, and a comment of the stand-in image, no longer say that
  `l4.sh` never ran, that nothing was applied to an account or that no platform
  service exists. An unused import and two unused constants are gone. T-300,
  #195.

### Testing and the gate

- Acceptance tests for the authorization check, the CDS adapter and the
  network programs, judged from outside the code under test, with fake
  programs that pass or fail them as self-tests: AT-01 to 05, 12 and 15 (T-040,
  #42); AT-09, 11, 13, 14, 16 to 19, 25, 27 to 30 (T-041, #47); AT-06 to 08,
  10, 22 and 26 for SOURCE (T-042, #48).
- Repair of the acceptance tests for the gateway, receiver, promotion and
  CONTROL: AT-27 now judges the receiver's steps 1 and 2 and their order.
  T-041, #92.
- Acceptance tests AT-31 to AT-33 for export and the opener: see Retrieval.
- Fixed a flaky test of the mutual TLS stall: the server may close before the
  test sets its read deadline, and that now counts as closed. T-011, #93.
- Fixed `Serve` dropping a listener failure: `net/http` could close the gate
  first and discard what the close returned, so `Serve` reported nothing; seen
  about once in 1000 runs of `TestServeReportsAShutdownThatFails`. Every close
  of the gate now returns the failure. T-011, #96.
- The toolchain containers of the `Makefile` run with an init process: a
  signal forwarded to `make` as PID 1 left it spinning. T-003, #94.
- `make verify-repeat` gives each package ten minutes a pass, not ten in all.
  T-003, #102.
- The gate answers a merge queue: it has a `merge_group` trigger, reads the
  task id from the first line of the queued commit message and judges a queued
  entry against the commit it is built on. T-003, #118. **The merge queue is
  not enabled**, and no queued entry has exercised this.
- The self-test pass budget was raised from 60 to 150 seconds. T-003, #78,
  PROVISIONAL.
- The gate self-test evaluates the workflow's `||` and `format()` expressions
  again and its scratch-task patch applies. T-271, #152. No record of a full
  `make gate-selftest` run since that change is in the repository.
- Gate self-test fixtures for the two checks of `make verify-quality`: a
  control and a rejecting case for the provisional D-28 coverage floor, and the
  same for a missing fuzz target (`tests/gate-selftest/`). T-275, #166.
- The path check of a pull request comes from the base branch for every task, in
  a checkout of its own, and a `tests` task is judged by the base branch's gate
  files as an implementer's is. Before, a pull request titled with a `tests` or
  `lead` task was judged by its own copy. A `lead` change to gate files prints a
  warning that lists them. T-003, #176.
- The judged acceptance tests run side by side, with no change to what they
  check. T-040, #181.
- The Python test files of `make verify` run side by side; new tests cover three
  faults in the gate's tools that none noticed. T-003, #178. A flaky test of
  `tools/mutation` is fixed. T-003, #170.
- The judged-test rule lets one change pass: one `netkit.ForDrop` argument
  added last to a call of `Client` on a `netkit.Authority`
  (`tools/rulecheck/fordrop.go`), approved by the owner for T-272. T-003, #159.
- `plan.py changes T-008` accepts two reviewed appends to the plan and one
  amendment of T-272's paths, checked against the base plan, with tests
  (`tools/test_roadmap.py`, `tools/test_bundle_scope.py`). T-003, #154, #155,
  #157.
- `make verify-red` (new tests must fail on base and pass on the branch), T-210,
  #50; `make unit-check` and `make next-unit`, T-211, #46; a reference decoder
  that cross-checks the golden vectors, T-222, #43; the gate self-test
  (`make gate-selftest`) with a fixture for each rule, T-201, #18, T-202, #14,
  #21, #32, #54, hardened by T-205 (`0037d74`); a title check that rejects a
  task id longer than three digits, T-206, #35; mechanical checks of AGENTS.md
  rules 3 to 7 (`tools/rulecheck`), T-203, #34.
- Gate changes: the checkout is mounted read-only while the change's code runs
  (#24); a pull request's own files no longer judge it (#23); the code owner is
  named in `.github/CODEOWNERS` (#27).
- `make verify` also vets the Go code as the images are built, without cgo, and
  `tools/rulecheck` rejects, in code that is not a test, several things that can
  make the two builds differ: a build constraint outside a short list, a file name that
  limits what builds it, an import of `C`, and assembly or object files. A
  "generated" header no longer switches the linters off, and only `//nolint`,
  with its reason, silences gosec. `make verify-repeat` takes its packages from
  `scripts/changed-packages.py`, and `CODEOWNERS` names `internal/crypto/`.
  T-003, #185.
- `docs/PROCESS.md` section 4 says that a change to a workflow file is judged by
  its own copy of it, and that the control is a code owner's review. T-283,
  #189.
- A new push to a pull request ends the gate run on the commit it replaces.
  T-003, #196.
- CI runs the gate in four parts, side by side (`scripts/gate.sh TASK BASE
  PART`), and the required check `gate` passes only if all four did. The
  acceptance tests are still repeated 20 times, but 10 in each of two parts, so
  **a fault that shows only after more than 10 passes in one process is no
  longer caught in CI.** Without a part, `gate.sh` runs everything, as before.
  T-003, #198.
- `docs/PROCESS.md` section 4 describes the parts, and how to run a failed gate
  again. An unused import of the lab runner is gone. T-283, #199.
- Known gaps: `acceptance/passing.txt` is empty, because no merge step calls
  `tools/plan.py promote`; the ratchet rests on the task ids in commit
  subjects. Acceptance tests exist for 29 of the 33 ids: AT-20 and AT-21 (L4)
  and AT-23 and AT-24 (L6) have none.
- The judged tests fail a run of SOURCE, the gateway, the receiver, promotion or
  CONTROL whose standard output or error holds the whole of a secret, as bytes,
  in hexadecimal or in base64 (ACCEPTANCE section 2.3; D-39): a private key the
  program was given, a content, a random provenance text or a package the test
  made. A part, or a value under 8 bytes, is not looked for; how much of a key
  is enough to fail is open and needs a person. The contract is T-004, #107; the tests are T-273, #164.
  PROVISIONAL.
- `make verify-quality`: at least 90% of the changed lines of Go are run by
  their package's tests (D-28), and an exported function that takes input from
  outside has a fuzz target. The gate runs it. T-220, #49, PROVISIONAL. The
  gate self-test fixtures for it, which its task asks for, came with T-275
  (#166).
- `make verify-mutation`: the tests must fail on at least 70% of the edits
  made to the changed functions (D-29). **The gate does not run it**; the
  `task` playbook does. T-221, #55, PROVISIONAL; a bare function in a package
  with no test now fails, and a run that prints too much is judged, #125; a
  failed run that used all its time is called timed out, #126.

### Process and playbooks

- GitHub work is done from the owner's account alone since 2026-12-30, and
  pull requests are merged with the administrator override (README, "State of
  this repository"). #202, #203.
- The gate step of the task playbooks judges a fresh checkout of the commit the
  quality checks passed, and `deliver` lets untracked and ignored files through.
  The owner's choice of 2026-12-31, PROVISIONAL (`docs/requests/T-230.md`,
  choice 10). A change to the run's checkout while the gate runs no longer fails
  the gate step; `deliver` refuses an edited file later. Not run by the plugin
  on a daemon. T-230, #203.
- Playbooks of the Paseo Playbooks plugin in `.paseo/plugins/playbooks/`; the
  proof of the nesting unknowns on a toy playbook. T-200, #12.
- `spec_tests` and `units`: a tests writer on another provider writes the unit
  spec and the failing tests, and an implementer builds one function at a time,
  within the D-30 limits. T-212, #57, PROVISIONAL.
- The factory starts `route_task` for each ready implementer task: one with a
  Go package in its paths runs `task`, one without runs `task_without_go`,
  which has one implementation step and no tests writer. A plan in which an
  implementer claims a protected path is refused. `make verify` runs the Python
  tests of the playbooks' scripts. T-274, #161. Tested with a fake daemon; no
  daemon run is recorded.
- `harness`: validates the playbooks with the plugin's loader at a pinned
  commit, then runs `make gate-selftest`. T-204, #62, PROVISIONAL. The CI
  half, a workflow that validates the playbooks on every change to `.paseo/`, is
  #177; it is not a required check. The validator also
  reads the loader of later plugin versions (#128), and the pin was moved to
  v0.218.11, the version the daemon ran on 2026-12-15, on the owner's word
  (#130).
- `task` is composed of `spec_tests`, `units`, `quality`, `gate`, `review`, a
  person's approval and `deliver`. T-230, #64, PROVISIONAL. It starts with a
  unit spec of Go functions; a task without Go goes to `task_without_go`
  (above). Its gate
  step rejects every ignored or untracked file, so a worktree in which an
  agent's hooks wrote files is rejected; a person has to choose how to handle
  that before the step is relied on (`docs/requests/T-230.md`, choice 10).
- `factory`: one wave of `harness`, `plan`, `build` and `integrate`; it builds
  only the ready tasks of role `implementer`, and merges nothing into main.
  `milestone` is now a hidden name that runs it, and the planner role is gone.
  `docs/PROCESS.md` section 12 is rewritten. T-231, #66, PROVISIONAL.
- Canary: `scripts/canary.py` injects five known bugs
  (`tools/canary/canaries.toml`) into scratch copies of main and requires
  main's gate to reject each; the playbook `canary` runs it. It prints a
  nightly systemd timer and installs nothing. T-240, #68, PROVISIONAL. Two of
  the bugs deliberately break a check in `internal/crypto`, in scratch copies
  only, and need a person's review.
- Metrics and `escape_fix`: a run of `route_task` (since T-274, #161), `task`
  or `escape_fix` leaves one record
  on the host that ran it, except where it is canceled, its manager is lost or
  the record cannot be written; `escape_fix` has the lower-level test seen to
  fail before the fix (`docs/PROCESS.md` sections 10, 12 and 13). T-241, #71,
  PROVISIONAL.
- Renovate for Go modules only. T-250, #16.
- A change log, a roadmap, a README and a code map that claim nothing `main`
  does not hold. T-007, #77; T-008, #101, #131, #136, #148 and #184.
- Plan changes, each by a lead: the factory tasks T-200 to T-241 (#10); T-205
  and T-206 (#19); T-250 (#15); T-010 and T-040 unblocked, merged tasks' tests
  required, T-300 (#28); judge acceptance tests from outside the code under
  test (#37); T-011, T-012, T-901 and AT-28 to AT-30, PROVISIONAL (#51);
  T-007 (#76); T-001 may hold review documents (#79), PROVISIONAL; T-003 may
  change `deploy/podman/Containerfile` (#104); T-251 added and T-204 depends on
  T-212 (#109); T-150 to T-156 and AT-31 to AT-33 for retrieval, PROVISIONAL
  (#110); T-252 added (#120); T-260 to T-268, roles on separate hosts and a
  remote test runner (#123), of which T-267 and T-268 are **not done**. T-221
  made to depend on T-220 as well, and T-269 added for the LICENSE file (#127,
  whose commit on `main`, `b72fb44`, carries no number); T-270 added for the project icon
  (#132); T-261 may hold `deploy/hosts/definition_test.go` (#143); T-271
  added, T-202 made to depend on it, and T-205 allowed to hold
  `scratch-tasks.patch` (#142); T-272, T-274, T-275 and T-277
  added (#153), and T-272 given the host certificate bundle checker (#156);
  T-273 and T-276 added (#158); T-278 and T-279 added (#180), with their rule in
  `plan.py` (#170, #178); T-281, T-282 and T-283 added (#186), with their rule
  in `plan.py` (#185).
- Known gaps: **the current composed playbooks have no recorded run on a Paseo
  daemon.** An earlier, single-file `task` playbook ran once on one (T-003,
  2026-11-27; its run record is kept on the build host, not in the repository).
  The tests of the current ones use the plugin's loader and runtime in a test
  process with a fake daemon and stand-ins; `make verify` runs the Python
  tests of the scripts and neither it nor CI runs `harness.test.ts`. No
  scheduled canary run is recorded, and no full canary run has
  been made against current main: the last attempt's control run did not finish
  within its limit on a loaded host (`docs/requests/T-240.md`).

### Decisions and documents

- Decision register, threat model and one ADR per provisional decision.
  T-001, #2. Shared schemas, canonical encoding, golden vectors and
  `docs/PROTOCOL.md`. T-002, #3 and #8. Go module, pinned toolchain container,
  gate wiring and CI. T-003, #4. Acceptance interface `docs/ACCEPTANCE.md`:
  T-004 (#38), T-005 (#39), T-006 (#41).
- Decisions recorded: D-27 (#9); D-28 to D-30 proposed (#11); D-31 (#20);
  D-32 (#25 and #36); D-33 (#74); the owner's decisions of 2026-12-03 for
  D-25 (AGPL-3.0-or-later), D-09, D-24, D-26, D-31 to D-33, and ADR 0015 (#81).
- `LICENSE` holds the GNU AGPL-3.0 text; `README.md` and `clapet/README.md` say
  the licence is AGPL-3.0-or-later (D-25, which the owner confirmed on
  2026-12-14 covers `clapet/`). The register row notes that the file was added
  after a check that dependencies are compatible. T-269, #129.
- **D-03, D-04, D-05 and D-19 moved from Open to Provisional** on the owner's
  answers of 2026-12-11 (#106) and 2026-12-12 (#117). D-03, D-04: buy no
  diode and no switch before the evaluation D-01 calls for. D-05: assign no
  network interfaces yet. D-19: hybrid post-quantum age recipients
  (ML-KEM-768 with X25519) are the chosen direction; nothing uses them yet and
  X25519 is what runs. The register row has the record;
  `docs/requests/D-19.md` holds the owner's answers of 2026-12-11 and
  2026-12-12 and a request of 2026-12-14 (#135) on naming the recipient key in
  the label, on which nothing is decided. None is confirmed by a person.
- **D-39 and D-40 are PROVISIONAL answers**, recorded on 2026-12-05 and
  merged in #90 and #91. D-39: the judged tests are to fail a run whose
  standard output or error holds a key the program was given, a content, a
  random provenance text or a package the test made; the contract changes
  first (that contract change is #107, above). D-40: Design 1 (today's separate paths) stays in force and AGENTS.md
  rule 8 is unchanged; Design 3 goes to the evaluation D-01 calls for.
  `docs/requests/D-39.md` and `docs/requests/D-40.md` still carry the word
  OPEN in their titles.
- Threat rows added: TM-37, a compromised networked part of CONTROL (#73), and
  TM-38, the record of a cloud run is not authenticated; its Test is `none`
  and it is not covered (#86).
- Known gaps: D-34 to D-38, the owner's answers of 2026-12-02 to 2026-12-04,
  are not recorded in the register.
