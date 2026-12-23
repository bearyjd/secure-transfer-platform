# Roadmap

What is planned, what is decided, what is open, what waits for the owner and
what is not proven. It promises no dates. It decides nothing: the plan is
`tasks/tasks.toml`, the decisions are `docs/DECISIONS.md`, and a change to
either is a person's. Each figure below can be recomputed with the command
given with it. The figures are for `origin/main` through #147, and go stale at
the next merge; recompute them rather than trust them.

**Synthetic data only.** Nothing here is accredited or assessed. A transfer
is not delivered until a valid signed receipt says so.

## Milestones, in the owner-facing order

None has a date. Each says what is true now.

1. **The software milestone on one host.** Built on `main`: the six programs,
   `make demo` on loopback, the single-host appliance and its demonstration in
   containers, and the retrieval path, where a package is exported from a
   drop and opened offline (#112, #114, #115, #116, #119, #124), which the
   architecture and the threat model now list (#121). Everything is synthetic
   and much of it PROVISIONAL. Specified and not built: role certificates that
   name their drop (#108). No release or tag
   exists; the owner's provisional plan for a first tag, `v0.1.0`, is in
   `docs/requests/D-19.md`.
2. **The D-01 evaluation, including the soak.** Never scheduled. The soak suite
   is on `main` (T-140, #70) and has been run on loopback only. D-40 sends
   Design 3 to this evaluation. D-03 and D-04 say to buy no diode and no switch
   before it.
3. **Factory tooling:** T-204, T-212, T-220, T-221, T-230, T-231, T-240 and
   T-241 are merged (#62, #57, #49, #55, #64, #66, #68, #71), all
   PROVISIONAL. Not finished or not shown: the CI half of T-204, the gate
   self-test fixtures of T-220, a recorded run of the composed playbooks on a
   Paseo daemon, any scheduled canary run. See "Not done" and "Not proven".
4. **The cloud L4 test, AT-20 and AT-21.** Unproven. A run of `l4.sh`
   from `main` (`bbe30be`, 2026-12-15) found every probe as expected, destroyed
   what it made and left the account as it was. An earlier run was from a commit
   not on `main`. The records are kept on the build host, not in the repository,
   the probes are provisional and no judged test of either id is on `main`, so
   neither run is L4 evidence. The team
   that the agents' token sees is shared and holds other servers: ask the owner
   before using it.
5. **Multi-host and Raspberry Pi hardware.** The plan for roles on separate
   hosts and a remote test runner, T-260 to T-268, is on `main` (#123). Built:
   the topology contract (T-260, #139), its loader and validator (T-261,
   #141), the development certificates and pins for a topology (T-262, #144),
   the appliance driven by a topology for one host's roles (T-263, #145),
   per-host systemd user units (T-264, #146) and a lab runner for devices
   (T-265, #147); the rest is not. Nothing runs on more than one host yet. D-05 (network interface assignments and the wire leg) is
   provisional: assign nothing yet. Preparation of the hardware happens in a
   ladder of steps that is kept outside this repository; nothing in this
   repository builds on it or proves it.
6. **Human evaluations, T-900 and T-901.** Physical reverse communication and
   alternative paths (AT-23, AT-24), and the printed and scanned label. They
   need people and equipment, and a person who is not on the build team.
7. **Before any real data.** D-13 (the handling policies), D-20 (the cloud
   provider is not authorized) and D-26 (retention, deletion and backup) are
   Open. D-19 (key provisioning) is only Provisional, with a direction and no
   production scheme. And a person has to review the cryptographic code.
   Nothing here may carry real data before then.

## Where the plan stands

`python3 -I tools/plan.py check` reports 68 tasks and 33 acceptance tests.
`python3 -I tools/plan.py done` lists 62 task ids, found in the commit subjects
on `origin/main`. **That is a count of ids, not of finished tasks:** a plan
commit, or a part of a task, that carries a task id counts. One listed id is
**not done**: T-204, whose CI half is missing. So 61 of the 68 tasks are done,
and 7 are not: T-204, T-266 to T-268, T-271, T-900 and T-901. (The 62 is what
the command gives; the 61 is after correcting for T-204 by hand.)

Done, by area. What each built is in [CHANGELOG.md](../CHANGELOG.md).

| Area | Tasks done |
| --- | --- |
| Contracts, decisions, documents and licence | T-001 to T-008, T-156, T-260, T-269, T-270 |
| Crypto and tests | T-010, T-011, T-012, T-040, T-041, T-042, T-251, T-252 |
| The platform's programs | T-020, T-030, T-050, T-060, T-070, T-080, T-090, T-100, T-110 |
| Retrieval: export and the opener | T-150, T-151, T-152, T-153, T-154, T-155 |
| Containers, cloud test environment, soak | T-120, T-130, T-140, T-300 |
| Roles on several hosts | T-261, T-262, T-263, T-264, T-265 |
| Gate and factory tooling | T-200, T-201, T-202, T-203, T-205, T-206, T-210, T-211, T-212, T-220, T-221, T-222, T-230, T-231, T-240, T-241, T-250 |

A task counted done here may still be PROVISIONAL: built on a recommended
option that no person has confirmed. Its choices are in `docs/requests/`. Some
are counted done although part of what their task asks for is missing or has
not been shown:

| Task | Missing or not shown |
| --- | --- |
| T-130 | Its done line, one command that builds, runs the L4 suite and leaves nothing behind, was shown once from `main` on 2026-12-15; the record is not in the repository |
| T-156 | No record that a person has read the architecture and threat model text |
| T-260 | No record that a person has read `docs/MULTIHOST.md`; its choices are PROVISIONAL |
| T-261 | The plan now lets T-261 hold `deploy/hosts/definition_test.go` (#143), but the file is not written; until it is, no gate runs the loader's Python tests |
| T-264 | The units were generated and checked as text; none was enabled or started |
| T-265 | The runner and its tests use a fake host; no run on a real device or over ssh is recorded |
| T-212, T-230 | The toy task ran in a test process with a fake daemon; no daemon run of the composed `task` is recorded |
| T-220 | The gate self-test has no fixture for the coverage floor or the fuzz check |
| T-231 | No recorded daemon run; `integrate` not run on a real wave |
| T-240 | No scheduled run, and no full canary run against current main |
| T-241 | No record from a run with real agents |

## Not done

`python3 -I tools/plan.py ready --git` lists what can start. It goes by the
same ids. It offers T-266 and T-271.

| Task | Role | Waits for | What it is |
| --- | --- | --- | --- |
| T-204 | lead | a person | The CI half: the workflow that validates the playbooks on every change to `.paseo/` |
| T-266 | tests | none (T-263 is on `main`) | Acceptance tests with the roles on separate loopback addresses |
| T-271 | lead | none (T-003 is on `main`) | Make the gate self-test read the merge queue workflow as it is on `main` again (T-202 depends on it, #142) |
| T-267 | human | the owner | The owner decides D-05 |
| T-268 | lead | T-267 | clapet wire leg; blocked on D-05 and not designed |
| T-900 | human | a person | Physical isolation evaluation: AT-23 and AT-24 (L6). Needs a person not on the build team |
| T-901 | human | a person | Label scanning evaluation: 1024-byte labels on the real printer and scanner (L6) |

The gate answers a merge queue (#118), but the merge queue is **not enabled**
on the repository.

## Planned and not in the plan

These are named in the documents and have no task, or none that is still to be
done. `docs/ARCHITECTURE.md` says that the label layout, enclosure, kiosk images
and anything physical are "sequenced in `tasks/tasks.toml`"; the file holds no
task that builds them.

- The code and tests behind two contract changes that are on `main`: role
  certificates that name their drop (#108; the order of the work is in
  `docs/requests/T-005.md`, item 25) and judging secrets in what a program
  writes (#107, D-39).
- A way for the factory to build tasks that have no unit spec of Go functions,
  and running the playbook tests under `make verify` or CI
  (`docs/requests/T-230.md`, `T-231.md`).
- Final label layout, enclosure design, kiosk images, anything physical. (T-060
  lists `web/control/` among its paths; the directory does not exist.)
- Any physical diode (D-03). The wire leg for deployment profiles B and C (D-05)
  does have a task, T-268, which is blocked; it is not started in clapet.
- Printer integration. `internal/printer` draws the label as an image and
  drives no printer; the printer model is open (D-21).
- Key provisioning and rotation (D-19; hybrid post-quantum recipients are the
  chosen direction and nothing uses them), and retention, deletion and backup
  (D-26).
- Shipping the third-party notices with any binary or other image that is
  distributed: the description of #129 says this is needed first. The
  repository records the dependency check only as a note in the D-25 row.
  The appliance images hold them (T-276); no person has reviewed them.
- A release in containers (what exists and what is missing is in
  `deploy/podman/KEYS-AND-CONFIG.md`), and a Docker run of the appliance.

## Decisions

`docs/DECISIONS.md` has 35 rows, D-01 to D-33, D-39 and D-40.

| Status | Count | Rows |
| --- | ---: | --- |
| Decided | 9 | D-02, D-06, D-15, D-24, D-25, D-27, D-31, D-32, D-33 |
| Provisional | 20 | D-01, D-03 to D-05, D-07 to D-12, D-14, D-16 to D-19, D-28 to D-30, D-39, D-40 |
| Open | 6 | D-13, D-20 to D-23, D-26 |

D-03, D-04, D-05 and D-19 moved from Open to Provisional on the owner's answers
of 2026-12-11 (#106) and 2026-12-12 (#117). D-19: hybrid post-quantum age
recipients are the chosen direction and nothing uses them yet; X25519 is what
runs. D-34 to D-38 are kept for the owner's answers of 2026-12-02 to
2026-12-04 and are not recorded. D-39 and D-40 are the owner's provisional
answers of 2026-12-05; their request files still say OPEN in their titles.

## Requests

`docs/requests/` holds 53 files. Each is a request for a person, written by an
agent, and decides nothing.

- Questions on the decision register: `D-19.md` (the owner's choices of
  2026-12-11 and 2026-12-12, and a request of 2026-12-14 on naming the
  recipient key in the label, where the agent recommends no change),
  `D-39.md`, `D-40.md`, `F1.md` (answered
  as D-33, option C; the signed receipt counts, option D, are not decided).
- Option papers (#138): `D-01.md`, `D-03.md`, `D-13.md`, `D-20.md`,
  `D-21.md`, `D-22.md`, `D-23.md` and `D-26.md` are new, and `D-19.md`,
  `D-39.md` and `D-40.md` gain a marked section. Agent-prepared; each decides
  nothing, and `DECISIONS.md` is unchanged.
- Contract choices: `T-002.md`, `T-003.md`, `T-004.md`, `T-005.md`, `T-006.md`,
  `T-012.md`, `T-150.md`, `T-252.md`.
- Built provisionally on a recommended option: `T-011.md`, `T-020.md`,
  `T-030.md`, `T-041.md`, `T-042.md`, `T-050.md`, `T-060.md`, `T-070.md`,
  `T-080.md`, `T-090.md`, `T-100.md`, `T-110.md`, `T-120.md`, `T-130.md`,
  `T-140.md`, `T-154.md`.
- Gate and factory: `T-040.md`, `T-202.md`, `T-204.md`, `T-210.md`,
  `T-211.md`, `T-212.md`, `T-220.md`, `T-221.md`, `T-222.md`, `T-230.md`,
  `T-231.md`, `T-240.md`, `T-241.md`.

A request that the owner has answered in conversation may not have been
updated; the heading of a file is not its status.

## Waiting on the owner

- Whether the label or the manifest names the recipient key
  (`docs/requests/D-19.md`, request of 2026-12-14; the agent recommends A, no
  change, and C to be taken up with rotation).
- A person's cryptographic review of the agent-written code: the mutual TLS
  wrapper (`docs/requests/T-011.md`; `docs/reviews/T-011-mtls-agent-review.md`
  is an agent review and says it is not one), the authorization (T-020),
  SOURCE's choice of recipient keys and signing key (T-006, T-050), the
  signature and trust checks of CONTROL, the gateway, the receiver, promotion
  and `transferctl` (T-060, T-070, T-080, T-090, T-100, T-110), the opener and
  the kept recipient keys (T-150, T-154), and keys and certificates in
  containers (T-120).
- The same review of the TLS and key handling of the cloud test, `l4.sh` (#69,
  `docs/requests/T-130.md` section 3), and of the soak (T-140).
- The same review of the test code that signs, verifies or handles keys (T-004,
  T-012, T-040, T-041, T-042), of the reference decoder (T-222), of the role
  certificate names of T-005 (item 25), of the sample modules of T-252 and of
  the two deliberate breaks in the canary catalog (T-240). Each request is
  `docs/requests/T-NNN.md`.
- Allowing the edits to existing mutual TLS tests that the role certificate
  rule of #108 needs, beyond the one edit the owner approved, provisionally,
  on 2026-12-11 (`docs/requests/T-005.md`, item 25).
- How much of a key in a program's output is enough to fail a test (D-39).
- The gate step of the `task` playbook (`docs/requests/T-230.md`, choice 10). It
  rejects every ignored or untracked file, so a worktree in which an agent's
  hooks wrote files is rejected. A person has to choose before the step is
  relied on: keep the rule and turn those hooks off for playbook runs, let a
  short list of names through, or run the gate on a fresh checkout.
- Reading the retrieval entries of the architecture and the threat model
  (T-156).
- Reading the topology contract of T-260, `docs/MULTIHOST.md`, which is on
  `main` as PROVISIONAL.
- Allowing one test line for T-120 to change (`docs/requests/T-120.md`,
  section 8). The owner's choice in `docs/requests/D-19.md` is that `init`
  creates the two marks `control retire` needs on a new installation. A test
  of T-120 requires that `init` leave no file under `data/`, so `init` makes
  no mark and `retire` refuses until a person has made them.
- What `docs/requests/T-120.md` says a person must decide: who removes the
  inbox entries that `import` refuses, which `retire` never moves and which
  still count toward the 256; what bounds `data/control-archive`; whether a
  unit should run `import` and `retire` (section 8). And CONTROL asks
  HIGH-DROP alone for receipts, so a LOW transfer that is not promotable is
  never reconciled: either CONTROL also takes LOW-DROP's receipts, or policy
  requires every LOW transfer to be promotable (section 10).
- Pushing the T-204 workflow commit (local branch `night/T-204-ci` on the build
  host).
- Merging the T-220 gate self-test fixtures (commit `b3d6452`, on the local
  branch `night/T-202-fixtures-T-220`); the owner's answer 13 of 2026-11-30 was
  to merge them right after T-220 (`docs/requests/T-220.md`).
- Whether to install the nightly canary timer (`scripts/canary.py schedule`).
- What counts as a release: see "Questions for the owner" below.
- The evaluation D-01 calls for, after the first milestone and the soak suite,
  which D-40 says is to include Design 3.
- T-900 and T-901, which need people and equipment.
- Recording D-34 to D-38.
- Enabling the merge queue (the gate is ready for it, #118).
- Moving a status in the register: only a person does. D-09, D-14 and the
  others still Provisional need confirming before real use.
- Whether to install the nightly soak timer on a host (`tests/soak/schedule/`).
- A cloud L4 run judged by tests of AT-20 and AT-21.
  Drafts of those tests are on local branches on the build host only, reviewed
  by agents and not by a person; a person approves their choices and merges
  their plan. A run costs money.
- Recording in the repository the owner's answers about where and under what
  conditions a cloud run may be made. They are kept outside it. Until then
  `deploy/digitalocean/README.md` asks for a dedicated team; ask the owner
  before using a shared one. That file also still says that `l4.sh` has never
  run, and `infrastructure/README.md` that nothing has been applied to a real
  account.

## Not proven

- **AT-20 and AT-21 (L4).** `python3 tools/plan.py check` prints them as NOT
  PROVEN on every run. The runs of `l4.sh` so far are not L4
  evidence. No judged test of either id is on `main`,
  and the probes of `deploy/digitalocean/l4/suite.py` are provisional. Even a
  passing run would not be authenticated (TM-38).
- **AT-23 and AT-24 (L6).** Physical reverse communication and alternative
  network paths: tests by people on real equipment.
- **No physical diode.** None is bought (D-03). The cross-domain device is
  clapet, software, on a Linux host; its limits are in `clapet/docs/ASSURANCE.md`.
- **No accreditation or assessment.** Nothing here is accredited, and the
  cloud provider is commercial and unauthorized for real data (D-20).
- **No scheduled soak has been run**; the soak runs on loopback.
- **The current composed playbooks have no recorded run on a Paseo daemon.**
  An earlier, single-file `task` playbook did run once on one (T-003,
  2026-11-27). The composed ones have run in the plugin's loader and runtime
  inside a test process, with a fake daemon and stand-ins. Neither
  `make verify` nor CI runs those tests.
- **The canary.** Its five bugs were all detected on the branch that holds the
  checks it depends on, before those were on main. Against main at `5fe7927`,
  on a loaded host, the control run did not finish within its limit; each bug
  run alone was detected. No full run has been made since the limits were
  raised, and none was started by a timer.
- **The CI half of T-204** has never run.
- **The ratchet is only half used.** `acceptance/passing.txt` is empty because
  no merge step writes it; the gate reads the task ids in commit subjects.
- **Not built on separate appliances.** Everything runs on loopback or in
  containers on one host.
- **Threat rows with no test.** Thirteen rows have Test `none` (TM-08, TM-17,
  TM-18, TM-20, TM-25 to TM-28, TM-32 to TM-34, TM-36 and TM-38).

## Questions for the owner

1. What counts as a release? There is no tag and no GitHub release, so
   `CHANGELOG.md` has only an Unreleased section and no version number.
2. The owner's provisional plan (`docs/requests/D-19.md`) is a `v0.1.0` tag
   once the appliance retire change is merged (it is: #100, #103), a lab
   baseline exists and a person has reviewed the cryptographic code, or the
   owner has accepted that gap in writing. Is that still the plan? The change
   log can then be cut at that tag.
3. Who maintains `CHANGELOG.md` and the roadmap, and when: with each merged
   task, or at each tag? T-008 puts both under a lead.
4. Which provisional decisions are to be confirmed before the next phase?
