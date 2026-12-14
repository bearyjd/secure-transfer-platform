# Roadmap

What is planned, what is decided, what is open, what waits for the owner and
what is not proven. It promises no dates. It decides nothing: the plan is
`tasks/tasks.toml`, the decisions are `docs/DECISIONS.md`, and a change to
either is a person's. Each figure below can be recomputed with the command
given with it. The figures were taken from `origin/main` at commit `d8b60c9`
(#124) plus the plan change that adds T-008, and go stale at the next merge;
recompute them rather than trust them.

**Synthetic data only.** Nothing here is accredited or assessed. A transfer
is not delivered until a valid signed receipt says so.

## Milestones, in the owner-facing order

None has a date. Each says what is true now.

1. **The software milestone on one host.** Built on `main`: the six programs,
   `make demo` on loopback, the single-host appliance and its demonstration in
   containers, and now the retrieval path, where a package is exported from a
   drop and opened offline (#112, #114, #115, #116, #119, #124). Everything is
   synthetic and much of it PROVISIONAL. Not yet on `main`: the architecture
   and threat-model entries for retrieval (T-156, #121). No release or tag
   exists; the owner's provisional plan for a first tag, `v0.1.0`, is in
   `docs/requests/D-19.md`.
2. **The D-01 evaluation, including the soak.** Never scheduled. The soak suite
   is on `main` (T-140, #70) and has been run on loopback only. D-40 sends
   Design 3 to this evaluation. D-03 and D-04 say to buy no diode and no switch
   before it.
3. **Factory tooling:** T-204, T-212, T-220, T-221, T-230, T-231, T-240 and
   T-241. All have pull requests open (#62, #57, #49, #55, #64, #66, #68, #71)
   and none is merged.
4. **The cloud L4 test, AT-20 and AT-21.** Unproven: `l4.sh` has never run
   against a cloud. It needs a clean DigitalOcean team and the owner's
   go-ahead; the token available to the agents today sees a shared team that
   holds other servers, a production one among them, and must not be used for
   it.
5. **Multi-host and Raspberry Pi hardware.** The plan for roles on separate
   hosts and a remote test runner, T-260 to T-268, is open pull request #123,
   not merged. D-05 (network interface assignments and the wire leg) is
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

`python3 -I tools/plan.py check` reports 56 tasks and 33 acceptance tests: 55
on `origin/main` and T-008, which this change adds. `python3 -I tools/plan.py
done` lists 44 task ids, found in the commit subjects on `origin/main`. **That
is a count of ids, not of finished tasks:** a plan commit that carries a task
id counts. T-252 is listed, and is **not done**: only the plan that adds it
(#120) is on `main`; its code is open pull request #122. T-150 and T-251
are done: their plan commits (#110, #109) were followed by the work (#112,
#113). So 43 of the 55 tasks on `main` are done, and 12 are not: T-156,
T-204, T-212, T-220, T-221, T-230, T-231, T-240, T-241, T-252, T-900 and T-901.
(The 44 and the 43 are what the two commands gave at the time of writing, the
second after correcting for T-252 by hand.)

Done, by area. What each built is in [CHANGELOG.md](../CHANGELOG.md).

| Area | Tasks done |
| --- | --- |
| Contracts and decisions | T-001 to T-007 |
| Crypto and tests | T-010, T-011, T-012, T-040, T-041, T-042, T-251 |
| The platform's programs | T-020, T-030, T-050, T-060, T-070, T-080, T-090, T-100, T-110 |
| Retrieval: export and the opener | T-150, T-151, T-152, T-153, T-154, T-155 |
| Containers, cloud test environment, soak | T-120, T-130, T-140, T-300 |
| Gate and factory tooling | T-200, T-201, T-202, T-203, T-205, T-206, T-210, T-211, T-222, T-250 |

A task counted done here may still be PROVISIONAL: built on a recommended
option that no person has confirmed. Its choices are in `docs/requests/`.

## Not done

`python3 -I tools/plan.py ready --git` lists what can start; it also leaves
out T-252, which it counts as done.

| Task | Role | Waits for | What it is |
| --- | --- | --- | --- |
| T-008 | lead | nothing | This change log, this roadmap, the README and the code map (open pull request #101, and its successor) |
| T-156 | lead | nothing | Retrieval in the architecture and the threat model (open pull request #121) |
| T-252 | lead | review of #122 | Sample crypto modules behind one small interface: examples only, nothing uses them; cryptographic, needs a person |
| T-204 | lead | T-212 | Harness playbook that validates the playbooks and runs the gate self-test |
| T-212 | lead | nothing | `spec_tests` and `units` sub-playbooks, and the tests-writer role |
| T-220 | lead | nothing | Changed-line coverage floor and fuzz-required check (D-28) |
| T-221 | lead | nothing | Mutation check on changed functions (D-29) |
| T-230 | lead | T-204, T-212, T-220, T-221 | `task` composed from sub-playbooks, with a quality block |
| T-231 | lead | T-230 | The `factory` playbook, replacing `milestone` |
| T-240 | lead | T-231 | Canary: nightly bug injection into a scratch copy of main |
| T-241 | lead | T-231 | Metrics after each task, and the `escape_fix` playbook |
| T-900 | human | a person | Physical isolation evaluation: AT-23 and AT-24 (L6). Needs a person not on the build team |
| T-901 | human | a person | Label scanning evaluation: 1024-byte labels on the real printer and scanner (L6) |

**Open pull requests, none merged:** #107 (T-004: judge secrets in what a
program writes, D-39), #108 (T-005: each role certificate names its drop),
#121 (T-156), #122 (T-252), #123 (T-260 to T-268, roles on separate hosts and a
remote test runner, which would add nine tasks to the plan), #101 (T-008, the
change this file belongs to) and the factory pull requests #49, #55, #57, #62,
#64, #66, #68 and #71. `gh pr list` shows them.

The gate answers a merge queue (#118), but the merge queue is **not enabled**
on the repository.

## Planned and not in the plan

These are named in the documents and have no task. `docs/ARCHITECTURE.md` says
they are "sequenced in `tasks/tasks.toml`"; the file holds none of them.

- Final label layout, enclosure design, kiosk images, anything physical. (T-060
  lists `web/control/` among its paths; the directory does not exist.)
- The wire leg for deployment profiles B and C (D-05), and any physical diode
  (D-03). Not started in clapet.
- Printer integration. `internal/printer` draws the label as an image and
  drives no printer; the printer model is open (D-21).
- Key provisioning and rotation (D-19; hybrid post-quantum recipients are the
  chosen direction and nothing uses them), and retention, deletion and backup
  (D-26).
- The LICENSE file for D-25, after a check that the dependencies are
  compatible.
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

`docs/requests/` holds 32 files. Each is a request for a person, written by an
agent, and decides nothing.

- Questions on the decision register: `D-19.md` (the owner's choices of
  2026-12-11 and 2026-12-12), `D-39.md`, `D-40.md`, `F1.md` (answered
  as D-33, option C; the signed receipt counts, option D, are not decided).
- Contract choices: `T-002.md`, `T-003.md`, `T-004.md`, `T-005.md`, `T-006.md`,
  `T-012.md`, `T-150.md`.
- Built provisionally on a recommended option: `T-011.md`, `T-020.md`,
  `T-030.md`, `T-041.md`, `T-042.md`, `T-050.md`, `T-060.md`, `T-070.md`,
  `T-080.md`, `T-090.md`, `T-100.md`, `T-110.md`, `T-120.md`, `T-130.md`,
  `T-140.md`, `T-154.md`.
- Gate and factory: `T-040.md`, `T-202.md`, `T-210.md`, `T-211.md`,
  `T-222.md`.

A request that the owner has answered in conversation may not have been
updated; the heading of a file is not its status.

## Waiting on the owner

- A person's cryptographic review of the agent-written code: the mutual TLS
  wrapper (`docs/requests/T-011.md`; `docs/reviews/T-011-mtls-agent-review.md`
  is an agent review and says it is not one), the authorization, SOURCE's
  choice of recipient keys and signing key, the receipt and promotion
  signatures, and the handling of keys and certificates in containers.
- What counts as a release: see "Questions for the owner" below.
- The evaluation D-01 calls for, after the first milestone and the soak suite,
  which D-40 says is to include Design 3.
- T-900 and T-901, which need people and equipment.
- Recording D-34 to D-38.
- Enabling the merge queue (the gate is ready for it, #118), and landing or
  closing the open pull requests listed above.
- A clean DigitalOcean team, and a go-ahead, before any cloud run.
- Moving a status in the register: only a person does. D-09, D-14 and the
  others still Provisional need confirming before real use.
- Whether to install the nightly soak timer on a host (`tests/soak/schedule/`).
- The first live run of `l4.sh` on DigitalOcean, which costs money, on a team
  that holds nothing else.

## Not proven

- **AT-20 and AT-21 (L4).** `python3 tools/plan.py check` prints them as NOT
  PROVEN on every run. No cloud run of `l4.sh` has ever been made, and no judged
  test of them exists; the probes of `deploy/digitalocean/l4/suite.py` are
  provisional. Even a passing run would not be authenticated (TM-38).
- **AT-23 and AT-24 (L6).** Physical reverse communication and alternative
  network paths: tests by people on real equipment.
- **No physical diode.** None is bought (D-03). The cross-domain device is
  clapet, software, on a Linux host; its limits are in `clapet/docs/ASSURANCE.md`.
- **No accreditation or assessment.** Nothing here is accredited, and the
  cloud provider is commercial and unauthorized for real data (D-20).
- **No scheduled soak has been run**; the soak runs on loopback.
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
