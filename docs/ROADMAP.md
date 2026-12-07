# Roadmap

What is planned, what is decided, what is open, what waits for the owner and
what is not proven. It promises no dates. It decides nothing: the plan is
`tasks/tasks.toml`, the decisions are `docs/DECISIONS.md`, and a change to
either is a person's. Each figure below can be recomputed with the command
given with it. The figures were taken from `origin/main` at commit `5a3109b`
plus the plan change that adds T-008.

**Synthetic data only.** Nothing here is accredited or assessed. A transfer
is not delivered until a valid signed receipt says so.

## Where the plan stands

`python3 tools/plan.py check` reports 47 tasks and 30 acceptance tests.
`python3 tools/plan.py done` finds 36 tasks done, by the commit subjects on
`origin/main`. T-110 (transferctl and the milestone demonstration, `make demo`)
is among them, so the tasks the demonstration needs are all merged.

Done, by area. What each built is in [CHANGELOG.md](../CHANGELOG.md).

| Area | Tasks done |
| --- | --- |
| Contracts and decisions | T-001 to T-007 |
| Crypto and tests | T-010, T-011, T-012, T-040, T-041, T-042 |
| The platform's programs | T-020, T-030, T-050, T-060, T-070, T-080, T-090, T-100, T-110 |
| Containers, cloud test environment, soak | T-120, T-130, T-140, T-300 |
| Gate and factory tooling | T-200, T-201, T-202, T-203, T-205, T-206, T-210, T-211, T-222, T-250 |

A task counted done here may still be PROVISIONAL: built on a recommended
option that no person has confirmed. Its choices are in `docs/requests/`.

## Not done

`python3 tools/plan.py ready --git` lists what can start.

| Task | Role | Waits for | What it is |
| --- | --- | --- | --- |
| T-008 | lead | nothing | This change log, this roadmap, the README and the code map |
| T-204 | lead | nothing | Harness playbook that validates the playbooks and runs the gate self-test |
| T-212 | lead | nothing | `spec_tests` and `units` sub-playbooks, and the tests-writer role |
| T-220 | lead | nothing | Changed-line coverage floor and fuzz-required check (D-28) |
| T-221 | lead | nothing | Mutation check on changed functions (D-29) |
| T-230 | lead | T-204, T-212, T-220, T-221 | `task` composed from sub-playbooks, with a quality block |
| T-231 | lead | T-230 | The `factory` playbook, replacing `milestone` |
| T-240 | lead | T-231 | Canary: nightly bug injection into a scratch copy of main |
| T-241 | lead | T-231 | Metrics after each task, and the `escape_fix` playbook |
| T-900 | human | a person | Physical isolation evaluation: AT-23 and AT-24 (L6). Needs a person not on the build team |
| T-901 | human | a person | Label scanning evaluation: 1024-byte labels on the real printer and scanner (L6) |

Draft pull requests for T-204, T-212, T-220, T-221, T-230, T-231, T-240 and
T-241 are open and not merged, as are #75 (T-250, `filippo.io/age` to v1.4.0)
and #97 (T-005, the contract for a command that retires CONTROL's inbox,
provisional). `gh pr list` shows them. None of that is on `main`.

## Planned and not in the plan

These are named in the documents and have no task. `docs/ARCHITECTURE.md` says
they are "sequenced in `tasks/tasks.toml`"; the file holds none of them.

- Final label layout, enclosure design, kiosk images, anything physical. (T-060
  lists `web/control/` among its paths; the directory does not exist.)
- The wire leg for deployment profiles B and C (D-05), and any physical diode
  (D-03). Not started in clapet.
- Printer integration. `internal/printer` draws the label as an image and
  drives no printer; the printer model is open (D-21).
- Key provisioning and rotation (D-19), and retention, deletion and backup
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
| Provisional | 16 | D-01, D-07 to D-12, D-14, D-16, D-17, D-18, D-28 to D-30, D-39, D-40 |
| Open | 10 | D-03, D-04, D-05, D-13, D-19 to D-23, D-26 |

D-34 to D-38 are kept for the owner's answers of 2026-12-02 to 2026-12-04 and
are not recorded. D-39 and D-40 are the owner's provisional answers of
2026-12-05; their request files still say OPEN in their titles.

## Requests

`docs/requests/` holds 29 files. Each is a request for a person, written by an
agent, and decides nothing.

- Questions on the decision register: `D-39.md`, `D-40.md`, `F1.md` (answered
  as D-33, option C; the signed receipt counts, option D, are not decided).
- Contract choices: `T-002.md`, `T-003.md`, `T-004.md`, `T-005.md`, `T-006.md`,
  `T-012.md`.
- Built provisionally on a recommended option: `T-011.md`, `T-020.md`,
  `T-030.md`, `T-041.md`, `T-042.md`, `T-050.md`, `T-060.md`, `T-070.md`,
  `T-080.md`, `T-090.md`, `T-100.md`, `T-110.md`, `T-120.md`, `T-130.md`,
  `T-140.md`.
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
- The first software milestone, and what counts as a release: see "Questions
  for the owner" below.
- The evaluation D-01 calls for, after the first milestone and the soak suite,
  which D-40 says is to include Design 3.
- T-900 and T-901, which need people and equipment.
- Recording D-34 to D-38.
- Moving a status in the register: only a person does. D-09, D-14 and the
  others still Provisional need confirming before real use.
- Whether to install the nightly soak timer on a host (`tests/soak/schedule/`).
- The first live run of `l4.sh` on DigitalOcean, which costs money.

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
2. Is the first software milestone (`make demo` passing, synthetic data) to be
   tagged, and with what scheme? The change log can then be cut at that tag.
3. Who maintains `CHANGELOG.md` and the roadmap, and when: with each merged
   task, or at each tag? T-008 puts both under a lead.
4. Which provisional decisions are to be confirmed before the next phase?
