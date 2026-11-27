# How this gets built by agents, reliably

The aim is a process that still produces a correct system on the thousandth
run. That rules out depending on any agent being careful. The design rule is:

> An agent proposes. A gate it cannot influence decides.

Everything below follows from that.

## 1. Fix the contracts before parallel work starts

Schemas, golden vectors, the CDS contract, the acceptance matrix and the
task graph are written first, by the lead, and reviewed by a person. They
live in protected paths. Implementation agents cannot change them; the gate
fails any change that touches a path outside its task.

Why: agents working in parallel drift when each can adjust the shared
definitions. Freezing them turns integration from a negotiation into a
check.

## 2. Tests exist before the code, and are written by someone else

For every acceptance id there is a test named `Test_AT_NN` under
`tests/acceptance/`, written by a tests task before any implementing task
starts. The implementer's job is to make existing failing tests pass. It
cannot edit them.

Why: an agent that writes both the code and its test will, some fraction of
the time, write a test that passes for the wrong reason. Separating the
author removes that failure, and so does making the test fail first.

## 3. One task, one owner, one small change

Each task in `tasks/tasks.toml` names the paths it may touch, the tests it
must turn green, and what done means. Tasks are sized to be finished in one
sitting and reviewed in one read. `tools/plan.py check` refuses a plan with
unowned tests, cycles, or an implementer that does not depend on a tests
task.

## 4. The gate

`scripts/gate.sh TASK BASE` runs, in order:

1. the plan is consistent;
2. the change touches only the task's paths, and no protected path;
3. format, vet, lint, vulnerability scan, unit tests with the race detector;
4. the acceptance ratchet: every test already passing on main, plus this
   task's own, must pass;
5. changed packages' tests twenty times over.

The authoritative run is in CI, using the gate files from the base branch,
not the ones in the agent's branch. An agent running the gate locally is a
convenience, not the decision.

## 5. The ratchet

`acceptance/passing.txt` lists the acceptance tests that pass on main. Only
the merge step adds to it, and nothing removes from it. Main can never
quietly lose a behaviour it had.

## 6. No flaky tests, ever

A test that fails one time in twenty is a failing test. Step 5 of the gate
exists for that. A test found flaky on main is fixed or deleted the same
day, by a task of its own, never by adding a retry.

This matters more than it looks. With retries, a one-in-fifty race passes
review and then fails in the field. Over a thousand runs it is certain to.

## 7. Everything is hermetic

- Builds and tests run in one container image pinned by digest.
- Tests use no network, a fixed random seed and an injected clock.
- Every signed or hashed record has golden vectors, so two independent
  implementations can be checked against the same bytes.
- The CDS in tests is the real `clapet-sim`, pinned by commit.

## 8. Two different reviewers

After the gate passes, a second agent from a different provider reviews the
change adversarially, with one question: how could this pass the gate and
still be wrong? Its findings become new tests, added by a tests task, not
comments. A person approves any change to a protected path, any
cryptographic choice, and any change of a decision's status.

## 9. Bounded loops and honest stops

An implementing agent gets a fixed number of attempts at the gate. If it is
still failing, it stops and writes `docs/requests/<task>.md` saying what it
tried and what blocks it. A stopped task is a good outcome. A task that
passes by weakening something is the worst outcome, and the path check and
the ratchet exist to make it impossible.

## 10. Test levels

| Level | What | Where | When |
| --- | --- | --- | --- |
| L0 | Format, vet, lint, vulnerability and secret scans | Gate | Every change |
| L1 | Unit, property and short fuzz tests | Gate | Every change |
| L2 | Contract tests against golden vectors | Gate | Every change |
| L3 | Local end-to-end with real clapet-sim, including every rejection case | Gate | Every change |
| L4 | System test on separate cloud machines | Ephemeral cloud environment | Every merge to main, and nightly |
| L5 | Soak and fault injection: kill, disk full, clock skew, partition | Ephemeral cloud environment | Nightly |
| L6 | Physical: printer, scanner, wiring, isolation | People, with a checklist | Per hardware change |

A defect found at a higher level than it could have been caught is fixed
twice: once in the code, once by adding the lower-level test that would
have caught it.

## 11. The cloud test environment

One command creates it, tests in it, and destroys it.

- A dedicated cloud project and API token used for nothing else.
- Each run gets its own private network and machines, tagged with the run
  id and an expiry time.
- Destruction runs whether or not the tests passed.
- A scheduled reaper deletes anything past its expiry, so a crashed run
  cannot leave machines running.
- A spending alert on the project.
- Synthetic data only. No production keys ever enter it.

HIGH and LOW test receivers go in separate networks with separate
credentials, so the L4 tests for "LOW credential cannot read HIGH" exercise
a real boundary and not a shared one.

## 12. Running it with Paseo playbooks

The workflow is defined as YAML playbooks for the Paseo Playbooks plugin
(`lerenn/paseo-playbooks`), in `.paseo/plugins/playbooks/`.

| File | What it does |
| --- | --- |
| `task.yaml` | One task: implement, gate script, adversarial review, human approval, open the pull request |
| `milestone.yaml` | Finds every ready task and runs `task` for each, three at a time, then looks again |
| `roles/implementer/` | Builds one task under `AGENTS.md` |
| `roles/reviewer/` | Read-only, different provider, looks for ways to pass the gate and still be wrong |
| `roles/planner/` | Read-only, reports what `tools/plan.py ready --git` prints |
| `roles/integrator/` | Pushes the branch and opens the pull request; never merges |
| `scripts/gate` | Runs `scripts/gate.sh` for the task named in the branch's commit messages |
| `defaults/main.yaml` | Default provider; set a model here to pin one |

How the pieces of this process map onto a playbook run:

- **The gate decides.** `gate` is a script step. Its exit status, not an
  agent's opinion, sends the run forward or back to `implement`.
- **Bounded loops.** Gate failures loop to `implement` at most five times
  and review rejections at most three. Past the limit the plugin opens a
  gate for a person.
- **Honest stops.** The implementer's `blocked` outcome ends the run with a
  request file committed.
- **Isolation.** `task` runs in its own git worktree off `origin/main`.
- **A person approves** before any pull request is opened. Remove the
  `approve` step from `task.yaml` once you trust the gate and review.
- **Done is read from git.** A task counts as merged when a commit subject
  on `origin/main` starts with its id, so merge pull requests by squash with
  the task id as the title.

To start: install and pin the plugin, commit the folder, ask any agent to
call `validate_playbooks`, then start `task` with a task id from the
Playbooks panel. Run `milestone` once single tasks work.

These files were written from the plugin's reference and have not been
loaded by the plugin. Its format is pre-1.0 and may change between minor
releases, so validate before the first run and after every plugin upgrade.

`scripts/run-task.sh` remains as a way to start one agent without the
plugin.

## 13. What to measure

| Measure | Why |
| --- | --- |
| First-attempt gate pass rate per task type | Shows which briefs or contracts are unclear |
| Attempts per task | Rising numbers mean tasks are too large |
| Flaky tests found per week | Should trend to zero |
| Defects found at L4 to L6 that L1 to L3 could have caught | Each one is a missing test |
| Requests filed per task | Many requests on one contract means the contract is wrong |

Review these weekly. Fix the process, not the individual run.

## 14. What a person still does

- Approves contracts, protected-path changes and decision changes.
- Reads requests and unblocks them.
- Runs the physical checks.
- Decides, after the soak results, whether software enforcement is enough
  to continue or whether hardware goes back on the plan.
