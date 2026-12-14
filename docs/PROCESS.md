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
`tests/acceptance/`, written by a tests task before the task that owns the id
starts. It need not exist before every implementing task: one that owns none of
the ids does not wait for it. The owner's job is to make existing failing tests
pass. It cannot edit them. This covers L2 and L3: the first tests task writes no
L4 test (section 10), and L6 is done by people.

Why: an agent that writes both the code and its test will, some fraction of
the time, write a test that passes for the wrong reason. Separating the
author removes that failure, and so does making the test fail first.

A test written first must still compile, vet and lint on a base without the
implementation. The gate compiles `tests/acceptance/` on every change but
does not run its `Test_AT_NN` functions with the other tests: it runs the
ids it requires (section 5). Anything else in those packages, `TestMain` and
`init` included, does run and must pass.

### Judged from outside

Acceptance tests judge the code from outside. A lead writes down what a test
may call, in [ACCEPTANCE.md](ACCEPTANCE.md), before the tests are written;
that file is the contract and states these rules exactly.

- Tests import only the Go standard library, code under `tests/acceptance/`
  and, to decrypt packages with keys they made, the package `filippo.io/age`
  (none below it), whose own dependencies they therefore link. The fake
  programs of the self-tests may encrypt with it to make such packages.
  They build the code under test with `go build`, run it as a separate
  program, and check its answers, files and network calls.
- Each task's program lies inside the paths the task already has.
- A program answers by its exit status: 0 for accepted or done, 3 with one
  JSON line holding a code for refused. A panic, a timeout, a race report or
  any other status fails the test; it is never a refusal.
- A program has a run-once mode and, if it also serves, a readiness line, so
  that no test sleeps. A clock the test injects is refused when the
  environment is `production`. Tests generate the keys.
- Every `Test_AT_NN` is in one package, so that package is compiled before any
  program under test runs.
- Every rejection test first shows an accepted case, and a refusal names its
  exact code.
- After every refusal or injected fault, the test restores the destination,
  restarts the program, adds a good case, and asserts that nothing refused was
  sent, nothing took another route, and what the contract queues arrives once.
- Run-once uses the same processing path as service mode. Review checks this.
- Self-tests show that each test passes a correct fake program and fails wrong
  ones, including, where something must not be sent, one that refuses now and
  sends on the next run.

This closes one way for a change to fake a result: being linked into the test.
It is not a sandbox. Programs under test run as the same user as the judge,
and how the gate learns a test's result is still open (D-32).

## 3. One task, one owner, one small change

Each task in `tasks/tasks.toml` names the paths it may touch, the tests it
must turn green, and what done means. Tasks are sized to be finished in one
sitting and reviewed in one read. `tools/plan.py check` refuses a plan with
unowned tests, cycles, or an implementer that does not depend on a tests
task.

## 4. The gate

`scripts/gate.sh TASK BASE` runs, in order:

1. the plan is consistent;
2. the change touches only the task's paths, and no protected path, with a
   rename counted at both ends. A path ending in `/` covers what is under it;
   any other path is that one file. Outside a lead task, only the `require`
   lines of `go.mod` may change, and no other `go.mod` may be added or
   changed;
3. format, vet, lint, vulnerability scan, unit tests with the race detector
   (all but the `Test_AT_NN` functions under `tests/acceptance/`), and the
   plan tool's own tests;
4. the acceptance ratchet (section 5): every required id must pass, once and
   then twenty times over with the race detector;
5. changed packages' tests twenty times over, again leaving the
   `Test_AT_NN` functions under `tests/acceptance/` to step 4. When a Go file
   there changes, the other tests of all packages under it, the self-tests, run
   and together have a time budget ([ACCEPTANCE.md](ACCEPTANCE.md) section
   2.8).

The authoritative run is in CI, using the gate files from the base branch,
not the ones in the agent's branch. An agent running the gate locally is a
convenience, not the decision.

## 5. The ratchet

The gate requires the union of three sets, minus every L4 and L6 id
(`tools/plan.py required TASK` prints it):

- the ids in `acceptance/passing.txt`;
- the acceptance ids of every task merged on `origin/main`, that is, every
  task with a commit subject there that starts with its id;
- the task's own ids.

Main should never quietly lose a behaviour it had.

Today the second set is what holds the ratchet. `acceptance/passing.txt` is
meant to be written by a merge step (`tools/plan.py promote`) and by nothing
else, but no step calls it, so the file is empty.

What this depends on:

- If git cannot say what is merged (no `origin/main`, a git error, a shallow
  clone), the gate fails.
- A merged task whose commit subject does not start with its id is not seen,
  and its tests are not required. The CI title check reads the pull request
  title, not the subject that lands, so whoever merges must keep the id at
  the start.
- Any commit on `origin/main` that starts with a task id counts, with or
  without a colon, as the CI title check accepts both. Merging a partial
  change or a request under a task's id makes all its tests required of
  every later change. Use a decision id, or finish the task.
- A local run reads the `origin/main` it has. A stale one requires less; one
  ahead of the branch requires tests the branch cannot pass until it is
  rebased.

## 6. No flaky tests, ever

A test that fails one time in twenty is a failing test. Steps 4 and 5 of the
gate exist for that. A test found flaky on main is fixed or deleted the same
day, by a task of its own, never by adding a retry.

This matters more than it looks. With retries, a one-in-fifty race passes
review and then fails in the field. Over a thousand runs it is certain to.

## 7. Everything is hermetic

- Builds and tests run in one container image pinned by digest.
- Tests use no network, a fixed random seed and an injected clock. Tests under
  `tests/acceptance/` may use loopback networking. A test of a `production`
  configuration, which refuses an injected clock, uses input whose result does
  not change with the date.
- The fixed seed covers every pseudo-random choice that decides what a test
  does: which cases, sizes, positions or order. Development keys are the
  exception **(provisional, [requests/T-004.md](requests/T-004.md))**: keys
  made fresh in each run from the system's random source (AGENTS.md rule 6)
  satisfy this rule without a seed, as long as no test's result depends on a
  key's value. The published keys of the golden vectors serve to check bytes
  and are never configured into a program under test (PROTOCOL.md).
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

**L4 is unproven.** No cloud run exists yet. The offline gate cannot prove
an L4 behaviour, so it neither requires nor promotes an L4 acceptance id
(today AT-20 and AT-21), and `tools/plan.py check`, its first step, says so
on every run. A task that owns one can merge with it unproven. Until a cloud
run exists and passes, no L4 id may be reported as passing, in any document
or status. `tools/plan.py cloud` lists the ids such a run has to prove; the
L4 row above says what is intended, not what happens today.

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
- **Done is read from git.** A task counts as done, so that the tasks
  depending on it are ready, when a commit subject on `origin/main` starts
  `T-NNN: ` (id, colon, space). Merge pull requests by squash with such a
  title and keep it as the subject. The ratchet (section 5) is wider: any
  subject starting with the id.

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
