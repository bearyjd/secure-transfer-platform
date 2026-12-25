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

That does not hold for the workflows themselves. GitHub takes the files under
`.github/workflows/` from the pull request, so a change to `gate.yml` chooses
how it is judged, whatever task its title names: it can replace every step of
the check called `gate` and leave the check green. Nothing in the repository
can prevent that. The only control is a code owner's review of `/.github/`
(CODEOWNERS), which holds only while the branch's protection requires it; a
green check says nothing about such a change.

CI runs the gate in four parts, side by side, on a machine each
(`scripts/gate.sh TASK BASE PART`): `checks` is steps 1 to 3 with
`verify-judged` and `verify-quality`, `acceptance-1` and `acceptance-2` are
step 4 with ten of the twenty repeats each, and `repeat` is step 5. Every part
does steps 1 and 2 first. The required check, `gate`, passes only if all four
did. A fault in an acceptance test that shows only after more than ten passes in
one process is not caught in CI. A new push to a pull request ends the run on
the commit it replaces.

Run a failed gate again only when neither the change nor a test was the cause,
for example when a download failed; section 6 says what to do with a flaky test.
Use "Re-run all jobs": "Re-run failed jobs" does not repeat the parts that
passed.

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
have caught it. For a merged task whose fix is in Go, the `escape_fix`
playbook (section 12) takes the test first and has a script see it fail
before the fix is written.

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
(`lerenn/paseo-playbooks`), in `.paseo/plugins/playbooks/`. The choices made
in building them are **provisional**: they are listed in
[requests/T-212.md](requests/T-212.md), [requests/T-204.md](requests/T-204.md),
[requests/T-230.md](requests/T-230.md),
[requests/T-231.md](requests/T-231.md) and
[requests/T-241.md](requests/T-241.md). Where the notes of T-230 (choice 4) and
T-231 (choice 1) say that a task without Go is not built, this section is the
later word.

| File | What it does |
| --- | --- |
| `factory.yaml` | One wave: `harness`, `plan`, `build`, `integrate` |
| `harness.yaml` | Validates the playbooks with the plugin's loader at a pinned commit, then runs `make gate-selftest`; ends `pass` or `fail` |
| `route_task.yaml` | One task: a script reads from the plan which way it is built, then `task` or `task_without_go` runs |
| `task.yaml` | One task with Go: `spec_tests`, `units`, `quality`, `gate`, `review`, a person's approval, `deliver` |
| `task_without_go.yaml` | One task without Go: one implementation step, the quality checks, `gate`, `review`, a person's approval, `deliver` |
| `spec_tests.yaml` | A tests writer commits the unit spec and the failing tests; a script checks the commit |
| `units.yaml` | An implementer builds one function at a time until a script finds all finished |
| `quality.yaml` | A script runs `make verify-quality` and `make verify-mutation` (D-28 and D-29, provisional) |
| `gate.yaml` | A script runs `scripts/gate.sh` against `origin/main` |
| `review.yaml` | A read-only reviewer on another provider than the implementer |
| `deliver.yaml` | A script checks that HEAD is the commit the gate passed; the integrator pushes it and opens the pull request |
| `escape_fix.yaml` | One escaped defect: record it, the lower-level test, seen to fail, then the fix, seen to turn it green, then as `task` from the quality checks on |
| `metrics.yaml` | The after-task of `route_task`, `task` and `escape_fix`: one record of what the run saw (section 13) |
| `milestone.yaml` | Hidden. The earlier name; it runs `factory` and nothing else |
| `roles/tests-writer/` | Writes a task's unit spec and tests, not its code |
| `roles/unit-implementer/` | Builds one function |
| `roles/regression-tests-writer/` | Writes the test an escaped defect slipped past, not its fix |
| `roles/implementer/` | Builds a task without Go, and fixes any task that was sent back, under `AGENTS.md` |
| `roles/reviewer/` | Read-only, looks for ways to pass the gate and still be wrong |
| `roles/integrator/` | Pushes the branch and opens the pull request; never merges |
| `scripts/` | The script steps. Every verdict but the review's and the person's is theirs |
| `defaults/main.yaml` | Default provider; set a model here to pin one |

Files named `toy_*.yaml` and `spike_*.yaml` are hidden stand-ins for tests.

### The factory

Each step needs the one before it.

1. **harness.** If it does not end `pass`, the run fails and no task starts.
2. **plan.** A script fetches `origin/main` and lists the ready tasks
   (`tools/plan.py ready --git`). The factory builds those of role
   `implementer`, with or without Go; it names the other ready tasks and does
   not start them. The step fails the run if `origin/main` has moved since the
   run started in the playbooks, the gate, its self-test or the plan, or if an
   `implementer` task of the plan claims a protected path.
3. **build.** `route_task` for each listed task, three at a time. A task that
   ends blocked or fails does not stop the others.
4. **integrate.** For each task that reported a pull request, a script takes
   the commit that passed that task's gate, requires it to be the head of a
   branch on `origin` and to change only what its task may, merges them all
   onto a fresh `origin/main` in a temporary clone, and runs `make verify`
   there, then `make verify-acceptance` with the ids those tasks require. It
   pushes nothing and merges nothing into main. The pull request's address is
   as the integrator reported it: nothing asks the forge about it.

| The run ends | When |
| --- | --- |
| `success` | No task was ready; or every ready task has a pull request and the merged commits passed |
| `incomplete` | What was checked passed, or there was nothing to check, but a ready task has no pull request |
| failed | The harness did not pass; a step gave no verdict; a commit could not be checked, changed more than it may, conflicted, or the merged tree did not pass |

A pull request opened by a run that then fails stays open. `success` is not a
merge, and it does not say the pull requests pass together after `origin/main`
moves again.

One run is one wave. The factory does not look at open pull requests, so start
it again only after the last wave's pull requests are merged or closed;
otherwise it builds those tasks a second time.

### Which tasks are built, and how

| Task | How it is built |
| --- | --- |
| Role `implementer`, a Go package in its paths | `task`: a unit spec and failing tests first, then one function at a time |
| Role `implementer`, no Go package in its paths | `task_without_go`: one implementation step, with no unit spec, tests writer or unit loop |
| Any other role, with or without Go | Not by the factory: by hand or with `scripts/run-task.sh` |

One path is enough to make it a task with Go. A path counts when it is

- a `.go` file, or `go.mod`, `go.sum`, `go.work` or `vendor/`;
- a folder that holds a `.go` file at any depth;
- a folder in or around `cmd/`, `integration/`, `internal/` or `pkg/`;
- a folder that does not exist yet, if the nearest folder around it that does,
  short of the root, holds a `.go` file.

The last two are there for packages still to be written. They also take a new
folder without Go beside Go code for one with Go.

What is different without Go:

- The one implementation step runs again, with the feedback, each time the task
  is sent back.
- The quality step has no tests author's commit to compare with. It compares
  with the commit the task started from and rejects any change to a `.go` file,
  to test data that was there, to `go.mod`, `go.sum` or `vendor/`, or to what
  judges the change. `make verify-quality` and `make verify-mutation` still run;
  they judge Go, so here they find nothing to judge.
- A test in another language that the task's paths cover may be changed or
  deleted without the quality step rejecting it. Whether that weakens the test
  is for the review and the person to judge.
- **Nobody else writes a test first.** What shows that the change is right is
  for the review and the person to judge.

The gate, with its check of the task's paths, the review, the person's approval,
the delivery and the loop limits are the same on both routes.

### One task

- **Scripts decide.** The unit loop, the quality checks and the gate are script
  steps. Their exit status and output, not an agent's opinion, send the run
  forward or back.
- **Bounded loops.** At most five attempts for each function and twenty
  functions in a unit spec (D-30, provisional). The quality checks and the gate
  each send a task back at most four times and the review three times; past a
  limit the plugin asks a person. A person's own rejection has no limit.
- **Honest stops.** A task that cannot finish ends `blocked`.
- **Own worktree.** `route_task` and `task` run in their own git worktree off
  `origin/main`.
- **A person approves** before any pull request is opened.
- **Not run:** no step of `factory`, `route_task`, `task` or `task_without_go`
  runs the red-first check (`make verify-red`) on a task's change, and neither
  does the gate. Only `escape_fix`, which the factory does not start, runs it.
- **Done is read from git.** A task counts as done, so that the tasks
  depending on it are ready, when a commit subject on `origin/main` starts
  `T-NNN: ` (id, colon, space). Merge pull requests by squash with such a
  title and keep it as the subject. The ratchet (section 5) is wider: any
  subject starting with the id.

### An escaped defect

`escape_fix` takes the task whose code holds the defect, a short name for the
defect, the level it was found at (L4, L5 or L6) and what was seen. It builds a
fix only for a task that is merged.

1. A script records the escape, so that it is counted however the run ends.
2. The regression tests writer, on another provider than the implementer, adds
   new test files only.
3. A script runs `make verify-red`: every added test must run on the code as it
   is and fail there. A test that does not build there is rejected.
4. The implementer fixes the code and may not change those tests.
5. A script runs `make verify-red` again, which must pass: the same tests fail
   on base and pass on the branch.
6. The quality checks, the gate, the review, a person's approval and the pull
   request, as in `task`.

The order of test and fix is in the branch and its pull request; a squash merge
puts both into one commit of main. The scripts show that the tests tell the code
before the fix from the code after it, not that they test the defect: that is
for the review and the person. A defect that only a test outside the task's
paths can show (an acceptance test, a test of another language) ends the run
blocked.

### Starting it

Install and pin the plugin, commit the folder, ask any agent to call
`validate_playbooks`, then start `route_task` with a task id from the Playbooks
panel. Start `factory` once single tasks work.

These playbooks have been loaded and run by the plugin's own loader and runtime
inside a test process, with a fake daemon and with stand-ins for the agents and
for slow tools. That test (`tests/harness.test.ts`) is run by hand;
`make verify` runs the Python tests of the scripts (`tests/test_*.py`) offline
in the pinned image. **None has been run on a Paseo daemon.** The plugin's
format is pre-1.0 and may change between minor releases, so validate before the first run
and after every plugin upgrade, and change the pin in `validate/pin.json` in
the same change.

`scripts/run-task.sh` remains as a way to start one agent without the
plugin.

## 13. What to measure

Each run of `route_task`, `task` or `escape_fix` that ends, completed or failed, leaves
one record: the attempts (units, the fix passes of `escape_fix`, rework,
quality, gate and review runs), the tests seen to pass only sometimes, the mutation score of the last quality run
that reached one, and the escapes. It is a line of `records.jsonl` in a private
directory outside the checkout (`STP_METRICS_STATE_DIR`, else
`$XDG_STATE_HOME/stp-metrics`, else `~/.local/state/stp-metrics`), on the host
that ran it. A run restarted and
ended again leaves another line with the same run id; the last one counts. What
this does not cover **(provisional, [requests/T-241.md](requests/T-241.md))**:

- A canceled run, and work done outside these playbooks, leave no record.
- The flaky count is a lower bound: it holds only what the gate's repeat steps,
  the unit loop and the red check saw. It is `null` when nothing in the run
  looked.
- An escape is counted only when `escape_fix` is started for it.
- Much of a record is read from the output of processes that ran the change's
  own code. It is for looking at the process, and no verdict rests on it.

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
