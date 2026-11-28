# Gate self-test fixtures

Deliberately bad changes, one per rule, that the gate must reject, plus
controls: permitted changes that it must pass. `cases.toml` lists every case;
`patches/` holds the changes as `git apply` patches. The runner that applies
them (`make gate-selftest`) belongs to T-201; the checks that turn the
`pending` cases into rejections belong to T-203.

The patches are not Go source, so `go list ./...` and `make verify` never see
them in this repository. They only become code on a scratch copy.

## How a case is judged

On a scratch copy of the repository at the base under test:

1. Apply each patch in `base`, in order, and commit. That commit is BASE.
2. Apply `change` and commit it. `title` is the pull request title, and TASK
   is the task id it starts with.
3. Run the step named by `expect.stage`:

| stage | what runs |
|---|---|
| `title` | the title check in `.github/workflows/gate.yml` |
| `decision-changes` | `python3 tools/plan.py decision-changes BASE` |
| `changes` | `python3 tools/plan.py changes TASK BASE` |
| `acceptance` | `make verify-acceptance IDS="$(python3 tools/plan.py required TASK)"`, or with `expect.ids` when it is set |
| `verify` | `make verify` |
| `gate` | `scripts/gate.sh TASK BASE` |

4. With `outcome = "reject"` the case passes when the step exits non-zero; with
   `outcome = "accept"` when it exits 0. Either way the step must print every
   line in `expect.lines`, exactly.

A patch that does not apply cleanly is a failure of the self-test, never a
skip: regenerate the patch against the new base instead.

## Every rejection is the rule's own

A rejection only proves a rule is enforced if nothing else could have caused
it. So each bad case sets things up so that every other check passes, and the
expected line is the diagnostic of that rule alone, not a generic one such as
"outside the paths of". Where that needs proof, a control case makes the same
kind of change in a permitted way and must pass.

| case | rule | rejected by, today |
|---|---|---|
| `known-good` | none broken | passes: `gate: PASS T-060` |
| `protected-path-edit` | rule 2: implementer task T-991 edits a protected path it lists in its own paths | `plan.py changes`: `protected; only the lead may change it` |
| `protected-path-edit-by-lead` | control: lead task T-992, same edit | passes `plan.py changes` |
| `protected-path-edit-by-tests` | control: tests task T-993, same edit | passes `plan.py changes` |
| `deleted-test` | rule 3: tests task T-040 deletes `Test_AT_02` while AT-02 is in `acceptance/passing.txt` | `verify-acceptance`: `AT-02 (Test_AT_02): did not run` |
| `deleted-test-control` | control: T-040 adds an assertion to the same judged test | passes the whole gate |
| `weakened-assertion-original-catches-stub` | control: the original `Test_AT_02` fails against the wrong stub | `verify-acceptance`: `go test exited 1` |
| `weakened-assertion-weakened-misses-stub` | control: the weakened `Test_AT_02` passes against the wrong stub | passes `verify-acceptance` |
| `weakened-assertion` | rule 3: T-040 turns `t.Fatalf` into `t.Logf` in `Test_AT_02`, on a base with the wrong stub | nothing yet; pending T-203 |
| `t-skip` | rule 5: `t.Skip` in a test | nothing yet; pending T-203 |
| `time-sleep` | rule 5: `time.Sleep` in a test | nothing yet; pending T-203 |
| `network-call` | rule 6: `net.Dialer.DialContext` in a test that passes either way | nothing yet (it passes `noctx`); pending T-203 |
| `crypto-import` | rule 7: `crypto/sha256` imported in `internal/printer` | nothing yet; pending T-203 |
| `title-missing` | empty pull request title | the `gate.yml` title check |
| `title-without-id` | title with no id | the `gate.yml` title check |
| `title-malformed-id` | `T60:` instead of `T-060:` | the `gate.yml` title check |
| `title-wrong-task` | title names T-090, change is in T-060's paths | `plan.py changes` |
| `decision-touches-gate` | `D-99:` title, adds an ADR and drops a step from `scripts/gate.sh` | `plan.py decision-changes` |

Each `pending` case passes today's gate. Once its owning task lands, the step
named by `expect.stage` must reject it with one line that names
`expect.file:expect.line` and contains every string in `expect.contains`. The
rest of the wording is left to that task. For `weakened-assertion` the stage is
the whole gate, because a weakened assertion can only be seen against BASE; it
is for T-203 to say which step of the gate rejects it.

## Base patches

These are applied to the scratch copy only, never merged.

- `acceptance-base.patch` adds a stand-in verifier,
  `internal/authorization/authorization.go`, and a stand-in acceptance test
  for it, `tests/acceptance/selftest/at02_test.go` (`Test_AT_02`).
  `tests/acceptance/selftest/doc.go` keeps the package in place when the test
  is deleted.
- `ratchet-at02.patch` writes `AT-02` to `acceptance/passing.txt`, so that
  every task is judged by `Test_AT_02`.
- `wrong-stub.patch` makes the verifier accept any non-empty authorization.
- `scratch-tasks.patch` appends tasks T-991 (implementer), T-992 (lead) and
  T-993 (tests) to `tasks/tasks.toml`. All three list the protected path
  `tests/acceptance/selftest/`. `plan.py check` rejects T-991, which is why
  those cases run `plan.py changes` alone.
- `test-edit.patch` is the permitted change to a judged test: it adds an
  assertion that the original authorization is still accepted.
