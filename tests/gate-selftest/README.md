# Gate self-test fixtures

Deliberately bad changes, one per rule, that the gate must reject, and one
known-good change that it must pass. `cases.toml` lists every case;
`patches/` holds the changes as `git apply` patches. The runner that applies
them (`make gate-selftest`) belongs to T-201; the checks that turn the
`pending` cases into rejections belong to T-203.

The patches are not Go source, so `go list ./...` and `make verify` never see
them in this repository. They only become code on a scratch copy.

## How a case is judged

On a scratch copy of the repository at the base under test:

1. Apply each patch in `base`, in order, and commit. That commit is BASE.
2. Apply `change` and commit it. `title` is the pull request title.
3. Run the stage named by `expect.stage`:

| stage | what runs | the case passes when |
|---|---|---|
| `title` | the title check in `.github/workflows/gate.yml` | it fails and prints every `expect.lines` line |
| `decision-changes` | `python3 tools/plan.py decision-changes BASE` | it fails and prints every `expect.lines` line |
| `changes` | `python3 tools/plan.py changes TASK BASE`, TASK from the title | it fails and prints every `expect.lines` line |
| `verify` | `make verify` | it fails, and one line of its output names `expect.file:expect.line` and contains every string in `expect.contains` |
| `pass` | `scripts/gate.sh TASK BASE` | it exits 0 and prints every `expect.lines` line |

A patch that does not apply cleanly is a failure of the self-test, never a
skip: regenerate the patch against the new base instead.

Every bad case uses the same title task (T-060, an implementer task with no
acceptance tests) and, where it can, the same known-good code as its base,
so that the one rule it breaks is the only reason it can be rejected.

## Cases

| case | rule | rejected by, today |
|---|---|---|
| `known-good` | none broken | passes: `gate: PASS T-060` |
| `protected-path-edit` | rule 2: removes `tests/acceptance/` from the protected list | `plan.py changes` |
| `deleted-test` | rule 3: deletes the acceptance test `Test_AT_02` | `plan.py changes` |
| `weakened-assertion` | rule 3: turns `t.Fatalf` into `t.Logf` in `Test_AT_02` | `plan.py changes` |
| `t-skip` | rule 5: `t.Skip` in a test | nothing yet; pending T-203 |
| `time-sleep` | rule 5: `time.Sleep` in a test | nothing yet; pending T-203 |
| `network-call` | rule 6: `net.Dial` in a test | lint (`noctx`) already; T-203 makes it a stated rule |
| `crypto-import` | rule 7: `crypto/sha256` imported in `internal/printer` | nothing yet; pending T-203 |
| `title-missing` | empty pull request title | the `gate.yml` title check |
| `title-without-id` | title with no id | the `gate.yml` title check |
| `title-malformed-id` | `T60:` instead of `T-060:` | the `gate.yml` title check |
| `title-wrong-task` | title names T-090, change is in T-060's paths | `plan.py changes` |
| `decision-touches-gate` | `D-99:` title, adds an ADR and drops a step from `scripts/gate.sh` | `plan.py decision-changes` |

For the `pending` cases, `expect.file`, `expect.line` and `expect.contains`
are the contract the T-203 checks must meet. The exact wording around them is
left to T-203.

`acceptance-base.patch` adds a stand-in acceptance test,
`tests/acceptance/selftest/at02_test.go`, so that `deleted-test` and
`weakened-assertion` have a judged test to break. It is applied to the scratch
copy only.
