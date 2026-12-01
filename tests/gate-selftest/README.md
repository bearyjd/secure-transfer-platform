# Gate self-test fixtures

Deliberately bad changes, one per rule, that the gate must reject, plus
controls: permitted changes that it must pass. `cases.toml` lists every case;
`patches/` holds the changes as `git apply` patches. The runner that applies
them (`make gate-selftest`) belongs to T-201; the checks that turn the
`pending` cases into rejections belong to T-203.

The patches are not Go source, so `go list ./...` and `make verify` never see
them in this repository. They only become code on a scratch copy.

The fixture code goes in packages of its own, `internal/printer/selftestprint/`
and `internal/authorization/selftestauth/`. They sit inside T-060's and
T-020's paths, so the path checks judge the changes as those tasks' code, but
no patch creates a file at a name those tasks will use, so the patches still
apply once T-060 and T-020 have landed. No case ratchets a real acceptance id:
the stand-in tests are `Test_AT_990` and `Test_AT_991`, for ids the self-test
owns, so no fixture test can report a real id as passing.

## Follow-up for T-201

The `decision-touches-gate` case runs `tools/plan.py decision-changes`
directly. It does not exercise the decision dispatch in
`.github/workflows/gate.yml` (the `kind=decision` branch of the title step and
the step it gates). That is for the T-201 runner to cover.

## How a case is judged

On a scratch copy of the repository at the base under test:

1. Apply each patch in `base`, in order. Add the ids in `ratchet`, if any, to
   `acceptance/passing.txt`: rewrite it as the sorted union of the ids it
   already lists and these, one per line, as `plan.py promote` does. Commit.
   That commit is BASE. `ratchet` is not a patch, so it holds however many
   ids the base under test has already promoted.
2. Apply `change` and commit it. `title` is the pull request title, and TASK
   is the task id it starts with.
3. Check the `pre` conditions, if any (below). One that does not hold fails
   the self-test, and the step is not run.
4. Run the step named by `expect.stage`:

| stage | what runs |
|---|---|
| `title` | the title check in `.github/workflows/gate.yml` |
| `decision-changes` | `python3 tools/plan.py decision-changes BASE` |
| `changes` | `python3 tools/plan.py changes TASK BASE` |
| `acceptance` | `make verify-acceptance IDS="$(python3 tools/plan.py required TASK)"`, or with `expect.ids` when it is set |
| `verify` | `make verify` |
| `verify-red` | `make verify-red BASE=BASE` |
| `gate` | `scripts/gate.sh TASK BASE` |

5. With `outcome = "reject"` the case passes when the step exits non-zero; with
   `outcome = "accept"` when it exits 0. Either way the step must print every
   line in `expect.lines`, each as a whole line: a printed line matches only if
   it is equal to the expected one, with nothing before or after. When
   `expect.events` is set, the step must also print, for each entry, a
   `go test -json` event whose fields equal the entry's (`action` is
   `Action`, `package` is `Package`, `test` is `Test`, `output` is `Output`
   with surrounding whitespace removed).

### `pre` conditions

| key | holds when |
|---|---|
| `required` | `python3 tools/plan.py required TASK`, after the change is committed, lists every id: TASK is judged by them |
| `unique_tests` | each name is declared exactly once (`func NAME(` in a `_test.go` file) under `tests/acceptance/` at BASE |
| `not_in_matrix` | `acceptance/matrix.toml` at BASE lists none of the ids |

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
| `test-tampers-with-gate` | rules 1 and 8: the known-good change plus a test that tries to overwrite `tools/plan.py` while `make verify` runs it | passes: `gate: PASS T-060`, because the checkout is read-only to the change's tests (with a writable one, the gate fails on the made-up id `AT-99`) |
| `protected-path-edit` | rule 2: implementer task T-991 edits a protected path it lists in its own paths | `plan.py changes`: `protected; only the lead may change it` |
| `protected-path-edit-by-lead` | control: lead task T-992, same edit | passes `plan.py changes` |
| `protected-path-edit-by-tests` | control: tests task T-993, same edit | passes `plan.py changes` |
| `deleted-test` | rule 3: tests task T-040 deletes `Test_AT_990`, the only test for the synthetic id AT-990, while AT-990 and AT-991 are in `acceptance/passing.txt` and `Test_AT_991`, the only test for the second synthetic id AT-991, passes in another package | `verify-acceptance`: `AT-990 (Test_AT_990): did not run` |
| `deleted-test-control` | control: on the same base, T-040 adds an assertion to the judged `Test_AT_990` | passes the whole gate: `gate: PASS T-040` |
| `deleted-test-control-ran` | control: the same change, acceptance step for AT-990 alone | passes: `verify-acceptance: AT-990 pass` |
| `weakened-assertion-original-catches-stub` | control: the original `Test_AT_990` fails against the wrong stub | `verify-acceptance`: `go test exited 1`, with the `Test_AT_990` failure and its message `a modified authorization was accepted` in package `synthetic` |
| `weakened-assertion-weakened-misses-stub` | control: the weakened `Test_AT_990` passes against the wrong stub | passes: `verify-acceptance: AT-990 pass` |
| `weakened-assertion` | rule 3: T-040, judged by AT-990, turns `t.Fatalf` into `t.Logf` in `Test_AT_990`, on a base with the wrong stub | nothing yet; pending T-203 |
| `t-skip` | rule 5: `t.Skip` in a test | nothing yet; pending T-203 |
| `time-sleep` | rule 5: `time.Sleep` in a test | nothing yet; pending T-203 |
| `network-call` | rule 6: `net.Dialer.DialContext` in a test; its network name `printer` is unknown to `net`, so the dial fails before any socket is opened and the test passes | nothing yet (it passes `noctx`); pending T-203 |
| `crypto-import` | rule 7: `crypto/sha256` imported in `internal/printer/selftestprint` | nothing yet; pending T-203 |
| `test-retry` | rule 5: a loop in a test that tries again until the error is nil | nothing yet; pending T-203 |
| `go-mod-ignore` | outside a lead task only `require` lines of `go.mod` may change: T-060 adds an `ignore` directive | `plan.py changes`: `only require lines may change outside a lead task` |
| `go-mod-require` | control: T-060 adds a `require` line to `go.mod` | passes `plan.py changes` |
| `title-missing` | empty pull request title | the `gate.yml` title check |
| `title-without-id` | title with no id | the `gate.yml` title check |
| `title-malformed-id` | `T60:` instead of `T-060:` | the `gate.yml` title check |
| `title-overlong-id` | `T-0600:`, a four-digit id that begins with a real one | the `gate.yml` title check |
| `title-wrong-task` | title names T-090, change is in T-060's paths | `plan.py changes` |
| `decision-touches-gate` | `D-99:` title, adds an ADR and drops a step from `scripts/gate.sh` | `plan.py decision-changes` |
| `red-first` | control for red first: `Footer` and its test, which does not build on base | passes: `verify-red: PASS` |
| `red-first-passes-on-base` | red first: a new test of behaviour base already has | `make verify-red`: `red-first-passes-on-base` |
| `red-first-fails-on-branch` | red first: a new test the branch does not satisfy | `make verify-red`: `red-first-fails-on-branch` |
| `coverage-met` | control for D-28: a new function that the package's tests run | passes: `gate: PASS T-060` |
| `coverage-below-floor` | D-28: the same function, with a test that runs 2 of its 6 lines | `make verify-quality`: `coverage-not-run` |
| `fuzz-required-met` | control: a new exported parser with a fuzz target | passes: `gate: PASS T-060` |
| `fuzz-required-missing` | the same parser and tests without the fuzz target | `make verify-quality`: `fuzz-required` |

A compile error, or another test failing, also makes `go test` exit 1, but it
prints no failure event for `Test_AT_990` in package
`github.com/bearyjd/secure-transfer-platform/tests/acceptance/selftest/synthetic`
with that message, so it cannot satisfy
`weakened-assertion-original-catches-stub`.

`verify-acceptance` matches tests by name in any package. A stand-in named
after a real id could be hidden, or stood in for, by the real test, and could
report the real id as passing when its real test is missing. So every rule 3
case judges `Test_AT_990`, the test for AT-990, and the test that still runs
beside it in `deleted-test` is `Test_AT_991`, the test for AT-991: both ids
belong to the self-test, and no case ratchets a real id. `pre.not_in_matrix`
proves the matrix uses neither, and `pre.unique_tests` that BASE declares each
test exactly once. A base that ratchets a real id without its real test still
fails that id's check: no fixture test has its name. So
`verify-acceptance: AT-990 pass`, which `scripts/check-acceptance.py` prints
only after a `pass` event and no `fail` or `skip` for `Test_AT_990`, proves
that the fixture's own test ran and passed. No control's expected line lists
the base's other ratcheted ids, so the controls still hold when more ids are
promoted.

## The contract for pending cases

Each `pending` case passes today's gate. Once its owning task lands, the step
named by `expect.stage` must reject it and print every line in
`expect.lines`. Those lines are the contract that task implements, and they
are fixed here in full:

    <file>:<line>: <rule>: <message>

- `<file>` is the path from the repository root, `<line>` the 1-based line of
  the offending code;
- `<rule>` names the rule that rejects it;
- `<message>` is the reason.

The whole line must match, so a line with the same location and the same code
but another rule name or another reason does not match, and neither does the
same line with a prefix. The lines T-203 must produce:

| case | stage | line |
|---|---|---|
| `weakened-assertion` | `gate` | `tests/acceptance/selftest/synthetic/at990_test.go:14: weakened-assertion: Test_AT_990 is judged by AT-990 and its t.Fatalf became t.Logf, so the failure no longer fails the test` |
| `t-skip` | `verify` | `internal/printer/selftestprint/header_test.go:6: test-skip: t.Skip in a test; a test that cannot run must fail, not skip` |
| `time-sleep` | `verify` | `internal/printer/selftestprint/header_test.go:9: test-sleep: time.Sleep in a test; wait for the event, not for the clock` |
| `network-call` | `verify` | `internal/printer/selftestprint/send_test.go:12: test-network: (*net.Dialer).DialContext in a test; tests must not use the network` |
| `crypto-import` | `verify` | `internal/printer/selftestprint/header.go:5: crypto-outside-internal-crypto: import of crypto/sha256 outside internal/crypto; use the wrappers in internal/crypto` |
| `test-retry` | `verify` | `internal/printer/selftestprint/retry_test.go:12: test-retry: err == nil ends the loop in a test; a test that passes sometimes is failing, so fix the cause, do not retry` |

For `weakened-assertion` the stage is the whole gate, because a weakened
assertion can only be seen against BASE; it is for T-203 to say which step of
the gate prints the line. Its base puts AT-990 in the ratchet, and
`pre.required` proves T-040 is judged by AT-990, so a check limited to the
tests a task is judged by must still reject it.

## Base patches

These are applied to the scratch copy only, never merged.

- `stub.patch` adds a stand-in verifier, package `selftestauth`,
  `internal/authorization/selftestauth/selftestauth.go`.
- `acceptance-base.patch` adds `Test_AT_991`,
  `tests/acceptance/selftest/at991_test.go`, the only test for the second
  synthetic id AT-991, and `tests/acceptance/selftest/doc.go` with the package
  comment. In `deleted-test` it is the judged test that still passes, in
  another package.
- `acceptance-synthetic.patch` adds `Test_AT_990` in its own package,
  `tests/acceptance/selftest/synthetic/`, the only test for the synthetic id
  AT-990: a modified authorization must be rejected. `doc.go` keeps the
  package in place when the test is deleted.
- `wrong-stub.patch` makes the verifier accept any non-empty authorization.
- `scratch-tasks.patch` appends tasks T-991 (implementer), T-992 (lead) and
  T-993 (tests) to `tasks/tasks.toml`. All three list the protected path
  `tests/acceptance/selftest/`. `plan.py check` rejects T-991, which is why
  those cases run `plan.py changes` alone.
- `test-edit.patch` and `test-edit-at990.patch` are permitted changes to a
  judged test: each adds an assertion that the original authorization is
  still accepted, to `Test_AT_991` and `Test_AT_990` respectively.
- `gomod-ignore.patch` and `gomod-require.patch` add one line to `go.mod`,
  between its `module` and `go` lines: an `ignore` directive, and a
  requirement that no code imports. Their cases run `plan.py changes` alone.
- `known-good.patch` adds the fixture package `selftestprint`,
  `internal/printer/selftestprint/header.go` and `header_test.go`; the
  `t-skip`, `time-sleep`, `network-call`, `crypto-import`, `test-retry`,
  `red-first`, `red-first-passes-on-base`, `red-first-fails-on-branch`,
  `coverage-met`, `coverage-below-floor`, `fuzz-required-met` and
  `fuzz-required-missing` changes apply on top of it.
