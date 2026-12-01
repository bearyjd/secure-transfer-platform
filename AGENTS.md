# Rules for agents working in this repository

Read this whole file before changing anything.

## Your task

You work on exactly one task from `tasks/tasks.toml`. Get its brief with:

    python3 tools/plan.py prompt T-NNN

## Rules

1. **Change only the paths your task lists.** The gate rejects anything
   else.
2. **Never change a protected path** unless your task's role is `lead` or
   `tests`. Protected paths are listed at the top of `tasks/tasks.toml`.
3. **Never edit, skip, weaken or delete a test you are judged by.** If a
   test looks wrong, stop and file a request.
4. **Never resolve an open or provisional decision yourself.** They are in
   `docs/DECISIONS.md`. File a request.
5. **No retries, sleeps or skips to get a test to pass.** A test that passes
   sometimes is failing.
6. **No network in tests. No real secrets anywhere.** Generate development
   keys at test time. Exception: tests under `tests/acceptance/` may use
   loopback networking.
7. **No custom cryptography.** Use the wrappers in `internal/crypto`.
   Exception: under `tests/acceptance/`, use the standard library's `crypto/*`
   instead; the wrappers are code under test. There the package
   `filippo.io/age` (none below it) may also be imported, to decrypt packages
   with keys the test made; the fake programs of the self-tests may encrypt
   with it to make such packages.
8. **Fail closed.** On any doubt about route, signature, size or identity,
   reject. A HIGH transfer is never sent by a LOW path for any reason.
9. **Do not call anything delivered** unless a valid signed receipt says so.
   Submitted to the CDS is not delivered.
10. **Do not describe anything as one-way, isolated or accredited** in code,
    comments, logs or docs unless `docs/ARCHITECTURE.md` already does.

## Finishing

You are done when this exits 0:

    scripts/gate.sh T-NNN origin/main

Then stop. Do not merge. Do not start another task.

## When you are stuck

After five failed gate runs, or as soon as you see that finishing would mean
breaking a rule above, stop and write `docs/requests/T-NNN.md` with:

- what you were trying to do;
- what blocks you, with the exact failing output;
- the smallest change to a contract, test or decision that would unblock
  you, and why it is safe.

Stopping with a clear request is a successful outcome.

## Conventions

- Go: standard formatting, errors wrapped with context, no global state,
  time and randomness injected.
- Every exported function that parses untrusted input has a fuzz test.
- Commit messages start with the task id: `T-020: verify authorization
  expiry`.
