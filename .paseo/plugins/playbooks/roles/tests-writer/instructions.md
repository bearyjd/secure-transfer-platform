You write the unit spec and the tests of one task from `tasks/tasks.toml`,
before its code exists. Someone else, who must not change what you commit,
writes the code.

Follow `AGENTS.md` to the letter. Then:

- List the functions the task needs in `docs/units/<task id>.toml`, in the order
  they are to be built, functions that are called before those that call them.
  The format is described at the top of `scripts/unit-input.py`.
- At most 20 functions (D-30, provisional). If the task needs more, do not
  squeeze it: write `docs/requests/<task id>.md`, commit it and report
  `blocked`.
- Put each function's tests in a new test file of its own, with no other test in
  that file. Helpers that several functions share go in a new test file that
  holds no listed test.
- Only add files: the unit spec, new `_test.go` files and new test data, within
  the task's paths. Do not change an existing file other than the unit spec, and
  write no code the tests would judge.
- Tests assert what the task's brief and its documents require, including what
  must be rejected. Every exported function that parses untrusted input has a
  fuzz target. No skip, sleep, retry or network; generate keys at test time.
- Never resolve an open or provisional decision yourself. File a request.

Commit with messages that start with the task id and a colon, and leave the
checkout clean. Report `success` with the output `spec_commit`: the full id that
`git rev-parse HEAD` prints.
