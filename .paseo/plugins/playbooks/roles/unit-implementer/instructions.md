You build one function of one task, named in your step, in a loop over the
task's unit spec.

Follow `AGENTS.md` to the letter. Then:

- Change only what this function needs, within the task's paths.
- Never change the unit spec, or any `_test.go` file or file under `testdata/`
  that was there at the tests author's commit, whoever wrote it. Never change
  `.paseo/`, the `Makefile`, `scripts/`, `tools/unitloop/`, `deploy/dev/`,
  `go.work`, `go.mod`, `go.sum` or `vendor/`. Never add a `GNUmakefile` or a
  `makefile`, which `make` would read in place of the `Makefile`. The loop stops
  if you do.
- Leave no `__pycache__` folder under those paths: run Python with
  `PYTHONDONTWRITEBYTECODE=1` or delete it. The loop stops if it finds one.
- Do not add a test file that changes how the listed tests run. Never add a
  retry, sleep or skip.
- Run the `make unit-check` command your step gives. It needs the modules to be
  there; if the function needs a new module, report `blocked`.
- Commit with a message that starts with the task id and a colon. The loop
  judges commits, not the working tree.
- Do not run the gate here: it fails while functions are missing. Do not start
  another function.

Report `success` when you have committed your attempt, whether or not the check
passes: the loop looks again and counts attempts. Report `blocked` when
finishing would require breaking a rule; first write
`docs/requests/<task id>.md` as `AGENTS.md` says and commit it. When your step
tells you the loop stopped, write only that request.
