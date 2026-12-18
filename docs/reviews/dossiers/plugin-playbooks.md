# Review dossier: .paseo/plugins/playbooks

**This is NOT a review.** It is a map of facts, each with file:line, to help a human cryptographic reviewer. It makes no claim that anything is secure, correct or fit for purpose. Read at commit 9c57a4e (checked out in a scratch worktree). `.paseo/plugins/playbooks` is identical at 9c57a4e and at origin/main ea7ede5; `tasks/tasks.toml` differs between them but the cited lines (345-474, 355, 391, 436, 472, 481, 490, 499) are at the same numbers at both. Paths below are relative to `.paseo/plugins/playbooks/`.

**Relevance: low, by my reading.** By grep of the scripts, I found no cryptography in the package: no keys, no nonces, no signing or verification, no use of `internal/crypto`, `age` or `crypto/*`. The only hash use I found is `hashlib` at `units_lib.py:199` (git object ids, SHA-1 or SHA-256) and npm lockfile integrity strings; I did not search `validate/validate.mjs` or `node_modules`. It is development-process tooling (agent workflow scripts and playbooks), not part of the transfer path. The property it is concerned with is the integrity of the review/gate process: it checks whether a change was judged on the bytes its author committed (`units_lib.py:tampered`). I made that reading from the code and the task plan; I did not run the scripts or tests.

## 1. What it does

- A plugin of YAML playbooks (`task.yaml`, `gate.yaml`, `quality.yaml`, `review.yaml`, `deliver.yaml`, `units.yaml`, `spec_tests.yaml`, `escape_fix.yaml`, `factory.yaml`, `metrics.yaml`, `harness.yaml`, `canary.yaml`, `milestone.yaml`, plus `toy_*` and `spike_*` hidden test fixtures) that drive agents through a task: tests first, then a loop over functions, then quality checks, the gate, review and delivery (tasks/tasks.toml:345-474 describes the factory tasks).
- `scripts/` holds the non-agent steps. The Python scripts print one JSON report line (`units_lib.py:report`, `:112-125`); I did not check what the bash spike scripts (`spike-stub`, `spike-worklist`) print and the plugin reads the last line of output.
- Roles under `roles/*/instructions.md` are prompts for agents. `roles/reviewer/instructions.md:10` tells a reviewer to look for "fail-open behaviour: any path where a bad signature, route, size or ..." and `:15` for secrets in tests. `roles/tests-writer/instructions.md:21` and `roles/regression-tests-writer/instructions.md:14` say "generate keys at test time". These are the only mentions of keys or signatures in the roles; they are instructions to agents, not code.
- `validate/` pins an external plugin repository to a commit (`validate/pin.json`, repository `https://github.com/lerenn/paseo-playbooks.git`, commit `310ad7f5...`) and a Node lockfile, and runs its loader over this repository's playbooks (`validate/validate.mjs`, `scripts/validate-playbooks`).

## 2. Every place it handles keys, nonces, signatures, hashes or untrusted input

### 2a. Keys, nonces, signatures: none in the sense of the project's crypto

- I found no key material or nonce created, read or stored by any script. Random file names are drawn by `tempfile.mkstemp` (`units_lib.py:339`) and `tempfile.mkdtemp` (`factory-integrate:223`) and `tempfile.TemporaryDirectory` (`validate-playbooks:110`). `grep` for key/nonce/hmac/signature/secret finds only the lines named in section 1, `factory-integrate:126-127` and unrelated dictionary `key=` uses.
- Signature handling is explicitly turned off, in a throwaway merge: `scripts/factory-integrate:126-127` runs `git -c commit.gpgSign=false -c merge.verifySignatures=false merge ...`. Merge commits are authored `factory <factory@example.invalid>` (`:51-52`) and "are never pushed" (`:50`). The reviewer should confirm that nothing relies on a commit signature anywhere in the factory flow.
- Nothing in the package checks signed commits, signed tags or signed receipts. Pinning is by commit id only (`scripts/validate-playbooks:75-79`).

### 2b. Hashes and integrity checks

- `scripts/units_lib.py:196-199` `object_id` recomputes a git object id (SHA-1 if the id is 40 hex, else SHA-256) with `hashlib`.
- `units_lib.py:202-208` `read_object` refuses an object whose bytes do not hash to its id ("git does not check that of a stored object when it reads one").
- `units_lib.py:211-236` `tree_files` walks a commit and its trees through `read_object`, parsing raw tree bytes (mode, name, NUL, binary id). Parsing is of git object data, which may be hostile; malformed trees raise `Refused` (`:227-228`).
- `units_lib.py:239-261` `differing` hashes files on disk and compares to the stored blob ids, so that an edit git's index cache hides is seen. Symlink and parent-link handling at `:248-256`.
- `scripts/validate-playbooks:75-79` fetches a pinned commit id and checks `rev-parse HEAD^{commit}` equals it. The check compares a git object id; no signature is checked.
- `scripts/validate-playbooks:119-120` `npm ci --ignore-scripts` against `validate/package-lock.json`. The lock entries carry `sha512-` integrity strings, which `tests/test_harness_scripts.py:245` asserts exist. Network is used (docstring `scripts/validate-playbooks:8`).
- `COMMIT_ID` accepts 40 or 64 hex (`units_lib.py:29`), covering SHA-1 and SHA-256 repositories.

### 2c. Untrusted input, by source

Environment variables set by the plugin runtime (`PLAYBOOK_*`), which may carry text an agent produced:
- `units_lib.py:74-78` `env(name, pattern)`: full-match against an allow pattern or refuse. Patterns: `TASK` `T-[0-9]{3}` (`:28`), `COMMIT_ID` (`:29`), `NAME` (`:30`). Used at `units-next:62-63`, `gate:37-38`, `quality:59-60`, `unchanged:25`, `escape-proof:76-78`, `escape_lib.py:26-28`, `metrics_lib.py:46,103-104,114,343`.
- `quality:61-63` accepts `PLAYBOOK_INPUT_UNIT_SPEC` only as empty or `none`.
- Free text that is passed on unchecked but length-limited: `route:33` `PLAYBOOK_INPUT_REASON`, `sent-back:38` `PLAYBOOK_FEEDBACK` (`route` puts it in the summary, which `report` passes through `one_line` and `cut`; `sent-back` puts it in an output cut by `units_lib.cut` at `:39` and not passed through `one_line`). `cut` is `units_lib.py:87-109`; `one_line` (`:81-84`) replaces non-printables.
- JSON from the plugin: `factory-integrate:55-63` `listed`, `:66-83` `wave` (ids matched, results must be exactly one per task, outcome in a fixed set), `:86-96` `published` (commit must match `COMMIT_ID`, PR URL only cut to 200 chars and made one line).

Output of code under judgement (the change's own `make` targets, which can print anything):
- `units-next:43-57` `read_report` parses the last line of `make next-unit` output as JSON and accepts only an item that is a key of the spec, else refuses.
- `metrics_lib.py` line parsers `GateOutput`, `MutationOutput`, `RedOutput`, `unit_flakes` (regexes at `:136-139`, `:188-189`, `:227-233`) read lines "that may hold anything the change's code printed" (docstring `:131`). Their results go to a ledger and to flake counts. Their header says nothing decides a verdict by them (`metrics_lib.py` module docstring, line ~20); I did not check that no verdict path reads the ledger.
- `units_lib.py:stream` (`:367-383`) runs commands, echoes each line with a `  | ` prefix "so that no line of it reads as a report" and keeps the last 20 lines. `gate:66-69` and `quality:71-78` take the verdict from the exit status AND the last line (`gate: PASS <task>`, `<target>: PASS`).
- `canary:31-37` accepts a verdict only for exit 0 with last line `canary: DETECTED: ` or exit 1 with `canary: MISSED: `.

Repository contents, including attacker-controlled branch contents:
- `units-next:36-40` and `spec-check:43-47,109` load `scripts/unit-input.py` from the checkout with `exec_module`, i.e. they execute code from the change under review. In `units-next` this runs after `lib.tampered(...)` (`:66`); `scripts/` is in `JUDGE` (`units_lib.py:44-45`). In `spec-check` it runs after the shape checks, and spec-check does not call `tampered`. Before `:109`, `spec-check:93-99` rejects any file changed since the fork point other than the unit spec, the task's request, new `_test.go` files and new `testdata` files, and `:81-84` rejects uncommitted changes (ignored files are skipped unless they end in `.go` or `/`). Reviewer to confirm the ordering is intended.
- `spec-check:51` parses `tasks/tasks.toml` with `tomllib`; `escape-open:37-38` parses the file from `origin/main` via `git show`.
- `spec-check:36,65-73,130` regexes over Go test source to find test names; the file says it only finds names (`:33-35`).
- `units_lib.py:323-336` `Attempts.load` reads a JSON state file, bounded by `MAX_STATE_BYTES` = 64 KiB (`units_lib.py:23`, read at `:326-329`), and checks the shape (`:332-335`).
- `metrics_lib.py:73-98` `read`: opens with `O_NOFOLLOW|O_NONBLOCK`, checks regular file, takes a shared `flock`, bounds size at 16 MiB (`:31-32` constants), refuses partial or non-object lines instead of skipping.
- `metrics_lib.py:53-70` `append`: `O_NOFOLLOW`, mode 0600, exclusive `flock`, 64 KiB entry cap, ASCII-only JSON.
- `validate-playbooks:40-52` `read_pin`: reads at most 4096 bytes; accepts exactly the keys `repository` and `commit`; repository must match `(?:https://|file:///)[A-Za-z0-9._~/-]+` (`:36`) and commit must match `COMMIT_ID`.

Environment and process hygiene (not untrusted input as such, but relevant to what can be influenced):
- `units_lib.py:51-52` `GIT_ENV` disables grafts, replace objects and commit-graph for every git started; `git()` (`:144-151`) also passes `--no-replace-objects`, `--literal-pathspecs`, `core.fsmonitor=false`, `core.ignorecase=false`.
- `units_lib.py:40,362-364` strip `MAKEFLAGS` and related variables; `:37,264-268` `shadowing` refuses if `GNUmakefile` or `makefile` exists.
- `validate-playbooks:55-58` drops `GIT_*`, `NODE_OPTIONS`, `NODE_PATH`.
- Of the files in `scripts/`, I confirmed by grep that 20 of 26 set `sys.dont_write_bytecode` and `sys.pycache_prefix = os.devnull` and load `units_lib` by path (e.g. `gate:22-30`); `units_lib.main` sets only `dont_write_bytecode` (`:131`), not `pycache_prefix`. `units_lib.py:compiled` (`:408-417`) reports `__pycache__` folders among the judging files, and `tampered` turns that into a refusal (`:443-445`).
- State directory: `units_lib.py:271-293` (`state_directory` and `private`) requires an absolute path outside the checkout, mode 0700, owned by the current user. The module says the record only stops a non-converging loop and does not hold against someone running as the same user (class `Attempts` docstring, `:297-308`).
- Scratch directories: `factory-integrate:223-226`, `validate-playbooks:110-113` refuse a temp directory inside the checkout.

## 3. Invariants the code relies on

1. The plugin runtime sets `PLAYBOOK_*` variables honestly and runs scripts in the run's worktree (`units_lib.py:checkout`, `:164-166`).
2. Git object hashing (SHA-1 or SHA-256) is collision-resistant enough that a commit id fixes its contents. SHA-1 repositories are accepted (`units_lib.py:198`).
3. The last line of a script's stdout is the report and the plugin keeps the last 4,000 characters (`units_lib.py:54-58`, `MAX_REPORT = 3800`); a longer line would be read as no report. `report` refuses rather than print a long line (`:112-125`).
4. A verdict is not given unless it can be recorded first (`gate:46-48`, `quality:41-43`, `escape-red:125-127`).
5. Files that judge a change (`JUDGE`, `units_lib.py:44-45`: `.paseo`, `Makefile`, `scripts`, `tools/unitloop`, `deploy/dev`, `go.work`, `go.mod`, `go.sum`, `vendor`; `quality:36` extends it with `tools/quality` and `tools/mutation`) must equal the tests author's commit at judging time, and are re-checked after the change's code has run (`units-next:94-96`, `quality:80-82`, `escape-proof:70`).
6. `make` reads exactly `Makefile` (`-r -f Makefile`, `units_lib.py:34`).
7. `origin/main` was freshly fetched; a failed fetch gives no judgement (`gate:39`, docstring `:11-12`).
8. A run's state directory is private to the user and not tampered with by other processes of the same user (stated limit, section 2c).
9. The tools called by name exist on the base branch: `tools/plan.py` (`spec-check:102`, `escape-red:72`, `factory-integrate:100`), `make verify`, `verify-acceptance`, `verify-mutation`, `verify-red`, `next-unit`, `scripts/gate.sh`. These are outside this package; they are what actually judge.
10. The pinned external plugin repository and npm registry packages are what the pin and lockfile say (commit id and sha512 integrity only; no signature check).

## 4. What the tests cover, and what they do not

Files: `tests/test_scripts.py` (116 `def test_`), `tests/test_metrics_scripts.py` (57), `tests/test_factory_scripts.py` (33), `tests/test_harness_scripts.py` (22), `tests/harness.test.ts` (61 lines with `it(` or `test(` plus 25 `it.each` blocks, each of which expands to several cases; vitest). Counts are by `grep`, not by running.

Fuzz-like tests, all Python, seeded `random.Random`, fixed iteration counts. There are no Go fuzz targets here (this is not Go code, so the AGENTS.md convention on exported Go parsers does not apply as written):
- `tests/test_scripts.py:~850-866`, seed 212, 4,000 damaged outputs to `units-next.read_report`: result must be `None`, the one valid unit, or `Refused`.
- `tests/test_factory_scripts.py:461-501` (class `Results`, `test_random_results`), seed 231, 4,000 random result sets to `wave()` and `published()`; asserts `accepted > 300`.
- `tests/test_metrics_scripts.py:~160-180`, seed 241, 400 damaged line sets to the four metrics parsers; asserts they never raise.
- `tests/test_harness_scripts.py:248-270`, seed 204, seeded edits of `pin.json` into `read_pin`.
- `tests/test_harness_scripts.py:~232-246` asserts that the pin and lockfile are exact: versions pinned without ranges, `resolved` under `https://registry.npmjs.org/`, `integrity` starting `sha512-`.
- `tests/harness.test.ts` exercises the playbook YAML. An unknown key under a step's script is rejected (line 1386); the same file also asserts that the loader accepts an unknown playbook key and a misspelt step key (`timout`), lines 1438-1443, so what the loader does not see is not rejected.

Not covered, or not verified by me:
- No fuzz or randomised test found for `tree_files`/`read_object` (git object parsing, `units_lib.py:211-236`), `Attempts.load`, `metrics_lib.read`, `spec-check.declarations`, or `validate-playbooks.verdict`. Example-based tests exist for a rewritten tree object and a rewritten blob object (`tests/test_scripts.py:740-750`, expecting "does not hold what its id says"); `UnitAttempts` is at `tests/test_metrics_scripts.py:438`. I did not search the rest exhaustively.
- Fixed seeds and fixed iteration counts mean nothing explores beyond them. No coverage-guided fuzzing.
- No test was found that hands a SHA-256 repository to the scripts (not exhaustively searched).
- Nothing tests `merge.verifySignatures=false` behaviour, because nothing uses signatures.
- `tests/test_harness_scripts.py` builds a local plugin repository, pins it by `file://` URL and puts stand-in `npm` and `node` programs in front (stand-in program text `:26-40`; `load()` and `Repo.setUp`, where the `file://` pin is made, `:58-101`; `stand_in` method from `:103`), so that file does not appear to use the network; I did not run it. The real pin and lockfile are only checked for shape (`:235-245`).
- I did not run any test or script. Whether they pass is not established here.
- Mutation and coverage floors (D-28, D-29) apply to Go lines; whether any applies to this Python code is not stated in what I read.

## 5. Provisional or open decisions it rests on (docs/DECISIONS.md)

- **D-30** (Provisional, ADR 0014): at most 20 functions per unit spec and 5 attempts each. Implemented as `MAX_ATTEMPTS` and cited at `units_lib.py:20`, `units-next:2,102`, `units.yaml:2`, `toy_units.yaml:3`.
- **D-28** (Provisional): 90% coverage floor on changed Go lines; named at `quality:3-5`.
- **D-29** (Provisional): 70% mutation kill ratio; named at `quality:3-5`.
- **D-32** (Decided, but "Not yet built"): judge results from outside the change's process. The decision text says until it is built, "a passing gate finds mistakes, not forgery, and a person reviews every change". The tamper checks in `units_lib.py` are aimed at the same concern; whether they meet it is for the reviewer, reading them against D-32.
- **D-31** (Decided): network allowed for setup steps only; "Whether the gate already enforces this has not been verified". `validate-playbooks` uses network (`git fetch`, `npm ci`; docstring `:7-9`).
- **D-27** (Decided): vulnerability database freshness, applies to the gate it calls, not this package.
- **Provisional choice in a request, not a D-record**: running `make verify-red` in `escape_fix` is "a provisional choice (docs/requests/T-241.md)" (`escape_lib.py:7-8`). Other requests exist at `docs/requests/T-202.md`, `T-204.md`, `T-240.md`; I did not read them.
- **D-19** (key provisioning and rotation, Provisional) and **D-13/D-16/D-39/D-40**: not relied on by this package. It handles no keys. Listed only so the reviewer knows they are out of its scope.

## 6. Questions the reviewer should ask

1. Is there a requirement that the factory verify commit signatures or authorship of the commits it merges and judges? Today `factory-integrate:126-127` explicitly disables it, and `spec-check` says it checks "not who made the commit" (`:12-14`).
2. `spec-check:109` executes `scripts/unit-input.py` from the change under review without calling `tampered`; `units-next:36-40,66-70` calls `tampered` first. Is the difference intended? `spec-check:93-99` and `:81-84` reject a committed or uncommitted change to that file before `:109`; whether that is enough is for the reviewer.
3. Trust in the pinned validator (`validate/pin.json`): a third-party repository at a commit id, plus npm packages by sha512 integrity. Who vets bumps? Is a commit id from a remote enough, given git's SHA-1 default?
4. The attempts state and the metrics ledger are plain files owned by the same user as the agent. The code says it does not hold against an agent that edits them. Do any decisions (gate, delivery) depend on them? From what I read, verdicts are not decided by metrics (`metrics_lib.py` header), but `Attempts` does bound the loop (D-30).
5. Verdicts depend on the last output line plus exit status of `make` targets that run the change's own code (`gate:66-69`, `quality:71-78`). What stops that code from printing `gate: PASS <task>` and exiting 0? The indentation of echoed lines applies to the report channel only; the PASS check reads the raw tail (`stream` returns the raw `line`, not the indented one). D-32 says this is known and unbuilt.
6. Is SHA-1 object-id handling (`units_lib.py:198`) acceptable where the repository uses SHA-1?
7. The tests that act as the parser fuzzers are seeded and fixed in length. Is that acceptable in place of coverage-guided fuzzing for `read_report`, `wave`, `read_pin` and the metrics parsers?
8. `.paseo/` itself is under `JUDGE` (`units_lib.py:44`), but is a change to this package's scripts reviewed by a person before it can judge later tasks? tasks/tasks.toml:355,391,436,472,481,490,499 list `.paseo/plugins/playbooks/` as task paths (at 9c57a4e and origin/main ea7ede5 alike); protected-path status is not checked here.

Line numbers prefixed `~` are approximate to within a few lines; the rest were read directly.
