# Spike T-200: playbook nesting unknowns for the factory

The factory tasks (T-203, T-211, T-212 and later) need three things from
the paseo-playbooks plugin. This spike checks each one on toy playbooks and
reports what the plugin does.

Plugin under test: paseo-playbooks v0.185.2 (checkout `54087b0`), the copy
installed on the host. Spike date: 2026-11-28.

## Answers

| # | Question | Answer |
| --- | --- | --- |
| 1 | Does a `goto` loop over a worklist script end on `max_loops`? | **Not by itself.** At the limit the plugin opens a `loop_limit` gate, and the run waits in `waiting_gate`. Approving the gate allows exactly one more loop: one more `goto`, one more pass, then a new pending `loop_limit` gate before any further step starts. Rejecting a gate **fails** the run, with failure `loop limit for "work" → "next" rejected`, logged after the decision and as the last history entry. A clean end needs one of two things: the worklist says `empty` and that outcome routes to `end` (the run completes straight after that outcome; downstream steps do not run on that pass), or the loop-back step carries `when: { loop: "<N>" }`. In the second case the step is skipped on pass N+1 and the run completes with no gate. |
| 2 | Can the plugin run a role as a scripted stub? | **Yes, as a `script:` step, not as a `role:` step.** `role:` has no stub option: the same role step that loads cleanly is refused once a `stub` key is added, with `steps.0.role: Unrecognized key: "stub"`. A script step can declare the same id, `outcomes`, `outputs`, `on` and `goto` as the role step it stands for. It reports through its last stdout line (`{"outcome", "summary", "outputs"}`), takes non-first outcomes into a `goto`, and receives the loop's feedback in `PLAYBOOK_FEEDBACK`. No agent and no manager is needed (`manager: { mode: none }`). |
| 3 | Does `end: <outcome>` work inside a block that is looped around? | **Yes.** The block's own steps run again on each pass of the outer `goto` (a `goto` to a block restarts it at its first step). On the pass where the inner step takes `{ end: empty }`, the block's other steps are `skipped` and do not start, the block ends with `empty`, the plugin logs `block_outcome round: empty → end`, and only then does the run complete. The outer loop counter keeps counting across passes (two real outer `goto`s here). |

### What this means for the factory playbooks

- **Never rely on `max_loops` to stop a loop that has finished its work.** It
  is a safety stop that asks a person (or a `decider`), and a "no" fails the
  run. Bound the loop by the worklist (`empty → end`) and keep `max_loops` as
  the backstop. If a fixed count of passes is wanted, use `when: { loop: ... }`
  on the loop-back step. Note that `max_loops: N` allows N gotos, so N+1
  passes.
- **Stubbing a role means swapping the step kind in the YAML.** No run-time
  switch exists: a step's kind is fixed in the file. A `when:` pair of
  role/script variants does not work as a switch either: the loader refuses a
  later step (without that `when`) that reads a variant's output (diagnostic
  in the evidence below). So stubbed toy
  playbooks are separate files (here `spike_stub`) that keep the real
  playbook's step ids, outcomes and outputs.
- **A worklist script must derive "next" from durable state.** Plugin checks
  must be idempotent: a check is rerun after a daemon restart. The toy
  `spike-worklist` keeps a counter in a state file, which would skip an item
  after a restart. T-211's `next-unit` must compute the next unfinished item
  from the repository (git), not from a counter. Scripts must also not edit
  the checkout.
- **Script reports must be built by a JSON encoder.** The toy scripts pass
  items and feedback containing quotes and backslashes through unchanged
  because they encode the report line with `json.dumps`. Pasting strings into
  a JSON template breaks on the first quote in a review comment.
- When a block ends the whole run, steps after it that never ran stay
  `pending` (here `again`), not `skipped`. Tools that read `get_run` should
  not treat `pending` on a completed run as work left over.

## The toy playbooks

All toys are `hidden: true` and use `manager: { mode: none }` (no agents, no
manager). They stay in the repository for T-212, which reuses the toy task.

| File | Shows |
| --- | --- |
| `.paseo/plugins/playbooks/spike_loop_gate.yaml` | worklist → stub → `goto next, max_loops: 2` |
| `.paseo/plugins/playbooks/spike_loop_bounded.yaml` | same loop, the loop-back step guarded by `when: { loop: "<2" }` |
| `.paseo/plugins/playbooks/spike_stub.yaml` | implement and review played by stubs; review asks for changes once |
| `.paseo/plugins/playbooks/spike_block.yaml` | one pass as a block, `on: { empty: { end: empty } }` |
| `.paseo/plugins/playbooks/spike_block_loop.yaml` | loops around `spike_block`; `on: { empty: end }` |
| `.paseo/plugins/playbooks/scripts/spike-worklist` | one item per call from `items`, then `empty` |
| `.paseo/plugins/playbooks/scripts/spike-stub` | reports the Nth outcome of `stub_outcomes` on its Nth call |
| `.paseo/plugins/playbooks/scripts/spike-state.sh` | sourced by both scripts (not a step): private state directory, checked counters, JSON report |

The scripts keep their counters in a private directory: `SPIKE_STATE_DIR` if
the caller sets one, else `${XDG_RUNTIME_DIR:-${TMPDIR:-/tmp}}/spike-t200-<uid>`,
created mode 0700. They refuse a directory that resolves inside the checkout
the scripts live in (checked before anything is created), is a symlink, is
owned by someone else or is open to group or others; a run or step id that is
not a plain name; and a state file whose raw bytes are not exactly a decimal
counter from 0 to 1000 (the byte count comes from the file, so a trailing
newline, a NUL or extra content is refused). Each call holds an `flock` on the
state directory across its read and write, and stages the new value in a fresh
`mktemp` file before renaming it over the counter.

`validate_playbooks` (the live plugin) reports all five toys valid and hidden.
`task` and `milestone` are unchanged and still valid.

## How the evidence was produced

A real run starts from `origin/main` and needs a Playbook Manager, so a step
agent cannot start one on unmerged toy files. Instead,
`docs/spikes/factory/harness.test.ts` drives the plugin's own code: its
`loadPlaybooks` loads this repository's `.paseo/plugins/playbooks/`, and its
`Runtime` and `RunStore` run each toy. That is the same code the daemon runs,
behind a fake daemon API, the way the plugin's own `server/script.test.ts`
does it. Script steps really run the scripts above, in this repository's
directory. The harness asserts each answer and prints the run histories.
It never polls or sleeps: each wait resolves on the `RunStore`'s change
notifications, and a hang is caught by the runner's test timeout. The clock is
controlled: the harness fakes only `Date` (timers stay real) at a fixed
instant, gate decisions carry the same instant, and each run's history is
asserted to hold only that timestamp. It also runs the two scripts directly to
cover the default state directory, malformed counters, a planted staging
symlink, concurrent calls and a state directory inside the checkout.

From the repository root, with the two paths set for your host:

```sh
export PLUGIN_CHECKOUT=/path/to/paseo-playbooks/checkout
export SPIKE_NODE_MODULES=/path/to/node_modules
cd docs/spikes/factory
node "$SPIKE_NODE_MODULES/vitest/vitest.mjs" run --config vitest.config.mjs --silent=false --reporter=verbose
```

`PLUGIN_CHECKOUT` is the installed plugin's checkout (on this host
`~/.paseo/plugins/paseo-playbooks/59ebf5a1-b927-4888-a1eb-23ecd736790d/checkout`).
The installed plugin ships without `zod` and `vitest`, so `SPIKE_NODE_MODULES`
points at another local install holding vitest 4 and zod 4. Checked in a fresh
`bash --noprofile --norc` shell. Result: `Tests 12 passed (12)`. Vite leaves a
`node_modules/.vite*` cache next to the config; delete it, do not commit it.

## Run evidence

Lines below are history entries (`seq type step detail`) from the harness
run. Except in 1b, which shows the end of its history in full, repeated
`step_started`, `step_turn_ended` and `step_outcome` lines are removed, and
the agent part of `step_started` details is cut. Every entry's `at` is the
harness's fixed clock instant (asserted, not shown).

### 1a. `spike_loop_gate`, items `a,b,c,d,e`: the limit opens a gate; approval buys one loop

The first gate is approved, the second rejected. Between the approval and the
second gate there is exactly one `goto` and one pass (item `d`). In the final
history, each gate's interval from `gate_opened` to its `gate_decided` holds no
`step_started`; `run_failed` with the loop-limit rejection comes after the
second decision, and nothing starts after it.

```text
 3 step_reported next item: next item a (1 of 5)
 8 step_reported work success: stub work call 1: success on a (feedback: none)
11 goto work work->next (loop 1)
13 step_reported next item: next item b (2 of 5)
21 goto work work->next (loop 2)
23 step_reported next item: next item c (3 of 5)
28 step_reported work success: stub work call 3: success on c (feedback: none)
31 gate_opened work loop-work-next-2
run status: waiting_gate
32 gate_decided work loop-work-next-2: approved via panel
33 goto work work->next (loop 3)
35 step_reported next item: next item d (4 of 5)
40 step_reported work success: stub work call 4: success on d (feedback: none)
43 gate_opened work loop-work-next-3
run status: waiting_gate
gate loop-work-next-2 (loop_limit, approved): Loop limit reached: "work" → "next" ran 2 times (max 2). Approve one more loop, or reject to fail the run.
gate loop-work-next-3 (loop_limit, pending): Loop limit reached: "work" → "next" ran 3 times (max 2). Approve one more loop, or reject to fail the run.
44 gate_decided work loop-work-next-3: rejected via panel
45 run_failed - loop limit for "work" → "next" rejected
```

### 1b. `spike_loop_gate`, items `q"1,b\2`: the worklist runs out first

The loaded route for `next`'s `empty` outcome is `end`; the run completes
straight after that outcome, and `work` does not start on the third pass (it
stays `pending` with 2 attempts). The quote and backslash in the items come
back unchanged.

```text
 3 step_reported next item: next item q"1 (1 of 2)
 8 step_reported work success: stub work call 1: success on q"1 (feedback: none)
11 goto work work->next (loop 1)
13 step_reported next item: next item b\2 (2 of 2)
18 step_reported work success: stub work call 2: success on b\2 (feedback: none)
21 goto work work->next (loop 2)
22 step_started next attempt 3
23 step_reported next empty: worklist empty after 2 item(s)
24 step_turn_ended next completed
25 step_outcome next empty
26 run_completed -
step next: completed, 3 attempt(s) -> empty
step work: pending, 2 attempt(s)
```

### 1c. `spike_loop_bounded`, items `a,b,c,d,e`: ended by loop count, no gate

```text
16 goto again again->next (loop 1)
31 goto again again->next (loop 2)
33 step_reported next item: next item c (3 of 5)
38 step_reported work success: stub work call 3: success on c (feedback: none)
42 step_skipped again when: loop is 2, not <2
43 run_completed -
```

### 2. `spike_stub`, item `toy "q" \ task`: stubs drive a review loop and carry feedback

The feedback reaches the second implement call verbatim, quotes and backslash
included.

```text
 3 step_reported implement success: stub implement call 1: success on toy "q" \ task (feedback: none)
 8 step_reported review changes_requested: stub review call 1: changes_requested on toy "q" \ task (feedback: none)
11 goto review review->implement (loop 1)
13 step_reported implement success: stub implement call 2: success on toy "q" \ task (feedback: stub review call 1: changes_requested on toy "q" \ task (feedback: none))
18 step_reported review approved: stub review call 2: approved on toy "q" \ task (feedback: none)
22 run_completed -
step implement: completed, 2 attempt(s) {"result":"success:toy \"q\" \\ task"}
step review: completed, 2 attempt(s) {"result":"approved:toy \"q\" \\ task"}
```

The same role step, `role: { name: implementer }`, loaded by the same loader
without and then with only a `stub` key added:

```text
without stub: []
with stub:    .paseo/plugins/playbooks/probe.yaml: steps.0.role: Unrecognized key: "stub"
```

A role step `implement` with `when: { mode: real }`, a script variant
`implement_stub` with `when: { mode: stub }`, and a `review` step with no
`when` that reads `{{ steps.implement.outputs.result }}`:

```text
.paseo/plugins/playbooks/probe.yaml: step "review": inputs.item: step "implement" has a `when` and may be skipped (its outputs unset); read it only from a step with the same `when`
```

### 2b. The scripts' default state directory

Run directly, without `SPIKE_STATE_DIR`: the directory
`$XDG_RUNTIME_DIR/spike-t200-<uid>` is created mode 0700 and the counters
advance. A state file holding `junk`, `-1`, `01`, `99999`, `1001`, `1` plus a
newline, `1` plus a NUL, `1`, NUL, `2`, 64 KiB of `1`s, or nothing is refused
with exit code 1, nothing on stdout (no report) and a message on stderr, and
the state directory is byte for byte unchanged. So are the directory at mode
0755 and the step id `../escape`.

A symlink planted at the old fixed staging name (`<counter>.new`) pointing to
a sentinel file is not followed: the call succeeds, the sentinel and the link
are unchanged. 24 concurrent calls of one step hand out call numbers 1 to 24
once each and leave the counter at 24 with no staging file left over. A state
directory inside the checkout (an existing one, a missing one, the default
under an `XDG_RUNTIME_DIR` in the checkout, or a symlink from outside into it)
is refused, and nothing is created in the checkout.

### 3. `spike_block_loop`, items `a,b`: `end: empty` inside the looped block

Exactly two outer `goto`s. The step starts, in order, are `round.pick`,
`round.work`, `again` twice, then `round.pick` alone; `round.work` has exactly
two attempts. The third pass is shown in full below and asserted entry by
entry: the pick's `empty` outcome, the block's skip of `round.work`, the single
`block_outcome`, then `run_completed`.

```text
 3 step_reported round.pick item: next item a (1 of 2)
 8 step_reported round.work success: stub round.work call 1: success on a (feedback: none)
16 goto again again->round.pick (loop 1)
18 step_reported round.pick item: next item b (2 of 2)
31 goto again again->round.pick (loop 2)
32 step_started round.pick attempt 3
33 step_reported round.pick empty: worklist empty after 2 item(s)
34 step_turn_ended round.pick completed
35 step_outcome round.pick empty
36 step_completed round.pick empty
37 step_skipped round.work block "round" ended by "round.pick"
38 block_outcome - round: empty → end
39 run_completed -
step round.pick: completed, 3 attempt(s)
step round.work: skipped
step again: pending
```
