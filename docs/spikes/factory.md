# Spike T-200: playbook nesting unknowns for the factory

The factory tasks (T-203, T-211, T-212 and later) need three things from
the paseo-playbooks plugin. This spike checks each one on toy playbooks and
reports what the plugin does.

Plugin under test: paseo-playbooks v0.185.2 (checkout `54087b0`), the copy
installed on the host. Spike date: 2026-11-28.

## Answers

| # | Question | Answer |
| --- | --- | --- |
| 1 | Does a `goto` loop over a worklist script end on `max_loops`? | **Not by itself.** At the limit the plugin opens a `loop_limit` gate, and the run waits in `waiting_gate`. Approving the gate allows one more loop. Rejecting it **fails** the run. A clean end needs one of two things: the worklist says `empty` and that outcome routes to `end`, or the loop-back step carries `when: { loop: "<N>" }`. In the second case the step is skipped on pass N+1 and the run completes with no gate. |
| 2 | Can the plugin run a role as a scripted stub? | **Yes, as a `script:` step, not as a `role:` step.** `role:` has no stub option: an unknown key is refused with `steps.0.role: Unrecognized key: "stub"`. A script step can declare the same id, `outcomes`, `outputs`, `on` and `goto` as the role step it stands for. It reports through its last stdout line (`{"outcome", "summary", "outputs"}`), takes non-first outcomes into a `goto`, and receives the loop's feedback in `PLAYBOOK_FEEDBACK`. No agent and no manager is needed (`manager: { mode: none }`). |
| 3 | Does `end: <outcome>` work inside a block that is looped around? | **Yes.** The block's own steps run again on each pass of the outer `goto` (a `goto` to a block restarts it at its first step). On the pass where the inner step takes `{ end: empty }`, the block's other steps are `skipped`, the block ends with `empty`, and the parent step's `on: { empty: end }` ends the run as `completed`. The outer loop counter keeps counting across passes. |

### What this means for the factory playbooks

- **Never rely on `max_loops` to stop a loop that has finished its work.** It
  is a safety stop that asks a person (or a `decider`), and a "no" fails the
  run. Bound the loop by the worklist (`empty → end`) and keep `max_loops` as
  the backstop. If a fixed count of passes is wanted, use `when: { loop: ... }`
  on the loop-back step. Note that `max_loops: N` allows N gotos, so N+1
  passes.
- **Stubbing a role means swapping the step kind in the YAML.** No run-time
  switch exists. A step's kind is fixed in the file, and a `when:` pair of
  role/script variants does not work as a switch, because a skipped step's
  outputs can only be read by steps with the same `when`. So stubbed toy
  playbooks are separate files (here `spike_stub`) that keep the real
  playbook's step ids, outcomes and outputs.
- **A worklist script must derive "next" from durable state.** Plugin checks
  must be idempotent: a check is rerun after a daemon restart. The toy
  `spike-worklist` keeps a counter in a temp file, which would skip an item
  after a restart. T-211's `next-unit` must compute the next unfinished item
  from the repository (git), not from a counter. Scripts must also not edit
  the checkout.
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

```sh
cd docs/spikes/factory
PLUGIN_CHECKOUT=<paseo-playbooks checkout> \
SPIKE_NODE_MODULES=<a node_modules with vitest and zod 4> \
node "$SPIKE_NODE_MODULES/vitest/vitest.mjs" run --config vitest.config.mjs --silent=false --reporter=verbose
```

On this host: `PLUGIN_CHECKOUT=~/.paseo/plugins/paseo-playbooks/59ebf5a1-b927-4888-a1eb-23ecd736790d/checkout`.
The installed plugin ships without `zod` and `vitest`, so these are taken
from another local install (`SPIKE_NODE_MODULES`). Result: `Tests 7 passed (7)`.

## Run evidence

Lines below are history entries (`seq type step detail`) from the harness
run. Repeated `step_turn_ended` and `step_outcome` lines are removed.

### 1a. `spike_loop_gate`, items `a,b,c,d,e`: the limit opens a gate

```text
 3 step_reported next item: next item a (1 of 5)
 8 step_reported work success: stub work call 1: success on a (feedback: none)
11 goto work work->next (loop 1)
13 step_reported next item: next item b (2 of 5)
21 goto work work->next (loop 2)
23 step_reported next item: next item c (3 of 5)
28 step_reported work success: stub work call 3: success on c (feedback: none)
31 gate_opened work loop-work-next-2
gate loop-work-next-2 (loop_limit, pending): Loop limit reached: "work" → "next" ran 2 times (max 2). Approve one more loop, or reject to fail the run.
run status: waiting_gate
32 gate_decided work loop-work-next-2: rejected via panel
33 run_failed - loop limit for "work" → "next" rejected
```

### 1b. `spike_loop_gate`, items `a,b`: the worklist runs out first

```text
11 goto work work->next (loop 1)
21 goto work work->next (loop 2)
23 step_reported next empty: worklist empty after 2 item(s)
26 run_completed -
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

### 2. `spike_stub`: stubs drive a review loop and carry feedback

```text
 3 step_reported implement success: stub implement call 1: success on toy-task (feedback: none)
 8 step_reported review changes_requested: stub review call 1: changes_requested on toy-task (feedback: none)
11 goto review review->implement (loop 1)
13 step_reported implement success: stub implement call 2: success on toy-task (feedback: stub review call 1: changes_requested on toy-task (feedback: none))
18 step_reported review approved: stub review call 2: approved on toy-task (feedback: none)
22 run_completed -
step implement: completed, 2 attempt(s) {"result":"success:toy-task"}
step review: completed, 2 attempt(s) {"result":"approved:toy-task"}
```

A `role:` block with a stub key, loaded by the same loader:

```text
.paseo/plugins/playbooks/probe.yaml: steps.0.role: Unrecognized key: "stub"
```

### 3. `spike_block_loop`, items `a,b`: `end: empty` inside the looped block

```text
 3 step_reported round.pick item: next item a (1 of 2)
 8 step_reported round.work success: stub round.work call 1: success on a (feedback: none)
16 goto again again->round.pick (loop 1)
18 step_reported round.pick item: next item b (2 of 2)
31 goto again again->round.pick (loop 2)
33 step_reported round.pick empty: worklist empty after 2 item(s)
36 step_completed round.pick empty
37 step_skipped round.work block "round" ended by "round.pick"
38 block_outcome - round: empty → end
39 run_completed -
step round.pick: completed, 3 attempt(s)
step round.work: skipped
step again: pending
```
