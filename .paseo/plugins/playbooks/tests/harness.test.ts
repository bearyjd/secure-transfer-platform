// T-212: loads this repository's playbooks with the installed paseo-playbooks
// plugin's own loader, and runs the toys of spec_tests and units (T-200's toy
// task) in its Runtime, in this process, with a fake daemon and no agents. The
// real playbooks are loaded, compared with their toys, and checked for what
// each step is handed. They also run, in a throwaway repository, with their
// real scripts, each role step replaced by a scripted stub and make by a
// stand-in. No role runs. This is not a run on a Paseo daemon.
//
// T-204: runs the harness playbook the same way, with its real scripts and
// stand-ins for npm, node and make, and runs validate/validate.mjs on this
// repository and on broken copies of its playbooks, with the plugin's loader.
// That also needs esbuild in SPIKE_NODE_MODULES; yaml comes from the plugin
// checkout.
//
// From the repository root, with the two variables set as in
// docs/spikes/factory.md:
//
//   cd .paseo/plugins/playbooks/tests
//   node "$SPIKE_NODE_MODULES/vitest/vitest.mjs" run --config vitest.config.mjs
//
// T-230: runs toy_task, the toy of the composed task playbook, through each of
// its failure paths, and runs task itself with its real scripts, each role step
// replaced by a scripted stub and make and scripts/gate.sh by stand-ins. A
// person's decision at a gate is given by the test.
//
// T-231: runs factory itself, in its own worktree, with its real scripts and
// the real harness block, and stand-ins for npm, node, make and the task
// playbook, whose child runs the plugin's fan-out starts.
//
// T-240: runs canary itself, in its own worktree, with its real scripts, on a
// stand-in for main whose gate is a stand-in.
//
// T-241: runs task and escape_fix with their real scripts, as above, and reads
// the record their metrics after-task leaves.
//
// T-274: runs route_task on both routes the same way, and factory with children
// that go through its real route step.
//
// No polling and no sleeps: each wait resolves on the RunStore's own change
// notifications, and a hang is caught by the runner's test timeout.
import { execFileSync, spawnSync } from "node:child_process";
import { chmod, cp, mkdir, mkdtemp, readdir, readFile, rm, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

const checkout = process.env.PLUGIN_CHECKOUT!;
const repo = path.resolve(__dirname, "../../../..");

type Sourced = Record<string, { source: string }>;
type StepDef = { id: string; needs?: string[]; when?: unknown; on?: unknown; outcomes: string[]; inputs: Sourced; outputs?: Record<string, unknown>; prompt: string; role?: string };
type Playbook = { steps: StepDef[]; outcomes?: string[]; outputs: Sourced; manager?: unknown; managerMode?: unknown; isolation?: unknown };
type Loaded = { id: string; hidden: boolean; errors: string[]; playbook?: Playbook };
type Step = { status: string; attempts: Array<{ report?: { outcome: string } | null }>; outputs?: Record<string, unknown> };
type Entry = { seq: number; type: string; stepId: string | null; detail: string };
type Gate = { id: string; status: string; kind?: string };
type Run = { id: string; status: string; failure?: string | null; steps: Record<string, Step>; gates: Gate[]; history: Entry[]; after?: Record<string, { status: string }> };
type Store = { init(): Promise<void>; get(id: string): Run | undefined; onChange(listener: (before: Run, after: Run) => void): void };

let loadPlaybooks: (dir: string) => Promise<{ entries: Loaded[] }>;
let Runtime: new (store: unknown, options: Record<string, unknown>) => {
  attach(paseo: unknown): Promise<void>;
  dispose(): Promise<void>;
  startPlaybook(caller: unknown, id: string, inputs: Record<string, unknown>, options: { playbook: unknown }): Promise<{ id: string }>;
  decideGate(runId: string, gateId: string, decision: Record<string, unknown>): Promise<unknown>;
  restartRun(runId: string, stepId: string, comment: string | null, by: string | null): Promise<unknown>;
};
let RunStore: new (dir: string) => Store;

let scratch = "";
let entries = new Map<string, Loaded>();
let runs = 0;
const runtimes: Array<{ dispose(): Promise<void> }> = [];
/** What a test needs to decide a gate of a run and to wait for what follows. */
const started_ = new Map<string, { decideGate(gateId: string, decision: Record<string, unknown>): Promise<unknown>; restart(stepId: string): Promise<unknown>; settled(after?: string): Promise<Run> }>();

beforeAll(async () => {
  ({ loadPlaybooks } = await import(path.join(checkout, "server/loader.ts")));
  ({ Runtime } = await import(path.join(checkout, "server/runtime.ts")));
  ({ RunStore } = await import(path.join(checkout, "server/store.ts")));
  scratch = await mkdtemp(path.join(tmpdir(), "t212-"));
  // The scripts' records, outside the checkout.
  for (const [name, variable] of [["spike", "SPIKE_STATE_DIR"], ["units", "STP_UNITS_STATE_DIR"], ["metrics", "STP_METRICS_STATE_DIR"]]) {
    process.env[variable] = path.join(scratch, name);
    await mkdir(process.env[variable]!, { mode: 0o700 });
  }
  entries = new Map((await loadPlaybooks(repo)).entries.map((entry) => [entry.id, entry]));
});

afterAll(async () => {
  await Promise.all(runtimes.splice(0).map((runtime) => runtime.dispose()));
  if (scratch) await rm(scratch, { recursive: true, force: true });
});

/**
 * Just enough of the daemon API: workspaces that all show one directory, and no
 * agent ever runs. created counts the workspaces a fan-out asked for.
 */
function fakePaseo(dir: string, created: unknown[] = []) {
  const ref = () => {
    throw new Error("a run asked for an agent");
  };
  const workspace = (id: string) => ({ id, projectId: "p", workspaceDirectory: dir });
  const create = async (input: unknown) => {
    created.push(input);
    return { id: `wt${created.length}`, agents: { create: ref } };
  };
  return { agents: { ref }, workspaces: { ref: (id: string) => ({ refresh: async () => workspace(id) }), create } };
}

/** Runs a playbook until it ends or opens a gate, and prints its history. */
async function run(id: string, inputs: Record<string, unknown> = {}, given?: { playbook: Playbook; dir: string; created?: unknown[]; pollMs?: number }): Promise<Run> {
  const entry = entries.get(id)!;
  expect(entry.errors).toEqual([]);
  const { playbook, dir } = given ?? { playbook: entry.playbook!, dir: repo };
  const store = new RunStore(path.join(scratch, `runs-${++runs}`));
  await store.init();
  let wake = () => {};
  store.onChange(() => wake());
  // pollMs: how often the plugin looks at a fan-out's child runs; unset, its own.
  const runtime = new Runtime(store, { autoStartAgents: false, pollMs: given?.pollMs });
  runtimes.push(runtime);
  await runtime.attach(fakePaseo(dir, given?.created));
  const started = await runtime.startPlaybook({ id: "", workspaceId: "ws", cwd: dir }, id, inputs, { playbook });
  const settled = (after?: string) =>
    new Promise<Run>((resolve) => {
      wake = () => {
        const now = store.get(started.id);
        // An ended run is settled once its after-tasks are: they run on in the same checkout.
        const over = now && ["completed", "failed", "canceled"].includes(now.status) && Object.values(now.after ?? {}).every((a) => !["pending", "running"].includes(a.status));
        if (now && (over || now.gates.some((g) => g.status === "pending" && g.id !== after))) resolve(now);
      };
      wake();
    });
  started_.set(started.id, {
    decideGate: (gateId, decision) => runtime.decideGate(started.id, gateId, decision),
    restart: (stepId) => runtime.restartRun(started.id, stepId, null, "test"),
    settled,
  });
  const done = await settled();
  show(id, inputs, done);
  return done;
}

function show(id: string, inputs: Record<string, unknown>, done: Run) {
  const shown = done.history.length > 80 ? [...done.history.slice(0, 30), ...done.history.slice(-30)] : done.history;
  console.log([
    `=== ${id} ${JSON.stringify(inputs)}: ${done.status}${done.failure ? ` (${done.failure})` : ""}, ${done.history.length} entries, ${done.gates.length} gate(s)`,
    ...shown.map((e) => `  ${e.seq} ${e.type} ${e.stepId ?? "-"} ${e.detail}`.slice(0, 220)),
  ].join("\n"));
}

const pending = (r: Run) => r.gates.filter((g) => g.status === "pending");

/** Decides the run's one open gate, as a person would, and waits for the run to end or to ask again. */
async function decide(r: Run, decision: "approved" | "rejected", comment = "test"): Promise<Run> {
  expect(pending(r)).toHaveLength(1);
  const gate = pending(r)[0]!.id;
  const handle = started_.get(r.id)!;
  await handle.decideGate(gate, { decision, comment, by: "test", via: "panel", now: new Date().toISOString() });
  const done = await handle.settled(gate);
  show(`decided ${gate}: ${decision}`, {}, done);
  return done;
}

/** Restarts an ended run from a step, as a person would, and waits for it to end or to ask. */
async function restart(r: Run, stepId: string): Promise<Run> {
  const handle = started_.get(r.id)!;
  await handle.restart(stepId);
  const done = await handle.settled();
  show(`restarted from ${stepId}`, {}, done);
  return done;
}

const outcome = (r: Run, step: string) => r.steps[step]?.attempts.at(-1)?.report?.outcome;
const count = (r: Run, type: string, step: string) => r.history.filter((e) => e.type === type && e.stepId === step).length;
/** The outcomes the run itself ended with, other than a plain finish. */
const runOutcomes = (r: Run) => r.history.filter((e) => e.type === "run_outcome").map((e) => `${e.stepId} ${e.detail}`);

describe("loading", () => {
  it("loads every playbook of the repository without errors", () => {
    expect(entries.size).toBeGreaterThanOrEqual(12);
    expect(Object.fromEntries([...entries].filter(([, e]) => e.errors.length).map(([id, e]) => [id, e.errors]))).toEqual({});
    for (const id of ["harness", "spec_tests", "units", "quality", "gate", "review", "deliver", "toy_spec_tests", "toy_units", "toy_spec_units", "toy_quality", "toy_gate", "toy_review", "toy_deliver", "toy_task", "metrics", "toy_metrics", "task_without_go"]) expect(entries.get(id)?.hidden, id).toBe(true);
    expect(entries.get("escape_fix")?.hidden).toBe(false);
    expect(entries.get("task")?.hidden).toBe(false);
    expect(entries.get("route_task")?.hidden).toBe(false);
    expect(entries.get("factory")?.hidden).toBe(false);
    expect(entries.get("milestone")?.hidden).toBe(true);
  });

  it.each(["spec_tests", "units", "quality", "gate", "review", "deliver", "task"])("the toy of %s keeps its steps, outcomes, outputs and routes", (id) => {
    const shape = (p: Playbook) => ({
      outcomes: p.outcomes,
      // Every script step also has the implicit outcome failure; a role step may not list it.
      steps: p.steps.map((s) => ({ id: s.id, needs: s.needs, when: s.when, on: s.on, outcomes: s.outcomes?.filter((o) => o !== "failure") })),
    });
    expect(shape(entries.get(`toy_${id}`)!.playbook!)).toEqual(shape(entries.get(id)!.playbook!));
    for (const step of entries.get(id)!.playbook!.steps) {
      const toy = entries.get(`toy_${id}`)!.playbook!.steps.find((s) => s.id === step.id)!;
      // A stub of a role step may report a result of its own where the real one has none.
      if (Object.keys(step.outputs ?? {}).length) expect(Object.keys(toy.outputs ?? {})).toEqual(Object.keys(step.outputs!));
    }
  });
});

/** What each step of the real playbooks is handed, and from where. */
const TASK_ID = "{{ playbook.inputs.task_id }}";
const SPEC_COMMIT = "{{ playbook.inputs.spec_commit }}";
const COMMIT = "{{ playbook.inputs.commit }}";
const HANDED: Record<string, Record<string, Record<string, string>>> = {
  spec_tests: {
    write: { task_id: TASK_ID },
    check: { task_id: TASK_ID, spec_commit: "{{ steps.write.outputs.spec_commit }}" },
  },
  units: {
    deps: {},
    pick: { task_id: TASK_ID, spec_commit: SPEC_COMMIT },
    implement: {
      task_id: TASK_ID,
      spec_commit: SPEC_COMMIT,
      item: "{{ steps.pick.outputs.item }}",
      tests: "{{ steps.pick.outputs.tests }}",
      attempt: "{{ steps.pick.outputs.attempt }}",
    },
    request: { task_id: TASK_ID, reason: "{{ steps.pick.outputs.reason }}" },
  },
  quality: { check: { task_id: TASK_ID, spec_commit: SPEC_COMMIT } },
  gate: { run: { task_id: TASK_ID, checked_commit: "{{ playbook.inputs.checked_commit }}" } },
  review: { read: { task_id: TASK_ID, commit: COMMIT } },
  deliver: { unchanged: { commit: COMMIT }, open_pr: { task_id: TASK_ID, commit: COMMIT } },
};

/** What the prompt of each role step has to say with what it is handed. */
const SAID: Record<string, string[]> = {
  "spec_tests.write": [
    "Your task is {{ inputs.task_id }}.",
    "`python3 tools/plan.py prompt {{ inputs.task_id }}`",
    "`git rev-parse HEAD` as spec_commit",
  ],
  "units.implement": [
    "Task {{ inputs.task_id }}. Build one function: {{ inputs.item }}, so that its tests ({{ inputs.tests }}) pass.",
    "This is attempt {{ inputs.attempt }} of 5 for it.",
    "The tests author's commit is {{ inputs.spec_commit }};",
    "`make unit-check SPEC=docs/units/{{ inputs.task_id }}.toml SPEC_COMMIT={{ inputs.spec_commit }} UNIT={{ inputs.item }}`",
  ],
  "units.request": [
    "The unit loop of task {{ inputs.task_id }} stopped: {{ inputs.reason }}.",
    "docs/requests/{{ inputs.task_id }}.md",
  ],
  "review.read": [
    "Review the commits up to {{ inputs.commit }} on this branch for task {{ inputs.task_id }} against origin/main.",
    "Report the output verdict, approved or changes_requested, and the output findings",
    "the verdict is changes_requested",
  ],
  "deliver.open_pr": ["at commit {{ inputs.commit }} and nothing else", "task {{ inputs.task_id }}", "Do not merge it."],
};

describe("the wiring of the real playbooks", () => {
  it.each(Object.keys(HANDED))("%s hands each step its inputs from where they come", (id) => {
    const steps = entries.get(id)!.playbook!.steps;
    const handed = steps.map((s) => [s.id, Object.fromEntries(Object.entries(s.inputs).map(([name, input]) => [name, input.source]))]);
    expect(Object.fromEntries(handed)).toEqual(HANDED[id]);
  });

  it("gives out the checked commit as the result of spec_tests", () => {
    expect(entries.get("spec_tests")!.playbook!.outputs.spec_commit?.source).toBe("{{ steps.check.outputs.spec_commit }}");
  });

  it("puts what a role step is handed into its prompt", () => {
    const roles = Object.keys(HANDED).flatMap((id) => entries.get(id)!.playbook!.steps.filter((s) => s.role).map((s) => [`${id}.${s.id}`, s.prompt]));
    expect(roles.map(([name]) => name)).toEqual(Object.keys(SAID));
    for (const [name, prompt] of roles) for (const text of SAID[name!]!) expect(prompt, name).toContain(text);
  });
});

describe("the composed task playbook", () => {
  const task = () => entries.get("task")!.playbook!;
  const step = (id: string) => task().steps.find((s) => s.id === id)!;

  it("runs in a worktree of its own", () => {
    expect(JSON.stringify(task().isolation)).toContain("worktree");
  });

  it("is the six blocks, with the verdict steps, rework and a person's approval between them", () => {
    expect(task().steps.map((s) => s.id)).toEqual([
      "spec_tests.write", "spec_tests.check",
      "units.deps", "units.pick", "units.implement", "units.request",
      "sent_back", "rework", "quality.check", "quality_verdict", "gate.run", "gate_verdict", "review.read", "review_verdict", "approve",
      "deliver.unchanged", "deliver.open_pr",
      // T-241: the after-task, outside the main graph.
      "metrics.record",
    ]);
    expect(task().outcomes).toEqual(["success", "blocked"]);
    // Only these ask an agent; every verdict on the code but the review is a script's.
    expect(task().steps.filter((s) => s.role).map((s) => s.id)).toEqual(["spec_tests.write", "units.implement", "units.request", "rework", "review.read", "deliver.open_pr"]);
  });

  it("hands each step what the blocks before it found", () => {
    const sources = (id: string) => Object.fromEntries(Object.entries(step(id).inputs).map(([name, input]) => [name, input.source]));
    const specCommit = "{{ steps.spec_tests.check.outputs.spec_commit }}";
    const commit = "{{ steps.gate.run.outputs.commit }}";
    expect(sources("units.pick")).toEqual({ task_id: TASK_ID, spec_commit: specCommit });
    expect(sources("rework")).toEqual({ task_id: TASK_ID, spec_commit: specCommit, feedback: "{{ steps.sent_back.outputs.feedback }}" });
    expect(sources("quality.check")).toEqual({ task_id: TASK_ID, spec_commit: specCommit });
    expect(sources("quality_verdict")).toEqual({ verdict: "{{ steps.quality.check.outputs.verdict }}", reason: "{{ steps.quality.check.outputs.reason }}" });
    expect(sources("gate.run")).toEqual({ task_id: TASK_ID, checked_commit: "{{ steps.quality.check.outputs.commit }}" });
    expect(sources("gate_verdict")).toEqual({ verdict: "{{ steps.gate.run.outputs.verdict }}", reason: "{{ steps.gate.run.outputs.reason }}" });
    expect(sources("review.read")).toEqual({ task_id: TASK_ID, commit });
    expect(sources("review_verdict")).toEqual({ verdict: "{{ steps.review.read.outputs.verdict }}", reason: "{{ steps.review.read.outputs.findings }}" });
    expect(sources("deliver.unchanged")).toEqual({ commit });
    expect(sources("deliver.open_pr")).toEqual({ task_id: TASK_ID, commit });
    expect(task().outputs.pr_url?.source).toBe("{{ steps.deliver.open_pr.outputs.pr_url }}");
    // What factory checks: the commit the gate passed, which deliver then publishes.
    expect(task().outputs.commit?.source).toBe(commit);
    expect(entries.get("toy_task")!.playbook!.outputs.commit?.source).toBe(commit);
  });

  it("puts every step after the one before it, so none runs past a rejection", () => {
    const order = ["sent_back", "rework", "quality.check", "quality_verdict", "gate.run", "gate_verdict", "review.read", "review_verdict", "approve", "deliver.unchanged", "deliver.open_pr"];
    expect(order.slice(1).map((id) => step(id).needs)).toEqual(order.slice(0, -1).map((id) => [id]));
  });

  // The plugin gives a script that exits 0 without a readable report its step's first outcome.
  it.each(["sent_back", "quality.check", "quality_verdict", "gate.run", "gate_verdict", "review_verdict", "deliver.unchanged"])("reads no verdict into an unread report of %s", (id) => {
    for (const playbook of [task(), entries.get("toy_task")!.playbook!]) {
      const found = playbook.steps.find((s) => s.id === id)!;
      expect(found.outcomes[0]).toBe("no_verdict");
      expect((found.on as Record<string, unknown>).no_verdict).toMatchObject({ kind: "fail" });
    }
  });

  it("sends every rejection to sent_back, within its limit", () => {
    const route = (id: string, on: string) => (step(id).on as Record<string, unknown>)[on];
    for (const [id, maxLoops] of [["quality_verdict", 4], ["gate_verdict", 4], ["review_verdict", 3]] as const) {
      expect(route(id, "rejected")).toMatchObject({ kind: "goto", target: "sent_back", maxLoops });
    }
    expect(route("approve", "rejected")).toMatchObject({ kind: "goto", target: "sent_back" });
  });

  it("tells rework what was found, what it may not change and when to stop", () => {
    for (const text of [
      "Task {{ inputs.task_id }} was sent back.",
      "Feedback: {{ inputs.feedback }}",
      "{{ inputs.spec_commit }}: change no file it added or changed",
      "nothing under .paseo/, scripts/, tools/ or deploy/dev/, nor the Makefile or go.work",
      "no _test.go file or testdata file that is there at that commit",
      "not go.mod, go.sum or vendor/",
      "`make verify-quality BASE=origin/main`",
      "`make verify-mutation BASE=origin/main`",
      "`scripts/gate.sh {{ inputs.task_id }} origin/main`",
      "After five failed gate runs",
      "report blocked",
    ]) expect(step("rework").prompt).toContain(text);
  });
});

describe("the toy of the composed task", () => {
  const BLOCKS = ["quality.check", "gate.run", "review.read"];
  const ran = (r: Run, steps = ["rework", ...BLOCKS, "deliver.open_pr"]) => steps.map((id) => count(r, "step_outcome", id));
  const toy = (inputs: Record<string, unknown> = {}) => run("toy_task", inputs);
  const waitsAt = (r: Run) => [r.status, pending(r).map((g) => g.id.replace(/-[0-9]+$/, ""))];

  it("runs end to end: each block once, no rework, then a person's approval, then the delivery", async () => {
    const asked = await toy();
    expect(pending(asked)).toHaveLength(1);
    expect(ran(asked)).toEqual([0, 1, 1, 1, 0]);
    expect(asked.steps["deliver.unchanged"]!.attempts.length).toBe(0);
    const r = await decide(asked, "approved");
    expect([r.status, pending(r).length]).toEqual(["completed", 0]);
    expect(ran(r)).toEqual([0, 1, 1, 1, 1]);
    expect(count(r, "step_skipped", "rework")).toBe(1);
    expect(r.steps["deliver.open_pr"]!.outputs).toEqual({ pr_url: "toy:no-pull-request" });
    expect(runOutcomes(r)).toEqual([]);
  });

  it.each<[string, Record<string, string>, number[]]>([
    ["the quality checks", { quality: "rejected,passed" }, [1, 2, 1, 1, 0]],
    ["the gate", { gate: "rejected,passed" }, [1, 2, 2, 1, 0]],
    ["the review", { review: "changes_requested,approved" }, [1, 2, 2, 2, 0]],
  ])("a rejection by %s goes to rework, and quality, gate and review follow again", async (_, inputs, counts) => {
    const asked = await toy(inputs);
    expect(ran(asked)).toEqual(counts);
    const r = await decide(asked, "approved");
    expect([r.status, ran(r).at(-1)]).toEqual(["completed", 1]);
  });

  it("a rejected approval goes to rework, and every check runs again before the person is asked again", async () => {
    const asked = await toy();
    const again = await decide(asked, "rejected", "not yet");
    expect(ran(again)).toEqual([1, 2, 2, 2, 0]);
    expect(pending(again)).toHaveLength(1);
    expect(pending(again)[0]!.id).not.toBe(pending(asked)[0]!.id);
    const r = await decide(again, "approved");
    expect([r.status, ran(r).at(-1)]).toEqual(["completed", 1]);
  });

  it.each<[string, Record<string, string>, string, number[]]>([
    ["quality", { quality: "rejected" }, "loop-quality_verdict-sent_back", [4, 5, 0, 0, 0]],
    ["gate", { gate: "rejected" }, "loop-gate_verdict-sent_back", [4, 5, 5, 0, 0]],
    ["review", { review: "changes_requested" }, "loop-review_verdict-sent_back", [3, 4, 4, 4, 0]],
  ])("the loop limit of %s asks a person, and a no fails the run with nothing delivered", async (_, inputs, gate, counts) => {
    const asked = await toy(inputs);
    expect(waitsAt(asked)).toEqual(["waiting_gate", [gate]]);
    expect(ran(asked)).toEqual(counts);
    const r = await decide(asked, "rejected");
    expect(r.status).toBe("failed");
    expect(r.failure).toContain("rejected");
    expect(ran(r)).toEqual(counts);
    expect(r.steps["deliver.unchanged"]!.attempts.length).toBe(0);
  });

  it("a yes at the gate's loop limit buys one more pass, not a pass of the gate", async () => {
    const asked = await toy({ gate: "rejected" });
    const again = await decide(asked, "approved");
    expect(waitsAt(again)).toEqual(["waiting_gate", ["loop-gate_verdict-sent_back"]]);
    expect(ran(again)).toEqual([5, 6, 6, 0, 0]);
  });

  it("counts the gate's rejections across passes that another rejection started", async () => {
    // The gate rejects twice, passes, the review sends the task back, and the gate rejects three more times.
    const asked = await toy({ gate: "rejected,rejected,passed,rejected", review: "changes_requested,approved" });
    expect(waitsAt(asked)).toEqual(["waiting_gate", ["loop-gate_verdict-sent_back"]]);
    expect(count(asked, "step_outcome", "gate.run")).toBe(6);
    expect(count(asked, "step_outcome", "review.read")).toBe(1);
  });

  it.each<[string, Record<string, string>, number[]]>([
    ["the unit loop stops at D-30", { units: "verify:6" }, [0, 0, 0, 0, 0]],
    ["rework is blocked after the quality checks", { quality: "rejected", rework: "blocked" }, [1, 1, 0, 0, 0]],
    ["rework is blocked after the gate", { gate: "rejected", rework: "blocked" }, [1, 1, 1, 0, 0]],
    ["rework is blocked after the review", { review: "changes_requested", rework: "blocked" }, [1, 1, 1, 1, 0]],
  ])("ends blocked, with no gate and nothing delivered, when %s", async (_, inputs, counts) => {
    const r = await toy(inputs);
    expect([r.status, r.gates.length]).toEqual(["completed", 0]);
    expect(ran(r)).toEqual(counts);
    expect(runOutcomes(r).join(" ")).toContain("blocked");
    expect(r.steps["deliver.unchanged"]!.attempts.length).toBe(0);
  });

  it.each<[string, Record<string, string>, string]>([
    ["the quality checks", { quality: "maybe" }, "quality.check"],
    ["the gate", { gate: "maybe" }, "gate.run"],
    ["the review", { review: "maybe" }, "review.read"],
  ])("fails the run, and goes no further, when %s give no verdict", async (_, inputs, at) => {
    const r = await toy(inputs);
    expect([r.status, r.gates.length, outcome(r, at)]).toEqual(["failed", 0, "failure"]);
    expect(r.steps.approve!.attempts?.length ?? 0).toBe(0);
    expect(r.steps["deliver.unchanged"]!.attempts.length).toBe(0);
  });
});

const UNIT_SPEC = ["Parse", "Store.Put"]
  .map((f) => `[[unit]]\npackage = "internal/a"\nfunction = "${f}"\ntests = ["Test${f.split(".").at(-1)}"]\n`)
  .join("");

/** Plays every role step: records what it was handed, and commits what its role would. */
const STUB_ROLE = `#!/usr/bin/env -S python3 -I
import json, os, pathlib, subprocess

def git(*args):
    return subprocess.run(["git", *args], check=True, capture_output=True, text=True).stdout.strip()

def write(name, text):
    path = pathlib.Path(name)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)

step = os.environ["PLAYBOOK_STEP_ID"].rpartition(".")[2]
handed = {k[15:].lower(): v for k, v in os.environ.items() if k.startswith("PLAYBOOK_INPUT_")}
record = {"step": step, "inputs": handed}
if step in ("test", "fix"):
    record["feedback"] = os.environ.get("PLAYBOOK_FEEDBACK", "")
with open(os.environ["STUB_LOG"], "a") as log:
    log.write(json.dumps(record) + "\\n")
outputs = {}
if step == "read":
    given = os.environ.get("STUB_REVIEW", "approved").split(",")
    word = given[min(int(os.environ["PLAYBOOK_ATTEMPT"]), len(given)) - 1]
    outputs = {"verdict": word, "findings": "none" if word == "approved" else "a.go:1 stub finding"}
    print(json.dumps({"outcome": "success", "summary": "stub read", "outputs": outputs}))
    raise SystemExit
if step == "open_pr":
    outputs = {"pr_url": "stub:no-pull-request"}
    print(json.dumps({"outcome": "success", "summary": "stub open_pr", "outputs": outputs}))
    raise SystemExit
if step in ("test", "fix"):
    how = os.environ.get("STUB_" + step.upper(), "")
    if how == "blocked":
        none = {"test_commit": "none"} if step == "test" else {}
        print(json.dumps({"outcome": "blocked", "summary": "stub " + step, "outputs": none}))
        raise SystemExit
    first = os.environ["PLAYBOOK_ATTEMPT"] == "1"
    if step == "test":
        # "passes-first": the first test written does not fail on base.
        write("internal/a/escape_test.go", "package a\\n" + ("// PASSES\\n" if how == "passes-first" and first else ""))
    elif how != "nothing" and not (how == "nothing-first" and first):
        # STUB_BUILDS puts its marker into the first fix only.
        code = pathlib.Path("internal/a/a.go")
        kept = "".join(l for l in code.read_text().splitlines(True) if "BAD" not in l)
        marker = os.environ.get("STUB_BUILDS", "") if first else ""
        code.write_text(kept + "// FIXED\\n" + (f"// {marker}\\n" if marker else ""))
    git("add", "-A")
    git("commit", "-q", "--allow-empty", "-m", "T-020: stub " + step)
    outputs = {"test_commit": git("rev-parse", "HEAD")} if step == "test" else {}
    print(json.dumps({"outcome": "success", "summary": "stub " + step, "outputs": outputs}))
    raise SystemExit
if step == "rework":
    how = os.environ.get("STUB_REWORK", "fix")
    if how == "blocked":
        print(json.dumps({"outcome": "blocked", "summary": "stub rework", "outputs": {}}))
        raise SystemExit
    code = pathlib.Path("internal/a/a.go")
    if how == "weaken":
        write("internal/a/parse_test.go", "package a\\n")
    elif how in ("fix", "leave-uncommitted"):
        code.write_text("".join(l for l in code.read_text().splitlines(True) if "BAD" not in l) + "// reworked\\n")
    if how != "leave-uncommitted":
        git("add", "-A")
        git("commit", "-q", "--allow-empty", "-m", "T-020: stub rework")
elif step == "write" and os.environ.get("STUB_WRITE") == "blocked":
    print(json.dumps({"outcome": "blocked", "summary": "stub write", "outputs": {"spec_commit": "none"}}))
    raise SystemExit
elif step == "write":
    write("docs/units/T-020.toml", 'task = "T-020"\\n' + ${JSON.stringify(UNIT_SPEC)})
    for name in ("Parse", "Put"):
        write(f"internal/a/{name.lower()}_test.go", f"package a\\n\\nfunc Test{name}(t *testing.T) {{}}\\n")
elif step == "build":
    # The route without Go. STUB_BUILDS "go" writes a Go file on the first pass.
    if os.environ.get("STUB_BUILDS") == "blocked":
        print(json.dumps({"outcome": "blocked", "summary": "stub build", "outputs": {}}))
        raise SystemExit
    write("docs/NOTE.md", f"note {os.environ['PLAYBOOK_ATTEMPT']}\\n")
    if os.environ.get("STUB_BUILDS") == "go" and os.environ["PLAYBOOK_ATTEMPT"] == "1":
        write("docs/tool.go", "package docs\\n")
    elif pathlib.Path("docs/tool.go").exists():
        pathlib.Path("docs/tool.go").unlink()
elif step == "implement":
    if handed["item"] == os.environ.get("STUB_WEAKENS_AT"):
        write("internal/a/parse_test.go", "package a\\n")
    else:
        with open("internal/a/a.go", "a") as code:
            code.write("// built " + handed["item"] + "\\n")
            if os.environ.get("STUB_BUILDS"):
                code.write("// " + os.environ["STUB_BUILDS"] + "\\n")
if step not in ("request", "rework"):
    git("add", "-A")
    git("commit", "-q", "--allow-empty", "-m", "T-020: stub " + step)
if step == "write":
    outputs = {"spec_commit": git("rev-parse", "HEAD")}
print(json.dumps({"outcome": "success", "summary": "stub " + step, "outputs": outputs}))
`;

/**
 * Stands in for make: dev-deps does nothing, next-unit names the first unit no stub has built, and each
 * quality check passes unless the code holds its marker.
 */
const STUB_MAKE = `#!/usr/bin/env python3
import json, os, pathlib, sys
if "next-unit" in sys.argv:
    built = pathlib.Path("internal/a/a.go").read_text()
    left = [u for u in ("internal/a:Parse", "internal/a:Store.Put") if "built " + u not in built]
    print(json.dumps({"outcome": "item" if left else "empty", "summary": "s", "outputs": {"item": (left + ["none"])[0]}}))
if "verify-red" in sys.argv:
    red = not pathlib.Path("internal/a/escape_test.go").read_text().count("PASSES")
    fixed = "FIXED" in pathlib.Path("internal/a/a.go").read_text()
    print("verify-red: branch: internal/a: TestEscape passes" if fixed or not red else "verify-red: branch: 1 finding(s)")
    if fixed or not red:
        print("verify-red: branch: 1 added test(s), each passes")
    if red:
        print("verify-red: base: internal/a: TestEscape fails")
        print("verify-red: base: 1 added test(s), each fails")
    else:
        print("verify-red: base: 1 finding(s)")
    passed = red and fixed
    print("verify-red: PASS" if passed else "verify-red: FAIL")
    sys.exit(0 if passed else 2)
for target, marker in (("verify-quality", "BADQ"), ("verify-mutation", "BADM")):
    if target in sys.argv:
        failed = marker in pathlib.Path("internal/a/a.go").read_text()
        if failed and os.environ.get("STUB_NOISY"):
            print("\\n".join([os.environ["STUB_NOISY"]] * 20))
        if target == "verify-mutation":
            print(f"verify-mutation: {1 if failed else 9} of 10 mutant(s) are killed (stub)")
        print(f"{target}: {'FAIL ' + marker if failed else 'PASS'}")
        sys.exit(2 if failed else 0)
`;

/** Stands in for scripts/gate.sh. */
const STUB_GATE = `#!/bin/sh
if grep -q BADG internal/a/a.go; then
  if [ -n "$STUB_NOISY" ]; then
    i=0
    while [ $i -lt 20 ]; do printf '%s\\n' "$STUB_NOISY"; i=$((i + 1)); done
  fi
  echo "gate stand-in: BADG"
  exit 1
fi
echo "gate: PASS $1"
`;

/** A line of test output that takes several times its length in JSON. */
const NOISY = `    a_test.go:12: got "\\x00\\x00" want "${"\u00e9".repeat(40)}\u{1f600}"`;

describe("the real playbooks, with only the role steps and make stubbed", () => {
  const saved = { ...process.env };
  let dir = "";
  let log = "";
  const git = (...args: string[]) => execFileSync("git", args, { cwd: dir, encoding: "utf8" }).trim();
  const put = async (name: string, text: string, mode?: number) => {
    await mkdir(path.dirname(name), { recursive: true });
    await writeFile(name, text);
    if (mode) await chmod(name, mode);
  };

  beforeAll(async () => {
    dir = path.join(scratch, "repo");
    log = path.join(scratch, "stub.log");
    await cp(path.join(repo, ".paseo/plugins/playbooks"), path.join(dir, ".paseo/plugins/playbooks"), {
      recursive: true,
      filter: (from) => !["node_modules", "__pycache__"].includes(path.basename(from)),
    });
    for (const name of ["tools/plan.py", "scripts/unit-input.py"]) await cp(path.join(repo, name), path.join(dir, name));
    await put(path.join(dir, ".paseo/plugins/playbooks/scripts/stub-role"), STUB_ROLE, 0o755);
    await put(path.join(scratch, "bin/make"), STUB_MAKE, 0o755);
    await put(path.join(dir, "scripts/gate.sh"), STUB_GATE, 0o755);
    await put(path.join(dir, "tasks/tasks.toml"), 'protected = ["tasks/", "tools/", "scripts/", ".paseo/", "Makefile"]\n[[task]]\nid = "T-020"\ntitle = "t"\nrole = "implementer"\ndepends = []\npaths = ["internal/a/"]\nacceptance = []\ndone = "d"\n');
    await put(path.join(dir, "acceptance/matrix.toml"), "");
    await put(path.join(dir, "Makefile"), "");
    await put(path.join(dir, "internal/a/a.go"), "package a\n");
    Object.assign(process.env, {
      PATH: `${path.join(scratch, "bin")}${path.delimiter}${saved.PATH}`,
      STUB_LOG: log,
      GIT_CONFIG_NOSYSTEM: "1",
      GIT_CONFIG_GLOBAL: "/dev/null",
      GIT_AUTHOR_NAME: "t",
      GIT_AUTHOR_EMAIL: "t@invalid",
      GIT_COMMITTER_NAME: "t",
      GIT_COMMITTER_EMAIL: "t@invalid",
    });
    git("init", "-q", "-b", "main");
    git("add", "-A");
    git("commit", "-q", "-m", "start");
    // A local repository stands in for origin, which the gate fetches.
    const origin = path.join(scratch, "origin.git");
    git("init", "-q", "--bare", "-b", "main", origin);
    git("remote", "add", "origin", origin);
    git("push", "-q", "origin", "main");
    git("fetch", "-q", "origin");
    git("checkout", "-q", "-b", "task");
  });

  afterAll(() => {
    for (const name of Object.keys(process.env)) if (!(name in saved)) delete process.env[name];
    Object.assign(process.env, saved);
  });

  /** The real playbook, each role step turned into the stub script with the same inputs, outputs and routes. */
  function stubbed(id: string): Playbook {
    const playbook = structuredClone(entries.get(id)!.playbook!);
    // escape_fix has no toy of its own: it takes the toy task's manager and isolation.
    const toy = (entries.get(`toy_${id}`) ?? entries.get("toy_task"))!.playbook!;
    playbook.manager = toy.manager;
    playbook.managerMode = toy.managerMode;
    // The throwaway repository is the run's checkout: no worktree of its own.
    playbook.isolation = toy.isolation;
    playbook.steps = playbook.steps.map((step) => {
      if (!step.role) return step;
      const { role, ...rest } = step;
      return { ...rest, kind: "script", script: ".paseo/plugins/playbooks/scripts/stub-role", prompt: "", agent: {}, outcomes: [...step.outcomes, "failure"], timeoutMs: 60_000 };
    });
    return playbook;
  }

  const real = (id: string, inputs: Record<string, unknown>) => run(id, inputs, { playbook: stubbed(id), dir });

  /** What the stubs were handed since the last call. */
  async function handed(): Promise<Array<{ step: string; inputs: Record<string, string>; feedback?: string }>> {
    const lines = (await readFile(log, "utf8")).trim().split("\n");
    await rm(log);
    return lines.map((line) => JSON.parse(line));
  }

  let specCommit = "";

  it("spec_tests: spec-check accepts the commit the writer reports, and it is the result", async () => {
    const r = await real("spec_tests", { task_id: "T-020" });
    expect([r.status, r.gates.length, outcome(r, "check")]).toEqual(["completed", 0, "success"]);
    specCommit = git("rev-parse", "HEAD");
    expect(r.steps.check.outputs).toMatchObject({ spec_commit: specCommit, units: 2 });
    expect(await handed()).toEqual([{ step: "write", inputs: { task_id: "T-020" } }]);
  });

  it("units: hands the implementer each function in turn, until make finds all finished", async () => {
    const r = await real("units", { task_id: "T-020", spec_commit: specCommit });
    expect([r.status, r.gates.length, outcome(r, "pick")]).toEqual(["completed", 0, "empty"]);
    const step = (item: string, tests: string) => ({ step: "implement", inputs: { task_id: "T-020", spec_commit: specCommit, item, tests, attempt: "1" } });
    expect(await handed()).toEqual([step("internal/a:Parse", "TestParse"), step("internal/a:Store.Put", "TestPut")]);
    expect(runOutcomes(r)).toEqual([]);
  });

  it("units: a weakened test stops the loop, and the request is handed the reason", async () => {
    git("reset", "-q", "--hard", specCommit);
    process.env.STUB_WEAKENS_AT = "internal/a:Store.Put";
    const r = await real("units", { task_id: "T-020", spec_commit: specCommit });
    expect([r.status, r.gates.length, outcome(r, "pick")]).toEqual(["completed", 0, "stop"]);
    const seen = await handed();
    expect(seen.map((s) => s.step)).toEqual(["implement", "implement", "request"]);
    expect(seen[2]!.inputs).toEqual({ task_id: "T-020", reason: "changed since the tests author's commit: internal/a/parse_test.go" });
    expect(runOutcomes(r)).toEqual([expect.stringMatching(/^request blocked/)]);
  });

  describe("the composed task", () => {
    let start = "";

    beforeAll(() => {
      start = git("rev-parse", "refs/remotes/origin/main");
    });

    /** Runs task from a branch with no commit, with the given stubs. */
    async function task(stubs: Record<string, string> = {}): Promise<Run> {
      git("reset", "-q", "--hard", start);
      git("clean", "-qfdx", "--exclude=.paseo");
      await rm(log, { force: true });
      for (const name of ["STUB_WEAKENS_AT", "STUB_BUILDS", "STUB_REWORK", "STUB_REVIEW", "STUB_WRITE", "STUB_NOISY"]) delete process.env[name];
      Object.assign(process.env, stubs);
      return real("task", { task_id: "T-020" });
    }
    const steps = (seen: Array<{ step: string }>) => seen.map((s) => s.step);
    const BUILD = ["write", "implement", "implement"];

    it("runs end to end with its real scripts, and delivers the commit the gate passed", async () => {
      const asked = await task();
      expect([pending(asked).length, outcome(asked, "quality.check"), outcome(asked, "gate.run")]).toEqual([1, "passed", "passed"]);
      const passed = git("rev-parse", "HEAD");
      expect(asked.steps["gate.run"]!.outputs).toMatchObject({ verdict: "passed", commit: passed });
      const r = await decide(asked, "approved");
      expect([r.status, outcome(r, "deliver.unchanged")]).toEqual(["completed", "unchanged"]);
      const seen = await handed();
      expect(steps(seen)).toEqual([...BUILD, "read", "open_pr"]);
      expect(seen.at(-1)!.inputs).toEqual({ task_id: "T-020", commit: passed });
      expect(runOutcomes(r)).toEqual([]);
      expect((r as Run & { outputs: Record<string, string> }).outputs.commit).toBe(passed);
    });

    it.each([
      ["BADQ", "quality_verdict", "make verify-quality BASE=origin/main did not pass"],
      ["BADM", "quality_verdict", "make verify-mutation BASE=origin/main did not pass"],
      ["BADG", "gate_verdict", "scripts/gate.sh T-020 origin/main did not pass"],
    ])("hands rework why the check failed (%s), and checks again", async (marker, at, said) => {
      const asked = await task({ STUB_BUILDS: marker });
      expect([pending(asked).length, outcome(asked, at)]).toEqual([1, "passed"]);
      expect(count(asked, "goto", at)).toBe(1);
      const seen = await handed();
      expect(steps(seen)).toEqual([...BUILD, "rework", "read"]);
      expect(seen[3]!.inputs.feedback).toContain(said);
      expect(seen[3]!.inputs.feedback).toContain(marker);
    });

    /** The feedback of a long rejection as rework got it: both ends, a mark, and a line the plugin reads. */
    function cut(feedback: string, start: string, end: string) {
      expect(feedback.slice(0, start.length)).toBe(start);
      expect(feedback.slice(-end.length)).toBe(end);
      expect(feedback).toContain("characters cut");
      expect(JSON.stringify(feedback).length).toBeLessThan(4000);
    }

    it.each([
      ["BADQ", "quality_verdict", "rejected: make verify-quality BASE=origin/main did not pass"],
      ["BADM", "quality_verdict", "rejected: make verify-mutation BASE=origin/main did not pass"],
      ["BADG", "gate_verdict", "rejected: scripts/gate.sh T-020 origin/main did not pass"],
    ])("sends a rejection with quoted and non-ASCII output (%s) to rework", async (marker, at, said) => {
      const asked = await task({ STUB_BUILDS: marker, STUB_NOISY: NOISY });
      expect([asked.status, pending(asked).length, outcome(asked, at)]).toEqual(["waiting_gate", 1, "passed"]);
      expect(count(asked, "goto", at)).toBe(1);
      const seen = await handed();
      expect(steps(seen)).toEqual([...BUILD, "rework", "read"]);
      cut(seen[3]!.inputs.feedback!, said, marker);
    });

    // The stand-in reviewer is a script, whose own report the plugin would cut: a real reviewer reports
    // through a tool. So the long findings are put on the verdict step's input instead.
    it.each([
      ["plain", "x", 5000],
      ["plain and longer", "x", 40_000],
      ["quoted", '"', 3000],
      ["non-ASCII", "\u00e9", 3000],
    ])("sends a review with long findings (%s) back to rework", async (_, filler, length) => {
      const playbook = stubbed("task");
      const input = playbook.steps.find((s) => s.id === "review_verdict")!.inputs.reason!;
      const template = input.source;
      input.source = `first finding ${filler.repeat(length)} last finding`;
      expect(template).toBe("{{ steps.review.read.outputs.findings }}");
      git("reset", "-q", "--hard", start);
      git("clean", "-qfdx", "--exclude=.paseo");
      await rm(log, { force: true });
      for (const name of ["STUB_WEAKENS_AT", "STUB_BUILDS", "STUB_REWORK", "STUB_WRITE", "STUB_NOISY"]) delete process.env[name];
      process.env.STUB_REVIEW = "changes_requested,approved";
      const asked = await run("task", { task_id: "T-020" }, { playbook, dir });
      expect([asked.status, pending(asked).length, count(asked, "goto", "review_verdict")]).toEqual(["waiting_gate", 1, 1]);
      const seen = await handed();
      expect(steps(seen)).toEqual([...BUILD, "read", "rework", "read"]);
      cut(seen[4]!.inputs.feedback!, "changes_requested: first finding ", " last finding");
    });

    it("sends a person's long rejection to rework", async () => {
      const asked = await task();
      const again = await decide(asked, "rejected", `begin ${'\u00e9"'.repeat(2250)} and the end`);
      expect([again.status, pending(again).length]).toEqual(["waiting_gate", 1]);
      const seen = await handed();
      expect(steps(seen)).toEqual([...BUILD, "read", "rework", "read"]);
      cut(seen[4]!.inputs.feedback!, "begin ", " and the end");
    });

    it("hands rework a person's comment at a loop limit behind a long reason", async () => {
      const asked = await task({ STUB_BUILDS: "BADG", STUB_REWORK: "nothing", STUB_NOISY: NOISY });
      expect(pending(asked).map((g) => g.id)).toEqual([expect.stringMatching(/^loop-gate_verdict-sent_back/)]);
      await handed();
      const again = await decide(asked, "approved", "look at the last line");
      expect(pending(again).map((g) => g.id)).toEqual([expect.stringMatching(/^loop-gate_verdict-sent_back/)]);
      const seen = await handed();
      expect(steps(seen)).toEqual(["rework"]);
      cut(seen[0]!.inputs.feedback!, "rejected: scripts/gate.sh T-020", "said: look at the last line");
    });

    it("a restart from the gate sends a commit the quality checks did not judge back through them", async () => {
      const url = git("remote", "get-url", "origin");
      git("remote", "set-url", "origin", path.join(scratch, "no-origin.git"));
      const failed = await task().finally(() => git("remote", "set-url", "origin", url));
      expect([failed.status, outcome(failed, "gate.run"), count(failed, "step_outcome", "quality.check")]).toEqual(["failed", "failure", 1]);
      const checked = git("rev-parse", "HEAD");
      expect(failed.steps["quality.check"]!.outputs?.commit).toBe(checked);
      const code = path.join(dir, "internal/a/a.go");
      await writeFile(code, `${await readFile(code, "utf8")}// BADQ BADM\n`);
      git("commit", "-q", "-a", "-m", "T-020: after the quality checks");
      const unjudged = git("rev-parse", "HEAD");
      await handed();
      const asked = await restart(failed, "gate.run");
      expect([asked.status, pending(asked).length]).toEqual(["waiting_gate", 1]);
      expect(count(asked, "goto", "gate_verdict")).toBe(1);
      expect(count(asked, "step_outcome", "quality.check")).toBe(2);
      const passed = git("rev-parse", "HEAD");
      expect([asked.steps["quality.check"]!.outputs?.commit, asked.steps["gate.run"]!.outputs?.commit]).toEqual([passed, passed]);
      const seen = await handed();
      expect(steps(seen)).toEqual(["rework", "read"]);
      expect(seen[0]!.inputs.feedback).toContain(`HEAD is ${unjudged}, not ${checked}, the commit the quality checks passed`);
    });

    it("hands rework the reviewer's findings", async () => {
      const asked = await task({ STUB_REVIEW: "changes_requested,approved" });
      expect(pending(asked)).toHaveLength(1);
      const seen = await handed();
      expect(steps(seen)).toEqual([...BUILD, "read", "rework", "read"]);
      expect(seen[4]!.inputs.feedback).toContain("changes_requested: a.go:1 stub finding");
    });

    it("hands rework the person's reason for a rejected approval", async () => {
      const asked = await task();
      const again = await decide(asked, "rejected", "name the function better");
      expect(pending(again)).toHaveLength(1);
      const seen = await handed();
      expect(steps(seen)).toEqual([...BUILD, "read", "rework", "read"]);
      expect(seen[4]!.inputs.feedback).toContain("name the function better");
    });

    it("takes no rejection of the approval without a reason", async () => {
      const asked = await task();
      await expect(decide(asked, "rejected", "")).rejects.toThrow(/needs a comment/);
      expect(steps(await handed())).toEqual([...BUILD, "read"]);
    });

    it("reaches the gate's loop limit when rework changes nothing, and delivers nothing", async () => {
      const asked = await task({ STUB_BUILDS: "BADG", STUB_REWORK: "nothing" });
      expect(pending(asked).map((g) => g.id)).toEqual([expect.stringMatching(/^loop-gate_verdict-sent_back/)]);
      expect(count(asked, "step_outcome", "gate.run")).toBe(5);
      const r = await decide(asked, "rejected");
      expect(r.status).toBe("failed");
      expect(steps(await handed())).toEqual([...BUILD, "rework", "rework", "rework", "rework"]);
    });

    it.each([
      ["weaken", "changed since the tests author's commit: internal/a/parse_test.go"],
      ["leave-uncommitted", "uncommitted changes"],
    ])("the quality check rejects a rework that does this: %s", async (how, said) => {
      const asked = await task({ STUB_BUILDS: "BADG", STUB_REWORK: how });
      expect(pending(asked).map((g) => g.id)).toEqual([expect.stringMatching(/^loop-quality_verdict-sent_back/)]);
      expect(count(asked, "step_outcome", "gate.run")).toBe(1);
      expect(count(asked, "step_outcome", "review.read")).toBe(0);
      expect(String(asked.steps["quality.check"]!.outputs?.reason)).toContain(said);
    });

    it("ends blocked when rework reports blocked", async () => {
      const r = await task({ STUB_BUILDS: "BADG", STUB_REWORK: "blocked" });
      expect([r.status, r.gates.length]).toEqual(["completed", 0]);
      expect(runOutcomes(r).join(" ")).toContain("blocked");
      expect(steps(await handed())).toEqual([...BUILD, "rework"]);
    });

    it("ends blocked when the tests writer reports blocked, before anything is built", async () => {
      const r = await task({ STUB_WRITE: "blocked" });
      expect([r.status, r.gates.length]).toEqual(["completed", 0]);
      expect(runOutcomes(r).join(" ")).toContain("blocked");
      expect(steps(await handed())).toEqual(["write"]);
      expect(r.steps["units.pick"]!.attempts.length).toBe(0);
    });

    it("ends blocked when the unit loop stops, after the request", async () => {
      const r = await task({ STUB_WEAKENS_AT: "internal/a:Store.Put" });
      expect([r.status, r.gates.length]).toEqual(["completed", 0]);
      expect(runOutcomes(r).join(" ")).toContain("blocked");
      expect(steps(await handed())).toEqual([...BUILD, "request"]);
      expect(r.steps["quality.check"]!.attempts.length).toBe(0);
    });

    it("delivers nothing when HEAD moved after the gate passed", async () => {
      const asked = await task();
      git("commit", "-q", "--allow-empty", "-m", "T-020: after the gate");
      const r = await decide(asked, "approved");
      expect([r.status, outcome(r, "deliver.unchanged")]).toEqual(["failed", "failure"]);
      expect(steps(await handed())).toEqual([...BUILD, "read"]);
    });
  });

  /** The records the metrics after-task has written of this run. */
  async function recordsOf(r: Run): Promise<Array<Record<string, any>>> {
    const text = await readFile(path.join(process.env.STP_METRICS_STATE_DIR!, "records.jsonl"), "utf8");
    return text.trim().split("\n").map((line) => JSON.parse(line)).filter((record) => record.run === r.id);
  }

  describe("a task by its route", () => {
    const main = () => git("rev-parse", "refs/remotes/origin/main");
    let start = "";

    beforeAll(() => {
      start = main();
    });

    afterAll(() => {
      git("update-ref", "refs/remotes/origin/main", start);
      git("push", "-qf", "origin", `${start}:main`);
      git("reset", "-q", "--hard", start);
    });

    /** Runs route_task for T-020 on an origin/main whose plan gives it this role and these paths. */
    async function routed(role: string, paths: string[], stubs: Record<string, string> = {}): Promise<Run> {
      git("reset", "-q", "--hard", start);
      git("clean", "-qfdx", "--exclude=.paseo");
      const plan = path.join(dir, "tasks/tasks.toml");
      const text = await readFile(plan, "utf8");
      await writeFile(plan, text.replace('role = "implementer"', `role = "${role}"`).replace('paths = ["internal/a/"]', `paths = ${JSON.stringify(paths)}`));
      git("commit", "-q", "--allow-empty", "-a", "-m", "plan: this route");
      git("push", "-qf", "origin", "HEAD:main");
      git("fetch", "-q", "origin");
      await rm(log, { force: true });
      for (const name of ["STUB_WEAKENS_AT", "STUB_BUILDS", "STUB_REWORK", "STUB_REVIEW", "STUB_WRITE", "STUB_NOISY"]) delete process.env[name];
      Object.assign(process.env, stubs);
      return real("route_task", { task_id: "T-020" });
    }
    const steps = (seen: Array<{ step: string }>) => seen.map((s) => s.step);
    const outputs = (r: Run) => (r as Run & { outputs: Record<string, string> }).outputs;

    it("without Go: one implementation step, then quality, gate, review, a person and the delivery", async () => {
      const asked = await routed("implementer", ["docs/"]);
      const base = main();
      expect([asked.status, outcome(asked, "route"), outcome(asked, "plain.quality"), outcome(asked, "plain.gate.run")]).toEqual(["waiting_gate", "without_go", "passed", "passed"]);
      const r = await decide(asked, "approved");
      const passed = git("rev-parse", "HEAD");
      expect(r.status).toBe("completed");
      const seen = await handed();
      expect(steps(seen)).toEqual(["build", "read", "open_pr"]);
      expect(seen[0]!.inputs).toEqual({ task_id: "T-020", base_commit: base, feedback: "none" });
      // Nothing of the other route ran.
      expect(r.history.filter((e) => e.type === "step_started" && e.stepId?.startsWith("task."))).toEqual([]);
      expect(outputs(r)).toEqual({ without_go_pr_url: "stub:no-pull-request", without_go_commit: passed });
      const records = await recordsOf(r);
      expect(records).toHaveLength(1);
      expect(records[0]).toMatchObject({ workflow: "task", pull_request: true, attempts: { spec_checks: 0, unit_attempts: 0, quality_runs: 1, gate_runs: 1, review_runs: 1 } });
    });

    it("with Go: the steps of task and no other", async () => {
      const asked = await routed("implementer", ["internal/a/"]);
      expect([asked.status, outcome(asked, "route"), outcome(asked, "task.quality.check"), outcome(asked, "task.gate.run")]).toEqual(["waiting_gate", "go", "passed", "passed"]);
      const r = await decide(asked, "approved");
      expect(r.status).toBe("completed");
      expect(steps(await handed())).toEqual(["write", "implement", "implement", "read", "open_pr"]);
      expect(r.history.filter((e) => e.type === "step_started" && e.stepId?.startsWith("plain."))).toEqual([]);
      expect(outputs(r)).toEqual({ pr_url: "stub:no-pull-request", commit: git("rev-parse", "HEAD") });
      expect((await recordsOf(r))[0]).toMatchObject({ pull_request: true, attempts: { review_runs: 1 } });
    });

    it("without Go: a Go file goes back to the same step, with the reason", async () => {
      const asked = await routed("implementer", ["docs/"], { STUB_BUILDS: "go" });
      expect([asked.status, count(asked, "goto", "plain.quality_verdict")]).toEqual(["waiting_gate", 1]);
      const seen = await handed();
      expect(steps(seen)).toEqual(["build", "build", "read"]);
      expect(seen[1]!.inputs.feedback).toContain("the change touches Go files: docs/tool.go");
    });

    it("without Go: the review's findings go back to the same step, and every check runs again", async () => {
      const asked = await routed("implementer", ["docs/"], { STUB_REVIEW: "changes_requested,approved" });
      expect([asked.status, count(asked, "step_outcome", "plain.quality"), count(asked, "step_outcome", "plain.gate.run")]).toEqual(["waiting_gate", 2, 2]);
      expect(steps(await handed())).toEqual(["build", "read", "build", "read"]);
    });

    it("without Go: ends blocked, with no pull request on record, when the implementer reports blocked", async () => {
      const r = await routed("implementer", ["docs/"], { STUB_BUILDS: "blocked" });
      expect([r.status, r.gates.length]).toEqual(["completed", 0]);
      expect(runOutcomes(r).join(" ")).toContain("blocked");
      expect(steps(await handed())).toEqual(["build"]);
      expect((await recordsOf(r))[0]).toMatchObject({ pull_request: false });
    });

    it.each([["lead", ["Makefile"]], ["lead", ["internal/a/"]], ["infra", ["docs/"]]])("builds nothing for a task of role %s with the paths %j", async (role, paths) => {
      const r = await routed(role, paths);
      expect([r.status, outcome(r, "route")]).toEqual(["completed", "left"]);
      expect(runOutcomes(r).join(" ")).toContain("blocked");
      await expect(readFile(log, "utf8")).rejects.toThrow(/ENOENT/);
    });

    it("fails the run of an implementer's task that claims the Makefile", async () => {
      const r = await routed("implementer", ["Makefile"]);
      expect([r.status, outcome(r, "route")]).toEqual(["failed", "failure"]);
      await expect(readFile(log, "utf8")).rejects.toThrow(/ENOENT/);
    });
  });

  describe("what a run of task records", () => {
    let start = "";

    beforeAll(() => {
      start = git("rev-parse", "refs/remotes/origin/main");
    });

    async function task(stubs: Record<string, string> = {}): Promise<Run> {
      git("reset", "-q", "--hard", start);
      git("clean", "-qfdx", "--exclude=.paseo");
      await rm(log, { force: true });
      for (const name of ["STUB_WEAKENS_AT", "STUB_BUILDS", "STUB_REWORK", "STUB_REVIEW", "STUB_WRITE", "STUB_NOISY"]) delete process.env[name];
      Object.assign(process.env, stubs);
      return real("task", { task_id: "T-020" });
    }

    it("records a run that opened a pull request: its attempts and its mutation score", async () => {
      const asked = await task({ STUB_BUILDS: "BADG", STUB_REVIEW: "changes_requested,approved" });
      const r = await decide(asked, "approved");
      expect([r.status, r.after?.metrics?.status, outcome(r, "metrics.record")]).toEqual(["completed", "completed", "recorded"]);
      const records = await recordsOf(r);
      expect(records).toHaveLength(1);
      expect(records[0]).toMatchObject({
        task: "T-020",
        workflow: "task",
        run_status: "completed",
        pull_request: true,
        attempts: {
          spec_checks: 1,
          units: { "internal/a:Parse": 1, "internal/a:Store.Put": 1 },
          unit_attempts: 2,
          rework: 2,
          quality_runs: 3,
          gate_runs: 3,
          review_runs: 2,
        },
        // The stand-in gate reaches no repeat step: nothing looked for a flake.
        flakes: { count: null, tests: [] },
        mutation: { killed: 9, total: 10, percent: 90 },
        escapes: { this_run: [], on_record_for_task: expect.any(Number) },
      });
    });

    it("records a run that ended blocked, without a pull request", async () => {
      const r = await task({ STUB_WRITE: "blocked" });
      expect([r.status, r.after?.metrics?.status]).toEqual(["completed", "completed"]);
      expect(await recordsOf(r)).toMatchObject([{ run_status: "completed", pull_request: false, mutation: null, attempts: { spec_checks: 0, gate_runs: 0 } }]);
    });

    it("records a run that failed, and leaves it failed", async () => {
      const asked = await task({ STUB_BUILDS: "BADG", STUB_REWORK: "nothing" });
      const r = await decide(asked, "rejected");
      expect([r.status, r.after?.metrics?.status]).toEqual(["failed", "completed"]);
      expect(await recordsOf(r)).toMatchObject([{ run_status: "failed", pull_request: false, attempts: { gate_runs: 5, rework: 4 } }]);
    });

    it("does not change how a run ended when the record cannot be written", async () => {
      const asked = await task();
      // Broken only once every judging step has recorded: the approval is open.
      const records = path.join(process.env.STP_METRICS_STATE_DIR!, "records.jsonl");
      const kept = await readFile(records, "utf8");
      await rm(records);
      await mkdir(records);
      try {
        const r = await decide(asked, "approved");
        expect([r.status, r.after?.metrics?.status, outcome(r, "metrics.record")]).toEqual(["completed", "failed", "failure"]);
      } finally {
        await rm(records, { recursive: true });
        await writeFile(records, kept, { mode: 0o600 });
      }
    });
  });

  describe("the escape_fix playbook", () => {
    let before = "";
    let merged = "";

    beforeAll(() => {
      before = git("rev-parse", "refs/remotes/origin/main");
      git("reset", "-q", "--hard", before);
      git("clean", "-qfdx", "--exclude=.paseo");
      git("commit", "-q", "--allow-empty", "-m", "T-020: merged");
      merged = git("rev-parse", "HEAD");
      git("push", "-q", "origin", "HEAD:main");
      git("fetch", "-q", "origin");
    });

    afterAll(() => {
      git("push", "-q", "--force", "origin", `${before}:main`);
      git("fetch", "-q", "origin");
    });

    const INPUTS = { task_id: "T-020", escape_id: "lost-page", found_level: "L5", defect: "a page was lost" };

    async function fix(stubs: Record<string, string> = {}): Promise<Run> {
      git("reset", "-q", "--hard", merged);
      git("clean", "-qfdx", "--exclude=.paseo");
      await rm(log, { force: true });
      for (const name of ["STUB_TEST", "STUB_FIX", "STUB_BUILDS", "STUB_REVIEW", "STUB_NOISY"]) delete process.env[name];
      Object.assign(process.env, stubs);
      return real("escape_fix", INPUTS);
    }
    const steps = (seen: Array<{ step: string }>) => seen.map((s) => s.step);

    it("writes the test, sees it fail, then fixes, checks and delivers, and records the escape", async () => {
      const asked = await fix();
      expect([pending(asked).length, outcome(asked, "red"), outcome(asked, "proof"), outcome(asked, "quality"), outcome(asked, "gate.run")]).toEqual([1, "red", "proven", "passed", "passed"]);
      const passed = git("rev-parse", "HEAD");
      const r = await decide(asked, "approved");
      expect([r.status, outcome(r, "deliver.unchanged")]).toEqual(["completed", "unchanged"]);
      const seen = await handed();
      expect(steps(seen)).toEqual(["test", "fix", "read", "open_pr"]);
      const testCommit = git("rev-parse", "HEAD~1");
      expect(seen[1]!.inputs).toMatchObject({ test_commit: testCommit, tests: "internal/a:TestEscape" });
      expect(seen.at(-1)!.inputs).toEqual({ task_id: "T-020", commit: passed });
      // The test came first, as a commit of its own that holds no fix.
      expect(git("diff", "--name-only", merged, testCommit)).toBe("internal/a/escape_test.go");
      expect(await recordsOf(r)).toMatchObject([{
        workflow: "escape_fix",
        task: "T-020",
        pull_request: true,
        attempts: { red_checks: 1, fix_runs: 1, rework: 0, proof_runs: 1, quality_runs: 1, gate_runs: 1, review_runs: 1 },
        mutation: { killed: 9, total: 10 },
        escapes: { this_run: [{ id: "lost-page", found_level: "L5", lower_level_test: "proven" }], on_record_for_task: 1 },
      }]);
    });

    it("sends a test that passes on base back to the tests writer, before any fix", async () => {
      const asked = await fix({ STUB_TEST: "passes-first" });
      expect([pending(asked).length, count(asked, "goto", "red")]).toEqual([1, 1]);
      const seen = await handed();
      expect(steps(seen)).toEqual(["test", "test", "fix", "read"]);
      expect(seen[1]!.feedback).toContain("verify-red: base: 1 finding(s)");
    });

    it("starts no fix while no test is red", async () => {
      const r = await fix({ STUB_TEST: "blocked" });
      expect([r.status, r.gates.length]).toEqual(["completed", 0]);
      expect(runOutcomes(r).join(" ")).toContain("blocked");
      expect(steps(await handed())).toEqual(["test"]);
      expect(r.steps.red!.attempts.length).toBe(0);
      expect(await recordsOf(r)).toMatchObject([{ pull_request: false, escapes: { this_run: [{ lower_level_test: "none" }] } }]);
    });

    it("sends a fix that leaves the test failing back to the implementer", async () => {
      const asked = await fix({ STUB_FIX: "nothing-first" });
      expect([pending(asked).length, count(asked, "goto", "proof"), count(asked, "step_outcome", "gate.run")]).toEqual([1, 1, 1]);
      const seen = await handed();
      expect(steps(seen)).toEqual(["test", "fix", "fix", "read"]);
      expect(seen[1]!.inputs.feedback).toBe("none");
      expect(seen[2]!.inputs.feedback).toContain("make verify-red BASE=origin/main did not pass");
      const r = await decide(asked, "approved");
      expect(await recordsOf(r)).toMatchObject([{ attempts: { fix_runs: 2, rework: 1, proof_runs: 2 } }]);
    });

    it("asks a person at the proof's loop limit, and checks nothing else", async () => {
      const asked = await fix({ STUB_FIX: "nothing" });
      expect(pending(asked).map((g) => g.id)).toEqual([expect.stringMatching(/^loop-proof-sent_back/)]);
      expect(count(asked, "step_outcome", "proof")).toBe(5);
      expect(asked.steps.quality!.attempts.length).toBe(0);
      const r = await decide(asked, "rejected");
      expect(r.status).toBe("failed");
      expect(await recordsOf(r)).toMatchObject([{ run_status: "failed", attempts: { fix_runs: 5, rework: 4, proof_runs: 5 }, escapes: { this_run: [{ lower_level_test: "red" }] } }]);
    });

    it.each([
      ["BADQ", "quality_verdict", "make verify-quality BASE=origin/main did not pass"],
      ["BADG", "gate_verdict", "scripts/gate.sh T-020 origin/main did not pass"],
    ])("sends a rejection by the checks (%s) back to the implementer", async (marker, at, said) => {
      const asked = await fix({ STUB_BUILDS: marker });
      expect([pending(asked).length, outcome(asked, at), count(asked, "goto", at), count(asked, "step_outcome", "proof")]).toEqual([1, "passed", 1, 2]);
      const seen = await handed();
      expect(steps(seen)).toEqual(["test", "fix", "fix", "read"]);
      expect(seen[2]!.inputs.feedback).toContain(said);
      const r = await decide(asked, "approved");
      expect(await recordsOf(r)).toMatchObject([{ attempts: { fix_runs: 2, rework: 1, proof_runs: 2 } }]);
    });

    it("sends the reviewer's findings and a person's reason back to the implementer", async () => {
      const asked = await fix({ STUB_REVIEW: "changes_requested,approved" });
      const again = await decide(asked, "rejected", "name the page");
      expect(pending(again)).toHaveLength(1);
      const seen = await handed();
      expect(steps(seen)).toEqual(["test", "fix", "read", "fix", "read", "fix", "read"]);
      expect(seen[3]!.inputs.feedback).toContain("a.go:1 stub finding");
      expect(seen[5]!.inputs.feedback).toContain("name the page");
      const r = await decide(again, "approved");
      expect(await recordsOf(r)).toMatchObject([{ attempts: { fix_runs: 3, rework: 2, review_runs: 3 } }]);
    });

    it("ends blocked when the implementer is, with the escape still on record", async () => {
      const r = await fix({ STUB_FIX: "blocked" });
      expect([r.status, r.gates.length]).toEqual(["completed", 0]);
      expect(runOutcomes(r).join(" ")).toContain("blocked");
      expect(await recordsOf(r)).toMatchObject([{ pull_request: false, attempts: { fix_runs: 1, rework: 0, proof_runs: 0 }, escapes: { this_run: [{ lower_level_test: "red" }] } }]);
    });

    it("refuses a task that is not merged, before any agent", async () => {
      git("push", "-q", "--force", "origin", `${before}:main`);
      try {
        const r = await fix();
        expect([r.status, outcome(r, "open")]).toEqual(["completed", "refused"]);
        expect(runOutcomes(r).join(" ")).toContain("blocked");
        await expect(readFile(log, "utf8")).rejects.toThrow();
        expect(await recordsOf(r)).toMatchObject([{ pull_request: false, escapes: { this_run: [] } }]);
      } finally {
        git("push", "-q", "--force", "origin", `${merged}:main`);
        git("fetch", "-q", "origin");
      }
    });
  });
});

describe("the escape_fix playbook as written", () => {
  const escape = () => entries.get("escape_fix")!.playbook!;
  const step = (id: string) => escape().steps.find((s) => s.id === id)!;
  const sources = (id: string) => Object.fromEntries(Object.entries(step(id).inputs).map(([name, input]) => [name, input.source]));

  it("runs the test, the red check, the fix and the proof in that order, then the checks of task", () => {
    expect(JSON.stringify(escape().isolation)).toContain("worktree");
    const order = ["open", "test", "red", "sent_back", "fix", "proof", "quality", "quality_verdict", "gate.run", "gate_verdict", "review.read", "review_verdict", "approve", "deliver.unchanged", "deliver.open_pr"];
    expect(escape().steps.map((s) => s.id)).toEqual([...order, "metrics.record"]);
    expect(order.slice(1).map((id) => step(id).needs)).toEqual(order.slice(0, -1).map((id) => [id]));
    expect(escape().steps.filter((s) => s.role).map((s) => [s.id, s.role])).toEqual([["test", "regression-tests-writer"], ["fix", "implementer"], ["review.read", "reviewer"], ["deliver.open_pr", "integrator"]]);
  });

  it("hands the proof, the checks and the record what came before them", () => {
    const red = "{{ steps.red.outputs.test_commit }}";
    expect(sources("fix")).toMatchObject({ test_commit: red, feedback: "{{ steps.sent_back.outputs.feedback }}" });
    expect(step("fix").prompt).toContain("Feedback: {{ inputs.feedback }}");
    expect(sources("proof")).toMatchObject({ test_commit: red, tests: "{{ steps.red.outputs.tests }}" });
    expect(sources("quality")).toEqual({ task_id: TASK_ID, spec_commit: red, unit_spec: "none" });
    expect(sources("gate.run")).toEqual({ task_id: TASK_ID, checked_commit: "{{ steps.quality.outputs.commit }}" });
    expect(sources("metrics.record")).toEqual({ task_id: TASK_ID, workflow: "escape_fix", run_status: "{{ run.status }}", pr_url: "{{ run.outputs.pr_url }}" });
    const task = entries.get("task")!.playbook!.steps.find((s) => s.id === "metrics.record")!;
    expect(task.inputs.workflow!.source).toBe("task");
  });

  it("tells the fix what it may not change", () => {
    for (const text of [
      "Change no file that commit added except your request file",
      "nothing under .paseo/, scripts/, tools/ or deploy/dev/, nor the Makefile or go.work",
      "no _test.go file or testdata file that is there at that commit",
      "not go.mod, go.sum or vendor/",
      "You may add new test files",
    ]) expect(step("fix").prompt).toContain(text);
  });

  it.each(["open", "red", "sent_back", "proof", "quality", "quality_verdict", "gate.run", "gate_verdict", "review_verdict", "deliver.unchanged"])("reads no verdict into an unread report of %s", (id) => {
    expect(step(id).outcomes[0]).toBe("no_verdict");
    expect((step(id).on as Record<string, unknown>).no_verdict).toMatchObject({ kind: "fail" });
  });

  it("limits every way back", () => {
    for (const [id, on, target, maxLoops] of [["red", "rejected", "test", 2], ["proof", "rejected", "sent_back", 4], ["quality_verdict", "rejected", "sent_back", 4], ["gate_verdict", "rejected", "sent_back", 4], ["review_verdict", "rejected", "sent_back", 3]] as const) {
      expect((step(id).on as Record<string, unknown>)[on]).toMatchObject({ kind: "goto", target, maxLoops });
    }
    expect((step("approve").on as Record<string, unknown>).rejected).toMatchObject({ kind: "goto", target: "sent_back" });
  });
});

describe("the toy task", () => {
  it("runs spec_tests then units: sent back once, then each function until it is finished", async () => {
    const r = await run("toy_spec_units", { units: "parse:1,verify:3" });
    expect([r.status, r.gates.length]).toEqual(["completed", 0]);
    expect(count(r, "step_outcome", "spec.write")).toBe(2);
    expect(count(r, "step_outcome", "build.implement")).toBe(4);
    expect(count(r, "step_outcome", "build.pick")).toBe(5);
    expect(outcome(r, "build.pick")).toBe("empty");
    expect(r.steps["build.request"].attempts.length).toBe(0);
    expect(runOutcomes(r)).toEqual([]);
  });

  it("stops at D-30's fifth attempt, files a request and ends blocked, with no gate", async () => {
    const r = await run("toy_units", { units: "parse:1,verify:6,never:1" });
    expect([r.status, r.gates.length]).toEqual(["completed", 0]);
    expect(count(r, "step_outcome", "implement")).toBe(6);
    expect(outcome(r, "pick")).toBe("stop");
    expect(String(r.steps.pick.outputs?.reason)).toContain("D-30: verify is not finished after 5 attempts");
    expect(count(r, "step_outcome", "request")).toBe(1);
    expect(runOutcomes(r)).toEqual([expect.stringMatching(/^request blocked/)]);
  });

  it("passes the blocked outcome of the units block up to the run", async () => {
    const r = await run("toy_spec_units", { units: "verify:6" });
    expect([r.status, r.gates.length]).toEqual(["completed", 0]);
    expect(count(r, "step_outcome", "build.implement")).toBe(5);
    expect(runOutcomes(r).join(" ")).toContain("blocked");
  });

  it("never reaches the backstop: 20 functions, 100 attempts, then the stop", async () => {
    const units = [...Array.from({ length: 19 }, (_, i) => `u${i}:5`), "last:6"].join(",");
    const r = await run("toy_units", { units });
    expect([r.status, r.gates.length]).toEqual(["completed", 0]);
    expect(count(r, "step_outcome", "implement")).toBe(100);
    expect(outcome(r, "pick")).toBe("stop");
  });
});

/** Stands in for npm, node and make as the harness scripts call them. */
const STAND_IN = `#!/usr/bin/env python3
import json, os, pathlib, sys
name = pathlib.Path(sys.argv[0]).name
if os.environ.get("STUB_FAILS") == name:
    sys.exit(1)
if name == "node":
    root = pathlib.Path(sys.argv[3])
    files = len(list((root / ".paseo/plugins/playbooks").glob("*.yaml")))
    print(json.dumps({"valid": True, "playbooks": files, "errors": 0}))
if name == "make":
    print("gate-selftest-check: PASS: stand-in")
    print("gate-selftest: 31 of 31 case(s): 31 pass, 0 pending, 0 fail")
`;

describe("the harness playbook", () => {
  const saved = { ...process.env };
  let dir = "";
  const folder = () => path.join(dir, ".paseo/plugins/playbooks");
  const git = (cwd: string, ...args: string[]) => execFileSync("git", args, { cwd, encoding: "utf8" }).trim();

  beforeAll(async () => {
    Object.assign(process.env, {
      GIT_CONFIG_NOSYSTEM: "1",
      GIT_CONFIG_GLOBAL: "/dev/null",
      GIT_AUTHOR_NAME: "t",
      GIT_AUTHOR_EMAIL: "t@invalid",
      GIT_COMMITTER_NAME: "t",
      GIT_COMMITTER_EMAIL: "t@invalid",
    });
    // A local repository stands in for the plugin's.
    const plugin = path.join(scratch, "harness-plugin");
    await mkdir(plugin);
    await writeFile(path.join(plugin, "loader"), "stand-in\n");
    git(plugin, "init", "-q", "-b", "main");
    git(plugin, "add", "-A");
    git(plugin, "commit", "-q", "-m", "start");

    dir = path.join(scratch, "harness-repo");
    await cp(path.join(repo, ".paseo/plugins/playbooks"), folder(), {
      recursive: true,
      filter: (from) => !["node_modules", "__pycache__"].includes(path.basename(from)),
    });
    await writeFile(path.join(folder(), "validate/pin.json"), JSON.stringify({ repository: `file://${plugin}`, commit: git(plugin, "rev-parse", "HEAD") }));
    await writeFile(path.join(dir, "Makefile"), "");
    for (const name of ["npm", "node", "make"]) {
      const file = path.join(scratch, "harness-bin", name);
      await mkdir(path.dirname(file), { recursive: true });
      await writeFile(file, STAND_IN);
      await chmod(file, 0o755);
    }
    process.env.PATH = `${path.join(scratch, "harness-bin")}${path.delimiter}${saved.PATH}`;
    git(dir, "init", "-q", "-b", "main");
    git(dir, "add", "-A");
    git(dir, "commit", "-q", "-m", "start");
  });

  afterAll(() => {
    for (const name of Object.keys(process.env)) if (!(name in saved)) delete process.env[name];
    Object.assign(process.env, saved);
  });

  const harness = () => run("harness", {}, { playbook: entries.get("harness")!.playbook!, dir });

  it("is two script steps and no agent, ending pass or fail", () => {
    const playbook = entries.get("harness")!.playbook!;
    expect(playbook.outcomes).toEqual(["pass", "fail"]);
    expect(playbook.managerMode).toBe("none");
    expect(playbook.steps.map((s) => [s.id, s.role, s.needs])).toEqual([
      ["validate", undefined, []],
      ["selftest", undefined, ["validate"]],
    ]);
  });

  it("ends pass when the playbooks are valid and the self-test passes", async () => {
    const r = await harness();
    expect([r.status, r.gates.length, outcome(r, "validate"), outcome(r, "selftest")]).toEqual(["completed", 0, "passed", "passed"]);
    expect(runOutcomes(r)).toEqual([expect.stringMatching(/^selftest .*\bpass\b/)]);
  });

  it.each(["npm", "node"])("ends fail, and runs no self-test, when %s fails in validate", async (program) => {
    process.env.STUB_FAILS = program;
    const r = await harness().finally(() => delete process.env.STUB_FAILS);
    expect([r.status, r.gates.length, outcome(r, "validate"), r.steps.selftest!.attempts.length]).toEqual(["completed", 0, "failure", 0]);
    expect(runOutcomes(r)).toEqual([expect.stringMatching(/^validate .*\bfail\b/)]);
  });

  it("ends fail when the self-test fails", async () => {
    process.env.STUB_FAILS = "make";
    const r = await harness().finally(() => delete process.env.STUB_FAILS);
    expect([r.status, r.gates.length, outcome(r, "selftest"), count(r, "step_outcome", "selftest")]).toEqual(["completed", 0, "failure", 1]);
    expect(runOutcomes(r)).toEqual([expect.stringMatching(/^selftest .*\bfail\b/)]);
  });

  it.each([
    ["validate-playbooks", "validate", "exit 0"],
    ["validate-playbooks", "validate", `echo '{"outcome": "success"}'`],
    ["validate-playbooks", "validate", `echo '{"outcome": "pass"}'`],
    ["harness-selftest", "selftest", "exit 0"],
    ["harness-selftest", "selftest", `echo '{"outcome": "success"}'`],
    ["harness-selftest", "selftest", `echo '{"outcome": "passed"}'; exit 1`],
  ])("never ends pass when %s of step %s only does: %s", async (script, step, body) => {
    const file = path.join(folder(), "scripts", script);
    const real = await readFile(file);
    await writeFile(file, `#!/bin/sh\n${body}\n`);
    const r = await harness().finally(() => writeFile(file, real));
    expect([r.status, r.gates.length]).toEqual(["completed", 0]);
    expect(runOutcomes(r)).toEqual([expect.stringMatching(new RegExp(`^${step} .*\\bfail\\b`))]);
  });

  it("cannot be used as a block without a route for fail", async () => {
    const probe = path.join(scratch, "probe");
    await cp(folder(), path.join(probe, ".paseo/plugins/playbooks"), { recursive: true });
    const write = (name: string, on: string) => writeFile(path.join(probe, `.paseo/plugins/playbooks/${name}.yaml`), `title: p\nsteps:\n  - id: check\n    playbook: { name: harness }\n${on}`);
    await write("probe_unrouted", "");
    await write("probe_routed", "    on: { fail: fail }\n");
    const found = new Map((await loadPlaybooks(probe)).entries.map((entry) => [entry.id, entry.errors]));
    expect(found.get("probe_routed")).toEqual([]);
    expect(found.get("probe_unrouted")!.join(" ")).toContain('outcome "fail" of playbook "harness" needs an `on` entry');
  });
});

describe("validate.mjs, with the plugin's own loader", () => {
  const FOLDER = ".paseo/plugins/playbooks";
  let work = "";
  let copies = 0;

  beforeAll(async () => {
    work = path.join(scratch, "validator");
    for (const name of ["server", "shared", "package.json", "tsconfig.json"]) await cp(path.join(checkout, name), path.join(work, "plugin", name), { recursive: true });
    // The packages of validate/package-lock.json, from what is installed here.
    await mkdir(path.join(work, "node_modules"));
    const local = process.env.SPIKE_NODE_MODULES!;
    for (const [name, from] of [["esbuild", local], ["@esbuild", local], ["zod", local], ["yaml", path.join(checkout, "node_modules")]]) {
      await symlink(path.join(from!, name!), path.join(work, "node_modules", name!));
    }
  });

  const validate = (root: string) => {
    const out = spawnSync(process.execPath, [path.join(repo, FOLDER, "validate/validate.mjs"), path.join(work, "plugin"), root, work], { encoding: "utf8" });
    return { status: out.status, said: out.stdout + out.stderr, last: out.stdout.trimEnd().split("\n").at(-1)! };
  };
  const files = async (root: string) => (await readdir(path.join(root, FOLDER))).filter((name) => name.endsWith(".yaml")).length;

  it("finds every playbook of this repository valid", async () => {
    const out = validate(repo);
    expect(out.status, out.said).toBe(0);
    expect(JSON.parse(out.last)).toEqual({ valid: true, playbooks: await files(repo), errors: 0 });
  });

  const copy = async () => {
    const root = path.join(scratch, `broken-${++copies}`);
    await cp(path.join(repo, ".paseo"), path.join(root, ".paseo"), {
      recursive: true,
      filter: (from) => !["node_modules", "__pycache__"].includes(path.basename(from)),
    });
    return root;
  };
  const edit = async (root: string, name: string, from: string, to: string) => {
    const file = path.join(root, FOLDER, name);
    const text = await readFile(file, "utf8");
    expect(text).toContain(from);
    await writeFile(file, text.replace(from, to));
  };
  const add = async (root: string, name: string, text: string) => {
    await mkdir(path.dirname(path.join(root, name)), { recursive: true });
    await writeFile(path.join(root, name), text);
  };

  it.each<[string, (root: string) => Promise<unknown>, string]>([
    ["a file that is not YAML", (r) => add(r, `${FOLDER}/bad.yaml`, "title: [\n"), "bad.yaml"],
    ["an unknown key under a step's script", (r) => edit(r, "harness.yaml", "run: harness-selftest", "run: harness-selftest, pol: 1m"), 'Unrecognized key: "pol"'],
    ["a needed step that is not there", (r) => edit(r, "harness.yaml", "needs: [validate]", "needs: [validat]"), 'needs unknown step "validat"'],
    ["a script that is not there", (r) => edit(r, "harness.yaml", "run: harness-selftest", "run: absent"), "scripts/absent not found"],
    ["a script that is not executable", (r) => chmod(path.join(r, FOLDER, "scripts/harness-selftest"), 0o644), "not executable"],
    ["an outcome with no route", (r) => edit(r, "harness.yaml", "      passed: { end: pass }\n", ""), 'outcome "passed" needs an `on` entry'],
    ["an end that is no outcome", (r) => edit(r, "harness.yaml", "passed: { end: pass }", "passed: { end: green }"), '"green" is not an outcome'],
    ["a sub-playbook that is not there", (r) => add(r, `${FOLDER}/bad.yaml`, "title: b\nsteps:\n  - id: a\n    playbook: { name: absent }\n"), "absent"],
    ["a role that is not there", (r) => rm(path.join(r, FOLDER, "roles/implementer"), { recursive: true }), "implementer"],
    ["a broken file in the legacy folder", (r) => add(r, ".paseo/playbooks/old.yaml", "steps: 1\n"), ".paseo/playbooks/old.yaml"],
    ["a broken file in a profile no project turned on", (r) => add(r, `${FOLDER}/profiles/extra/bad.yaml`, "steps: 1\n"), "profiles/extra/bad.yaml"],
    ["a folder without playbooks", async (r) => { for (const name of await readdir(path.join(r, FOLDER))) if (name.endsWith(".yaml")) await rm(path.join(r, FOLDER, name)); }, "no playbook files"],
    ["no playbooks folder", (r) => rm(path.join(r, ".paseo"), { recursive: true }), "no playbook files"],
  ])("rejects %s", async (_, breakIt, said) => {
    const root = await copy();
    await breakIt(root);
    const out = validate(root);
    expect(out.status, out.said).toBe(1);
    expect(JSON.parse(out.last).valid).toBe(false);
    expect(out.said).toContain(said);
  });

  // Loaders of other versions of the plugin, as far as validate.mjs reads them:
  // a stand-in gives one empty playbook the answer it is built to give.
  const answering = async (answer: string) => {
    const root = path.join(scratch, `other-loader-${++copies}`);
    await add(root, `${FOLDER}/one.yaml`, "");
    await add(work, `${path.basename(root)}/server/loader.ts`, `
      export async function loadPlaybooks(repository: string, options: { includeGlobal?: boolean } = {}) {
        const entries = [{ file: "${FOLDER}/one.yaml", errors: [], playbook: {} }];
        const answer = { entries, profiles: [], diagnostics: [], ${answer} };
        // As later versions: the daemon's own library is read unless told not to.
        if (options.includeGlobal !== false) entries.push({ file: "@global/g.yaml", errors: ["@global/g.yaml: read the daemon's library"], playbook: {} });
        return answer;
      }
    `);
    const out = spawnSync(process.execPath, [path.join(repo, FOLDER, "validate/validate.mjs"), path.join(work, path.basename(root)), root, work], { encoding: "utf8" });
    return { status: out.status, said: out.stdout + out.stderr };
  };

  it.each(["project_manager", "sidekick"])("reads the errors of the manager a loader calls %s", async (name) => {
    const without = await answering(`${name}: { configured: false, errors: ["unused"] }`);
    expect(without.status, without.said).toBe(0);
    const broken = await answering(`${name}: { configured: true, errors: ["manager.yaml: broken"] }`);
    expect(broken.status, broken.said).toBe(1);
    expect(broken.said).toContain("error: manager.yaml: broken");
  });

  it("calls nothing valid when the loader reports on no manager", async () => {
    const out = await answering("renamed: { configured: true, errors: [] }");
    expect(out.status, out.said).toBe(1);
    expect(out.said).toContain("does not know this version of the plugin");
  });

  // What the plugin's loader, and so its validate_playbooks tool, does not see.
  it.each([
    ["a playbook key", "hidden: true", "hidden: true\nnonsense: 1"],
    ["a misspelt step key", "timeout: 3h", "timout: 3h"],
  ])("accepts %s the loader does not know", async (_, from, to) => {
    const root = await copy();
    await edit(root, "harness.yaml", from, to);
    const out = validate(root);
    expect(out.status, out.said).toBe(0);
  });
});

/** Stands in for npm, node and make as the factory's scripts call them. */
const FACTORY_TOOLS = `#!/usr/bin/env python3
import json, os, pathlib, subprocess, sys
name = pathlib.Path(sys.argv[0]).name
target = next((a for a in sys.argv[1:] if a.startswith(("verify", "gate-selftest"))), "")
if name == "make":
    tracked = subprocess.run(["git", "ls-files", "internal"], capture_output=True, text=True).stdout.split()
    with open(os.environ["FACTORY_LOG"], "a") as log:
        log.write(json.dumps({"made": target, "tracked": tracked}) + "\\n")
if os.environ.get("STUB_FAILS") in (name, target):
    sys.exit(1)
if name == "node":
    files = len(list((pathlib.Path(sys.argv[3]) / ".paseo/plugins/playbooks").glob("*.yaml")))
    print(json.dumps({"valid": True, "playbooks": files, "errors": 0}))
if target == "gate-selftest":
    print("gate-selftest-check: PASS: stand-in")
    print("gate-selftest: 31 of 31 case(s): 31 pass, 0 pending, 0 fail")
`;

/** Stands in for the task playbook: its inputs, outcomes and outputs, and two script steps. */
const STUB_TASK = `title: Stand-in for task
manager: { mode: none }
outcomes: [success, blocked]
inputs:
  task_id: { type: string, required: true }
outputs:
  pr_url: { type: string, value: "{{ steps.open.outputs.pr_url }}" }
  commit: { type: string, value: "{{ steps.gate.outputs.commit }}" }
steps:
  - id: gate
    script: { run: stub-task }
    inputs: [task_id]
    outputs: { commit: { type: string } }
    outcomes: [passed, blocked]
    on:
      blocked: { end: blocked }
  - id: open
    needs: [gate]
    script: { run: stub-task }
    inputs: [task_id]
    outputs: { pr_url: { type: string } }
`;

/** Pushes one commit for its task from a clone of its own, as STUB_TASKS says: pr (default), blocked, fail or conflict. */
const STUB_TASK_SCRIPT = `#!/usr/bin/env python3
import json, os, pathlib, subprocess, sys, tempfile
# Run as a block of route_task, a step's id has the block's before it.
task, step = os.environ["PLAYBOOK_INPUT_TASK_ID"], os.environ["PLAYBOOK_STEP_ID"].rpartition(".")[2]
mode = json.loads(os.environ.get("STUB_TASKS", "{}")).get(task, "pr")
if step == "open":
    print(json.dumps({"outputs": {"pr_url": "https://example.invalid/pr/" + task}}))
    sys.exit(0)
with open(os.environ["FACTORY_LOG"], "a") as log:
    log.write(json.dumps({"task": task}) + "\\n")
if mode == "fail":
    sys.exit(1)
origin = subprocess.run(["git", "remote", "get-url", "origin"], check=True, capture_output=True, text=True).stdout.strip()
clone = tempfile.mkdtemp(dir=os.environ["FACTORY_SCRATCH"])
def git(*args):
    return subprocess.run(["git", "-C", clone, *args], check=True, capture_output=True, text=True).stdout.strip()
subprocess.run(["git", "clone", "-q", origin, clone], check=True, capture_output=True)
path = pathlib.Path(clone) / ("internal/shared.txt" if mode == "conflict" else f"internal/{task.lower()}/code.go")
path.parent.mkdir(parents=True, exist_ok=True)
path.write_text(task + "\\n")
git("add", "-A")
git("commit", "-q", "-m", task + ": stub")
git("push", "-q", "origin", "HEAD:refs/heads/pr/" + task)
print(json.dumps({"outcome": "blocked" if mode == "blocked" else "passed", "outputs": {"commit": git("rev-parse", "HEAD")}}))
`;

describe("the factory playbook", () => {
  const factory = () => entries.get("factory")!.playbook!;
  const STEPS = ["harness.validate", "harness.selftest", "plan", "build", "integrate"];

  it("is harness, plan, build, integrate, each after the one before, with no agent of its own", () => {
    expect(factory().steps.map((s) => [s.id, s.needs, s.role])).toEqual(STEPS.map((id, i) => [id, i ? [STEPS[i - 1]] : [], undefined]));
    expect([factory().managerMode, factory().outcomes]).toEqual(["none", ["success", "incomplete"]]);
    expect(JSON.stringify(factory().isolation)).toContain("worktree");
    for (const id of ["plan", "integrate"]) {
      const found = factory().steps.find((s) => s.id === id)!;
      expect(found.outcomes[0], id).toBe("no_verdict");
      expect((found.on as Record<string, unknown>).no_verdict).toMatchObject({ kind: "fail" });
    }
    const sources = (id: string) => Object.fromEntries(Object.entries(factory().steps.find((s) => s.id === id)!.inputs).map(([name, input]) => [name, input.source]));
    expect(sources("build")).toEqual({ items: "{{ steps.plan.outputs.items }}" });
    expect(sources("integrate")).toEqual({
      items: "{{ steps.plan.outputs.items }}",
      results: "{{ steps.build.outputs.results }}",
      left: "{{ steps.plan.outputs.left }}",
    });
  });

  it("keeps the name milestone only as a hidden way to run factory", () => {
    const milestone = entries.get("milestone")!.playbook!;
    expect(milestone.steps.map((s) => s.id)).toEqual(STEPS.map((id) => `factory.${id}`));
    expect(JSON.stringify(milestone.isolation)).toContain("worktree");
  });

  describe("run with its real scripts, and the task playbook, make, npm and node stubbed", () => {
    const saved = { ...process.env };
    let dir = "";
    let log = "";
    let start = "";
    let created: unknown[] = [];
    const git = (cwd: string, ...args: string[]) => execFileSync("git", args, { cwd, encoding: "utf8" }).trim();
    const put = async (name: string, text: string, mode?: number) => {
      await mkdir(path.dirname(name), { recursive: true });
      await writeFile(name, text);
      if (mode) await chmod(name, mode);
    };
    const toml = (tasks: Array<[string, string]>) =>
      'protected = ["tasks/", "tools/", "scripts/", ".paseo/", "Makefile"]\n' +
      tasks.map(([id, role]) => `[[task]]\nid = "${id}"\ntitle = "t"\nrole = "${role}"\ndepends = []\npaths = ["internal/${id.toLowerCase()}/", "internal/shared.txt"]\nacceptance = []\ndone = "d"\n`).join("");
    const BOTH: Array<[string, string]> = [["T-020", "implementer"], ["T-021", "implementer"]];

    beforeAll(async () => {
      const root = path.join(scratch, "factory");
      dir = path.join(root, "repo");
      log = path.join(root, "factory.log");
      await mkdir(path.join(root, "clones"), { recursive: true });
      Object.assign(process.env, {
        GIT_CONFIG_NOSYSTEM: "1",
        GIT_CONFIG_GLOBAL: "/dev/null",
        GIT_AUTHOR_NAME: "t",
        GIT_AUTHOR_EMAIL: "t@invalid",
        GIT_COMMITTER_NAME: "t",
        GIT_COMMITTER_EMAIL: "t@invalid",
        FACTORY_LOG: log,
        FACTORY_SCRATCH: path.join(root, "clones"),
        PATH: `${path.join(root, "bin")}${path.delimiter}${saved.PATH}`,
      });
      const plugin = path.join(root, "plugin");
      await put(path.join(plugin, "loader"), "stand-in\n");
      git(plugin, "init", "-q", "-b", "main");
      git(plugin, "add", "-A");
      git(plugin, "commit", "-q", "-m", "start");
      const folder = path.join(dir, ".paseo/plugins/playbooks");
      await cp(path.join(repo, ".paseo/plugins/playbooks"), folder, {
        recursive: true,
        filter: (from) => !["node_modules", "__pycache__"].includes(path.basename(from)),
      });
      await writeFile(path.join(folder, "validate/pin.json"), JSON.stringify({ repository: `file://${plugin}`, commit: git(plugin, "rev-parse", "HEAD") }));
      await writeFile(path.join(folder, "task.yaml"), STUB_TASK);
      // The children go through the real route step; without a Playbook Manager, as the stand-in for task.
      const route = path.join(folder, "route_task.yaml");
      const routeText = await readFile(route, "utf8");
      const withoutManager = routeText.replace(/^manager:\n(?: .*\n)+/m, "manager: { mode: none }\n");
      expect(withoutManager).not.toBe(routeText);
      await writeFile(route, withoutManager);
      await put(path.join(folder, "scripts/stub-task"), STUB_TASK_SCRIPT, 0o755);
      for (const name of ["npm", "node", "make"]) await put(path.join(root, "bin", name), FACTORY_TOOLS, 0o755);
      await mkdir(path.join(dir, "tools"), { recursive: true });
      await cp(path.join(repo, "tools/plan.py"), path.join(dir, "tools/plan.py"));
      await put(path.join(dir, "tasks/tasks.toml"), toml(BOTH));
      await put(path.join(dir, "acceptance/matrix.toml"), "");
      await put(path.join(dir, "Makefile"), "");
      await put(path.join(dir, "internal/shared.txt"), "start\n");
      git(dir, "init", "-q", "-b", "main");
      git(dir, "add", "-A");
      git(dir, "commit", "-q", "-m", "start");
      start = git(dir, "rev-parse", "HEAD");
      const origin = path.join(root, "origin.git");
      git(root, "init", "-q", "--bare", "-b", "main", origin);
      git(dir, "remote", "add", "origin", origin);
      git(dir, "push", "-q", "origin", "main");
      git(dir, "fetch", "-q", "origin");
    });

    afterAll(() => {
      for (const name of Object.keys(process.env)) if (!(name in saved)) delete process.env[name];
      Object.assign(process.env, saved);
    });

    /** Runs factory on a fresh origin holding the given plan, with the given stubs. */
    async function start_(tasks = BOTH, stubs: Record<string, string> = {}, script?: [string, string]): Promise<Run> {
      const origin = path.join(scratch, "factory/origin.git");
      for (const ref of git(origin, "for-each-ref", "--format=%(refname)", "refs/heads/pr").split("\n").filter(Boolean)) git(origin, "update-ref", "-d", ref);
      git(dir, "reset", "-q", "--hard", start);
      await writeFile(path.join(dir, "tasks/tasks.toml"), toml(tasks));
      // A script of the run's worktree comes from origin/main, so a broken one is committed there.
      if (script) await writeFile(path.join(dir, ".paseo/plugins/playbooks/scripts", script[0]), `#!/bin/sh\n${script[1]}\n`);
      git(dir, "commit", "-q", "--allow-empty", "-a", "-m", "plan: this run");
      git(origin, "update-ref", "refs/heads/main", start);
      git(dir, "push", "-q", "origin", "HEAD:main");
      git(dir, "fetch", "-q", "origin");
      await rm(log, { force: true });
      for (const name of ["STUB_TASKS", "STUB_FAILS"]) delete process.env[name];
      Object.assign(process.env, stubs);
      created = [];
      const entry = (await loadPlaybooks(dir)).entries.find((e) => e.id === "factory")!;
      expect(entry.errors).toEqual([]);
      return run("factory", {}, { playbook: entry.playbook!, dir, created, pollMs: 100 });
    }

    const logged = async (): Promise<Array<{ made?: string; task?: string; tracked?: string[] }>> =>
      (await readFile(log, "utf8").catch(() => "")).split("\n").filter(Boolean).map((line) => JSON.parse(line));
    const made = async () => (await logged()).flatMap((l) => (l.made === undefined ? [] : [l.made]));
    const asked = async () => (await logged()).flatMap((l) => (l.task === undefined ? [] : [l.task])).sort();
    const reason = (r: Run) => String(r.steps.integrate!.outputs?.reason);
    const attempts = (r: Run) => STEPS.map((id) => r.steps[id]!.attempts.length);

    it("runs the four steps in order, builds each ready task and checks the merged commits", async () => {
      const r = await start_();
      expect([r.status, r.failure ?? "", r.gates.length]).toEqual(["completed", "", 0]);
      // The run had a worktree of its own, under the test's directory.
      expect((r as Run & { worktree?: { path: string } }).worktree?.path.startsWith(scratch)).toBe(true);
      expect(r.history.filter((e) => e.type === "step_started").map((e) => e.stepId)).toEqual(STEPS);
      expect([outcome(r, "plan"), outcome(r, "build"), outcome(r, "integrate")]).toEqual(["ready", "all_completed", "integrated"]);
      expect(runOutcomes(r)).toEqual([expect.stringMatching(/^integrate .*\bsuccess\b/)]);
      expect(created).toHaveLength(2);
      expect(await asked()).toEqual(["T-020", "T-021"]);
      expect(await made()).toEqual(["gate-selftest", "verify"]);
      expect((await logged()).at(-1)!.tracked).toEqual(["internal/shared.txt", "internal/t-020/code.go", "internal/t-021/code.go"]);
      expect(reason(r)).toContain("https://example.invalid/pr/T-021");
      // The checkout the factory was started in is as it was.
      expect(git(dir, "status", "--porcelain")).toBe("");
    });

    it.each(["npm", "node", "gate-selftest"])("stops before any task starts when the harness fails (%s)", async (broken) => {
      const r = await start_(BOTH, { STUB_FAILS: broken });
      expect(r.status).toBe("failed");
      expect(attempts(r).slice(2)).toEqual([0, 0, 0]);
      expect([created.length, await asked()]).toEqual([0, []]);
      expect(await made()).not.toContain("verify");
    });

    it.each([
      ["validate-playbooks", "exit 0"],
      ["harness-selftest", "exit 0"],
      ["factory-plan", "exit 0"],
      ["factory-plan", `echo '{"outputs": {"items": [{"id": "T-020"}], "left": "none"}}'`],
      ["factory-plan", `echo '{"outcome": "ready", "outputs": {"items": [{"id": "T-020"}], "left": "none"}}'; exit 1`],
    ])("starts no task when %s only does: %s", async (script, body) => {
      const r = await start_(BOTH, {}, [script, body]);
      expect(r.status).toBe("failed");
      expect([r.steps.build!.attempts.length, created.length, await asked()]).toEqual([0, 0, []]);
    });

    // Without its outputs the step fails; with them and no outcome it takes no_verdict.
    it.each([
      ["exit 0", "failure"],
      [`echo '{"outputs": {"reason": "x"}}'`, "no_verdict"],
      [`echo '{"outcome": "integrated", "outputs": {"reason": "x"}}'; exit 1`, "failure"],
    ])("fails the run when integrate only does: %s", async (body, found) => {
      const r = await start_(BOTH, {}, ["factory-integrate", body]);
      expect([r.status, outcome(r, "integrate")]).toEqual(["failed", found]);
    });

    it.each(["blocked", "fail"])("ends incomplete, checking the other, when a task's run ends %s", async (mode) => {
      const r = await start_(BOTH, { STUB_TASKS: JSON.stringify({ "T-021": mode }) });
      expect([r.status, outcome(r, "build"), outcome(r, "integrate")]).toEqual(["completed", mode === "fail" ? "some_failed" : "all_completed", "incomplete"]);
      expect(runOutcomes(r)).toEqual([expect.stringMatching(/^integrate .*\bincomplete\b/)]);
      expect(reason(r)).toContain(mode === "fail" ? "T-021: its run was failed" : "T-021: its run reported no pull request");
      expect((await logged()).at(-1)!.tracked).toEqual(["internal/shared.txt", "internal/t-020/code.go"]);
    });

    it("ends incomplete when a ready task was left for a person", async () => {
      const r = await start_([...BOTH, ["T-022", "lead"]]);
      expect([r.status, outcome(r, "integrate"), created.length]).toEqual(["completed", "incomplete", 2]);
      expect(reason(r)).toContain("T-022 (lead)");
    });

    it.each([
      ["verify", {}, /make verify on the merged tree failed/],
      ["two commits conflict", { "T-020": "conflict", "T-021": "conflict" }, /conflicts .*internal\/shared\.txt/],
    ])("fails the run when the merged tree does not pass: %s", async (what, tasks, said) => {
      const r = await start_(BOTH, { STUB_TASKS: JSON.stringify(tasks), ...(what === "verify" ? { STUB_FAILS: "verify" } : {}) });
      expect([r.status, outcome(r, "integrate")]).toEqual(["failed", "broken"]);
      expect(r.history.map((e) => e.detail).join("\n")).toMatch(said);
    });

    it.each([
      ["nothing is ready", [["T-040", "human"]] as Array<[string, string]>, "nothing_ready", /\bsuccess\b/],
      ["only tasks it does not build are ready", [["T-022", "lead"]] as Array<[string, string]>, "none_buildable", /\bincomplete\b/],
    ])("builds nothing when %s", async (_, tasks, found, ended) => {
      const r = await start_(tasks);
      expect([r.status, outcome(r, "plan"), created.length]).toEqual(["completed", found, 0]);
      expect([r.steps.build!.attempts.length, r.steps.integrate!.attempts.length]).toEqual([0, 0]);
      expect(runOutcomes(r)).toEqual([expect.stringMatching(ended)]);
    });
  });
});

describe("the canary playbook", () => {
  const canary = () => entries.get("canary")!.playbook!;

  it("is one script step in a worktree of its own, with no agent, that anyone can start", () => {
    expect(entries.get("canary")!.hidden).toBe(false);
    expect(canary().steps.map((s) => [s.id, s.role])).toEqual([["run", undefined]]);
    expect([canary().managerMode, canary().outcomes]).toEqual(["none", ["detected"]]);
    expect(JSON.stringify(canary().isolation)).toContain("worktree");
    const step = canary().steps[0]!;
    expect(step.outcomes[0]).toBe("no_verdict");
    const on = step.on as Record<string, unknown>;
    const fail = expect.objectContaining({ kind: "fail" });
    expect([on.no_verdict, on.missed, on.failure]).toEqual([fail, fail, fail]);
  });

  describe("run with its real scripts, on a stand-in for main whose gate is a stand-in", () => {
    const saved = { ...process.env };
    let dir = "";
    const git = (cwd: string, ...args: string[]) => execFileSync("git", args, { cwd, encoding: "utf8" }).trim();
    const put = async (name: string, text: string, mode?: number) => {
      await mkdir(path.dirname(name), { recursive: true });
      await writeFile(name, text);
      if (mode) await chmod(name, mode);
    };
    const CATALOG = '[[canary]]\nname = "broken"\nbug = "b"\ntask = "T-010"\nfile = "internal/value.txt"\nold = "good"\nnew = "BROKEN"\nexpect = ["caught"]\n';
    const gate = (check: string) => `#!/bin/sh\ncd "$(dirname "$0")/.."\n${check}\necho "gate: PASS $1"\n`;

    beforeAll(async () => {
      const root = path.join(scratch, "canary");
      dir = path.join(root, "repo");
      Object.assign(process.env, {
        GIT_CONFIG_NOSYSTEM: "1",
        GIT_CONFIG_GLOBAL: "/dev/null",
        GIT_AUTHOR_NAME: "t",
        GIT_AUTHOR_EMAIL: "t@invalid",
        GIT_COMMITTER_NAME: "t",
        GIT_COMMITTER_EMAIL: "t@invalid",
        STP_CANARY_STATE_DIR: path.join(root, "state"),
      });
      await cp(path.join(repo, ".paseo/plugins/playbooks"), path.join(dir, ".paseo/plugins/playbooks"), {
        recursive: true,
        filter: (from) => !["node_modules", "__pycache__"].includes(path.basename(from)),
      });
      await mkdir(path.join(dir, "scripts"), { recursive: true });
      await cp(path.join(repo, "scripts/canary.py"), path.join(dir, "scripts/canary.py"));
      await put(path.join(dir, "tools/canary/canaries.toml"), CATALOG);
      await put(path.join(dir, "internal/value.txt"), "good\n");
      await put(path.join(dir, "scripts/gate.sh"), gate("true"), 0o755);
      git(dir, "init", "-q", "-b", "main");
      git(dir, "add", "-A");
      git(dir, "commit", "-q", "-m", "start");
      const origin = path.join(root, "origin.git");
      git(root, "init", "-q", "--bare", "-b", "main", origin);
      git(dir, "remote", "add", "origin", origin);
      git(dir, "push", "-q", "origin", "main");
      git(dir, "fetch", "-q", "origin");
    });

    afterAll(() => {
      for (const name of Object.keys(process.env)) if (!(name in saved)) delete process.env[name];
      Object.assign(process.env, saved);
    });

    it.each([
      ["rejects the bug for its reason", "if grep -q BROKEN internal/value.txt; then echo caught; exit 1; fi", "completed", "detected"],
      ["accepts the bug", "true", "failed", "missed"],
      ["rejects everything", "echo caught; exit 1", "failed", "no_verdict"],
    ])("when main's gate %s", async (_, check, status, found) => {
      await put(path.join(dir, "scripts/gate.sh"), gate(check), 0o755);
      git(dir, "commit", "-q", "--allow-empty", "-a", "-m", "plan: this gate");
      git(dir, "push", "-q", "origin", "HEAD:main");
      git(dir, "fetch", "-q", "origin");
      const main = git(dir, "rev-parse", "HEAD");
      const entry = (await loadPlaybooks(dir)).entries.find((e) => e.id === "canary")!;
      expect(entry.errors).toEqual([]);
      const r = await run("canary", {}, { playbook: entry.playbook!, dir });
      expect(r.status, r.failure ?? "").toBe(status);
      // A miss fails the run; its report keeps the outcome and the reason. No verdict has neither.
      if (found !== "no_verdict") {
        expect(outcome(r, "run")).toBe(found);
        expect(JSON.stringify(r.steps.run!.attempts.at(-1)!.report)).toContain(`canary: ${found.toUpperCase()}: `);
      }
      if (found === "missed") expect(r.failure).toContain('ended with "missed"');
      if (status === "completed") expect(runOutcomes(r)).toEqual([expect.stringMatching(new RegExp(`\\b${found}\\b`))]);
      // Main is as it was, and the run recorded what it found.
      expect(git(path.join(scratch, "canary/origin.git"), "rev-parse", "main")).toBe(main);
      const records = (await readFile(path.join(scratch, "canary/state/results.jsonl"), "utf8")).trim().split("\n").map((line) => JSON.parse(line));
      expect(records.at(-1)).toMatchObject({ event: "end", verdict: found === "no_verdict" ? "error" : found, nightly: true });
    });
  });
});
