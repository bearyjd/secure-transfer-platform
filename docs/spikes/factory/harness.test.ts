// Spike T-200: runs the toy playbooks of .paseo/plugins/playbooks/ (spike_*)
// through the installed paseo-playbooks plugin's own loader and Runtime, with
// a fake daemon and no agents, and prints each run's history as evidence.
// See docs/spikes/factory.md.
//
// No polling and no sleeps: every wait resolves on the RunStore's own change
// notifications, and a hang is caught by the runner's test timeout.
import { execFile } from "node:child_process";
import { chmod, cp, mkdir, mkdtemp, readFile, rm, stat, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { promisify } from "node:util";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

const checkout = process.env.PLUGIN_CHECKOUT!;
const repo = path.resolve(__dirname, "../../..");
const scripts = path.join(repo, ".paseo/plugins/playbooks/scripts");
/** Gate decisions carry a fixed time: the run's history never depends on the clock. */
const DECIDED_AT = "2026-11-28T12:00:00.000Z";

type Loaded = { id: string; hidden: boolean; errors: string[]; playbook?: unknown };
type Step = { status: string; attempts: Array<{ report?: { outcome: string } | null }>; outputs?: Record<string, unknown>; summary?: string | null; loop: number };
type Entry = { seq: number; type: string; stepId: string | null; detail: string };
type Gate = { id: string; kind: string; status: string; summary: string };
type Run = { id: string; status: string; failure?: string | null; steps: Record<string, Step>; gates: Gate[]; history: Entry[] };
type Store = { init(): Promise<void>; get(id: string): Run | undefined; onChange(listener: (before: Run, after: Run) => void): void };

let loadPlaybooks: (dir: string) => Promise<{ entries: Loaded[] }>;
let Runtime: new (store: unknown, options: Record<string, unknown>) => {
  attach(paseo: unknown): Promise<void>;
  dispose(): Promise<void>;
  startPlaybook(caller: unknown, id: string, inputs: Record<string, unknown>, options: { playbook: unknown }): Promise<{ id: string }>;
  decideGate(runId: string, gateId: string, decision: Record<string, unknown>): Promise<unknown>;
};
let RunStore: new (dir: string) => Store;

let scratch = "";
let entries = new Map<string, Loaded>();
let runs = 0;
const runtimes: Array<{ dispose(): Promise<void> }> = [];

beforeAll(async () => {
  ({ loadPlaybooks } = await import(path.join(checkout, "server/loader.ts")));
  ({ Runtime } = await import(path.join(checkout, "server/runtime.ts")));
  ({ RunStore } = await import(path.join(checkout, "server/store.ts")));
  scratch = await mkdtemp(path.join(tmpdir(), "spike-t200-"));
  // The runs below use a caller-provided private state directory; the default one is tested on its own.
  process.env.SPIKE_STATE_DIR = path.join(scratch, "state");
  await mkdir(process.env.SPIKE_STATE_DIR, { mode: 0o700 });
  entries = new Map((await loadPlaybooks(repo)).entries.map((entry) => [entry.id, entry]));
});

afterAll(async () => {
  await Promise.all(runtimes.splice(0).map((runtime) => runtime.dispose()));
  if (scratch) await rm(scratch, { recursive: true, force: true });
});

/** Just enough of the daemon API: the workspace is this repository, and no agent ever runs. */
function fakePaseo() {
  const ref = (agentId: string) => ({
    refresh: async () => ({ agent: { id: agentId, status: "idle", provider: "claude", model: null, archivedAt: null } }),
    send: async () => undefined,
    reload: async () => undefined,
  });
  const workspace = { id: "ws", projectId: "p", workspaceDirectory: repo };
  return { agents: { ref }, workspaces: { ref: () => ({ refresh: async () => workspace }) } };
}

/** Resolves with the run once `check` holds, re-tested on every change the store commits. */
function watcher(store: Store) {
  const waiters = new Set<() => void>();
  store.onChange(() => {
    for (const waiter of [...waiters]) waiter();
  });
  return (runId: string, check: (run: Run) => boolean) =>
    new Promise<Run>((resolve) => {
      const test = () => {
        const run = store.get(runId);
        if (run && check(run)) {
          waiters.delete(test);
          resolve(run);
        }
      };
      waiters.add(test);
      test();
    });
}

function print(title: string, run: Run): void {
  const lines = [`=== ${title}: run ${run.status}${run.failure ? ` (${run.failure})` : ""}`];
  for (const entry of run.history) lines.push(`  ${String(entry.seq).padStart(3)} ${entry.type} ${entry.stepId ?? "-"} ${entry.detail}`.trimEnd());
  for (const [id, step] of Object.entries(run.steps)) lines.push(`  step ${id}: ${step.status}, ${step.attempts.length} attempt(s), loop ${step.loop}${outcome(step) ? ` -> ${outcome(step)}` : ""}${step.outputs && Object.keys(step.outputs).length ? ` ${JSON.stringify(step.outputs)}` : ""}`);
  for (const gate of run.gates) lines.push(`  gate ${gate.id} (${gate.kind}, ${gate.status}): ${gate.summary}`);
  console.log(lines.join("\n"));
}

/** The outcome of the step's latest attempt. */
const outcome = (step: Step | undefined) => step?.attempts.at(-1)?.report?.outcome;

const ended = (run: Run) => ["completed", "failed", "canceled"].includes(run.status);

/** History entries of a type (and step), optionally only those after `afterSeq`. */
const events = (run: Run, type: string, stepId?: string, afterSeq = 0) =>
  run.history.filter((entry) => entry.type === type && (stepId === undefined || entry.stepId === stepId) && entry.seq > afterSeq);

/** A step as the plugin's loader resolved it (its `on` routes included). */
const stepDef = (playbook: string, step: string) =>
  (entries.get(playbook)!.playbook as { steps: Array<{ id: string; on: Record<string, { kind: string }> }> }).steps.find((candidate) => candidate.id === step)!;

const pendingLoopGates =(run: Run) => run.gates.filter((gate) => gate.kind === "loop_limit" && gate.status === "pending");

async function start(id: string, inputs: Record<string, unknown> = {}) {
  const entry = entries.get(id);
  expect(entry, `playbook ${id} is loaded`).toBeDefined();
  expect(entry!.errors).toEqual([]);
  const store = new RunStore(path.join(scratch, `runs-${++runs}`));
  await store.init();
  const wait = watcher(store);
  const runtime = new Runtime(store, { autoStartAgents: false });
  runtimes.push(runtime);
  await runtime.attach(fakePaseo());
  const run = await runtime.startPlaybook({ id: "", workspaceId: "ws", cwd: repo }, id, inputs, { playbook: entry!.playbook });
  return { runtime, runId: run.id, until: (check: (run: Run) => boolean) => wait(run.id, check), get: () => store.get(run.id)! };
}

/** Loads one probe playbook (with this repository's roles and scripts) through the plugin's loader. */
async function loadProbe(yaml: string): Promise<string[]> {
  const dir = await mkdtemp(path.join(scratch, "probe-"));
  const root = path.join(dir, ".paseo/plugins/playbooks");
  await mkdir(root, { recursive: true });
  await cp(path.join(repo, ".paseo/plugins/playbooks/roles"), path.join(root, "roles"), { recursive: true });
  await cp(scripts, path.join(root, "scripts"), { recursive: true });
  await writeFile(path.join(root, "probe.yaml"), yaml);
  return (await loadPlaybooks(dir)).entries.find((entry) => entry.id === "probe")!.errors;
}

describe("T-200 spike: the toy playbooks load", () => {
  it("every spike_* playbook is valid and hidden", () => {
    const spikes = [...entries.values()].filter((entry) => entry.id.startsWith("spike_"));
    expect(spikes.map((entry) => entry.id).sort()).toEqual(["spike_block", "spike_block_loop", "spike_loop_bounded", "spike_loop_gate", "spike_stub"]);
    for (const entry of spikes) {
      expect(entry.errors, entry.id).toEqual([]);
      expect(entry.hidden, entry.id).toBe(true);
    }
    for (const id of ["task", "milestone"]) expect(entries.get(id)!.errors, id).toEqual([]);
  });
});

describe("T-200 spike, question 1: a goto loop over a worklist script", () => {
  it("max_loops does not end the run: approving the loop-limit gate grants exactly one more loop, rejecting the next fails the run", async () => {
    const { runtime, runId, until } = await start("spike_loop_gate", { items: "a,b,c,d,e" });

    const first = await until((run) => pendingLoopGates(run).length === 1);
    const firstGate = pendingLoopGates(first)[0]!;
    print("spike_loop_gate items=a,b,c,d,e (at the limit)", first);
    expect(first.status).toBe("waiting_gate");
    expect(firstGate.summary).toMatch(/ran 2 times \(max 2\)/);
    expect(events(first, "goto")).toHaveLength(2);
    expect(events(first, "step_reported", "work")).toHaveLength(3);

    const approvedAt = first.history.at(-1)!.seq;
    await runtime.decideGate(runId, firstGate.id, { decision: "approved", comment: "spike: one more", by: "spike", via: "panel", now: DECIDED_AT });

    const second = await until((run) => pendingLoopGates(run).some((gate) => gate.id !== firstGate.id));
    const secondGate = pendingLoopGates(second).find((gate) => gate.id !== firstGate.id)!;
    const secondOpened = events(second, "gate_opened").find((entry) => entry.detail === secondGate.id)!;
    print("spike_loop_gate items=a,b,c,d,e (approved once, at the limit again)", second);
    expect(second.status).toBe("waiting_gate");
    expect(second.gates.find((gate) => gate.id === firstGate.id)!.status).toBe("approved");
    // Between the approval and the new gate: exactly one goto, and exactly one pass (item d).
    expect(events(second, "goto", undefined, approvedAt)).toHaveLength(1);
    expect(events(second, "step_reported", "next", approvedAt).map((entry) => entry.detail)).toEqual(["item: next item d (4 of 5)"]);
    expect(events(second, "step_reported", "work", approvedAt)).toHaveLength(1);
    // Nothing starts while the new gate is pending.
    expect(events(second, "step_started", undefined, secondOpened.seq)).toEqual([]);

    await runtime.decideGate(runId, secondGate.id, { decision: "rejected", comment: "spike: stop here", by: "spike", via: "panel", now: DECIDED_AT });
    const final = await until(ended);
    print("spike_loop_gate items=a,b,c,d,e (second gate rejected)", final);
    expect(final.status).toBe("failed");
    expect(events(final, "step_started", undefined, secondOpened.seq)).toEqual([]);
    expect(events(final, "goto")).toHaveLength(3);
  });

  it("a worklist that runs out first ends the run through `on: { empty: end }`, before work runs again", async () => {
    // Quotes and backslashes in the items go through the scripts' JSON encoder and back.
    const { until } = await start("spike_loop_gate", { items: 'q"1,b\\2' });
    const final = await until(ended);
    print("spike_loop_gate items=q\"1,b\\2", final);
    expect(final.status).toBe("completed");
    expect(final.gates).toEqual([]);
    expect(events(final, "goto")).toHaveLength(2);
    // The third pass: the worklist says empty, that outcome routes to end, and work does not run.
    expect(final.steps.next!.attempts).toHaveLength(3);
    expect(outcome(final.steps.next)).toBe("empty");
    expect(final.steps.next!.outputs).toEqual({ item: "none" });
    const lastNext = events(final, "step_outcome", "next").at(-1)!;
    expect(lastNext.detail).toBe("empty");
    // The loaded route for that outcome is `end`, and the run takes it: the outcome is followed only by run_completed.
    expect(stepDef("spike_loop_gate", "next").on.empty).toMatchObject({ kind: "end" });
    expect(final.history.filter((entry) => entry.seq > lastNext.seq).map((entry) => entry.type)).toEqual(["run_completed"]);
    expect(events(final, "step_started", "work", lastNext.seq)).toEqual([]);
    expect(final.steps.work!.attempts).toHaveLength(2);
    expect(final.steps.work!.status).toBe("pending");
    expect(events(final, "step_reported", "next").map((entry) => entry.detail)).toEqual([
      'item: next item q"1 (1 of 2)',
      "item: next item b\\2 (2 of 2)",
      "empty: worklist empty after 2 item(s)",
    ]);
    expect(events(final, "step_reported", "work").map((entry) => entry.detail)).toEqual([
      'success: stub work call 1: success on q"1 (feedback: none)',
      "success: stub work call 2: success on b\\2 (feedback: none)",
    ]);
  });

  it("`when: { loop: \"<2\" }` on the loop-back step ends the run cleanly after three passes, with no gate", async () => {
    const { until } = await start("spike_loop_bounded", { items: "a,b,c,d,e" });
    const final = await until(ended);
    print("spike_loop_bounded items=a,b,c,d,e", final);
    expect(final.status).toBe("completed");
    expect(final.gates).toEqual([]);
    expect(events(final, "goto")).toHaveLength(2);
    expect(final.steps.work!.outputs).toEqual({ result: "success:c" });
    expect(final.steps.again!.status).toBe("skipped");
  });
});

describe("T-200 spike, question 2: roles played by scripted stubs", () => {
  it("script steps stand in for implement and review, drive a review loop and pass feedback verbatim", async () => {
    const item = 'toy "q" \\ task';
    const { until } = await start("spike_stub", { item });
    const final = await until(ended);
    print("spike_stub", final);
    expect(final.status).toBe("completed");
    expect(outcome(final.steps.review)).toBe("approved");
    expect(final.steps.review!.attempts).toHaveLength(2);
    expect(final.steps.review!.outputs).toEqual({ result: `approved:${item}` });
    expect(final.steps.implement!.outputs).toEqual({ result: `success:${item}` });
    // The review's first summary comes back to implement as its feedback, quotes and backslashes intact.
    expect(final.steps.implement!.summary).toBe(`stub implement call 2: success on ${item} (feedback: stub review call 1: changes_requested on ${item} (feedback: none))`);
  });

  it("a role step has no stub option: the same role step loads without `stub` and is refused with it", async () => {
    const probe = (role: string) => `title: Probe\nsteps:\n  - id: implement\n    role: ${role}\n`;
    const without = await loadProbe(probe("{ name: implementer }"));
    const withStub = await loadProbe(probe("{ name: implementer, stub: spike-stub }"));
    console.log(`=== role probe without stub: ${JSON.stringify(without)}\n=== role probe with stub: ${JSON.stringify(withStub)}`);
    expect(without).toEqual([]);
    expect(withStub).toEqual(['.paseo/plugins/playbooks/probe.yaml: steps.0.role: Unrecognized key: "stub"']);
  });

  it("a `when` pair of role and script variants is no switch: a later step without that `when` cannot read the variant's outputs",async () => {
    const variants = [
      "title: Probe",
      "inputs:",
      "  mode: { type: string, default: real }",
      "steps:",
      "  - id: implement",
      "    when: { mode: real }",
      "    role: { name: implementer }",
      "    outputs: { result: { type: string } }",
      "  - id: implement_stub",
      "    when: { mode: stub }",
      "    script: { run: spike-stub }",
      "    outputs: { result: { type: string } }",
      "  - id: review",
      "    needs: [implement, implement_stub]",
      "    script: { run: spike-stub }",
      "    inputs: { item: \"{{ steps.implement.outputs.result }}\" }",
      "    outputs: { result: { type: string } }",
      "",
    ].join("\n");
    const errors = await loadProbe(variants);
    console.log(`=== when-variant probe: ${JSON.stringify(errors)}`);
    expect(errors).toEqual([
      '.paseo/plugins/playbooks/probe.yaml: step "review": inputs.item: step "implement" has a `when` and may be skipped (its outputs unset); read it only from a step with the same `when`',
    ]);
  });
});

describe("T-200 spike, question 3: `end: <outcome>` inside a block that is looped around", () => {
  it("the block ends itself with `empty` on the third pass; the parent maps it to `end` and the run completes", async () => {
    const { until } = await start("spike_block_loop", { items: "a,b" });
    const final = await until(ended);
    print("spike_block_loop items=a,b", final);
    expect(final.status).toBe("completed");
    expect(final.gates).toEqual([]);
    // Two real gotos of the outer loop, back into the block.
    expect(events(final, "goto").map((entry) => [entry.stepId, entry.detail])).toEqual([
      ["again", "again->round.pick (loop 1)"],
      ["again", "again->round.pick (loop 2)"],
    ]);
    expect(outcome(final.steps["round.pick"])).toBe("empty");
    expect(final.steps["round.pick"]!.attempts).toHaveLength(3);
    expect(final.steps["round.work"]!.status).toBe("skipped");
    const lastPick = events(final, "step_outcome", "round.pick").at(-1)!;
    expect(events(final, "step_started", "round.work", lastPick.seq)).toEqual([]);
    expect(events(final, "step_started", "again", lastPick.seq)).toEqual([]);
    // The block's outcome is mapped to end, and that comes before the run completes.
    const blockOutcome = events(final, "block_outcome");
    expect(blockOutcome.map((entry) => entry.detail)).toEqual(["round: empty → end"]);
    const completed = events(final, "run_completed");
    expect(completed).toHaveLength(1);
    expect(blockOutcome[0]!.seq).toBeLessThan(completed[0]!.seq);
    // Ending the run leaves the step after the block pending: it is never marked skipped.
    expect(final.steps.again!.status).toBe("pending");
  });
});

describe("T-200 spike: the toy scripts' default state directory", () => {
  const run = promisify(execFile);
  const env = (base: string, step: string, extra: Record<string, string> = {}) => {
    const { SPIKE_STATE_DIR: _ignored, ...rest } = process.env;
    return { ...rest, XDG_RUNTIME_DIR: base, PLAYBOOK_RUN_ID: "run_default", PLAYBOOK_STEP_ID: step, ...extra };
  };
  const report = async (script: string, vars: Record<string, string>) => JSON.parse((await run(path.join(scripts, script), [], { env: vars })).stdout.trim().split("\n").at(-1)!);
  const refused = async (script: string, vars: Record<string, string>) => {
    const error = await run(path.join(scripts, script), [], { env: vars }).then(() => null, (failure: { code: number; stderr: string }) => failure);
    expect(error, `${script} refuses`).not.toBeNull();
    expect(error!.code).toBe(1);
    return error!.stderr.trim();
  };

  it("without SPIKE_STATE_DIR, state goes to a private per-user directory, and anything unexpected is refused", async () => {
    const base = await mkdtemp(path.join(scratch, "default-"));
    const uid = process.getuid!();
    const dir = path.join(base, `spike-t200-${uid}`);
    const items = { PLAYBOOK_INPUT_ITEMS: 'x"1,y\\2' };

    expect(await report("spike-worklist", env(base, "pick", items))).toEqual({ outcome: "item", summary: 'next item x"1 (1 of 2)', outputs: { item: 'x"1' } });
    expect((await stat(dir)).mode & 0o777).toBe(0o700);
    expect(await readFile(path.join(dir, "spike-worklist-run_default-pick"), "utf8")).toBe("1");
    expect(await report("spike-worklist", env(base, "pick", items))).toEqual({ outcome: "item", summary: "next item y\\2 (2 of 2)", outputs: { item: "y\\2" } });
    expect(await report("spike-worklist", env(base, "pick", items))).toEqual({ outcome: "empty", summary: "worklist empty after 2 item(s)", outputs: { item: "none" } });

    const feedback = 'he said "no" \\ twice\nsecond line';
    expect(await report("spike-stub", env(base, "work", { PLAYBOOK_INPUT_ITEM: 'i"\\', PLAYBOOK_FEEDBACK: feedback }))).toEqual({
      outcome: "success",
      summary: `stub work call 1: success on i"\\ (feedback: ${feedback})`,
      outputs: { result: 'success:i"\\' },
    });

    // A counter that is not a bounded decimal is refused, not guessed at.
    for (const [value, why] of [["junk", "does not hold a counter"], ["-1", "does not hold a counter"], ["01", "does not hold a counter"], ["99999", "does not hold a counter"], ["1001", "is above 1000"]] as const) {
      await writeFile(path.join(dir, "spike-stub-run_default-work"), value);
      expect(await refused("spike-stub", env(base, "work"))).toContain(why);
    }

    // A state directory others can open is refused.
    await chmod(dir, 0o755);
    expect(await refused("spike-worklist", env(base, "pick", items))).toContain("is open to others (mode 755)");
    // So is a step id that would leave the directory.
    await chmod(dir, 0o700);
    expect(await refused("spike-stub", env(base, "../escape"))).toContain("unexpected step id");
  });
});
