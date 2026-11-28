// Spike T-200: runs the toy playbooks of .paseo/plugins/playbooks/ (spike_*)
// through the installed paseo-playbooks plugin's own loader and Runtime, with
// a fake daemon and no agents, and prints each run's history as evidence.
// See docs/spikes/factory.md.
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

const checkout = process.env.PLUGIN_CHECKOUT!;
const repo = path.resolve(__dirname, "../../..");

type Loaded = { id: string; hidden: boolean; errors: string[]; playbook?: unknown };
type Step = { status: string; attempts: Array<{ report?: { outcome: string } | null }>; outputs?: Record<string, unknown>; summary?: string | null; loop: number };
type Run = { id: string; status: string; failure?: string | null; steps: Record<string, Step>; gates: Array<{ id: string; kind: string; status: string; summary: string }>; history: Array<{ seq: number; type: string; stepId: string | null; detail: string }> };

let loadPlaybooks: (dir: string) => Promise<{ entries: Loaded[] }>;
let Runtime: new (store: unknown, options: Record<string, unknown>) => {
  attach(paseo: unknown): Promise<void>;
  dispose(): Promise<void>;
  startPlaybook(caller: unknown, id: string, inputs: Record<string, unknown>, options: { playbook: unknown }): Promise<{ id: string }>;
  decideGate(runId: string, gateId: string, decision: Record<string, unknown>): Promise<unknown>;
};
let RunStore: new (dir: string) => { init(): Promise<void>; get(id: string): Run | undefined };

let scratch = "";
let entries = new Map<string, Loaded>();
const runtimes: Array<{ dispose(): Promise<void> }> = [];

beforeAll(async () => {
  ({ loadPlaybooks } = await import(path.join(checkout, "server/loader.ts")));
  ({ Runtime } = await import(path.join(checkout, "server/runtime.ts")));
  ({ RunStore } = await import(path.join(checkout, "server/store.ts")));
  scratch = await mkdtemp(path.join(tmpdir(), "spike-t200-"));
  process.env.SPIKE_STATE_DIR = scratch;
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

async function runtimeFor(name: string) {
  const store = new RunStore(path.join(scratch, `runs-${name}`));
  await store.init();
  const runtime = new Runtime(store, { autoStartAgents: false });
  runtimes.push(runtime);
  await runtime.attach(fakePaseo());
  return { store, runtime };
}

async function until(check: () => boolean, what: string, ms = 20_000): Promise<void> {
  const end = Date.now() + ms;
  while (!check()) {
    if (Date.now() > end) throw new Error(`timed out waiting for ${what}`);
    await new Promise((resolve) => setTimeout(resolve, 20));
  }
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

const ended = (run: Run | undefined) => !!run && ["completed", "failed", "canceled"].includes(run.status);

async function start(id: string, inputs: Record<string, unknown> = {}) {
  const entry = entries.get(id);
  expect(entry, `playbook ${id} is loaded`).toBeDefined();
  expect(entry!.errors).toEqual([]);
  const { store, runtime } = await runtimeFor(`${id}-${Object.values(inputs).join("_")}`);
  const run = await runtime.startPlaybook({ id: "", workspaceId: "ws", cwd: repo }, id, inputs, { playbook: entry!.playbook });
  return { store, runtime, runId: run.id, get: () => store.get(run.id)! };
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
  it("max_loops does not end the run: at the limit a loop-limit gate opens; rejecting it fails the run", async () => {
    const { runtime, runId, get } = await start("spike_loop_gate", { items: "a,b,c,d,e" });
    await until(() => get().gates.some((gate) => gate.kind === "loop_limit" && gate.status === "pending"), "the loop-limit gate");
    const gate = get().gates.find((candidate) => candidate.kind === "loop_limit")!;
    print("spike_loop_gate items=a,b,c,d,e (at the limit)", get());
    expect(get().status).toBe("waiting_gate");
    expect(gate.summary).toMatch(/ran 2 times \(max 2\)/);
    await runtime.decideGate(runId, gate.id, { decision: "rejected", comment: "spike: stop here", by: "spike", via: "panel", now: new Date().toISOString() });
    await until(() => ended(get()), "the run to end");
    print("spike_loop_gate items=a,b,c,d,e (gate rejected)", get());
    expect(get().status).toBe("failed");
  });

  it("a worklist that runs out first ends the run through `on: { empty: end }`", async () => {
    const { get } = await start("spike_loop_gate", { items: "a,b" });
    await until(() => ended(get()), "the run to end");
    print("spike_loop_gate items=a,b", get());
    expect(get().status).toBe("completed");
    expect(get().gates).toEqual([]);
  });

  it("`when: { loop: \"<2\" }` on the loop-back step ends the run cleanly after three passes, with no gate", async () => {
    const { get } = await start("spike_loop_bounded", { items: "a,b,c,d,e" });
    await until(() => ended(get()), "the run to end");
    print("spike_loop_bounded items=a,b,c,d,e", get());
    expect(get().status).toBe("completed");
    expect(get().gates).toEqual([]);
    expect(get().steps.work!.outputs).toEqual({ result: "success:c" });
    expect(get().steps.again!.status).toBe("skipped");
  });
});

describe("T-200 spike, question 2: roles played by scripted stubs", () => {
  it("script steps stand in for implement and review, drive a review loop and pass feedback", async () => {
    const { get } = await start("spike_stub");
    await until(() => ended(get()), "the run to end");
    print("spike_stub", get());
    expect(get().status).toBe("completed");
    expect(outcome(get().steps.review)).toBe("approved");
    expect(get().steps.review!.attempts).toHaveLength(2);
    expect(get().steps.implement!.summary).toMatch(/call 2: .*feedback: stub review call 1: changes_requested/);
  });

  it("a role step has no stub option: an unknown key in `role:` is refused by the loader", async () => {
    const { loadPlaybooks: load } = { loadPlaybooks };
    const dir = await mkdtemp(path.join(scratch, "role-stub-"));
    const { cp, mkdir, writeFile } = await import("node:fs/promises");
    const root = path.join(dir, ".paseo/plugins/playbooks");
    await mkdir(root, { recursive: true });
    await cp(path.join(repo, ".paseo/plugins/playbooks/roles"), path.join(root, "roles"), { recursive: true });
    await writeFile(path.join(root, "probe.yaml"), "title: Probe\nsteps:\n  - id: implement\n    role: { name: implementer, stub: spike-stub }\n");
    const probe = (await load(dir)).entries.find((entry) => entry.id === "probe")!;
    console.log(`=== role stub probe errors:\n  ${probe.errors.join("\n  ")}`);
    expect(probe.errors.join("\n")).toMatch(/stub/);
  });
});

describe("T-200 spike, question 3: `end: <outcome>` inside a block that is looped around", () => {
  it("the block ends itself with `empty` on the third pass; the parent maps it to `end` and the run completes", async () => {
    const { get } = await start("spike_block_loop", { items: "a,b" });
    await until(() => ended(get()), "the run to end");
    print("spike_block_loop items=a,b", get());
    expect(get().status).toBe("completed");
    expect(get().gates).toEqual([]);
    expect(outcome(get().steps["round.pick"])).toBe("empty");
    expect(get().steps["round.pick"]!.attempts).toHaveLength(3);
    expect(get().steps["round.work"]!.status).toBe("skipped");
    // Ending the run leaves the step after the block pending: it is never marked skipped.
    expect(get().steps.again!.status).toBe("pending");
  });
});
