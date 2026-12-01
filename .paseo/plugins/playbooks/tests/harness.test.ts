// T-212: loads this repository's playbooks with the installed paseo-playbooks
// plugin's own loader, and runs the toys of spec_tests and units (T-200's toy
// task) in its Runtime, in this process, with a fake daemon and no agents. The
// real playbooks are loaded and compared with their toys; they are not run.
// This is not a run on a Paseo daemon.
//
// From the repository root, with the two variables set as in
// docs/spikes/factory.md:
//
//   cd .paseo/plugins/playbooks/tests
//   node "$SPIKE_NODE_MODULES/vitest/vitest.mjs" run --config vitest.config.mjs
//
// No polling and no sleeps: each wait resolves on the RunStore's own change
// notifications, and a hang is caught by the runner's test timeout.
import { mkdir, mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

const checkout = process.env.PLUGIN_CHECKOUT!;
const repo = path.resolve(__dirname, "../../../..");

type StepDef = { id: string; needs?: string[]; when?: unknown; on?: unknown; outcomes?: string[]; outputs?: Record<string, unknown>; role?: unknown };
type Playbook = { steps: StepDef[]; outcomes?: string[] };
type Loaded = { id: string; hidden: boolean; errors: string[]; playbook?: Playbook };
type Step = { status: string; attempts: Array<{ report?: { outcome: string } | null }>; outputs?: Record<string, unknown> };
type Entry = { seq: number; type: string; stepId: string | null; detail: string };
type Run = { id: string; status: string; failure?: string | null; steps: Record<string, Step>; gates: unknown[]; history: Entry[] };
type Store = { init(): Promise<void>; get(id: string): Run | undefined; onChange(listener: (before: Run, after: Run) => void): void };

let loadPlaybooks: (dir: string) => Promise<{ entries: Loaded[] }>;
let Runtime: new (store: unknown, options: Record<string, unknown>) => {
  attach(paseo: unknown): Promise<void>;
  dispose(): Promise<void>;
  startPlaybook(caller: unknown, id: string, inputs: Record<string, unknown>, options: { playbook: unknown }): Promise<{ id: string }>;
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
  scratch = await mkdtemp(path.join(tmpdir(), "t212-"));
  // The scripts' records, outside the checkout.
  for (const [name, variable] of [["spike", "SPIKE_STATE_DIR"], ["units", "STP_UNITS_STATE_DIR"]]) {
    process.env[variable] = path.join(scratch, name);
    await mkdir(process.env[variable]!, { mode: 0o700 });
  }
  entries = new Map((await loadPlaybooks(repo)).entries.map((entry) => [entry.id, entry]));
});

afterAll(async () => {
  await Promise.all(runtimes.splice(0).map((runtime) => runtime.dispose()));
  if (scratch) await rm(scratch, { recursive: true, force: true });
});

/** Just enough of the daemon API: the workspace is this repository, and no agent ever runs. */
function fakePaseo() {
  const ref = () => {
    throw new Error("a toy asked for an agent");
  };
  const workspace = { id: "ws", projectId: "p", workspaceDirectory: repo };
  return { agents: { ref }, workspaces: { ref: () => ({ refresh: async () => workspace }) } };
}

/** Runs a playbook until it ends or opens a gate, and prints its history. */
async function run(id: string, inputs: Record<string, unknown> = {}): Promise<Run> {
  const entry = entries.get(id)!;
  expect(entry.errors).toEqual([]);
  const store = new RunStore(path.join(scratch, `runs-${++runs}`));
  await store.init();
  let wake = () => {};
  store.onChange(() => wake());
  const runtime = new Runtime(store, { autoStartAgents: false });
  runtimes.push(runtime);
  await runtime.attach(fakePaseo());
  const started = await runtime.startPlaybook({ id: "", workspaceId: "ws", cwd: repo }, id, inputs, { playbook: entry.playbook });
  const done = await new Promise<Run>((resolve) => {
    wake = () => {
      const now = store.get(started.id);
      if (now && (["completed", "failed", "canceled"].includes(now.status) || now.gates.length > 0)) resolve(now);
    };
    wake();
  });
  const shown = done.history.length > 80 ? [...done.history.slice(0, 30), ...done.history.slice(-30)] : done.history;
  console.log([
    `=== ${id} ${JSON.stringify(inputs)}: ${done.status}${done.failure ? ` (${done.failure})` : ""}, ${done.history.length} entries, ${done.gates.length} gate(s)`,
    ...shown.map((e) => `  ${e.seq} ${e.type} ${e.stepId ?? "-"} ${e.detail}`.slice(0, 220)),
  ].join("\n"));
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
    for (const id of ["spec_tests", "units", "toy_spec_tests", "toy_units", "toy_spec_units"]) expect(entries.get(id)?.hidden).toBe(true);
  });

  it.each(["spec_tests", "units"])("the toy of %s keeps its steps, outcomes, outputs and routes", (id) => {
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
