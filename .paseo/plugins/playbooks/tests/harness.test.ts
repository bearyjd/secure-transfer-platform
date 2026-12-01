// T-212: loads this repository's playbooks with the installed paseo-playbooks
// plugin's own loader, and runs the toys of spec_tests and units (T-200's toy
// task) in its Runtime, in this process, with a fake daemon and no agents. The
// real playbooks are loaded, compared with their toys, and checked for what
// each step is handed. They also run, in a throwaway repository, with their
// real scripts, each role step replaced by a scripted stub and make by a
// stand-in. No role runs. This is not a run on a Paseo daemon.
//
// From the repository root, with the two variables set as in
// docs/spikes/factory.md:
//
//   cd .paseo/plugins/playbooks/tests
//   node "$SPIKE_NODE_MODULES/vitest/vitest.mjs" run --config vitest.config.mjs
//
// No polling and no sleeps: each wait resolves on the RunStore's own change
// notifications, and a hang is caught by the runner's test timeout.
import { execFileSync } from "node:child_process";
import { chmod, cp, mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

const checkout = process.env.PLUGIN_CHECKOUT!;
const repo = path.resolve(__dirname, "../../../..");

type Sourced = Record<string, { source: string }>;
type StepDef = { id: string; needs?: string[]; when?: unknown; on?: unknown; outcomes: string[]; inputs: Sourced; outputs?: Record<string, unknown>; prompt: string; role?: string };
type Playbook = { steps: StepDef[]; outcomes?: string[]; outputs: Sourced; manager?: unknown; managerMode?: unknown };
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

/** Just enough of the daemon API: one workspace, and no agent ever runs. */
function fakePaseo(dir: string) {
  const ref = () => {
    throw new Error("a run asked for an agent");
  };
  const workspace = { id: "ws", projectId: "p", workspaceDirectory: dir };
  return { agents: { ref }, workspaces: { ref: () => ({ refresh: async () => workspace }) } };
}

/** Runs a playbook until it ends or opens a gate, and prints its history. */
async function run(id: string, inputs: Record<string, unknown> = {}, given?: { playbook: Playbook; dir: string }): Promise<Run> {
  const entry = entries.get(id)!;
  expect(entry.errors).toEqual([]);
  const { playbook, dir } = given ?? { playbook: entry.playbook!, dir: repo };
  const store = new RunStore(path.join(scratch, `runs-${++runs}`));
  await store.init();
  let wake = () => {};
  store.onChange(() => wake());
  const runtime = new Runtime(store, { autoStartAgents: false });
  runtimes.push(runtime);
  await runtime.attach(fakePaseo(dir));
  const started = await runtime.startPlaybook({ id: "", workspaceId: "ws", cwd: dir }, id, inputs, { playbook });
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

/** What each step of the real playbooks is handed, and from where. */
const TASK_ID = "{{ playbook.inputs.task_id }}";
const SPEC_COMMIT = "{{ playbook.inputs.spec_commit }}";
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
with open(os.environ["STUB_LOG"], "a") as log:
    log.write(json.dumps({"step": step, "inputs": handed}) + "\\n")
outputs = {}
if step == "write":
    write("docs/units/T-020.toml", 'task = "T-020"\\n' + ${JSON.stringify(UNIT_SPEC)})
    for name in ("Parse", "Put"):
        write(f"internal/a/{name.lower()}_test.go", f"package a\\n\\nfunc Test{name}(t *testing.T) {{}}\\n")
elif step == "implement":
    if handed["item"] == os.environ.get("STUB_WEAKENS_AT"):
        write("internal/a/parse_test.go", "package a\\n")
    else:
        with open("internal/a/a.go", "a") as code:
            code.write("// built " + handed["item"] + "\\n")
if step != "request":
    git("add", "-A")
    git("commit", "-q", "-m", "T-020: stub " + step)
if step == "write":
    outputs = {"spec_commit": git("rev-parse", "HEAD")}
print(json.dumps({"outcome": "success", "summary": "stub " + step, "outputs": outputs}))
`;

/** Stands in for make: dev-deps does nothing, next-unit names the first unit no stub has built. */
const STUB_MAKE = `#!/usr/bin/env python3
import json, pathlib, sys
if "next-unit" in sys.argv:
    built = pathlib.Path("internal/a/a.go").read_text()
    left = [u for u in ("internal/a:Parse", "internal/a:Store.Put") if "built " + u not in built]
    print(json.dumps({"outcome": "item" if left else "empty", "summary": "s", "outputs": {"item": (left + ["none"])[0]}}))
`;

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
    git("update-ref", "refs/remotes/origin/main", "HEAD");
    git("checkout", "-q", "-b", "task");
  });

  afterAll(() => {
    for (const name of Object.keys(process.env)) if (!(name in saved)) delete process.env[name];
    Object.assign(process.env, saved);
  });

  /** The real playbook, each role step turned into the stub script with the same inputs, outputs and routes. */
  function stubbed(id: string): Playbook {
    const playbook = structuredClone(entries.get(id)!.playbook!);
    const toy = entries.get(`toy_${id}`)!.playbook!;
    playbook.manager = toy.manager;
    playbook.managerMode = toy.managerMode;
    playbook.steps = playbook.steps.map((step) => {
      if (!step.role) return step;
      const { role, ...rest } = step;
      return { ...rest, kind: "script", script: ".paseo/plugins/playbooks/scripts/stub-role", prompt: "", agent: {}, outcomes: [...step.outcomes, "failure"], timeoutMs: 60_000 };
    });
    return playbook;
  }

  const real = (id: string, inputs: Record<string, unknown>) => run(id, inputs, { playbook: stubbed(id), dir });

  /** What the stubs were handed since the last call. */
  async function handed(): Promise<Array<{ step: string; inputs: Record<string, string> }>> {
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
