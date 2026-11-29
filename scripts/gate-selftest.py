#!/usr/bin/env python3
"""Gate self-test: apply every fixture to a scratch copy and judge the result.

    python3 -I scripts/gate-selftest.py [--case NAME]... [--allow-pending] [--keep] [--fixtures DIR]

Reads tests/gate-selftest/cases.toml (format in tests/gate-selftest/README.md).
For each case, on a fresh scratch git repository holding a copy of this
working tree (the base under test):

  1. apply each `base` patch in order, add `ratchet` ids to
     acceptance/passing.txt, commit: that commit is BASE (also origin/main);
  2. apply `change` and commit it with `title` as the subject;
  3. check the `pre` conditions;
  4. run the step named by expect.stage and judge its exit status, the
     lines it prints and, when given, its go test -json events.

The self-test exits 0 only if every fixture got its stated verdict: every
reject case rejected with every expected line, every accept case accepted.

A case with `pending` set names a rule today's gate does not check yet. When
the step accepts it, it is reported as PENDING with its owner, and it fails
the self-test: the fixture was not rejected. A pending case that is rejected
for some other reason fails as any other case does. --allow-pending
(ALLOW_PENDING=1 from make) reports PENDING cases without failing on them and
says the run is not a self-test pass; it is for looking at the state of the
gate, and neither the gate nor anything else may rely on its exit status.

--case runs only the named cases, plus every known-good case (a non-pending
change expected to pass the whole gate), which always runs. Such a run is
partial: it says so and never exits 0, so it cannot stand in for the full
self-test. It exits 2 when every case it ran got its verdict, 1 otherwise.

The title and decision stages run the steps of .github/workflows/gate.yml.
The job's and each step's `if:` are honoured: a title step that would not run
(disabled, or skipped by its condition), that does not run a shell script, or
whose failure would not fail the job, fails the self-test instead of counting
as a rejection.

Fails closed: an empty case list, a malformed case, an unknown stage, a patch
that does not apply, a patch file no case uses, a pre condition that does not
hold, no non-pending known-good change that passes the whole gate, or a
workflow condition the self-test cannot evaluate all fail the self-test.
Nothing is skipped. No third-party packages.
"""

import argparse
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib

ROOT = pathlib.Path(__file__).resolve().parent.parent
FIXTURES = ROOT / "tests/gate-selftest"
WORKFLOW = ".github/workflows/gate.yml"
TITLE_STEP = "Task id from the title"

STAGES = {"title", "decision-changes", "changes", "acceptance", "verify", "gate"}
CASE_KEYS = {"name", "rule", "title", "base", "ratchet", "change", "pre", "expect"}
EXPECT_KEYS = {"stage", "outcome", "lines", "events", "ids", "pending"}
PRE_KEYS = {"required", "unique_tests", "not_in_matrix"}
EVENT_KEYS = {"action", "package", "test", "output"}
ID_RE = re.compile(r"AT-[0-9]+")
TEST_RE = re.compile(r"Test_[A-Za-z0-9_]+")

GIT_ENV = {
    "GIT_CONFIG_NOSYSTEM": "1",
    "GIT_CONFIG_GLOBAL": os.devnull,
    "GIT_AUTHOR_NAME": "gate-selftest",
    "GIT_AUTHOR_EMAIL": "gate-selftest@invalid",
    "GIT_COMMITTER_NAME": "gate-selftest",
    "GIT_COMMITTER_EMAIL": "gate-selftest@invalid",
    "GIT_AUTHOR_DATE": "2000-01-01T00:00:00Z",
    "GIT_COMMITTER_DATE": "2000-01-01T00:00:00Z",
}


class CaseError(Exception):
    """The self-test could not judge the case: that is a failure, never a skip."""


def environment():
    env = {k: v for k, v in os.environ.items()
           if k not in ("MAKEFLAGS", "MFLAGS", "MAKELEVEL", "MAKEOVERRIDES")
           and not k.startswith("GITHUB_") and not k.startswith("GIT_")}
    env.update(GIT_ENV)
    return env


# ------------------------------------------------------------------ cases

def load_cases(fixtures):
    """The cases in FIXTURES/cases.toml, each with its patches resolved under
    FIXTURES (as case["_patch"][relative path] = absolute path)."""
    path = fixtures / "cases.toml"
    try:
        doc = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as e:
        raise CaseError(f"cannot read {path}: {e}") from e
    cases = doc.get("case", [])
    if not isinstance(cases, list) or not cases:
        raise CaseError(f"{path}: no cases; the self-test has nothing to prove")
    errors, names = [], set()
    for i, c in enumerate(cases):
        if not isinstance(c, dict):
            errors.append(f"case #{i}: not a table")
            continue
        errors += [f"case {c.get('name', '#' + str(i))}: {e}" for e in validate(c, fixtures)]
        n = c.get("name")
        if n in names:
            errors.append(f"case {n}: duplicate name")
        names.add(n)
    if errors:
        raise CaseError("malformed cases:\n  " + "\n  ".join(errors))
    if not any(known_good(c) for c in cases):
        errors.append("no known-good case: one change must be expected to pass the whole gate")
    used = {p for c in cases for p in [*c.get("base", []), c["change"]]}
    for p in sorted((fixtures / "patches").glob("*.patch")):
        if p.relative_to(fixtures).as_posix() not in used:
            errors.append(f"{p}: no case uses this patch")
    if errors:
        raise CaseError("malformed cases:\n  " + "\n  ".join(errors))
    for c in cases:
        c["_patch"] = {p: patch_path(fixtures, p) for p in [*c.get("base", []), c["change"]]}
    return cases


def strlist(v):
    return isinstance(v, list) and all(isinstance(x, str) for x in v)


def validate(c, fixtures):
    errs = []
    for k in sorted(set(c) - CASE_KEYS):
        errs.append(f"unknown key {k!r}")
    for k in ("name", "rule", "title", "change"):
        if not isinstance(c.get(k), str):
            errs.append(f"{k!r} must be a string")
    if not c.get("name"):
        errs.append("'name' must not be empty")
    if not strlist(c.get("base", [])):
        errs.append("'base' must be a list of patch paths")
    if not strlist(c.get("ratchet", [])) or not all(ID_RE.fullmatch(x) for x in c.get("ratchet", [])):
        errs.append("'ratchet' must be a list of acceptance ids")
    for p in [*c.get("base", []), c.get("change")]:
        if isinstance(p, str):
            try:
                if not patch_path(fixtures, p).is_file():
                    errs.append(f"patch {p} does not exist")
            except CaseError as e:
                errs.append(str(e))
    pre = c.get("pre", {})
    if not isinstance(pre, dict):
        errs.append("'pre' must be a table")
    else:
        for k in sorted(set(pre) - PRE_KEYS):
            errs.append(f"unknown pre condition {k!r}")
        for k in ("required", "not_in_matrix"):
            if not strlist(pre.get(k, [])) or not all(ID_RE.fullmatch(x) for x in pre.get(k, [])):
                errs.append(f"pre.{k} must be a list of acceptance ids")
        if not strlist(pre.get("unique_tests", [])) or not all(
                TEST_RE.fullmatch(x) for x in pre.get("unique_tests", [])):
            errs.append("pre.unique_tests must be a list of test function names")
    e = c.get("expect")
    if not isinstance(e, dict):
        return errs + ["'expect' must be a table"]
    for k in sorted(set(e) - EXPECT_KEYS):
        errs.append(f"unknown expect key {k!r}")
    if e.get("stage") not in STAGES:
        errs.append(f"expect.stage must be one of {sorted(STAGES)}")
    if e.get("outcome") not in ("reject", "accept"):
        errs.append("expect.outcome must be 'reject' or 'accept'")
    if not strlist(e.get("lines", [])):
        errs.append("expect.lines must be a list of strings")
    if not e.get("lines"):
        errs.append("expect.lines must state what the step prints")
    if "ids" in e and (e.get("stage") != "acceptance" or not strlist(e["ids"]) or not e["ids"]
                       or not all(ID_RE.fullmatch(x) for x in e["ids"])):
        errs.append("expect.ids must be a non-empty list of acceptance ids, for stage acceptance")
    if "pending" in e and (not isinstance(e["pending"], str) or not e["pending"]
                           or e.get("outcome") != "reject"):
        errs.append("expect.pending must name a task (or 'unowned') on a reject case")
    events = e.get("events", [])
    if not isinstance(events, list) or not all(isinstance(x, dict) and x and set(x) <= EVENT_KEYS
                                               and all(isinstance(v, str) for v in x.values())
                                               for x in events):
        errs.append(f"expect.events must be a list of tables with keys among {sorted(EVENT_KEYS)}")
    return errs


def patch_path(fixtures, p):
    full = (fixtures / p).resolve()
    if not full.is_relative_to(fixtures.resolve()):
        raise CaseError(f"patch {p} is outside {fixtures}")
    return full


# ------------------------------------------------------------- scratch copy

def run(args, cwd, env, check=True, **kw):
    out = subprocess.run(args, cwd=cwd, env=env, capture_output=True, text=True, **kw)
    if check and out.returncode != 0:
        raise CaseError(f"{' '.join(map(str, args))} exited {out.returncode}:\n{out.stdout}{out.stderr}")
    return out


def tree_files(env):
    """Tracked and untracked, not ignored, files of the working tree as it is now."""
    out = run(["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"], ROOT, env)
    return sorted({f for f in out.stdout.split("\0") if f})


def copy_tree(files, dest):
    for f in files:
        src, dst = ROOT / f, dest / f
        if not src.is_symlink() and not src.exists():
            continue  # deleted in the working tree: not part of the base under test
        dst.parent.mkdir(parents=True, exist_ok=True)
        if src.is_symlink():
            os.symlink(os.readlink(src), dst)
        elif src.is_file():
            shutil.copy2(src, dst)


def git(cwd, env, *args, check=True):
    return run(["git", *args], cwd, env, check=check)


def commit(cwd, env, message):
    git(cwd, env, "add", "-A")
    git(cwd, env, "commit", "-q", "--no-verify", "--allow-empty", "--allow-empty-message", "-m", message)
    return git(cwd, env, "rev-parse", "HEAD").stdout.strip()


def apply_patch(case, cwd, env, p):
    out = git(cwd, env, "apply", "--whitespace=nowarn", str(case["_patch"][p]), check=False)
    if out.returncode != 0:
        raise CaseError(f"patch {p} does not apply; regenerate it against this base:\n{out.stderr}")


def ratchet(cwd, ids):
    f = cwd / "acceptance/passing.txt"
    have = f.read_text(encoding="utf-8").split() if f.exists() else []
    merged = sorted(set(have) | set(ids))
    f.parent.mkdir(parents=True, exist_ok=True)
    f.write_text("\n".join(merged) + ("\n" if merged else ""), encoding="utf-8")


def prepare(case, files, scratch, env):
    cwd = scratch / "repo"
    cwd.mkdir(parents=True)
    copy_tree(files, cwd)
    git(cwd, env, "init", "-q", "-b", "main")
    commit(cwd, env, "gate-selftest: base under test")
    for p in case.get("base", []):
        apply_patch(case, cwd, env, p)
    if case.get("ratchet"):
        ratchet(cwd, case["ratchet"])
    base = commit(cwd, env, "gate-selftest: case base")
    # The workflow judges a pull request against origin/<base_ref>.
    git(cwd, env, "update-ref", "refs/remotes/origin/main", base)
    apply_patch(case, cwd, env, case["change"])
    commit(cwd, env, case["title"])
    return cwd, base


# ----------------------------------------------------------- pre conditions

def check_pre(case, cwd, base, task, env):
    pre = case.get("pre", {})
    problems = []
    if pre.get("required"):
        if not task:
            raise CaseError("pre.required needs a task id in the title")
        out = run([sys.executable, "-I", "tools/plan.py", "required", task], cwd, env)
        have = set(out.stdout.split())
        missing = [x for x in pre["required"] if x not in have]
        if missing:
            problems.append(f"pre.required: {task} is not judged by {', '.join(missing)} "
                            f"(plan.py required lists: {' '.join(sorted(have)) or 'nothing'})")
    if pre.get("unique_tests"):
        ls = git(cwd, env, "ls-tree", "-r", "--name-only", base, "--", "tests/acceptance/")
        counts = {name: 0 for name in pre["unique_tests"]}
        for f in ls.stdout.splitlines():
            if not f.endswith("_test.go"):
                continue
            text = git(cwd, env, "show", f"{base}:{f}").stdout
            for name in counts:
                counts[name] += len(re.findall(r"\bfunc " + re.escape(name) + r"\(", text))
        for name, n in counts.items():
            if n != 1:
                problems.append(f"pre.unique_tests: {name} is declared {n} time(s) under tests/acceptance/ at BASE")
    if pre.get("not_in_matrix"):
        text = git(cwd, env, "show", f"{base}:acceptance/matrix.toml").stdout
        try:
            listed = {t.get("id") for t in tomllib.loads(text).get("test", [])}
        except tomllib.TOMLDecodeError as e:
            raise CaseError(f"acceptance/matrix.toml at BASE: {e}") from e
        clash = [x for x in pre["not_in_matrix"] if x in listed]
        if clash:
            problems.append(f"pre.not_in_matrix: acceptance/matrix.toml lists {', '.join(clash)}")
    if problems:
        raise CaseError("pre condition does not hold:\n  " + "\n  ".join(problems))


# ---------------------------------------------------------------- workflow

def indent_of(ln):
    return len(ln) - len(ln.lstrip())


def workflow_steps(text):
    """The single job in gate.yml: (its keys other than steps, its steps),
    each step with its name, id, if, env and run.

    A small reader for the shape that file has; anything it does not
    recognise raises, so a reshaped workflow fails the self-test instead of
    being misread."""
    lines = text.splitlines()
    try:
        start = next(i for i, ln in enumerate(lines) if re.fullmatch(r"\s+steps:\s*", ln))
    except StopIteration:
        raise CaseError(f"{WORKFLOW}: no steps") from None
    indent = indent_of(lines[start])
    # The job's own keys: from its name line down to steps:, at steps' indent.
    job, j = {}, start - 1
    while j >= 0 and (not lines[j].strip() or lines[j].lstrip().startswith("#")
                      or indent_of(lines[j]) >= indent):
        jm = re.fullmatch(r"\s*([a-z-]+):\s*(.*)", lines[j])
        if lines[j].strip() and indent_of(lines[j]) == indent and jm:
            job[jm.group(1)] = jm.group(2)
        j -= 1
    if j < 0 or not re.fullmatch(r"\s+[A-Za-z0-9_-]+:\s*", lines[j]):
        raise CaseError(f"{WORKFLOW}: cannot find the job that holds the steps")
    job_indent = indent_of(lines[j])
    steps, cur, i = [], None, start + 1
    while i < len(lines):
        ln = lines[i]
        if not ln.strip() or ln.lstrip().startswith("#"):
            i += 1
            continue
        ind = indent_of(ln)
        if ind <= indent:
            if ind >= job_indent:
                raise CaseError(f"{WORKFLOW}:{i + 1}: more than one job, or a key after steps; "
                                "the self-test reads a single job whose steps come last")
            break
        body = ln.strip()
        if body.startswith("- "):
            cur = {"env": {}}
            steps.append(cur)
            key_indent = ind + 2
            body = body[2:]
        elif cur is None or ind != key_indent:
            i += 1
            continue  # nested under a key handled below (with:, env: values)
        m = re.fullmatch(r"([a-z-]+):\s*(.*)", body)
        if not m:
            raise CaseError(f"{WORKFLOW}:{i + 1}: cannot read {ln!r}")
        key, val = m.groups()
        i += 1
        if key == "run" and val in ("|", "|-"):
            block = []
            while i < len(lines) and (not lines[i].strip()
                                      or len(lines[i]) - len(lines[i].lstrip()) > key_indent):
                block.append(lines[i])
                i += 1
            while block and not block[-1].strip():
                block.pop()
            pad = min(len(b) - len(b.lstrip()) for b in block if b.strip())
            cur["run"] = "\n".join(b[pad:] for b in block) + "\n"
        elif key == "env":
            while i < len(lines) and (not lines[i].strip()
                                      or len(lines[i]) - len(lines[i].lstrip()) > key_indent):
                em = re.fullmatch(r"\s*([A-Z_][A-Z0-9_]*):\s*(.*)", lines[i])
                if lines[i].strip() and not em:
                    raise CaseError(f"{WORKFLOW}:{i + 1}: cannot read env entry {lines[i]!r}")
                if em:
                    cur["env"][em.group(1)] = em.group(2)
                i += 1
        elif key == "run":
            cur["run"] = val + "\n"
        else:
            cur[key] = val
    return job, steps


def expand(value, ctx):
    def sub(m):
        expr = m.group(1).strip()
        if expr not in ctx:
            raise CaseError(f"{WORKFLOW}: the self-test cannot evaluate ${{{{ {expr} }}}}")
        return ctx[expr]
    return re.sub(r"\$\{\{(.*?)\}\}", sub, value)


def condition(where, cond, ctx):
    """Whether a job or step with `if: cond` runs (no `if` runs). Only the
    forms gate.yml uses are understood; anything else raises."""
    if cond is None:
        return True
    expr = cond.strip()
    for q in ("'", '"'):
        if len(expr) >= 2 and expr[0] == q and expr[-1] == q:
            expr = expr[1:-1].strip()
    m = re.fullmatch(r"\$\{\{(.*)\}\}", expr)
    if m:
        expr = m.group(1).strip()
    if expr in ("true", "false"):
        return expr == "true"
    m = re.fullmatch(r"steps\.([a-z]+)\.outputs\.([a-z]+) == '([a-z]+)'", expr)
    if not m:
        raise CaseError(f"{WORKFLOW}: {where}: the self-test cannot evaluate if: {cond}")
    return ctx.get(f"steps.{m.group(1)}.outputs.{m.group(2)}", "") == m.group(3)


# The keys of a step the self-test runs. Anything else (continue-on-error,
# shell, timeout-minutes, working-directory, uses...) could change whether or
# how the step runs, or whether its failure fails the job, so it raises.
RUN_STEP_KEYS = {"name", "id", "if", "env", "run"}
# Job keys that do not change whether the steps run or whether a failing
# step fails the job.
JOB_KEYS = {"runs-on", "name", "permissions"}


def runnable(step, where):
    extra = sorted(set(step) - RUN_STEP_KEYS)
    if extra or "run" not in step:
        what = f"has {', '.join(extra)}" if extra else "has no run script"
        raise CaseError(f"{WORKFLOW}: {where} {what}; the self-test cannot run it as the runner would")


def run_step(step, ctx, cwd, env, scratch):
    out_file = scratch / f"github-output-{len(list(scratch.glob('github-output-*')))}"
    out_file.write_text("")
    script = scratch / "step.sh"
    script.write_text(expand(step["run"], ctx))
    step_env = dict(env, GITHUB_OUTPUT=str(out_file))
    for k, v in step["env"].items():
        step_env[k] = expand(v, ctx)
    # The shell GitHub uses for `run` on Linux.
    res = subprocess.run(["bash", "--noprofile", "--norc", "-eo", "pipefail", str(script)],
                         cwd=cwd, env=step_env, capture_output=True, text=True)
    outputs = {}
    for ln in out_file.read_text().splitlines():
        if "=" in ln:
            k, v = ln.split("=", 1)
            outputs[k] = v
    if step.get("id"):
        for k, v in outputs.items():
            ctx[f"steps.{step['id']}.outputs.{k}"] = v
    return res.returncode, res.stdout + res.stderr


def stage_workflow(case, cwd, env, scratch, decision):
    job, steps = workflow_steps((cwd / WORKFLOW).read_text(encoding="utf-8"))
    names = [s.get("name") for s in steps]
    if names.count(TITLE_STEP) != 1:
        raise CaseError(f"{WORKFLOW}: expected exactly one step named {TITLE_STEP!r}")
    ctx = {"github.event.pull_request.title": case["title"], "github.base_ref": "main"}
    extra = sorted(set(job) - JOB_KEYS - {"if"})
    if extra:
        raise CaseError(f"{WORKFLOW}: the job has {', '.join(extra)}; the self-test cannot tell "
                        "whether its steps run, or whether a failing step fails it")
    if not condition("the job", job.get("if"), ctx):
        raise CaseError(f"{WORKFLOW}: the job does not run (if: {job['if']}), so nothing checks the title")
    at = names.index(TITLE_STEP)
    title = steps[at]
    runnable(title, f"step {TITLE_STEP!r}")
    # The title step comes before any step that sets an output, so its
    # condition sees only the event; one that would not run checks nothing,
    # and a rejection it never printed must not count.
    if not condition(f"step {TITLE_STEP!r}", title.get("if"), ctx):
        raise CaseError(f"{WORKFLOW}: step {TITLE_STEP!r} does not run (if: {title['if']}), "
                        "so nothing checks the title")
    status, output = run_step(title, ctx, cwd, env, scratch)
    if not decision or status != 0:
        return status, output
    kind = ctx.get(f"steps.{title.get('id')}.outputs.kind")
    if kind != "decision":
        raise CaseError(f"the title step did not dispatch {case['title']!r} as a decision (kind={kind!r})")
    # Run every later step the decision dispatch enables, as the runner would.
    ran = 0
    for s in steps[at + 1:]:
        where = f"step {s.get('name', '#' + str(steps.index(s)))!r}"
        if not condition(where, s.get("if"), ctx):
            continue
        runnable(s, where)
        ran += 1
        status, out = run_step(s, ctx, cwd, env, scratch)
        output += out
        if status != 0:
            return status, output
    if not ran:
        raise CaseError(f"{WORKFLOW}: kind=decision enables no step; nothing judges the change")
    return 0, output


# ------------------------------------------------------------------ stages

def run_stage(case, cwd, base, task, env, scratch):
    stage = case["expect"]["stage"]
    if stage == "title":
        return stage_workflow(case, cwd, env, scratch, decision=False)
    if stage == "decision-changes":
        return stage_workflow(case, cwd, env, scratch, decision=True)
    if not task:
        raise CaseError(f"stage {stage} needs a task id at the start of the title")
    if stage == "changes":
        cmd = [sys.executable, "-I", "tools/plan.py", "changes", task, base]
    elif stage == "acceptance":
        ids = case["expect"].get("ids")
        if ids is None:
            ids = run([sys.executable, "-I", "tools/plan.py", "required", task], cwd, env).stdout.split()
        cmd = ["make", "verify-acceptance", f"IDS={' '.join(ids)}"]
    elif stage == "verify":
        cmd = ["make", "verify"]
    else:
        cmd = ["bash", "scripts/gate.sh", task, base]
    res = subprocess.run(cmd, cwd=cwd, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                         stdin=subprocess.DEVNULL, text=True)
    return res.returncode, res.stdout


def events_in(output):
    found = []
    for ln in output.splitlines():
        ln = ln.strip()
        if not ln.startswith("{"):
            continue
        try:
            ev = json.loads(ln)
        except ValueError:
            continue
        if isinstance(ev, dict):
            found.append(ev)
    return found


def event_matches(want, ev):
    for k, v in want.items():
        got = ev.get(k.capitalize())
        if not isinstance(got, str):
            return False
        if (got.strip() if k == "output" else got) != v:
            return False
    return True


def judge(case, status, output):
    """Problems with the step's answer, as compared with the case; empty if it holds."""
    e = case["expect"]
    printed = set(output.splitlines())
    problems = []
    if e["outcome"] == "reject" and status == 0:
        problems.append("the step accepted the change (exit 0); expected a rejection")
    if e["outcome"] == "accept" and status != 0:
        problems.append(f"the step rejected the change (exit {status}); expected it to pass")
    for ln in e["lines"]:
        if ln not in printed:
            problems.append(f"missing line: {ln}")
    evs = events_in(output)
    for want in e.get("events", []):
        if not any(event_matches(want, ev) for ev in evs):
            problems.append(f"missing go test event: {json.dumps(want, sort_keys=True)}")
    return problems


def tail(text, n=40):
    lines = text.splitlines()
    cut = lines[-n:]
    return ("  ...\n" if len(lines) > n else "") + "\n".join("  | " + ln for ln in cut)


def run_case(case, files, workdir, env):
    """Returns (verdict, detail): PASS, PENDING or FAIL."""
    scratch = workdir / re.sub(r"[^A-Za-z0-9_.-]", "_", case["name"])
    scratch.mkdir()
    cwd, base = prepare(case, files, scratch, env)
    m = re.match(r"(T-[0-9]{3}): ", case["title"])
    task = m.group(1) if m else None
    check_pre(case, cwd, base, task, env)
    status, output = run_stage(case, cwd, base, task, env, scratch)
    problems = judge(case, status, output)
    pending = case["expect"].get("pending")
    if not problems:
        note = f" (pending {pending} is now enforced; the case can drop `pending`)" if pending else ""
        return "PASS", f"{case['expect']['stage']} {case['expect']['outcome']}s, as expected{note}"
    if pending and status == 0:
        return "PENDING", f"not checked yet; owner {pending}; the {case['expect']['stage']} step accepts it today"
    return "FAIL", "\n  ".join(problems) + f"\n  output of the {case['expect']['stage']} step:\n" + tail(output)


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--case", action="append", default=[],
                    help="run only this case, and the known-good cases (repeatable); a partial run never exits 0")
    ap.add_argument("--allow-pending", action="store_true",
                    help="report pending cases the gate accepts today without failing on them; "
                         "for inspection only, never what the gate relies on")
    ap.add_argument("--keep", action="store_true", help="keep the scratch copies")
    ap.add_argument("--fixtures", type=pathlib.Path, default=FIXTURES,
                    help=f"directory holding cases.toml and patches/ (default {FIXTURES.relative_to(ROOT)})")
    args = ap.parse_args(argv[1:])
    env = environment()
    try:
        cases = load_cases(args.fixtures.resolve())
        files = tree_files(env)
    except CaseError as e:
        print(f"gate-selftest: FAIL: {e}")
        return 1
    total = len(cases)
    partial = bool(args.case)
    if partial:
        unknown = sorted(set(args.case) - {c["name"] for c in cases})
        if unknown:
            print(f"gate-selftest: FAIL: no such case: {', '.join(unknown)}")
            return 1
        # The known-good cases always run: a run whose control is broken
        # proves nothing about the cases it selected.
        cases = [c for c in cases if c["name"] in args.case or known_good(c)]
    workdir = pathlib.Path(tempfile.mkdtemp(prefix="gate-selftest-"))
    counts = {"PASS": 0, "PENDING": 0, "FAIL": 0}
    try:
        for case in cases:
            print(f"gate-selftest: {case['name']}: {case['rule']}", flush=True)
            try:
                verdict, detail = run_case(case, files, workdir, env)
            except CaseError as e:
                verdict, detail = "FAIL", str(e)
            counts[verdict] += 1
            print(f"gate-selftest: {verdict} {case['name']}: {detail}", flush=True)
    finally:
        if args.keep:
            print(f"gate-selftest: scratch copies kept in {workdir}")
        else:
            shutil.rmtree(workdir, ignore_errors=True)
    print(f"gate-selftest: {len(cases)} of {total} case(s): {counts['PASS']} pass, "
          f"{counts['PENDING']} pending, {counts['FAIL']} fail")
    pending_fails = counts["PENDING"] and not args.allow_pending
    if pending_fails:
        print(f"gate-selftest: FAIL: {counts['PENDING']} pending case(s) not rejected; "
              "every fixture must be rejected for its stated reason")
    elif counts["PENDING"]:
        print(f"gate-selftest: {counts['PENDING']} pending case(s) not rejected, allowed by "
              "--allow-pending; this is not a self-test pass")
    failed = counts["FAIL"] or pending_fails
    if partial:
        print(f"gate-selftest: PARTIAL: ran {len(cases)} of {total} cases; "
              f"{'some failed' if failed else 'all that ran got their verdict'}; "
              "a partial run is not a self-test pass")
        return 1 if failed else 2
    return 1 if failed else 0


def known_good(c):
    e = c["expect"]
    return e["stage"] == "gate" and e["outcome"] == "accept" and "pending" not in e


if __name__ == "__main__":
    sys.exit(main(sys.argv))
