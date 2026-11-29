#!/usr/bin/env python3
"""Gate self-test: apply every fixture to a scratch copy and judge the result.

    python3 -I scripts/gate-selftest.py [--case NAME]... [--keep] [--fixtures DIR]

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
for some other reason fails as any other case does. Every case always runs
and every verdict, PENDING included, is printed; there is no option that lets
a run with a PENDING case exit 0.

--case runs only the named cases, plus every known-good case (a non-pending
change expected to pass the whole gate), which always runs. Such a run is
partial: it says so and never exits 0, so it cannot stand in for the full
self-test. It exits 2 when every case it ran got its verdict, 1 otherwise.

The title and decision stages run the steps of .github/workflows/gate.yml,
and only if its `on:` trigger runs it for a pull request into main. The job's
and each step's `if:` are honoured: a title step that would not run
(disabled, or skipped by its condition), that does not run a shell script, or
whose failure would not fail the job, fails the self-test instead of counting
as a rejection.

Only the workflow keys the self-test emulates are accepted: top-level name,
run-name, permissions, on and jobs; job keys runs-on, name, permissions, if
and steps; step keys name, id, if, env and run. Anything else, such as
`defaults` at the workflow or job level, a workflow or job `env`, `shell` or
`working-directory`, fails the case with "unsupported workflow".

Every step before the title step must be an unconditional actions/checkout
with fetch-depth: 0, which the scratch copy (full history) already stands
for, and there must be one. Any other step there (a run step, another
action, a conditional or shallow checkout) is not emulated, so whether the
title step is reached is unknown: "unsupported workflow".

A case judged by a task stage (changes, acceptance, verify, gate), the
known-good case included, first goes through the title step, which must
pass and dispatch kind=task with the title's task id; a title step that
rejects or misreads task titles fails those cases. Then, on a fresh copy of
the case, the workflow runs from the title step up to its Gate step: every
step in between that its `if:` enables must pass, the Gate step must be
enabled and run `scripts/gate.sh <task id> origin/main`, and, for a task
whose role at BASE is neither lead nor tests, the files under scripts,
tools, Makefile, acceptance, tasks, clapet and deploy/dev (the gate's own
files) must be BASE's when Gate starts: one file under each is changed in
that copy first, and the workflow must have put it back. Otherwise the case
fails ("never reached Gate", "did not restore") before its stage runs, so
the stage's direct verdict is credited only when the workflow would reach
the same Gate on the same gate files.

A cases.toml over MAX_MANIFEST_BYTES (1 MiB) is refused before it is parsed
and before any scratch copy is made.

Preparing a case never follows a symbolic link: every path the runner
copies, patches, ratchets (acceptance/passing.txt) or writes in a scratch
copy, and the workflow it reads, must have no link on the way and stay
inside the scratch copy, or the case fails before anything is written.

The decision stage runs the workflow's steps with a `python3` on PATH that
records every invocation: its arguments, its exit status, its output and the
files under tools/ at the time it ran. The verdict and the expected lines are
judged on the last `tools/plan.py decision-changes` invocation alone, and
every invocation must have run BASE's tools/ exactly: a step that judges the
change with the change's own checker (say, because the workflow no longer
restores tools/ from BASE) fails the case. A rejection counts only if the
step that ran that invocation is the step that failed, every line the
checker printed appears in that step's own output, and, on a fresh copy of
the case with the same invocation forced to exit 0, the same step passes.
So a step that swallows the checker's status, redirects its output, or fails
for a reason of its own fails the case, even if a later step fails.

Every expect.lines entry must hold a non-blank line: a blank one would match
any output, so a silent non-zero exit would satisfy a reject case.

scripts/gate-selftest-check.py checks these properties of the runner.

Output is split into lines on "\\n" only, with one trailing "\\r" removed;
any other control character is part of the line.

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
import shlex
import shutil
import subprocess
import sys
import tempfile
import tomllib

ROOT = pathlib.Path(__file__).resolve().parent.parent
FIXTURES = ROOT / "tests/gate-selftest"
WORKFLOW = ".github/workflows/gate.yml"
TITLE_STEP = "Task id from the title"
GATE_STEP = "Gate"
# The gate's own files, which the workflow restores from BASE before the Gate
# step for a task whose role is neither lead nor tests (deploy/dev only when
# BASE has it).
RESTORED = ("scripts", "tools", "Makefile", "acceptance", "tasks", "clapet", "deploy/dev")
# cases.toml larger than this is refused before it is parsed.
MAX_MANIFEST_BYTES = 1 << 20

TASK_STAGES = {"changes", "acceptance", "verify", "gate"}
STAGES = {"title", "decision-changes"} | TASK_STAGES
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
    FIXTURES (as case["_patch"][relative path] = absolute path). A manifest
    over MAX_MANIFEST_BYTES is refused before it is parsed."""
    path = fixtures / "cases.toml"
    try:
        with open(path, "rb") as f:
            data = f.read(MAX_MANIFEST_BYTES + 1)
    except OSError as e:
        raise CaseError(f"cannot read {path}: {e}") from e
    if len(data) > MAX_MANIFEST_BYTES:
        raise CaseError(f"{path} is over the size limit of {MAX_MANIFEST_BYTES} bytes; "
                        "refusing to parse it")
    try:
        doc = tomllib.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as e:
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
    elif strlist(e["lines"]):
        # A blank expected line matches any step that prints an empty line
        # (every output ends with one), so it states nothing: a silent
        # non-zero exit would satisfy a reject case.
        for n, ln in enumerate(e["lines"]):
            if not ln.strip():
                errs.append(f"expect.lines[{n}] is blank; each line must state what the step prints")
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

def output_lines(text):
    """The lines of a step's output: split on "\\n" only, one trailing "\\r"
    removed. Unlike str.splitlines(), a vertical tab, form feed, lone "\\r"
    or other control character does not end a line, so text before it stays
    part of the line and cannot be dropped to make a line match."""
    return [ln[:-1] if ln.endswith("\r") else ln for ln in text.split("\n")]


def decode(data):
    # Bytes, not text=True: universal newlines would turn a lone "\r" into a
    # line break before output_lines saw it.
    return data.decode("utf-8", errors="replace")


def run(args, cwd, env, check=True, **kw):
    out = subprocess.run(args, cwd=cwd, env=env, capture_output=True, text=True, **kw)
    if check and out.returncode != 0:
        raise CaseError(f"{' '.join(map(str, args))} exited {out.returncode}:\n{out.stdout}{out.stderr}")
    return out


def tree_files(env):
    """Tracked and untracked, not ignored, files of the working tree as it is now."""
    out = run(["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"], ROOT, env)
    return sorted({f for f in out.stdout.split("\0") if f})


def inside(root, rel, what):
    """root/rel, for the runner to read, write or patch. Raises, before
    anything is touched, if any part of the path (rel itself included) is a
    symbolic link, or if it would resolve outside root: the runner never
    follows a link in a scratch copy, so a link a patch or the base under
    test planted cannot make it write elsewhere."""
    parts = pathlib.PurePosixPath(rel).parts
    if not parts or any(p in ("", ".", "..") for p in parts) or pathlib.PurePosixPath(rel).is_absolute():
        raise CaseError(f"{what}: {rel!r} is not a plain path inside the scratch copy")
    real_root = root.resolve()
    p = root
    for part in parts:
        p = p / part
        if p.is_symlink():
            raise CaseError(f"{what}: {p.relative_to(root).as_posix()} is a symbolic link in the scratch "
                            f"copy; the self-test does not follow links (refusing {rel})")
    if not p.resolve().is_relative_to(real_root):
        raise CaseError(f"{what}: {rel} resolves outside the scratch copy; refusing it")
    return p


def copy_tree(files, dest):
    for f in files:
        src = ROOT / f
        if not src.is_symlink() and not src.exists():
            continue  # deleted in the working tree: not part of the base under test
        dst = inside(dest, f, "copying the base under test")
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


def patch_targets(cwd, env, patch):
    """Every path a patch touches, old and new names of a rename included."""
    out = git(cwd, env, "apply", "--numstat", "-z", str(patch), check=False)
    if out.returncode != 0:
        raise CaseError(f"cannot read the paths of patch {patch}:\n{out.stderr}")
    toks, paths, i = out.stdout.split("\0"), [], 0
    while i < len(toks):
        if not toks[i]:
            i += 1
            continue
        fields = toks[i].split("\t", 2)
        if len(fields) != 3:
            raise CaseError(f"cannot read the paths of patch {patch}: {toks[i]!r}")
        if fields[2]:
            paths.append(fields[2])
            i += 1
        else:  # a rename or copy: the old and the new name follow
            paths += toks[i + 1:i + 3]
            i += 3
    if not paths:
        raise CaseError(f"patch {patch} touches no path")
    return paths


def apply_patch(case, cwd, env, p):
    for target in patch_targets(cwd, env, case["_patch"][p]):
        inside(cwd, target, f"applying patch {p}")
    out = git(cwd, env, "apply", "--whitespace=nowarn", str(case["_patch"][p]), check=False)
    if out.returncode != 0:
        raise CaseError(f"patch {p} does not apply; regenerate it against this base:\n{out.stderr}")


def ratchet(cwd, ids):
    f = inside(cwd, "acceptance/passing.txt", "ratcheting")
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


def workflow_lines(text):
    """The workflow's lines. A control character other than a newline (a
    carriage return, vertical tab, form feed, NUL...) could end or hide a
    line differently for this reader and for the runner's YAML parser, so
    any such character raises."""
    m = re.search(r"[\x00-\x08\x0b-\x1f\x7f\x85  ]", text)
    if m:
        line = text.count("\n", 0, m.start()) + 1
        raise CaseError(f"{WORKFLOW}:{line}: control character {m.group()!r}; "
                        "the self-test cannot read the workflow as the runner would")
    return text.split("\n")


BRANCH_RE = re.compile(r"!?[A-Za-z0-9._/*-]+")


def unquote(item, where):
    item = item.strip()
    for q in ("'", '"'):
        if len(item) >= 2 and item[0] == q and item[-1] == q:
            item = item[1:-1]
            break
    if not BRANCH_RE.fullmatch(item):
        raise CaseError(f"{WORKFLOW}: {where}: cannot read {item!r}")
    return item


def branch_glob(pattern, where):
    """A branch filter pattern as a regular expression: `*` matches within a
    path segment, `**` across them. Other glob characters (?, +, [...]) are
    not understood and raise."""
    out, i = "", 0
    while i < len(pattern):
        if pattern.startswith("**", i):
            out, i = out + ".*", i + 2
        elif pattern[i] == "*":
            out, i = out + "[^/]*", i + 1
        elif re.fullmatch(r"[A-Za-z0-9._/-]", pattern[i]):
            out, i = out + re.escape(pattern[i]), i + 1
        else:
            raise CaseError(f"{WORKFLOW}: {where}: the self-test cannot read the pattern {pattern!r}")
    return re.compile(out)


def yaml_list(value, block, where):
    """A list given inline ([a, b]) or as the `- item` lines in block."""
    if value:
        m = re.fullmatch(r"\[(.*)\]", value)
        if not m or block:
            raise CaseError(f"{WORKFLOW}: {where}: cannot read {value!r} as a list")
        items = [x for x in m.group(1).split(",")]
        if items == [""]:
            items = []
    else:
        items = []
        for ln in block:
            bm = re.fullmatch(r"\s*-\s+(.*)", ln)
            if not bm:
                raise CaseError(f"{WORKFLOW}: {where}: cannot read {ln.strip()!r} as a list item")
            items.append(bm.group(1))
    if not items:
        raise CaseError(f"{WORKFLOW}: {where}: empty list")
    return [unquote(x, where) for x in items]


def children(lines, where):
    """The `key: value` entries of a block mapping, each with the lines
    nested under it. Every entry must sit at the first entry's indent."""
    out, ind = {}, None
    for ln in lines:
        if not ln.strip() or ln.lstrip().startswith("#"):
            continue
        if ind is None:
            ind = indent_of(ln)
        if indent_of(ln) > ind:
            if not out:
                raise CaseError(f"{WORKFLOW}: {where}: cannot read {ln.strip()!r}")
            out[list(out)[-1]][1].append(ln)
            continue
        m = re.fullmatch(r"\s*([A-Za-z_-]+):(?:\s+(.*?))?\s*", ln)
        if indent_of(ln) < ind or not m:
            raise CaseError(f"{WORKFLOW}: {where}: cannot read {ln.strip()!r}")
        if m.group(1) in out:
            raise CaseError(f"{WORKFLOW}: {where}: {m.group(1)} given twice")
        out[m.group(1)] = (m.group(2) or "", [])
    return out


def runs_for_pull_request_into_main(text):
    """Raise unless the workflow's `on:` runs it for a pull request into
    main. Only the forms GitHub documents for a pull_request trigger with
    branch filters are understood; anything else (types, paths, a pattern
    with ? or [...], an inline comment) raises: the self-test cannot tell
    whether the workflow would run, so it fails closed."""
    lines = workflow_lines(text)
    top = [i for i, ln in enumerate(lines)
           if ln.strip() and not ln.startswith((" ", "\t", "#"))]
    ons = [i for i in top if re.match(r"""(on|"on"|'on'):""", lines[i])]
    if len(ons) != 1:
        raise CaseError(f"{WORKFLOW}: expected exactly one top-level `on:` key, found {len(ons)}")
    at = ons[0]
    if "#" in lines[at] or "{" in lines[at]:
        raise CaseError(f"{WORKFLOW}:{at + 1}: the self-test cannot read {lines[at]!r}")
    value = lines[at].split(":", 1)[1].strip()
    end = next((i for i in top if i > at), len(lines))
    block = lines[at + 1:end]
    if value:
        events = yaml_list(value, [], "on") if value.startswith("[") else [unquote(value, "on")]
        if any(ln.strip() and not ln.lstrip().startswith("#") for ln in block):
            raise CaseError(f"{WORKFLOW}:{at + 1}: `on:` has both a value and a block")
        if "pull_request" not in events:
            raise CaseError(f"{WORKFLOW}: on: {value}: does not run for a pull request")
        return
    events = children(block, "on")
    if "pull_request" not in events:
        raise CaseError(f"{WORKFLOW}: on: has no pull_request trigger ({', '.join(events) or 'none'}); "
                        "the workflow does not run for a pull request")
    pr_value, pr_block = events["pull_request"]
    if pr_value not in ("", "{}", "null", "~") or (pr_value and pr_block):
        raise CaseError(f"{WORKFLOW}: on.pull_request: cannot read {pr_value!r}")
    filters = children(pr_block, "on.pull_request")
    unknown = sorted(set(filters) - {"branches", "branches-ignore"})
    if unknown:
        raise CaseError(f"{WORKFLOW}: on.pull_request has {', '.join(unknown)}; the self-test cannot "
                        "tell whether the workflow runs for every pull request into main")
    if len(filters) == 2:
        raise CaseError(f"{WORKFLOW}: on.pull_request has both branches and branches-ignore")
    if "branches" in filters:
        where = "on.pull_request.branches"
        included = False
        # The last pattern that matches decides; a leading ! excludes.
        for p in yaml_list(*filters["branches"], where):
            neg = p.startswith("!")
            if branch_glob(p[1:] if neg else p, where).fullmatch("main"):
                included = not neg
        if not included:
            raise CaseError(f"{WORKFLOW}: {where} does not include main; "
                            "the workflow does not run for a pull request into main")
    if "branches-ignore" in filters:
        where = "on.pull_request.branches-ignore"
        for p in yaml_list(*filters["branches-ignore"], where):
            if p.startswith("!"):
                raise CaseError(f"{WORKFLOW}: {where}: the self-test cannot read the pattern {p!r}")
            if branch_glob(p, where).fullmatch("main"):
                raise CaseError(f"{WORKFLOW}: {where} excludes main; "
                                "the workflow does not run for a pull request into main")


# The workflow's top-level keys the self-test understands. Anything else
# (defaults, env, concurrency...) could change how or where a step runs, and
# the self-test does not emulate it, so it raises.
WORKFLOW_KEYS = {"name", "run-name", "permissions", "on", "jobs"}


def unsupported(what):
    return CaseError(f"unsupported workflow: {WORKFLOW}: {what}; the self-test does not emulate it, "
                     "so it cannot run the workflow as the runner would")


def workflow_keys(text):
    """Raise unless every top-level key of the workflow is one the
    self-test understands, each given once."""
    seen = set()
    for i, ln in enumerate(workflow_lines(text)):
        if not ln.strip() or ln.startswith((" ", "\t", "#")):
            continue
        m = re.match(r"""(?:"on"|'on'|([A-Za-z0-9_-]+)):(?:\s|$)""", ln)
        if not m:
            raise unsupported(f"line {i + 1}: cannot read {ln!r}")
        key = m.group(1) or "on"
        if key not in WORKFLOW_KEYS:
            raise unsupported(f"line {i + 1}: top-level key {key!r}")
        if key in seen:
            raise unsupported(f"line {i + 1}: {key} given twice")
        seen.add(key)


def workflow_steps(text):
    """The single job in gate.yml: (its keys other than steps, its steps),
    each step with its name, id, if, env and run.

    A small reader for the shape that file has; anything it does not
    recognise raises, so a reshaped workflow fails the self-test instead of
    being misread."""
    lines = workflow_lines(text)
    try:
        start = next(i for i, ln in enumerate(lines) if re.fullmatch(r"\s+steps:\s*", ln))
    except StopIteration:
        raise CaseError(f"{WORKFLOW}: no steps") from None
    indent = indent_of(lines[start])
    # The job's own keys: from its name line down to steps:, at steps' indent.
    job, j = {}, start - 1
    while j >= 0 and (not lines[j].strip() or lines[j].lstrip().startswith("#")
                      or indent_of(lines[j]) >= indent):
        if (lines[j].strip() and not lines[j].lstrip().startswith("#")
                and indent_of(lines[j]) == indent):
            jm = re.fullmatch(r"\s*([A-Za-z0-9_-]+):(?:\s+(.*?))?\s*", lines[j])
            if not jm:
                raise unsupported(f"line {j + 1}: cannot read the job key {lines[j].strip()!r}")
            if jm.group(1) in job:
                raise unsupported(f"line {j + 1}: job key {jm.group(1)} given twice")
            job[jm.group(1)] = jm.group(2) or ""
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
                raise unsupported(f"line {i + 1}: more than one job, or a job key after steps "
                                  "(the self-test reads a single job whose steps come last)")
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
        elif key in ("env", "with"):
            if val:
                raise unsupported(f"line {i}: {key}: {val!r} (the self-test reads {key} as a block)")
            entries = cur["env"] if key == "env" else cur.setdefault("with", {})
            pattern = r"\s*([A-Z_][A-Z0-9_]*):\s*(.*)" if key == "env" else r"\s*([a-z][a-z0-9-]*):\s*(.*)"
            while i < len(lines) and (not lines[i].strip()
                                      or len(lines[i]) - len(lines[i].lstrip()) > key_indent):
                em = re.fullmatch(pattern, lines[i])
                if lines[i].strip() and not lines[i].lstrip().startswith("#") and not em:
                    raise CaseError(f"{WORKFLOW}:{i + 1}: cannot read {key} entry {lines[i]!r}")
                if em:
                    if em.group(1) in entries:
                        raise unsupported(f"line {i + 1}: {key}.{em.group(1)} given twice")
                    entries[em.group(1)] = em.group(2)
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
# Job keys that do not change whether or how the steps run, or whether a
# failing step fails the job. Anything else (defaults, env, container,
# continue-on-error, strategy...) is not emulated and raises.
JOB_KEYS = {"runs-on", "name", "permissions"}


def runnable(step, where):
    extra = sorted(set(step) - RUN_STEP_KEYS)
    if extra or "run" not in step:
        what = f"has {', '.join(extra)}" if extra else "has no run script"
        raise unsupported(f"{where} {what}")


CHECKOUT_RE = re.compile(r"actions/checkout@v[0-9]+")
CHECKOUT_KEYS = {"name", "uses", "with", "env"}


def earlier_steps(steps, at):
    """Raise unless every step before the title step is one the self-test
    accounts for: an unconditional actions/checkout with fetch-depth 0, the
    full history the scratch copy already holds. Any other step (a run
    step, another action, a checkout with a condition, a shallow fetch, a
    ref or a path) is not emulated: whether the title step is reached, and
    what it runs on, would be the runner's business alone, so the workflow
    is unsupported. There must be such a checkout: without one the later
    steps would run on an empty workspace, not on the change."""
    if at == 0:
        raise unsupported(f"no actions/checkout step before step {TITLE_STEP!r}")
    for i in range(at):
        s, where = steps[i], step_name(steps, i)
        extra = sorted(set(s) - CHECKOUT_KEYS)
        if extra or s["env"] or not CHECKOUT_RE.fullmatch(s.get("uses", "").strip()):
            raise unsupported(f"{where} comes before step {TITLE_STEP!r} and is not an unconditional "
                              "actions/checkout step, so the title step may not be reached as emulated")
        depth = {k: v.strip().strip("'\"") for k, v in s.get("with", {}).items()}
        if depth != {"fetch-depth": "0"}:
            raise unsupported(f"{where} checks out with {s.get('with', {})!r}; the self-test emulates "
                              "only fetch-depth: 0 (the full history, and nothing else)")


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
                         cwd=cwd, env=step_env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                         stdin=subprocess.DEVNULL)
    outputs = {}
    for ln in output_lines(out_file.read_text(encoding="utf-8")):
        if "=" in ln:
            k, v = ln.split("=", 1)
            outputs[k] = v
    if step.get("id"):
        for k, v in outputs.items():
            ctx[f"steps.{step['id']}.outputs.{k}"] = v
    return res.returncode, decode(res.stdout)


# The python3 the decision stage puts first on PATH. It runs the real
# interpreter and appends one JSON line per invocation to LOG: the arguments,
# the working directory, every file under tools/ (path -> git blob id, links
# as "link:" + the blob id of their target) as they were when it started, the
# exit status and the output. When FORCE is a command line, an invocation
# with exactly those arguments prints its real output but exits 0: the
# counterfactual run that asks whether a step fails only because the checker
# did.
SHIM = r'''#!{python} -I
import hashlib, json, os, subprocess, sys
REAL = {python!r}
LOG = {log!r}
FORCE = {force!r}


def blob(data):
    return hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()


def tools_tree(cwd):
    tree = {{}}
    for d, dirs, files in os.walk(os.path.join(cwd, "tools")):
        links = [x for x in dirs if os.path.islink(os.path.join(d, x))]
        dirs[:] = [x for x in dirs if x != "__pycache__" and x not in links]
        for name in files + links:
            p = os.path.join(d, name)
            rel = os.path.relpath(p, cwd).replace(os.sep, "/")
            if os.path.islink(p):
                tree[rel] = "link:" + blob(os.fsencode(os.readlink(p)))
            else:
                with open(p, "rb") as f:
                    tree[rel] = blob(f.read())
    return tree


cwd = os.getcwd()
tree = tools_tree(cwd)
res = subprocess.run([REAL, *sys.argv[1:]], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
sys.stdout.buffer.write(res.stdout)
sys.stdout.flush()
with open(LOG, "a", encoding="utf-8") as f:
    f.write(json.dumps({{"argv": sys.argv[1:], "cwd": cwd, "tools": tree, "status": res.returncode,
                        "output": res.stdout.decode("utf-8", errors="replace")}}) + "\n")
sys.exit(0 if FORCE is not None and sys.argv[1:] == FORCE else res.returncode)
'''


def recording_python(scratch, env, force=None):
    """An environment whose python3 records each invocation, and the log."""
    bindir, log = scratch / "shim-bin", scratch / "python3-invocations.jsonl"
    bindir.mkdir()
    log.write_text("")
    shim = bindir / "python3"
    shim.write_text(SHIM.format(python=sys.executable, log=str(log), force=force), encoding="utf-8")
    shim.chmod(0o755)
    return dict(env, PATH=f"{bindir}{os.pathsep}{env.get('PATH', '')}"), log


def base_tools(cwd, env, base):
    out = git(cwd, env, "ls-tree", "-r", "-z", base, "--", "tools").stdout
    tree = {}
    for entry in out.split("\0"):
        if not entry:
            continue
        meta, path = entry.split("\t", 1)
        mode, kind, oid = meta.split()
        if kind != "blob":
            raise CaseError(f"BASE tools/ holds {kind} {path}; the self-test cannot compare it")
        tree[path] = ("link:" + oid) if mode == "120000" else oid
    if not tree:
        raise CaseError("BASE has no tools/: there is no base checker to judge the change")
    return tree


def script_of(argv):
    """The script a python3 command line runs, or None (-c, -m, stdin)."""
    i = 0
    while i < len(argv):
        a = argv[i]
        if a in ("-c", "-m", "-"):
            return None
        if a in ("-X", "-W", "--check-hash-based-pycs"):
            i += 2
            continue
        if a.startswith("-"):
            i += 1
            continue
        return a, argv[i + 1:]
    return None


def step_name(steps, i):
    return f"step {steps[i].get('name', '#' + str(i))!r}"


def read_log(log):
    return [json.loads(ln) for ln in output_lines(log.read_text(encoding="utf-8")) if ln]


def decision_run(case, cwd, env, scratch, steps, at, force=None, upto=None):
    """Run the workflow for a decision title as the runner would: the title
    step, then every later step the dispatch enables, stopping at the first
    that fails (or after step `upto`). Returns the steps that ran after the
    title step, as (index, status, output, the python3 invocations it made),
    in order."""
    ctx = event_context(case)
    env, log = recording_python(scratch, env, force)
    title = steps[at]
    status, output = run_step(title, ctx, cwd, env, scratch)
    if status != 0:
        raise CaseError(f"the title step rejected {case['title']!r} (exit {status}); "
                        f"no decision check ran:\n{tail(output)}")
    kind = ctx.get(f"steps.{title.get('id')}.outputs.kind")
    if kind != "decision":
        raise CaseError(f"the title step did not dispatch {case['title']!r} as a decision (kind={kind!r})")
    ran, seen = [], len(read_log(log))
    for i in range(at + 1, len(steps)):
        s = steps[i]
        if not condition(step_name(steps, i), s.get("if"), ctx):
            continue
        runnable(s, step_name(steps, i))
        status, out = run_step(s, ctx, cwd, env, scratch)
        calls = read_log(log)
        ran.append((i, status, out, calls[seen:]))
        seen = len(calls)
        if status != 0 or i == upto:
            break
    if not ran:
        raise CaseError(f"{WORKFLOW}: kind=decision enables no step; nothing judges the change")
    return ran


def is_decision_check(argv):
    s = script_of(argv)
    return bool(s) and os.path.normpath(s[0]) == os.path.join("tools", "plan.py") \
        and s[1][:1] == ["decision-changes"]


def base_checker_verdict(ran, steps, cwd, env, base, counterfactual):
    """The exit status and output of BASE's decision checker, as the
    workflow ran it.

    Raises unless every recorded python3 ran in the repository root with
    BASE's tools/ exactly and the last decision-changes invocation was given
    BASE. A rejection counts only if the step that ran that invocation is
    the step that failed, every line the checker printed appears in that
    step's own output, and the same step passes when the same invocation is
    made to exit 0 (counterfactual(argv, step index) returns its status): a
    step that swallows the checker's status, hides its output, or fails for
    a reason of its own does not pass the checker's verdict on, and a later
    step failing for an unrelated reason is not the checker's rejection."""
    want = base_tools(cwd, env, base)
    checks = []
    for i, _status, _out, calls in ran:
        for c in calls:
            cmd = " ".join(c["argv"])
            if pathlib.Path(c["cwd"]).resolve() != cwd.resolve():
                raise CaseError(f"python3 {cmd} ran in {c['cwd']}, not the repository root")
            if c["tools"] != want:
                diff = sorted(p for p in set(want) | set(c["tools"]) if want.get(p) != c["tools"].get(p))
                raise CaseError(f"python3 {cmd} ran with tools/ that are not BASE's (differ: "
                                f"{', '.join(diff)}); the change was not judged by the base checker. "
                                "Does the workflow still restore tools/ from BASE?")
            if is_decision_check(c["argv"]):
                checks.append((i, c))
    if not checks:
        n = sum(len(r[3]) for r in ran)
        raise CaseError("no step ran python3 tools/plan.py decision-changes; nothing judged the change "
                        f"(python3 ran {n} time(s))")
    k, call = checks[-1]
    refs = script_of(call["argv"])[1][1:]
    if len(refs) != 1:
        raise CaseError(f"decision-changes was given {refs!r}, not one base ref")
    got = git(cwd, env, "rev-parse", "--verify", "--quiet", refs[0] + "^{commit}", check=False).stdout.strip()
    if got != base:
        raise CaseError(f"decision-changes was given {refs[0]!r}, which is not BASE")
    failed = [(i, st) for i, st, _o, _c in ran if st != 0]
    where = step_name(steps, k)
    if call["status"] == 0:
        if failed:
            i, st = failed[-1]
            raise CaseError(f"the base checker accepted the change, but {step_name(steps, i)} exited {st}; "
                            "that rejection did not come from the base checker")
        return 0, call["output"]
    if not failed or failed[-1][0] != k:
        raise CaseError(f"the base checker exited {call['status']}, but {where}, which ran it, exited 0; "
                        "the step swallowed the checker's verdict"
                        + (f" ({step_name(steps, failed[-1][0])} failed instead)" if failed else ""))
    step_out = next(o for i, _s, o, _c in ran if i == k)
    printed = set(output_lines(step_out))
    diag = [ln for ln in output_lines(call["output"]) if ln.strip()]
    if not diag:
        raise CaseError(f"the base checker exited {call['status']} without printing why")
    hidden = [ln for ln in diag if ln not in printed]
    if hidden:
        raise CaseError(f"the base checker printed lines {where} did not print (is its output redirected?): "
                        + "; ".join(hidden))
    cf = counterfactual(call["argv"], k)
    if cf != 0:
        raise CaseError(f"{where} still exits {cf} when the base checker exits 0; "
                        "its failure is not the checker's")
    return call["status"], call["output"]


def event_context(case):
    return {"github.event.pull_request.title": case["title"], "github.base_ref": "main"}


def read_workflow(case, cwd):
    """The workflow's text, its steps and the index of the title step, after
    every check that the title step runs, as emulated, for this case's pull
    request."""
    text = inside(cwd, WORKFLOW, "reading the workflow").read_text(encoding="utf-8")
    workflow_keys(text)
    runs_for_pull_request_into_main(text)
    job, steps = workflow_steps(text)
    names = [s.get("name") for s in steps]
    if names.count(TITLE_STEP) != 1:
        raise CaseError(f"{WORKFLOW}: expected exactly one step named {TITLE_STEP!r}")
    ctx = event_context(case)
    extra = sorted(set(job) - JOB_KEYS - {"if"})
    if extra:
        raise unsupported(f"the job has {', '.join(extra)}")
    if not condition("the job", job.get("if"), ctx):
        raise CaseError(f"{WORKFLOW}: the job does not run (if: {job['if']}), so nothing checks the title")
    at = names.index(TITLE_STEP)
    title = steps[at]
    runnable(title, f"step {TITLE_STEP!r}")
    earlier_steps(steps, at)
    # Only a checkout comes before the title step, and it sets no output,
    # so the title step's condition sees only the event; one that would not
    # run checks nothing, and a rejection it never printed must not count.
    if not condition(f"step {TITLE_STEP!r}", title.get("if"), ctx):
        raise CaseError(f"{WORKFLOW}: step {TITLE_STEP!r} does not run (if: {title['if']}), "
                        "so nothing checks the title")
    return text, steps, at


def title_dispatch(case, cwd, env, scratch, task):
    """Run the title step for a task title as the runner would, and raise
    unless it passes and dispatches kind=task with this task's id: the
    later stages judge the change as that task's, so a title step that
    rejects or misreads task titles would make every task pull request fail
    (or be judged as another task) on GitHub, whatever those stages say."""
    _text, steps, at = read_workflow(case, cwd)
    ctx = event_context(case)
    title = steps[at]
    status, output = run_step(title, ctx, cwd, env, scratch)
    if status != 0:
        raise CaseError(f"the title step rejected the task title {case['title']!r} (exit {status}); "
                        f"no task stage would run:\n{tail(output)}")
    sid = title.get("id")
    kind = ctx.get(f"steps.{sid}.outputs.kind")
    got = ctx.get(f"steps.{sid}.outputs.id")
    if kind != "task" or got != task:
        raise CaseError(f"the title step dispatched {case['title']!r} as kind={kind!r} id={got!r}; "
                        f"expected kind='task' id={task!r}")


def task_role(cwd, env, base, task):
    text = git(cwd, env, "show", f"{base}:tasks/tasks.toml").stdout
    try:
        roles = [t.get("role") for t in tomllib.loads(text).get("task", []) if t.get("id") == task]
    except tomllib.TOMLDecodeError as e:
        raise CaseError(f"tasks/tasks.toml at BASE: {e}") from e
    if len(roles) != 1 or not isinstance(roles[0], str):
        raise CaseError(f"tasks/tasks.toml at BASE does not give {task} exactly one role")
    return roles[0]


def probe_restored(cwd, env, base):
    """Change, in the working tree, one file BASE tracks under each path the
    workflow restores: {file: BASE's blob id}. The workflow must put every
    one back before Gate."""
    probes = {}
    for path in RESTORED:
        listed = [ln for ln in git(cwd, env, "ls-tree", "-r", base, "--", path).stdout.splitlines() if ln]
        blobs = [ln for ln in listed if ln.split()[1] == "blob" and ln.split()[0] != "120000"]
        if not blobs:
            if path == "deploy/dev" and not listed:
                continue  # the workflow restores it only when BASE has it
            raise CaseError(f"BASE has no file under {path} for the self-test to probe")
        meta, rel = blobs[0].split("\t", 1)
        f = inside(cwd, rel, "probing the BASE restoration")
        with open(f, "ab") as fh:
            fh.write(b"\ngate-selftest probe: the workflow must restore this file from BASE\n")
        probes[rel] = meta.split()[2]
    return probes


def gate_reached(case, cwd, base, env, scratch, task):
    """On this copy of the case (a fresh one, which it changes), run the
    workflow as the runner would for a task title, from the title step up
    to the Gate step, and raise unless the Gate step runs, runs
    scripts/gate.sh with the title's task id and BASE, and, for a task whose
    role is neither lead nor tests, every file under the paths the workflow
    restores is BASE's when Gate starts. Only then does the gate verdict the
    self-test gets by running that script directly stand for the workflow's."""
    _text, steps, at = read_workflow(case, cwd)
    names = [s.get("name") for s in steps]
    if names.count(GATE_STEP) != 1 or names.index(GATE_STEP) < at:
        raise CaseError(f"{WORKFLOW}: expected exactly one step named {GATE_STEP!r} after "
                        f"step {TITLE_STEP!r}; the workflow never reached Gate")
    gate = names.index(GATE_STEP)
    role = task_role(cwd, env, base, task)
    probes = {} if role in ("lead", "tests") else probe_restored(cwd, env, base)
    ctx = event_context(case)
    status, output = run_step(steps[at], ctx, cwd, env, scratch)
    if status != 0:
        raise CaseError(f"the title step rejected the task title {case['title']!r} (exit {status}); "
                        f"the workflow never reached Gate:\n{tail(output)}")
    for i in range(at + 1, gate):
        s = steps[i]
        if not condition(step_name(steps, i), s.get("if"), ctx):
            continue
        runnable(s, step_name(steps, i))
        status, output = run_step(s, ctx, cwd, env, scratch)
        if status != 0:
            raise CaseError(f"{step_name(steps, i)} exited {status} for {case['title']!r}; "
                            f"the workflow never reached Gate:\n{tail(output)}")
    g = steps[gate]
    if not condition(f"step {GATE_STEP!r}", g.get("if"), ctx):
        raise CaseError(f"step {GATE_STEP!r} does not run (if: {g.get('if')}) for {case['title']!r}; "
                        "the workflow never reached Gate")
    runnable(g, f"step {GATE_STEP!r}")
    if g["env"]:
        raise unsupported(f"step {GATE_STEP!r} has env")
    try:
        argv = shlex.split(expand(g["run"], ctx))
    except ValueError as e:
        raise CaseError(f"step {GATE_STEP!r}: cannot read its run script: {e}") from e
    if argv != ["scripts/gate.sh", task, "origin/main"]:
        raise CaseError(f"step {GATE_STEP!r} runs {argv!r}, not scripts/gate.sh {task} origin/main; "
                        "the gate verdict the self-test gets is not the workflow's")
    for rel, want in probes.items():
        got = git(cwd, env, "hash-object", "--", rel).stdout.strip()
        if got != want:
            raise CaseError(f"the workflow did not restore {rel} from BASE before Gate (role {role}); "
                            "the Gate step would judge the change with the change's own gate files")
    return role


def stage_workflow(case, cwd, base, env, scratch, decision, fresh=None):
    text, steps, at = read_workflow(case, cwd)
    if not decision:
        return run_step(steps[at], event_context(case), cwd, env, scratch)
    ran = decision_run(case, cwd, env, scratch, steps, at)

    def counterfactual(argv, k):
        # A fresh copy of the same case, the workflow as read above, and the
        # checker invocation forced to exit 0: the status of step k.
        cf_scratch = scratch / "counterfactual"
        cf_scratch.mkdir()
        cf_cwd, cf_base = fresh(cf_scratch)
        if cf_base != base:
            raise CaseError("the counterfactual copy has another BASE")
        inside(cf_cwd, WORKFLOW, "writing the workflow").write_text(text, encoding="utf-8")
        cf = decision_run(case, cf_cwd, env, cf_scratch, steps, at, force=argv, upto=k)
        if cf[-1][0] != k:
            raise CaseError(f"{step_name(steps, k)} did not run when the base checker exited 0")
        return cf[-1][1]

    return base_checker_verdict(ran, steps, cwd, env, base, counterfactual)


# ------------------------------------------------------------------ stages

def run_stage(case, cwd, base, task, env, scratch, fresh=None):
    """The status and output of the step expect.stage names. fresh(dir)
    prepares another copy of the case under dir: (its root, its BASE)."""
    stage = case["expect"]["stage"]
    if stage == "title":
        return stage_workflow(case, cwd, base, env, scratch, decision=False)
    if stage == "decision-changes":
        return stage_workflow(case, cwd, base, env, scratch, decision=True, fresh=fresh)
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
                         stdin=subprocess.DEVNULL)
    return res.returncode, decode(res.stdout)


def events_in(output):
    found = []
    for ln in output_lines(output):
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
    printed = set(output_lines(output))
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


def run_case(case, files, workdir, env, alter=None, dispatch_only=False):
    """Returns (verdict, detail): PASS, PENDING or FAIL. alter(root), when
    given, edits the prepared copy before the step runs (the runner's own
    checks use it to break the base under test on purpose).

    A case judged by a task stage (changes, acceptance, verify, gate) first
    goes through the workflow's title step, which must dispatch it as
    kind=task with the title's task id; otherwise the case fails before its
    stage runs. dispatch_only stops there (the runner's own checks use it
    to test the dispatch without the toolchain image)."""
    scratch = workdir / re.sub(r"[^A-Za-z0-9_.-]", "_", case["name"])
    scratch.mkdir()
    cwd, base = prepare(case, files, scratch, env)
    if alter:
        alter(cwd)
    m = re.match(r"(T-[0-9]{3}): ", case["title"])
    task = m.group(1) if m else None
    check_pre(case, cwd, base, task, env)

    def fresh(d):
        # Another copy of the case under d, broken as this one was.
        got = prepare(case, files, d, env)
        if alter:
            alter(got[0])
        return got
    if case["expect"]["stage"] in TASK_STAGES:
        if not task:
            raise CaseError(f"stage {case['expect']['stage']} needs a task id at the start of the title")
        title_dispatch(case, cwd, env, scratch, task)
        # On a fresh copy: the probe changes the gate's own files there.
        probe_cwd, probe_base = fresh(scratch / "gate-probe")
        if probe_base != base:
            raise CaseError("the probe copy has another BASE")
        role = gate_reached(case, probe_cwd, base, env, scratch / "gate-probe", task)
        if dispatch_only:
            return "PASS", (f"the title step dispatched {case['title']!r} as kind=task id={task}; "
                            f"the workflow reached Gate with BASE's gate files (role {role})")
    elif dispatch_only:
        raise CaseError(f"case {case['name']} is not judged by a task stage; nothing to dispatch")
    status, output = run_stage(case, cwd, base, task, env, scratch, fresh)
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
    if counts["PENDING"]:
        print(f"gate-selftest: FAIL: {counts['PENDING']} pending case(s) not rejected; "
              "every fixture must be rejected for its stated reason")
    failed = bool(counts["FAIL"] or counts["PENDING"])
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
