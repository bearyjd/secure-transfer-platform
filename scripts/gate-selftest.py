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
  4. run the workflow's steps as described below, and judge the exit
     status of the step expect.stage names, the lines it prints and, when
     given, its go test -json events (for a rejected whole gate, the lines
     and events of one command only: see stage gate).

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

The only checkout the self-test accepts, in any step, is exactly
actions/checkout@v4: another version, a branch, a commit or another spelling
is an unsupported workflow, as is any `uses` not written plainly as
owner/repo@ref. So that nothing hides one, the workflow must hold a single
job, and its steps no bare "-" item, no key given twice and no value continued
on another line, and no whitespace other than spaces, tabs and line ends.

Every step before the title step must be an unconditional actions/checkout@v4
with fetch-depth: 0, which the scratch copy (full history) already stands
for, and there must be one. Any other step there (a run step, another
action, a conditional or shallow checkout) is not emulated, so whether the
title step is reached is unknown: "unsupported workflow".

A case judged by a task stage (changes, acceptance, verify, verify-red,
gate), the known-good case included, first runs the workflow's steps for real,
in order, as bash scripts, in its one scratch copy, up to the moment the Gate
step starts: the checkout is the copy itself (full history), then the title
step, which must pass and dispatch kind=task with the title's task id, then
every step its `if:` enables before the Gate step, each of which must pass,
and the Gate step must be enabled. A title step that rejects or misreads
task titles, a failing step, or a disabled Gate fails the case ("never
reached Gate").

When Gate starts, the whole working tree must be the change as checked out,
except that, for a task whose role at BASE is not lead, every
path under scripts, tools, Makefile, acceptance, tasks, clapet and deploy/dev
(the gate's own files; deploy/dev only when BASE has it) must be BASE's
exactly: the same paths as `git ls-tree -r BASE` lists for them, each with
BASE's blob and mode, none missing and none extra. Any difference fails the
case before anything judges it ("did not restore", or a path the workflow
changed).

Then, in that same tree:

  stage gate: the Gate step itself runs, with a `python3` and a `make` on
  PATH that record every invocation, and the verdict is the Gate step's
  exit status. Nothing about its script is read or imitated. An accept
  counts only if Gate exits 0, and its expected lines are judged on Gate's
  output. A rejection counts only if it is the rejection of a command Gate
  ran: the last recorded invocation that failed must have printed something,
  every line it printed must appear in Gate's output, and two fresh copies
  of the case, each forcing that one invocation (the same program, arguments,
  directory within the checkout, all directories outside it counting as one,
  and occurrence), must behave as follows. Forced to exit
  FORCED_STATUS, Gate exits FORCED_STATUS. Forced to exit 0, Gate passes, or
  a later invocation fails with the status Gate exits with. So a Gate that
  runs its checks, which pass, and then exits 1, or that swallows or
  tolerates a failure and then exits for another reason, fails the case. The
  expected lines and events are judged on that command's output alone, which
  includes what its own sub-commands printed (all of `make verify`, say):
  what the step or another recorded command printed does not count.

  stage changes, verify, verify-red or acceptance: the sub-stage runs
  directly, exactly as the fixture states it, not through the Gate step:
  `python3 tools/plan.py changes TASK BASE`, `make verify`, `make verify-red
  BASE=...`, or `make verify-acceptance IDS=...`.
  IDS is expect.ids when the case sets it; otherwise it is the ids BASE's own
  tools/plan.py required lists for TASK (run on a checkout of BASE) plus the
  case's ratchet. A ratchet or pre.required id that BASE's plan.py required
  does not list fails the case ("missing required id").

Every subprocess's captured output is capped at MAX_OUTPUT_BYTES, and every
go test -json event line at MAX_EVENT_LINE_BYTES; going over either fails the
case with a size message. The invocation log the recording programs write is
checked before it is read: over MAX_LOG_BYTES in all, or with one record over
MAX_LOG_RECORD_BYTES, it fails the case with a size message (a record keeps
at most MAX_RECORD_OUTPUT_BYTES of the output; a record whose output was cut
cannot be used as a verdict). The workflow file is refused, before it is read
or parsed, when it is over MAX_WORKFLOW_BYTES.

A cases.toml over MAX_MANIFEST_BYTES (1 MiB) is refused before it is parsed
and before any scratch copy is made. A patch over MAX_PATCH_BYTES, or one
that is not a regular file, is refused before git apply reads it. A file over
MAX_TREE_FILE_BYTES fails the case, whatever its stage: it is looked for
before a working tree file is copied, in the scratch copy after each stage of
its preparation and after the judged step, in the tree compared when Gate
starts, and under tools/ (__pycache__ apart) at a recorded invocation. The
tree comparison and the recording programs read at most one byte past the
limit. A file a step creates and removes again is seen only in those places.
A directory that cannot be listed fails the case.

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
import hashlib
import json
import os
import pathlib
import re
import selectors
import shutil
import signal
import stat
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
# step for a task whose role is not lead (deploy/dev only when BASE has it).
RESTORED = ("scripts", "tools", "Makefile", "acceptance", "tasks", "clapet", "deploy/dev")
# cases.toml larger than this is refused before it is parsed.
MAX_MANIFEST_BYTES = 1 << 20
# The most output the runner captures from one subprocess (stdout and stderr
# together), and the longest go test -json event line it reads. Going over
# either fails the case.
MAX_OUTPUT_BYTES = 32 << 20
MAX_EVENT_LINE_BYTES = 1 << 20
# The invocation log of the recording python3 and make: its whole size, the
# size of one record (one line), and how much of an invocation's output a
# record keeps. A record holds the output JSON-escaped (at most 6 bytes per
# byte kept) and the tools/ tree, so its limit leaves room for both.
MAX_LOG_BYTES = 32 << 20
MAX_LOG_RECORD_BYTES = 8 << 20
MAX_RECORD_OUTPUT_BYTES = 1 << 20
# .github/workflows/gate.yml larger than this is refused before it is read.
MAX_WORKFLOW_BYTES = 256 << 10
# A patch file larger than this is refused before git apply reads it.
MAX_PATCH_BYTES = 1 << 20
# The largest file of a scratch copy the runner (or a recording program) reads
# to compare trees. A record marks a larger file with OVERSIZE, not a blob id.
MAX_TREE_FILE_BYTES = 8 << 20
OVERSIZE = "over the size limit"
# The status a recorded invocation is forced to exit with, on the fresh copy
# that asks whether Gate's rejection is that invocation's.
FORCED_STATUS = 117

TASK_STAGES = {"changes", "acceptance", "verify", "verify-red", "gate"}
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


def capped(args, cwd, env, merge):
    """Run args with no input; (status, stdout bytes, stderr bytes), stderr
    folded into stdout when merge. Raises, after killing the process and
    everything it started, once more than MAX_OUTPUT_BYTES have been printed
    in all: the runner never holds unbounded output."""
    p = subprocess.Popen(args, cwd=cwd, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                         stderr=subprocess.STDOUT if merge else subprocess.PIPE, start_new_session=True)
    pipes = [p.stdout] if merge else [p.stdout, p.stderr]
    bufs = {f: bytearray() for f in pipes}
    total, done = 0, False
    try:
        with selectors.DefaultSelector() as sel:
            for f in pipes:
                sel.register(f, selectors.EVENT_READ)
            while sel.get_map():
                for key, _ in sel.select():
                    chunk = os.read(key.fd, 1 << 16)
                    if not chunk:
                        sel.unregister(key.fileobj)
                        continue
                    total += len(chunk)
                    if total > MAX_OUTPUT_BYTES:
                        raise CaseError(f"{' '.join(map(str, args))} printed more than {MAX_OUTPUT_BYTES} "
                                        "bytes, over the size limit of a fixture's output; the self-test "
                                        "stopped it and fails the case")
                    bufs[key.fileobj] += chunk
        status = p.wait()
        done = True
    finally:
        if not done:
            try:
                os.killpg(p.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            p.wait()
        for f in pipes:
            f.close()
    return status, bytes(bufs[p.stdout]), b"" if merge else bytes(bufs[p.stderr])


class Result:
    def __init__(self, returncode, stdout, stderr):
        self.returncode, self.stdout, self.stderr = returncode, stdout, stderr


def run(args, cwd, env, check=True):
    status, out, err = capped(args, cwd, env, merge=False)
    res = Result(status, decode(out), decode(err))
    if check and status != 0:
        raise CaseError(f"{' '.join(map(str, args))} exited {status}:\n{res.stdout}{res.stderr}")
    return res


def oversize_file(rel, size):
    return CaseError(f"tree file {rel} is over the size limit of {MAX_TREE_FILE_BYTES} bytes "
                     f"({size} or more); the self-test fails the case")


def unlistable(e):
    raise CaseError(f"cannot list {e.filename}: {e.strerror}; the self-test cannot check the tree "
                    "and fails the case")


def check_tree_sizes(root):
    """Raise if any file of the tree at root, .git apart, is over
    MAX_TREE_FILE_BYTES. Only metadata is read; links are not followed."""
    for d, dirs, files in os.walk(root, onerror=unlistable):
        if pathlib.Path(d) == root and ".git" in dirs:
            dirs.remove(".git")
        for name in files:
            p = os.path.join(d, name)
            st = os.lstat(p)
            if stat.S_ISREG(st.st_mode) and st.st_size > MAX_TREE_FILE_BYTES:
                raise oversize_file(pathlib.Path(p).relative_to(root).as_posix(), st.st_size)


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
            if src.stat().st_size > MAX_TREE_FILE_BYTES:
                raise oversize_file(f, src.stat().st_size)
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


def check_patch_size(path, name):
    """Raise unless path is a regular file of at most MAX_PATCH_BYTES. Only its
    metadata is read, so this comes before anything opens it."""
    try:
        st = os.stat(path)
    except OSError as e:
        raise CaseError(f"cannot read patch {name}: {e}") from e
    if not stat.S_ISREG(st.st_mode):
        raise CaseError(f"patch {name} is not a regular file; refusing it")
    if st.st_size > MAX_PATCH_BYTES:
        raise CaseError(f"patch {name} is {st.st_size} bytes, over the size limit of {MAX_PATCH_BYTES} "
                        "bytes; the self-test refuses it before git apply")


def apply_patch(case, cwd, env, p):
    check_patch_size(case["_patch"][p], p)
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
    cwd = scratch.resolve() / "repo"
    cwd.mkdir(parents=True)
    copy_tree(files, cwd)
    git(cwd, env, "init", "-q", "-b", "main")
    commit(cwd, env, "gate-selftest: base under test")
    for p in case.get("base", []):
        apply_patch(case, cwd, env, p)
    check_tree_sizes(cwd)  # before ratcheting reads acceptance/passing.txt
    if case.get("ratchet"):
        ratchet(cwd, case["ratchet"])
    base = commit(cwd, env, "gate-selftest: case base")
    # The workflow judges a pull request against refs/remotes/origin/<base_ref>.
    git(cwd, env, "update-ref", "refs/remotes/origin/main", base)
    apply_patch(case, cwd, env, case["change"])
    check_tree_sizes(cwd)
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


def check_whitespace(text):
    """Raise on whitespace the reader would strip and GitHub would keep."""
    odd = sorted({c for c in text if c.isspace() and c not in " \t\r\n"})
    if odd:
        raise unsupported("whitespace other than spaces, tabs and line ends: "
                          + ", ".join(f"U+{ord(c):04X}" for c in odd))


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
# (defaults, env...) could change how or where a step runs, and the self-test
# does not emulate it, so it raises.
WORKFLOW_KEYS = {"name", "run-name", "permissions", "on", "concurrency", "jobs"}
# The one concurrency it accepts: a run ends only one on the same ref. A wider
# group would let one pull request end the gate of another.
CONCURRENCY = ["  group: gate-${{ github.ref }}", "  cancel-in-progress: true"]


def unsupported(what):
    return CaseError(f"unsupported workflow: {WORKFLOW}: {what}; the self-test does not emulate it, "
                     "so it cannot run the workflow as the runner would")


def workflow_keys(text):
    """Raise unless every top-level key of the workflow is one the
    self-test understands, each given once, and concurrency is as above."""
    seen, key, concurrency = set(), None, []
    for i, ln in enumerate(workflow_lines(text)):
        if not ln.strip() or ln.startswith((" ", "\t", "#")):
            if key == "concurrency" and ln.strip() and not ln.lstrip().startswith("#"):
                concurrency.append(ln.rstrip())
            continue
        m = re.match(r"""(?:"on"|'on'|([A-Za-z0-9_-]+)):(?:\s|$)""", ln)
        if not m:
            raise unsupported(f"line {i + 1}: cannot read {ln!r}")
        key = m.group(1) or "on"
        if key not in WORKFLOW_KEYS:
            raise unsupported(f"line {i + 1}: top-level key {key!r}")
        if key in seen:
            raise unsupported(f"line {i + 1}: {key} given twice")
        if key == "concurrency" and ln.rstrip() != "concurrency:":
            raise unsupported(f"line {i + 1}: concurrency not given as a block")
        seen.add(key)
    if key != "jobs":
        raise unsupported("jobs is not its last top-level key")
    if "concurrency" in seen and concurrency != CONCURRENCY:
        raise unsupported(f"concurrency is {concurrency}, not {CONCURRENCY}")


# The jobs' shape: one job whose steps the self-test runs, once for each part of
# scripts/gate.sh, and the required check after it, which passes only if every
# part did. Both are compared as text; the self-test runs the steps with no part,
# which is the whole gate. tools/test_gate_files.py checks that the parts together
# are the whole gate. That says something about GitHub's runs only if the part does
# nothing but reach gate.sh, so no line but these two may name it. Without either of
# them gate.sh gets no part and runs the whole gate.
STRATEGY = '''    strategy:
      matrix:
        part: [checks, acceptance-1, acceptance-2, repeat]
'''
PART_JOB = "  part:\n" + STRATEGY + "    runs-on: ubuntu-24.04\n    steps:\n"
PART_LINES = ["          PART: ${{ matrix.part }}", '          scripts/gate.sh "$TASK" "$BASE" "$PART"']
FINAL_JOB = '''  gate:
    needs: part
    if: always()
    runs-on: ubuntu-24.04
    steps:
      - name: Every part passed
        env:
          RESULT: ${{ needs.part.result }}
        run: test "$RESULT" = success
'''


def parts_job(text):
    """The workflow without the required check and the list of parts, their
    lines left empty; raises unless the jobs are exactly as above."""
    def blank(part):
        return "\n" * part.count("\n")
    if not text.endswith("\n" + FINAL_JOB):
        raise unsupported("it does not end with the job gate that requires every part")
    head = text[:-len(FINAL_JOB)]
    if head.count("\n" + PART_JOB) != 1:
        raise unsupported(f"it does not hold exactly one job that begins with {PART_JOB!r}")
    head = head.replace(STRATEGY, blank(STRATEGY))
    lines = [ln for ln in head.split("\n") if not ln.lstrip().startswith("#")]
    if other := [ln for ln in lines if ("PART" in ln or "matrix" in ln) and ln not in PART_LINES]:
        raise unsupported(f"the part is used in other lines than {PART_LINES}: {other}")
    # A part written out in the call would name neither.
    if re.search(r'scripts/gate\.sh "\$TASK" "\$BASE" (?!"\$PART"$)', "\n".join(lines), re.M):
        raise unsupported("gate.sh is not called with $PART as its part")
    return head + blank(FINAL_JOB)


def workflow_steps(text):
    """The job in gate.yml that has the gate's steps: (its keys other than steps, its steps),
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
    top = [k for k in range(j) if re.fullmatch(r"jobs:\s*(#.*)?", lines[k])]
    if len(top) != 1 or any(ln.strip() and not ln.lstrip().startswith("#") for ln in lines[top[0] + 1:j]):
        raise unsupported("more than one job, or something between jobs: and the job that holds the steps "
                          "(the self-test reads a single job)")
    steps, cur, i = [], None, start + 1
    item_indent, given = None, set()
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
        if body.startswith("- ") and item_indent in (None, ind):
            item_indent = ind
            cur, given = {"env": {}}, set()
            steps.append(cur)
            key_indent = ind + 2
            body = body[2:]
        elif cur is None or ind != key_indent:
            # with:, env: and run: blocks are consumed with their key below.
            # Anything else here (a bare "-", a value continued on the next
            # line) would be read differently by GitHub.
            raise unsupported(f"line {i + 1}: the self-test does not read {body!r} here (a bare list item, "
                              "or a value continued on another line)")
        m = re.fullmatch(r"([a-z-]+):\s*(.*)", body)
        if not m:
            raise CaseError(f"{WORKFLOW}:{i + 1}: cannot read {ln!r}")
        key, val = m.groups()
        if key in given:
            raise unsupported(f"line {i + 1}: step key {key} given twice")
        given.add(key)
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


def split_top(expr, sep):
    """expr split at sep where it is outside quotes and parentheses."""
    parts, depth, quote, start, i = [], 0, None, 0, 0
    while i < len(expr):
        c = expr[i]
        if quote:
            quote = None if c == quote else quote
        elif c in "'\"":
            quote = c
        elif c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
        elif depth == 0 and expr.startswith(sep, i):
            parts.append(expr[start:i])
            start, i = i + len(sep), i + len(sep) - 1
        i += 1
    parts.append(expr[start:])
    return parts


def operand(expr, ctx):
    """Support context names and the workflow's single substitution.
    Requiring exactly one {0} keeps nested formats from multiplying a value."""
    expr = expr.strip()
    if expr in ctx:
        return ctx[expr]
    m = re.fullmatch(r"format\(\s*'([^'{}]*)\{0\}([^'{}]*)'\s*,(.*)\)", expr)
    if m:
        return m[1] + operand(m[3], ctx) + m[2]
    raise CaseError(f"{WORKFLOW}: the self-test cannot evaluate ${{{{ {expr} }}}}")


def expression(expr, ctx):
    """A ${{ }} expression: operands joined by ||, which gives the first one
    that is not empty (the last if none is), as GitHub does. GitHub reads the
    value lazily; the self-test reads every operand, so one it cannot
    evaluate raises even when an earlier operand already decided the value.
    A nesting too deep to read raises too."""
    try:
        values = [operand(part, ctx) for part in split_top(expr, "||")]
    except RecursionError:
        raise CaseError(f"{WORKFLOW}: the self-test cannot evaluate an expression nested this deeply") from None
    return next((v for v in values if v), values[-1])


def expand(value, ctx):
    return re.sub(r"\$\{\{(.*?)\}\}", lambda m: expression(m.group(1), ctx), value)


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


CHECKOUT_USES = "actions/checkout@v4"
# An action reference written plainly: no quotes, tag, anchor or block scalar.
PLAIN_USES_RE = re.compile(r"[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)+@[A-Za-z0-9_./-]+")
CHECKOUT_KEYS = {"name", "uses", "with", "env"}


def checkout_refs(steps):
    """Raise if any step, wherever it is and whatever its condition, names
    actions/checkout in any other way than exactly CHECKOUT_USES, or names an
    action in a form the self-test cannot be sure it reads as GitHub does."""
    for i, s in enumerate(steps):
        uses = s.get("uses")
        if uses is None or uses == CHECKOUT_USES:
            continue
        if not PLAIN_USES_RE.fullmatch(uses) or uses.lower().startswith("actions/checkout"):
            raise unsupported(f"{step_name(steps, i)} uses {uses!r}; the only checkout the self-test "
                              f"accepts is exactly {CHECKOUT_USES}, and any other action must be written "
                              "plainly as owner/repo@ref")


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
        if extra or s["env"] or s.get("uses") != CHECKOUT_USES:
            raise unsupported(f"{where} comes before step {TITLE_STEP!r} and is not an unconditional "
                              f"{CHECKOUT_USES} step, so the title step may not be reached as emulated")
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
    status, out, _err = capped(["bash", "--noprofile", "--norc", "-eo", "pipefail", str(script)],
                               cwd, step_env, merge=True)
    outputs = {}
    if out_file.stat().st_size > MAX_OUTPUT_BYTES:
        raise CaseError(f"a step wrote more than {MAX_OUTPUT_BYTES} bytes to GITHUB_OUTPUT, over the size "
                        "limit; the self-test fails the case")
    for ln in output_lines(out_file.read_text(encoding="utf-8", errors="replace")):
        if "=" in ln:
            k, v = ln.split("=", 1)
            outputs[k] = v
    if step.get("id"):
        for k, v in outputs.items():
            ctx[f"steps.{step['id']}.outputs.{k}"] = v
    return status, decode(out)


# A program (python3, make) the workflow's steps find first on PATH. It runs
# the real one and appends one JSON line per invocation to LOG: the program,
# the arguments, the working directory, every file under tools/ (path -> git
# blob id, links as "link:" + the blob id of their target) as they were when
# it started, the exit status and the output (at most CAP bytes kept, and
# whether there was more). When FORCE is [program, arguments, status, where],
# an invocation of that program with exactly those arguments prints its real
# output but exits with that status: the counterfactual run that asks
# whether a step fails only because that invocation did. where is None for
# every such invocation, or [directory relative to ROOT, n] for only the one
# made there after n others like it; every directory outside ROOT counts as one.
SHIM = r'''#!{python} -I
import hashlib, json, os, subprocess, sys
PROGRAM = {program!r}
REAL = {real!r}
LOG = {log!r}
FORCE = {force!r}
ROOT = {root!r}
CAP = {cap!r}
TREE_CAP = {tree_cap!r}
OVERSIZE = {oversize!r}
OUTSIDE = {outside!r}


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
                    data = f.read(TREE_CAP + 1)
                tree[rel] = OVERSIZE if len(data) > TREE_CAP else blob(data)
    return tree


def where(d):
    rel = os.path.relpath(d, ROOT)
    return OUTSIDE if rel == os.pardir or rel.startswith(os.pardir + os.sep) else rel


cwd = os.getcwd()
tree = tools_tree(cwd)
p = subprocess.Popen([REAL, *sys.argv[1:]], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
kept, size = bytearray(), 0
while True:
    chunk = p.stdout.read1(1 << 16)
    if not chunk:
        break
    size += len(chunk)
    if len(kept) < CAP:
        kept += chunk[:CAP - len(kept)]
    sys.stdout.buffer.write(chunk)
    sys.stdout.flush()
status = p.wait()
forced = FORCE is not None and [PROGRAM, sys.argv[1:]] == FORCE[:2]
if forced and FORCE[3] is not None:
    rel, nth = FORCE[3]
    with open(LOG, encoding="utf-8", errors="replace") as f:
        before = [json.loads(ln) for ln in f if ln.strip()]
    same = [c for c in before if [c["program"], c["argv"]] == FORCE[:2]
            and where(c["cwd"]) == rel]
    forced = where(cwd) == rel and len(same) == nth
with open(LOG, "a", encoding="utf-8") as f:
    f.write(json.dumps({{"program": PROGRAM, "argv": sys.argv[1:], "cwd": cwd, "tools": tree,
                        "status": status, "output": kept.decode("utf-8", errors="replace"),
                        "truncated": size > CAP}}, ensure_ascii=False) + "\n")
if forced:
    sys.exit(FORCE[2])
sys.exit(status)
'''


def recording_env(scratch, env, programs, root, force=None):
    """An environment whose programs (python3, make) record each invocation,
    and the log they write."""
    bindir, log = scratch / "shim-bin", scratch / "invocations.jsonl"
    bindir.mkdir()
    log.write_text("")
    write_shims(bindir, log, env, programs, force, root)
    return dict(env, PATH=f"{bindir}{os.pathsep}{env.get('PATH', '')}"), log


def write_shims(bindir, log, env, programs, force, root):
    """(Re)write the recording programs in bindir; force as in SHIM."""
    for prog in programs:
        real = sys.executable if prog == "python3" else shutil.which(prog, path=env.get("PATH", ""))
        if not real:
            raise CaseError(f"no {prog} on PATH for the workflow's steps")
        shim = bindir / prog
        shim.write_text(SHIM.format(python=sys.executable, program=prog, real=real, log=str(log),
                                    force=force, root=str(root), cap=MAX_RECORD_OUTPUT_BYTES,
                                    tree_cap=MAX_TREE_FILE_BYTES, oversize=OVERSIZE, outside=OUTSIDE),
                        encoding="utf-8")
        shim.chmod(0o755)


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


RECORD_KEYS = {"program": str, "argv": list, "cwd": str, "tools": dict, "status": int, "output": str,
               "truncated": bool}


def read_log(log):
    """The invocations the recording programs logged. The log's size is
    checked before it is read, and each record's before it is parsed: over
    MAX_LOG_BYTES in all, or one record over MAX_LOG_RECORD_BYTES, raises."""
    try:
        st = os.lstat(log)
    except OSError as e:
        raise CaseError(f"cannot read the invocation log: {e}") from e
    if not stat.S_ISREG(st.st_mode):
        raise CaseError("the invocation log is not a regular file; refusing to read it")
    if st.st_size > MAX_LOG_BYTES:
        raise CaseError(f"the invocation log is {st.st_size} bytes, over the size limit of {MAX_LOG_BYTES} "
                        "bytes; the self-test refuses to read it and fails the case")
    calls, total = [], 0
    with open(log, "rb") as f:
        while True:
            ln = f.readline(MAX_LOG_RECORD_BYTES + 1)
            if not ln:
                break
            total += len(ln)
            if total > MAX_LOG_BYTES:
                raise CaseError(f"the invocation log grew over the size limit of {MAX_LOG_BYTES} bytes; "
                                "the self-test fails the case")
            if len(ln) > MAX_LOG_RECORD_BYTES:
                raise CaseError(f"invocation log record {len(calls) + 1} is over the size limit of "
                                f"{MAX_LOG_RECORD_BYTES} bytes; the self-test refuses to parse it and "
                                "fails the case")
            text = ln.decode("utf-8", errors="replace").rstrip("\n")
            if not text:
                continue
            try:
                c = json.loads(text)
            except ValueError:
                c = None
            if not isinstance(c, dict) or set(c) != set(RECORD_KEYS) or not all(
                    isinstance(c[k], t) for k, t in RECORD_KEYS.items()):
                raise CaseError(f"invocation log record {len(calls) + 1} is not one the recording "
                                "programs write; something else wrote to the log")
            big = sorted(p for p, v in c["tools"].items() if v == OVERSIZE)
            if big:
                raise CaseError(f"tree file {', '.join(big)} is over the size limit of {MAX_TREE_FILE_BYTES} "
                                "bytes; the self-test fails the case")
            calls.append(c)
    return calls


def whole_output(c):
    """The output of a recorded invocation, which must not have been cut."""
    if c["truncated"]:
        raise CaseError(f"{c['program']} {' '.join(c['argv'])} printed more than {MAX_RECORD_OUTPUT_BYTES} "
                        "bytes, over the size limit of a recorded invocation; its verdict cannot be judged")
    return c["output"]


def decision_run(case, cwd, env, scratch, steps, at, force=None, upto=None):
    """Run the workflow for a decision title as the runner would: the title
    step, then every later step the dispatch enables, stopping at the first
    that fails (or after step `upto`). Returns the steps that ran after the
    title step, as (index, status, output, the python3 invocations it made),
    in order."""
    ctx = event_context(case)
    env, log = recording_env(scratch, env, ("python3",), cwd, force)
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
    checker_output = whole_output(call)
    if call["status"] == 0:
        if failed:
            i, st = failed[-1]
            raise CaseError(f"the base checker accepted the change, but {step_name(steps, i)} exited {st}; "
                            "that rejection did not come from the base checker")
        return 0, checker_output
    if not failed or failed[-1][0] != k:
        raise CaseError(f"the base checker exited {call['status']}, but {where}, which ran it, exited 0; "
                        "the step swallowed the checker's verdict"
                        + (f" ({step_name(steps, failed[-1][0])} failed instead)" if failed else ""))
    step_out = next(o for i, _s, o, _c in ran if i == k)
    printed = set(output_lines(step_out))
    diag = [ln for ln in output_lines(checker_output) if ln.strip()]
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
    return call["status"], checker_output


def event_context(case):
    # A pull request into main. The merge_group part of the event is empty
    # for it, as on GitHub, so the workflow's `||` falls through to the pull
    # request's own values.
    return {"github.event.pull_request.title": case["title"], "github.base_ref": "main",
            "github.event.pull_request.base.ref": "main",
            "github.event.merge_group.head_commit.message": "",
            "github.event.merge_group.base_sha": "",
            "matrix.part": ""}


def workflow_text(path):
    """The workflow's text. Its size is checked before it is read: a file
    over MAX_WORKFLOW_BYTES, or one that is not a regular file, raises."""
    try:
        st = os.lstat(path)
    except OSError as e:
        raise CaseError(f"cannot read {WORKFLOW}: {e}") from e
    if not stat.S_ISREG(st.st_mode):
        raise CaseError(f"{WORKFLOW} is not a regular file; refusing to read it")
    if st.st_size > MAX_WORKFLOW_BYTES:
        raise CaseError(f"{WORKFLOW} is {st.st_size} bytes, over the size limit of {MAX_WORKFLOW_BYTES} "
                        "bytes; the self-test refuses to read or parse it")
    with open(path, "rb") as f:
        data = f.read(MAX_WORKFLOW_BYTES + 1)
    if len(data) > MAX_WORKFLOW_BYTES:
        raise CaseError(f"{WORKFLOW} grew over the size limit of {MAX_WORKFLOW_BYTES} bytes; "
                        "the self-test refuses to parse it")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError as e:
        raise CaseError(f"cannot read {WORKFLOW}: {e}") from e


def read_workflow(case, cwd):
    """The workflow's text, its steps and the index of the title step, after
    every check that the title step runs, as emulated, for this case's pull
    request."""
    text = workflow_text(inside(cwd, WORKFLOW, "reading the workflow"))
    check_whitespace(text)
    workflow_keys(text)
    runs_for_pull_request_into_main(text)
    job, steps = workflow_steps(parts_job(text))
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
    checkout_refs(steps)
    earlier_steps(steps, at)
    # Only a checkout comes before the title step, and it sets no output,
    # so the title step's condition sees only the event; one that would not
    # run checks nothing, and a rejection it never printed must not count.
    if not condition(f"step {TITLE_STEP!r}", title.get("if"), ctx):
        raise CaseError(f"{WORKFLOW}: step {TITLE_STEP!r} does not run (if: {title['if']}), "
                        "so nothing checks the title")
    return text, steps, at


def task_role(cwd, env, base, task):
    text = git(cwd, env, "show", f"{base}:tasks/tasks.toml").stdout
    try:
        roles = [t.get("role") for t in tomllib.loads(text).get("task", []) if t.get("id") == task]
    except tomllib.TOMLDecodeError as e:
        raise CaseError(f"tasks/tasks.toml at BASE: {e}") from e
    if len(roles) != 1 or not isinstance(roles[0], str):
        raise CaseError(f"tasks/tasks.toml at BASE does not give {task} exactly one role")
    return roles[0]


def git_blob_id(data):
    return hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()


def tree_file_id(path, rel):
    """The git blob id of a regular file of the tree. Its size is checked
    before it is read, and no more than the limit is ever read."""
    size = os.lstat(path).st_size
    if size <= MAX_TREE_FILE_BYTES:
        with open(path, "rb") as f:
            data = f.read(MAX_TREE_FILE_BYTES + 1)
        size = len(data)
    if size > MAX_TREE_FILE_BYTES:
        raise oversize_file(rel, size)
    return git_blob_id(data)


def worktree_entries(cwd):
    """Every file of the working tree but .git: {path: (git mode, blob id)},
    a link as mode 120000 and the blob id of its target, anything that is
    neither a file nor a link as mode "other"."""
    entries = {}
    for d, dirs, files in os.walk(cwd, onerror=unlistable):
        if pathlib.Path(d) == cwd and ".git" in dirs:
            dirs.remove(".git")
        links = [x for x in dirs if os.path.islink(os.path.join(d, x))]
        dirs[:] = [x for x in dirs if x not in links]
        for name in files + links:
            p = os.path.join(d, name)
            rel = pathlib.Path(p).relative_to(cwd).as_posix()
            st = os.lstat(p)
            if stat.S_ISLNK(st.st_mode):
                entries[rel] = ("120000", git_blob_id(os.fsencode(os.readlink(p))))
            elif stat.S_ISREG(st.st_mode):
                entries[rel] = ("100755" if st.st_mode & stat.S_IXUSR else "100644", tree_file_id(p, rel))
            else:
                entries[rel] = ("other", "")
    return entries


def tree_at(cwd, env, rev, paths):
    """`git ls-tree -r rev -- paths`: {path: (mode, blob id)}."""
    if not paths:
        return {}
    out = git(cwd, env, "ls-tree", "-r", "-z", rev, "--", *paths).stdout
    tree = {}
    for entry in out.split("\0"):
        if not entry:
            continue
        meta, path = entry.split("\t", 1)
        mode, kind, oid = meta.split()
        if kind != "blob":
            raise CaseError(f"BASE holds {kind} {path} under the gate's own files; "
                            "the self-test cannot compare it")
        tree[path] = (mode, oid)
    return tree


def under(path, roots):
    return any(path == r or path.startswith(r + "/") for r in roots)


def restored_paths(cwd, env, base):
    """The paths the workflow restores from BASE for a task whose role is not
    lead: deploy/dev only when BASE has it."""
    has_dev = git(cwd, env, "cat-file", "-e", f"{base}:deploy/dev", check=False).returncode == 0
    return [p for p in RESTORED if p != "deploy/dev" or has_dev]


def check_gate_tree(want, have, restored, role):
    """Raise unless the tree Gate starts on (have) is want exactly: every
    path, blob and mode, none missing and none extra."""
    problems = []
    for p in sorted(set(want) | set(have)):
        w, h = want.get(p), have.get(p)
        if w == h:
            continue
        what = ("missing" if h is None else "extra, not in BASE" if w is None and under(p, restored)
                else "extra" if w is None else f"mode {h[0]}, expected {w[0]}" if w[1] == h[1]
                else "contents differ")
        if under(p, restored):
            problems.append(f"did not restore {p} from BASE ({what})")
        else:
            problems.append(f"{p}: {what}; the workflow changed the change before Gate")
    if problems:
        shown = problems[:20] + ([f"... and {len(problems) - 20} more"] if len(problems) > 20 else [])
        raise CaseError(f"the tree Gate starts on is not the change with BASE's gate files (role {role}); "
                        "the workflow never reached Gate on the tree it must judge:\n  " + "\n  ".join(shown))


def base_required(case, cwd, base, env, scratch, task):
    """The ids verify-acceptance runs for a case without expect.ids: what
    BASE's own tools/plan.py required lists for TASK, run on a checkout of
    BASE, plus the case's ratchet. Raises if BASE's list leaves out a
    ratchet or pre.required id: the case would not judge an id it relies on."""
    tree = scratch / "base-tree"
    git(cwd, env, "worktree", "add", "-q", "--detach", str(tree), base)
    out = run([sys.executable, "-I", "tools/plan.py", "required", task], tree, env)
    listed = out.stdout.split()
    bad = [x for x in listed if not ID_RE.fullmatch(x)]
    if bad:
        raise CaseError(f"BASE's plan.py required {task} printed {' '.join(bad)!r}, not acceptance ids")
    relied = [*case.get("ratchet", []), *case.get("pre", {}).get("required", [])]
    missing = sorted({x for x in relied if x not in listed})
    if missing:
        raise CaseError(f"missing required id(s) {', '.join(missing)}: BASE's plan.py required {task} lists "
                        f"{' '.join(listed) or 'nothing'}, so the acceptance step would not judge them")
    return sorted(set(listed) | set(case.get("ratchet", [])))


def sub_stage_command(case, cwd, base, env, scratch, task):
    """The command a changes, verify, verify-red or acceptance case runs, as
    the fixture states it."""
    stage = case["expect"]["stage"]
    if stage == "changes":
        return [sys.executable, "-I", "tools/plan.py", "changes", task, base]
    if stage == "verify":
        return ["make", "verify"]
    if stage == "verify-red":
        return ["make", "verify-red", f"BASE={base}"]
    ids = case["expect"].get("ids")
    if ids is None:
        ids = base_required(case, cwd, base, env, scratch, task)
    return ["make", "verify-acceptance", f"IDS={' '.join(ids)}"]


def shown(argv):
    return " ".join("python3" if a == sys.executable else a for a in argv)


# Every directory outside the checkout counts as this one: a temporary
# directory has another name in each copy.
OUTSIDE = "(outside the checkout)"


def where(cwd, root):
    """The directory of an invocation, comparable between copies."""
    rel = os.path.relpath(cwd, root)
    return OUTSIDE if rel == os.pardir or rel.startswith(os.pardir + os.sep) else rel


def same_invocation(a, b, root):
    return all(a[k] == b[k] for k in ("program", "argv")) and where(a["cwd"], root) == where(b["cwd"], root)


def gate_rejection(status, output, calls, counterfactual, earlier, root):
    """The invocation whose rejection Gate's non-zero exit is. Raises unless
    there is one: the last recorded invocation that failed printed something,
    every line it printed is in Gate's output, Gate exits FORCED_STATUS when
    that one invocation is forced to, and, forced to exit 0, Gate passes or a
    later invocation fails with the status Gate exits with. earlier are the
    invocations recorded before Gate started. counterfactual(call, nth, forced)
    returns (Gate's status, the invocations Gate made, the forced one's index
    among them, or None) with the nth such invocation forced."""
    failing = [i for i, c in enumerate(calls) if c["status"] != 0]
    if not failing:
        raise CaseError(f"the Gate step exited {status}, but every command it ran ({len(calls)} recorded) "
                        "passed; that rejection is not a check's")
    at = failing[-1]
    call = calls[at]
    what = f"{call['program']} {' '.join(call['argv'])}"
    diag = [ln for ln in output_lines(whole_output(call)) if ln.strip()]
    if not diag:
        raise CaseError(f"{what} exited {call['status']} without printing why")
    printed = set(output_lines(output))
    hidden = [ln for ln in diag if ln not in printed]
    if hidden:
        raise CaseError(f"{what} printed lines the Gate step did not print (is its output redirected?): "
                        + "; ".join(hidden[:5]))
    nth = sum(same_invocation(c, call, root) for c in [*earlier, *calls[:at]])
    cf, _calls, i = counterfactual(call, nth, FORCED_STATUS)
    if i is None:
        raise CaseError(f"{what} did not run again when forced to exit {FORCED_STATUS}; "
                        "Gate's rejection cannot be judged")
    if cf != FORCED_STATUS:
        raise CaseError(f"the Gate step exits {cf} when {what} exits {FORCED_STATUS}; "
                        f"Gate's exit {status} is not that command's rejection")
    cf, cf_calls, i = counterfactual(call, nth, 0)
    if i is None:
        raise CaseError(f"{what} did not run again when forced to exit 0; Gate's rejection cannot be judged")
    if cf != 0 and not any(c["status"] == cf for c in cf_calls[i + 1:]):
        raise CaseError(f"the Gate step still fails (exit {cf}) when {what} exits 0, and no later command "
                        f"failed with that status; Gate's exit {status} is not that command's rejection")
    return call


def reach_gate(case, cwd, base, env, scratch, task):
    """Run the workflow's steps for a task title, for real, in order, in this
    copy, up to the moment the Gate step starts, and check the tree it would
    start on. Returns (workflow text, steps, Gate's index, context, recording
    environment, invocation log, role)."""
    text, steps, at = read_workflow(case, cwd)
    names = [s.get("name") for s in steps]
    if names.count(GATE_STEP) != 1 or names.index(GATE_STEP) < at:
        raise CaseError(f"{WORKFLOW}: expected exactly one step named {GATE_STEP!r} after "
                        f"step {TITLE_STEP!r}; the workflow never reached Gate")
    gate = names.index(GATE_STEP)
    role = task_role(cwd, env, base, task)
    restored = [] if role == "lead" else restored_paths(cwd, env, base)
    # What actions/checkout gave: the copy as it is now. Gate must judge it,
    # with BASE's gate files in place of the change's when the role says so.
    want = {p: v for p, v in worktree_entries(cwd).items() if not under(p, restored)}
    want.update(tree_at(cwd, env, base, restored))
    wenv, log = recording_env(scratch, env, ("python3", "make"), cwd)
    ctx = event_context(case)
    title = steps[at]
    status, output = run_step(title, ctx, cwd, wenv, scratch)
    if status != 0:
        raise CaseError(f"the title step rejected the task title {case['title']!r} (exit {status}); "
                        f"the workflow never reached Gate:\n{tail(output)}")
    kind = ctx.get(f"steps.{title.get('id')}.outputs.kind")
    got = ctx.get(f"steps.{title.get('id')}.outputs.id")
    if kind != "task" or got != task:
        raise CaseError(f"the title step dispatched {case['title']!r} as kind={kind!r} id={got!r}; "
                        f"expected kind='task' id={task!r}")
    for i in range(at + 1, gate):
        s = steps[i]
        if not condition(step_name(steps, i), s.get("if"), ctx):
            continue
        runnable(s, step_name(steps, i))
        status, output = run_step(s, ctx, cwd, wenv, scratch)
        if status != 0:
            raise CaseError(f"{step_name(steps, i)} exited {status} for {case['title']!r}; "
                            f"the workflow never reached Gate:\n{tail(output)}")
    g = steps[gate]
    if not condition(f"step {GATE_STEP!r}", g.get("if"), ctx):
        raise CaseError(f"step {GATE_STEP!r} does not run (if: {g.get('if')}) for {case['title']!r}; "
                        "the workflow never reached Gate")
    runnable(g, f"step {GATE_STEP!r}")
    read_log(log)  # an oversized file under tools/ at any earlier invocation
    check_gate_tree(want, worktree_entries(cwd), restored, role)
    return text, steps, gate, ctx, wenv, log, role


def run_gate_step(steps, gate, ctx, cwd, wenv, log, scratch):
    """Run the Gate step: (status, output, the invocations it made)."""
    seen = len(read_log(log))
    status, output = run_step(steps[gate], ctx, cwd, wenv, scratch)
    calls = read_log(log)
    return status, output, calls[seen:], calls[:seen]


def task_workflow(case, cwd, base, env, scratch, task, fresh=None, stop_at_gate=False):
    """The verdict of a task case, (status, output), after the workflow has
    reached Gate in this copy: for stage gate, the Gate step's status, with
    its output when it passes and, for an expected rejection, the output of
    the command whose failure it propagated, which alone is judged; the
    sub-stage's, run directly in the same tree, otherwise. With
    stop_at_gate, stop when Gate would start (and, for a sub-stage, before
    running its command) and return a description of how it got there."""
    text, steps, gate, ctx, wenv, log, role = reach_gate(case, cwd, base, env, scratch, task)
    stage = case["expect"]["stage"]
    how = f"the workflow reached Gate on the change with BASE's gate files (role {role})"
    if stage != "gate":
        cmd = sub_stage_command(case, cwd, base, env, scratch, task)
        if stop_at_gate:
            return f"{how}; {stage} would run: {shown(cmd)}"
        status, out, _err = capped(cmd, cwd, env, merge=True)
        return status, decode(out)
    if stop_at_gate:
        return how
    status, output, calls, earlier = run_gate_step(steps, gate, ctx, cwd, wenv, log, scratch)
    if status == 0 or case["expect"]["outcome"] != "reject":
        return status, output

    def counterfactual(call, nth, forced):
        # A fresh copy of the same case, the workflow as read above, and that
        # one failing invocation forced to exit `forced`.
        cf_scratch = scratch / f"counterfactual-{forced}"
        cf_scratch.mkdir()
        cf_cwd, cf_base = fresh(cf_scratch)
        if cf_base != base:
            raise CaseError("the counterfactual copy has another BASE")
        inside(cf_cwd, WORKFLOW, "writing the workflow").write_text(text, encoding="utf-8")
        _t, cf_steps, cf_gate, cf_ctx, cf_env, cf_log, _r = reach_gate(case, cf_cwd, base, env, cf_scratch, task)
        rel = where(call["cwd"], cwd)
        write_shims(cf_scratch / "shim-bin", cf_log, env, ("python3", "make"),
                    [call["program"], call["argv"], forced, [rel, nth]], cf_cwd)
        cf_status, _o, cf_calls, cf_earlier = run_gate_step(cf_steps, cf_gate, cf_ctx, cf_cwd, cf_env,
                                                            cf_log, cf_scratch)

        def like(c):
            return ([c["program"], c["argv"]] == [call["program"], call["argv"]]
                    and where(c["cwd"], cf_cwd) == rel)
        seen, index = sum(map(like, cf_earlier)), None
        for i, c in enumerate(cf_calls):
            if like(c):
                if seen == nth:
                    index = i
                    break
                seen += 1
        return cf_status, cf_calls, index

    call = gate_rejection(status, output, calls, counterfactual, earlier, cwd)
    return status, whole_output(call)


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
        cf = decision_run(case, cf_cwd, env, cf_scratch, steps, at, force=["python3", argv, 0, None], upto=k)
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
    return task_workflow(case, cwd, base, env, scratch, task, fresh=fresh)


def events_in(output):
    found = []
    for ln in output_lines(output):
        ln = ln.strip()
        if not ln.startswith("{"):
            continue
        if len(ln.encode("utf-8", errors="replace")) > MAX_EVENT_LINE_BYTES:
            raise CaseError(f"a go test -json event line of {len(ln)} characters is over the size limit "
                            f"of {MAX_EVENT_LINE_BYTES} bytes; the self-test fails the case")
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
    # For a rejected whole gate, output is the failing command's alone.
    whose = (" (only what the command whose failure Gate propagates printed counts)"
             if e["stage"] == "gate" and e["outcome"] == "reject" and status != 0 else "")
    for ln in e["lines"]:
        if ln not in printed:
            problems.append(f"missing line: {ln}{whose}")
    evs = events_in(output)
    for want in e.get("events", []):
        if not any(event_matches(want, ev) for ev in evs):
            problems.append(f"missing go test event: {json.dumps(want, sort_keys=True)}{whose}")
    return problems


def tail(text, n=40):
    lines = text.splitlines()
    cut = lines[-n:]
    return ("  ...\n" if len(lines) > n else "") + "\n".join("  | " + ln for ln in cut)


def run_case(case, files, workdir, env, alter=None, stop_at_gate=False):
    """Returns (verdict, detail): PASS, PENDING or FAIL. alter(root), when
    given, edits the prepared copy before the step runs (the runner's own
    checks use it to break the base under test on purpose).

    A case judged by a task stage (changes, acceptance, verify, verify-red,
    gate) runs the workflow's steps for real in this copy up to the Gate step,
    then is judged on the Gate step's own run (stage gate) or on its sub-stage
    run directly in the same tree. stop_at_gate stops when the Gate step would
    start, after every check on the way there, and, for a sub-stage, after
    working out its command (the runner's own checks use it to test the way
    to Gate without the toolchain image)."""
    scratch = workdir / re.sub(r"[^A-Za-z0-9_.-]", "_", case["name"])
    scratch.mkdir()
    cwd, base = prepare(case, files, scratch, env)
    if alter:
        alter(cwd)
    check_tree_sizes(cwd)
    m = re.match(r"(T-[0-9]{3}): ", case["title"])
    task = m.group(1) if m else None
    check_pre(case, cwd, base, task, env)

    def fresh(d):
        # Another copy of the case under d, broken as this one was.
        got = prepare(case, files, d, env)
        if alter:
            alter(got[0])
        check_tree_sizes(got[0])
        return got
    if case["expect"]["stage"] in TASK_STAGES:
        if not task:
            raise CaseError(f"stage {case['expect']['stage']} needs a task id at the start of the title")
        if stop_at_gate:
            how = task_workflow(case, cwd, base, env, scratch, task, fresh=fresh, stop_at_gate=True)
            return "PASS", f"the title step dispatched {case['title']!r} as kind=task id={task}; {how}"
    elif stop_at_gate:
        raise CaseError(f"case {case['name']} is not judged by a task stage; it has no Gate step")
    status, output = run_stage(case, cwd, base, task, env, scratch, fresh)
    check_tree_sizes(cwd)  # what the steps and the judged command left there
    problems = judge(case, status, output)
    pending = case["expect"].get("pending")
    if not problems:
        note = f" (pending {pending} is now enforced; the case can drop `pending`)" if pending else ""
        return "PASS", f"{case['expect']['stage']} {case['expect']['outcome']}s, as expected{note}"
    if pending and status == 0:
        return "PENDING", f"not checked yet; owner {pending}; the {case['expect']['stage']} step accepts it today"
    judged = ("the command whose failure Gate propagated"
              if case["expect"]["stage"] == "gate" and case["expect"]["outcome"] == "reject" and status != 0
              else f"the {case['expect']['stage']} step")
    return "FAIL", "\n  ".join(problems) + f"\n  output of {judged}:\n" + tail(output)


def remove_tree(path):
    """Delete a scratch tree, directories a step made unlistable included.
    Links are not followed."""
    for d, dirs, _files in os.walk(path):
        for name in dirs:
            p = os.path.join(d, name)
            if not os.path.islink(p):
                os.chmod(p, os.lstat(p).st_mode | stat.S_IRWXU)
    shutil.rmtree(path, ignore_errors=True)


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
            remove_tree(workdir)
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
