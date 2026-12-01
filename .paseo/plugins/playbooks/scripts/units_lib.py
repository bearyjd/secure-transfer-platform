"""Shared by the scripts of the spec_tests, units, quality, gate, task,
escape_fix, metrics and harness playbooks. A module, not a step.

Every script reads its inputs from PLAYBOOK_* variables and ends with one report
line (docs/spikes/factory.md). A script exits 0 only when it prints a report;
Refused, raised when no judgement can be made, ends it with status 1.
"""
import collections
import importlib.util
import json
import os
import pathlib
import re
import stat
import subprocess
import sys
import tempfile

# D-30 (provisional, ADR 0014): at most 5 attempts per function. The other half,
# at most 20 functions in a unit spec, is enforced by scripts/unit-input.py.
MAX_ATTEMPTS = 5
MAX_STATE_BYTES = 64 * 1024
# The unit spec, where tools/plan.py lets a task's change add it.
UNIT_SPEC = "docs/units/{}.toml"
REQUEST = "docs/requests/{}.md"

TASK = re.compile(r"T-[0-9]{3}")
COMMIT_ID = re.compile(r"[0-9a-f]{40}(?:[0-9a-f]{24})?")
NAME = re.compile(r"[A-Za-z0-9_-][A-Za-z0-9_.-]{0,127}")

# make as the loop runs it on the host: this file and no other, and none of the
# built-in rules, which would remake it from a file beside it (Makefile.sh).
MAKE = ("make", "-r", "-f", "Makefile")
# GNU make reads these before Makefile when no file is named, as in the
# container, where the Makefile's own recipes run plain make.
SHADOWS = ("GNUmakefile", "makefile")
# What could make make run less than the recipes say (-n, -i, -t) or read
# another makefile, if the caller's environment holds it.
MAKE_VARIABLES = ("MAKEFLAGS", "MFLAGS", "GNUMAKEFLAGS", "MAKEFILES", "MAKEOVERRIDES", "MAKELEVEL")
# What judges the unit loop: the playbooks and their scripts, make next-unit and
# all it runs. A change to any of these after the tests author's commit stops it.
JUDGE = (".paseo", "Makefile", "scripts", "tools/unitloop", "deploy/dev", "go.work")

# The plugin keeps the last 4,000 characters of a script's output and reads the
# report from its last line. A longer line arrives without its start, is read as
# no report, and the step takes its first outcome. json.dumps writes ASCII, so a
# line's length here is its length there.
MAX_REPORT = 3800
# The outputs that are prose and may be shortened. Any other output is an id, a
# word or a number and is never changed.
PROSE = ("reason", "feedback")
# Room, as cut() counts it, for prose handed from step to step: what a check
# says, then the same behind the verdict, then as the next step's feedback. Each
# is larger than the one before, so that nothing is cut twice below a loop limit.
REASON_ROOM = 3000
ROUTE_ROOM = 3300
FEEDBACK_ROOM = 3500


class Refused(Exception):
    pass


def env(name, pattern):
    value = os.environ.get(name, "")
    if not pattern.fullmatch(value):
        raise Refused(f"{name} is missing or not allowed: {value[:80]!r}")
    return value


def one_line(text, limit=500):
    """text as one printable line, for a summary: it may quote what the change
    under judgement printed."""
    return "".join(c if c.isprintable() else " " for c in text)[:limit]


def cut(text, room):
    """text, if it takes at most room characters inside a JSON string; else its
    start and its end, around a mark that says how many characters of the middle
    were cut. A quote takes two, a non-ASCII character six or twelve."""
    def size(chars):
        return len(json.dumps(chars)) - 2

    if size(text) <= room:
        return text
    mark = " [... {} characters cut ...] "
    half = max(room - len(mark.format(len(text))), 0) // 2

    def fitting(chars):
        used = count = 0
        for c in chars:
            used += size(c)
            if used > half:
                break
            count += 1
        return count

    first, last = fitting(text), fitting(reversed(text))
    return text[:first] + mark.format(len(text) - first - last) + text[len(text) - last:]


def report(outcome, summary, summary_room=2000, **outputs):
    """Print the report line, never longer than the plugin reads: the summary and
    the PROSE outputs are cut until it fits. Raises Refused, and prints nothing,
    if that is not enough."""
    summary = one_line(summary, None)
    room = MAX_REPORT
    while room > 100:
        line = json.dumps({
            "outcome": outcome, "summary": cut(summary, min(room, summary_room)),
            "outputs": {k: cut(v, room) if k in PROSE else v for k, v in outputs.items()}})
        if len(line) <= MAX_REPORT:
            return print(line)
        room = room * 3 // 4
    raise Refused(f"the report of outcome {outcome} is longer than the {MAX_REPORT} characters that are read")


def main(step):
    """Run a script's step function and turn Refused into a failed step."""
    # No script may leave compiled files in the checkout.
    sys.dont_write_bytecode = True
    try:
        step()
    except (Refused, OSError, UnicodeError) as e:
        print(one_line(f"playbook script: {e}", 2000), file=sys.stderr)
        sys.exit(1)


def run(args, cwd):
    return subprocess.run(args, cwd=cwd, capture_output=True)


def git(root, *args):
    out = run(["git", "--no-optional-locks", "--no-replace-objects", "--literal-pathspecs", *args], root)
    if out.returncode != 0:
        said = out.stderr.decode("utf-8", errors="replace").strip()
        raise Refused(said or f"git {args[0]} failed with status {out.returncode}")
    return out.stdout


def beside(name):
    """A module of this folder, loaded by its path, as every script loads this
    one."""
    found = importlib.util.spec_from_file_location(name, pathlib.Path(__file__).resolve().parent / f"{name}.py")
    module = importlib.util.module_from_spec(found)
    found.loader.exec_module(module)
    return module


def checkout():
    """The root of the checkout the step runs in: the run's worktree."""
    return pathlib.Path(os.fsdecode(git(".", "rev-parse", "--show-toplevel").rstrip(b"\n"))).resolve()


def names(raw):
    return [os.fsdecode(p) for p in raw.split(b"\0") if p]


def head(root):
    return git(root, "rev-parse", "--verify", "HEAD^{commit}").decode("ascii").strip()


def fork_point(root, rev):
    return git(root, "merge-base", "refs/remotes/origin/main", rev).decode("ascii").strip()


def changed(root, old, new):
    """[(status letter, path)] of what differs between two commits."""
    fields = names(git(root, "diff", "--name-status", "-z", "--no-renames", "--no-ext-diff", old, new, "--"))
    if len(fields) % 2:
        raise Refused("cannot read git diff --name-status")
    return list(zip(fields[0::2], fields[1::2]))


def uncommitted(root, paths):
    """The entries of git status under paths, untracked and ignored files
    included."""
    return names(git(root, "status", "--porcelain", "-z", "--no-renames", "--untracked-files=all",
                     "--ignored=matching", "--", *paths))


def shadowing(root):
    """Why make cannot be trusted to read the Makefile, or None. Any entry of
    such a name counts: committed or not, ignored or not, a link to nothing."""
    found = [name for name in SHADOWS if os.path.lexists(root / name)]
    return f"make would read {' and '.join(found)} in place of the Makefile" if found else None


def state_directory(root, variable, name):
    """A private directory of this user outside the checkout, made if it is not
    there: the one variable names, else $XDG_STATE_HOME/name, else
    ~/.local/state/name."""
    given = os.environ.get(variable)
    if not given:
        base = os.environ.get("XDG_STATE_HOME") or os.path.join(os.path.expanduser("~"), ".local", "state")
        given = os.path.join(base, name)
    directory = pathlib.Path(given)
    if not directory.is_absolute():
        raise Refused(f"the state directory {given!r} is not an absolute path")
    # Checked before anything is created: nothing is made in the checkout.
    if directory.resolve().is_relative_to(root):
        raise Refused(f"the state directory {given!r} is inside the checkout")
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    private(directory, given)
    return directory


def private(directory, given):
    info = directory.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise Refused(f"the state directory {given!r} is not a private directory of this user")


class Attempts:
    """How often each unit has been handed to the implementer in this run.

    One file for each run and step, in a private directory outside the checkout:
    STP_UNITS_STATE_DIR, else $XDG_STATE_HOME/stp-units, else
    ~/.local/state/stp-units. For each unit it holds the numbers of the step's
    attempts (PLAYBOOK_ATTEMPT) that handed it out, so that a check run again
    after a restart counts once. The file is written on the first attempt; if it
    is missing later, the count is lost and nothing more is handed out.

    Whoever runs as the same user can change the file: the count stops a loop
    that does not converge, it does not hold against an agent that edits it.
    """

    def __init__(self, root):
        run_id = env("PLAYBOOK_RUN_ID", NAME)
        step = env("PLAYBOOK_STEP_ID", NAME)
        self.attempt = int(env("PLAYBOOK_ATTEMPT", re.compile(r"[1-9][0-9]{0,5}")))
        directory = state_directory(root, "STP_UNITS_STATE_DIR", "stp-units")
        self.file = directory / f"{run_id}--{step}.json"
        if not self.file.is_symlink() and not self.file.exists():
            if self.attempt != 1:
                raise Refused(f"no record of the attempts before attempt {self.attempt}: cannot hold D-30's limit")
            self.units = {}
            self.save()
        self.units = self.load()

    def load(self):
        if not stat.S_ISREG(self.file.lstat().st_mode):
            raise Refused(f"{self.file} is not a regular file")
        with open(self.file, "rb") as f:
            data = f.read(MAX_STATE_BYTES + 1)
        try:
            units = json.loads(data) if len(data) <= MAX_STATE_BYTES else None
        except (ValueError, RecursionError):
            units = None
        if not isinstance(units, dict) or not all(
                isinstance(v, list) and all(type(n) is int and n > 0 for n in v) and len(set(v)) == len(v)
                for v in units.values()):
            raise Refused(f"{self.file} does not hold a record of attempts")
        return units

    def save(self):
        handle, staging = tempfile.mkstemp(dir=self.file.parent, prefix=".staging-")
        with os.fdopen(handle, "w") as f:
            json.dump(self.units, f)
        os.replace(staging, self.file)

    def before(self, unit):
        """How often unit was handed out before this attempt."""
        return len([n for n in self.units.get(unit, []) if n != self.attempt])

    def record(self, unit):
        """Count this attempt for unit, and say which of its attempts it is.
        None, and nothing recorded, if unit has had MAX_ATTEMPTS already."""
        number = self.before(unit) + 1
        if number > MAX_ATTEMPTS:
            return None
        for other in self.units.values():
            if self.attempt in other:
                other.remove(self.attempt)
        self.units.setdefault(unit, []).append(self.attempt)
        self.save()
        return number


def make_env():
    """The environment without what changes how make runs a recipe."""
    return {k: v for k, v in os.environ.items() if k not in MAKE_VARIABLES}


def stream(args, cwd, watch=None):
    """Run a command that judges the change, with make's variables taken out of
    its environment. Its output is shown in the step's log, indented so that no
    line of it reads as a report. Returns the status and the last lines that
    are not empty, standard error among them. watch, if given, is called with
    every line."""
    tail = collections.deque(maxlen=20)
    with subprocess.Popen(args, cwd=cwd, env=make_env(), stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT) as child:
        for raw in child.stdout:
            line = raw.decode("utf-8", errors="replace").rstrip("\n")
            print("  | " + line, flush=True)
            if watch:
                watch(line)
            if line:
                tail.append(line)
    return child.returncode, list(tail)


def dirty(root):
    """What is not committed, untracked files included; ignored files are not."""
    return names(git(root, "status", "--porcelain", "-z", "--no-renames", "--untracked-files=normal"))


def unlike_head(root):
    """Everything by which the files of the checkout can differ from the commit
    at HEAD: each entry of git status, ignored files included (go builds them,
    and the change can commit the .gitignore that hides one), and each file git
    is told not to compare, as git ls-files -v marks it. No entry is let
    through."""
    unseen = [e for e in names(git(root, "ls-files", "-v", "-z")) if not e.startswith("H ")]
    return uncommitted(root, ["."]) + unseen


def compiled(root, judge):
    """The __pycache__ folders among what judges. Python runs what it finds
    there in place of a module's source, also for a script that writes no such
    file, as scripts/unit-input.py does for the one it loads."""
    found = []
    for top in judge:
        for folder, folders, files in os.walk(root / top):
            found += [os.path.relpath(os.path.join(folder, n), root)
                      for n in (*folders, *files) if n == "__pycache__"]
    return sorted(found)


def tampered(root, task, spec_commit, judge=JUDGE, unit_spec=True):
    """Why the change can no longer be judged by what its tests author committed
    and by the files under judge, or None. unit_spec: the tests author's commit
    must add the task's unit spec; a regression test of escape_fix has none."""
    now = head(root)
    if run(["git", "--no-replace-objects", "merge-base", "--is-ancestor", spec_commit, now],
           root).returncode != 0:
        return f"the tests author's commit {spec_commit} is not in the history of HEAD"
    shadow = shadowing(root)
    if shadow:
        return shadow
    caches = compiled(root, judge)
    if caches:
        return f"compiled Python files among what judges the loop, to be deleted: {', '.join(caches)}"
    request = REQUEST.format(task)
    authored = [p for _, p in changed(root, fork_point(root, spec_commit), spec_commit) if p != request]
    if unit_spec and UNIT_SPEC.format(task) not in authored:
        return f"the tests author's commit does not add {UNIT_SPEC.format(task)}"
    if not authored:
        return f"the tests author's commit {spec_commit} adds nothing"
    guarded = [*authored, *judge]
    different = names(git(root, "diff", "--name-only", "-z", "--no-renames", "--no-ext-diff",
                          spec_commit, now, "--", *guarded))
    if different:
        return f"changed since the tests author's commit: {' '.join(different)}"
    # Ignored files too: go builds them.
    left = uncommitted(root, guarded)
    if left:
        return f"uncommitted changes to files the loop depends on: {', '.join(left)}"
    return None
