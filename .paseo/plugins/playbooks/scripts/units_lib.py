"""Shared by the scripts of the spec_tests, units, quality, gate, task,
escape_fix, metrics and harness playbooks. A module, not a step.

Every script reads its inputs from PLAYBOOK_* variables and ends with one report
line (docs/spikes/factory.md). A script exits 0 only when it prints a report;
Refused, raised when no judgement can be made, ends it with status 1.
"""
import collections
import hashlib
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
# What judges the loop: the playbooks and their scripts, make next-unit and all
# it runs, and what says which code go builds the tests with. A change to any of
# these after the tests author's commit stops it.
JUDGE = (".paseo", "Makefile", "scripts", "tools/unitloop", "deploy/dev", "go.work", "go.mod", "go.sum",
         "vendor")


# For every git this process starts, and those make and the scripts it runs
# start: no graft, no replaced object and no commit-graph, each of which can give
# a commit another history or tree than its own bytes name. The git that serves a
# fetch from a local repository does not get them: git takes them away.
GIT_ENV = {"GIT_GRAFT_FILE": os.devnull, "GIT_NO_REPLACE_OBJECTS": "1", "GIT_CONFIG_COUNT": "1",
           "GIT_CONFIG_KEY_0": "core.commitGraph", "GIT_CONFIG_VALUE_0": "false"}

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
    os.environ.update(GIT_ENV)
    try:
        step()
    except (Refused, OSError, UnicodeError) as e:
        print(one_line(f"playbook script: {e}", 2000), file=sys.stderr)
        sys.exit(1)


def run(args, cwd):
    return subprocess.run(args, cwd=cwd, capture_output=True)


def git(root, *args):
    # A filesystem monitor could keep an edit from status, and ignoring case
    # an added file.
    out = run(["git", "--no-optional-locks", "--no-replace-objects", "--literal-pathspecs",
               "-c", "core.fsmonitor=false", "-c", "core.ignorecase=false", *args], root)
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


def object_id(kind, data, like):
    """The id git gives an object, with the hash that made the id like."""
    algorithm = "sha1" if len(like) == 40 else "sha256"
    return hashlib.new(algorithm, b"%s %d\0" % (kind.encode("ascii"), len(data)) + data).hexdigest()


def read_object(root, kind, oid):
    """The contents of an object, only if they are what its id names: git does
    not check that of a stored object when it reads one."""
    data = git(root, "cat-file", kind, oid)
    if object_id(kind, data, oid) != oid:
        raise Refused(f"the object {oid} does not hold what its id says")
    return data


def tree_files(root, commit):
    """{path: (mode, id)} of every entry of commit's tree that is not a folder.
    The commit and each tree are checked against their ids, so the answer follows
    from the id of the commit and from nothing that can be moved or rewritten."""
    first = read_object(root, "commit", commit).split(b"\n", 1)[0].split(b" ")
    if len(first) != 2 or first[0] != b"tree":
        raise Refused(f"cannot read the commit {commit}")
    found, folders, size = {}, [("", first[1].decode("ascii"))], len(commit) // 2
    while folders:
        prefix, oid = folders.pop()
        data, at, here = read_object(root, "tree", oid), 0, set()
        while at < len(data):
            # mode, a space, the name, a zero byte, the id in binary.
            end = data.find(b"\0", at)
            mode, space, name = data[at:end].partition(b" ")
            entry = data[end + 1:end + 1 + size]
            if end < 0 or not space or not name or b"/" in name or name in here or len(entry) != size:
                raise Refused(f"cannot read the tree {oid}")
            here.add(name)
            at = end + 1 + size
            path = prefix + os.fsdecode(name)
            if mode == b"40000":
                folders.append((path + "/", entry.hex()))
            else:
                found[path] = (mode.decode("ascii"), entry.hex())
    return found


def differing(root, files):
    """The paths of files ({path: (mode, id)}, as tree_files gives them) that
    hold something else on disk. The bytes are hashed as they are: no index
    entry, filter or file time is asked. The stored object of each file is
    checked too, since make next-unit is given what is stored, not what is on
    disk."""
    found = []
    for path, (mode, blob) in sorted(files.items()):
        file = root / path
        if file.parent.resolve() != file.parent:
            # A folder above it is a link: what else is there goes unseen.
            data = None
        elif mode == "120000":
            data = os.fsencode(os.readlink(file)) if file.is_symlink() else None
        elif mode in ("100644", "100755"):
            data = file.read_bytes() if not file.is_symlink() and file.is_file() else None
        else:
            data = None
        if data is None or object_id("blob", data, blob) != blob:
            found.append(path)
        else:
            read_object(root, "blob", blob)
    return found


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
    """The environment without what changes how make runs a recipe, and without
    CDPATH, by which a script's `cd scripts/..` can end in another checkout."""
    return {k: v for k, v in os.environ.items() if k not in (*MAKE_VARIABLES, "CDPATH")}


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


def unseen_edits(root):
    """The files that hold other bytes on disk than HEAD stores, whatever git
    status says of them: it trusts what git has cached of a file."""
    return [f"differs from HEAD: {p}" for p in differing(root, tree_files(root, head(root)))]


def edits(root):
    """What unlike_head finds, without the files git does not track."""
    return [e for e in unlike_head(root) if not e.startswith(("?? ", "!! "))]


def unlike_head(root):
    """Everything by which the files of the checkout can differ from the commit
    at HEAD: each entry of git status, ignored files included (go builds them,
    and the change can commit the .gitignore that hides one), each file git is
    told not to compare, as git ls-files -v marks it, and each file that holds
    other bytes on disk than HEAD stores: git status trusts what git has cached
    of a file. No entry is let through."""
    unseen = [e for e in names(git(root, "ls-files", "-v", "-z")) if not e.startswith("H ")]
    return uncommitted(root, ["."]) + unseen + unseen_edits(root)


def fresh_checkout(root, commit, base, tree):
    """Make tree a repository of its own that holds commit, checked out, and the
    commit base as refs/remotes/origin/main, with what is behind the two and
    nothing else of the checkout at root: none of its files, refs, hooks or
    settings. Whether the files are those of the commit is for the caller to
    check: a filter in the user's git settings can still change them."""
    # What the caller's environment may name would be used in place of tree.
    for name in ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_OBJECT_DIRECTORY", "GIT_COMMON_DIR"):
        if name in os.environ:
            raise Refused(f"{name} is set: git would not use the fresh checkout")
    tree.mkdir(mode=0o700)
    kind = "sha1" if len(commit) == 40 else "sha256"
    # A hooks path in the user's or the system's settings reaches a repository
    # with no hooks of its own: each git call here that could run one is told
    # there is none.
    unhooked = ("-c", f"core.hooksPath={os.devnull}")
    git(tree, *unhooked, "init", "--quiet", "--template=", f"--object-format={kind}")
    git(tree, *unhooked, "fetch", "--quiet", "--no-tags", "--no-recurse-submodules", "--", str(root),
        f"{commit}:refs/heads/judged", f"{base}:refs/remotes/origin/main")
    git(tree, *unhooked, "checkout", "--quiet", "--detach", commit)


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


def judges(path, judge):
    return any(path == top or path.startswith(top + "/") for top in judge)


def guarded_files(files, spec, judge):
    """The files of the tests author's commit that must stay as they are: the
    unit spec, every test file and all test data in its tree, whoever wrote them,
    and what judges the change."""
    return {path: entry for path, entry in files.items()
            if path == spec or path.endswith("_test.go") or "testdata" in path.split("/") or judges(path, judge)}


def tampered(root, task, spec_commit, judge=JUDGE, unit_spec=True):
    """Why the change can no longer be judged by what its tests author committed
    and by the files under judge, or None. unit_spec: the tests author's commit
    must hold the task's unit spec; a regression test of escape_fix has none."""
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
    # Nothing here is taken from a ref or from history: what is guarded and what
    # it must hold follow from spec_commit's id alone.
    try:
        then, current = tree_files(root, spec_commit), tree_files(root, now)
        spec = UNIT_SPEC.format(task)
        guarded, authored = guarded_files(then, spec, judge), set()
        if unit_spec:
            if spec not in then:
                return f"the tests author's commit does not add {spec}"
        else:
            # Without a unit spec, whatever the author's commits changed is
            # guarded too, of any name.
            request = REQUEST.format(task)
            authored = {p for _, p in changed(root, fork_point(root, spec_commit), spec_commit) if p != request}
            if not authored:
                return f"the tests author's commit {spec_commit} adds nothing"
            guarded.update({p: then[p] for p in authored if p in then})
        # A file added to what judges the loop counts; an added test file does not.
        different = sorted(path for path in guarded.keys() | authored | {p for p in current if judges(p, judge)}
                           if guarded.get(path) != current.get(path))
        if different:
            return f"changed since the tests author's commit: {' '.join(different)}"
        # Ignored files too: go builds them.
        left = uncommitted(root, [*guarded, *judge])
        if left:
            return f"uncommitted changes to files the loop depends on: {', '.join(left)}"
        # git status trusts what git has cached of a file; make and Python read it.
        hidden = differing(root, guarded)
    except Refused as e:
        return str(e)
    if hidden:
        return ("differs on disk from the tests author's commit, though git reports no change: "
                f"{', '.join(hidden)}")
    return None


def off_route(root, base, judge=JUDGE):
    """Why the change since base, the commit a task without a Go package started
    from, cannot be judged as one, or None (T-274). There is no tests author's
    commit here: what judges the change and the testdata files of base must be as
    they are at base, and no .go file, test or not, may be added, changed or
    deleted, because nothing on this route had its tests written first.
    A test in another language is not guarded: the task may have to change it, and
    whether that weakens it is for the review and the person to judge."""
    now = head(root)
    if run(["git", "--no-replace-objects", "merge-base", "--is-ancestor", base, now], root).returncode != 0:
        return f"the commit the task started from, {base}, is not in the history of HEAD"
    shadow = shadowing(root)
    if shadow:
        return shadow
    caches = compiled(root, judge)
    if caches:
        return f"compiled Python files among what judges the change, to be deleted: {', '.join(caches)}"
    try:
        # As in tampered: from the ids of the two commits alone.
        then, current = tree_files(root, base), tree_files(root, now)
        moved = {p for p in then.keys() | current.keys() if then.get(p) != current.get(p)}
        go = sorted(p for p in moved if p.endswith(".go"))
        if go:
            return f"this task has no Go package in its paths, and the change touches Go files: {' '.join(go)}"
        guarded = guarded_files(then, None, judge)
        different = sorted(p for p in moved if p in guarded or judges(p, judge))
        if different:
            return f"changed since the task started, and not this task's to change: {' '.join(different)}"
        left = uncommitted(root, [*guarded, *judge])
        if left:
            return f"uncommitted changes to files that judge the change: {', '.join(left)}"
        hidden = differing(root, guarded)
    except Refused as e:
        return str(e)
    if hidden:
        return f"differs on disk from the commit the task started from, though git reports no change: {', '.join(hidden)}"
    return None
