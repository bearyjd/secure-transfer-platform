"""Shared by the scripts of the spec_tests, units and harness playbooks. A
module, not a step.

Every script reads its inputs from PLAYBOOK_* variables and ends with one report
line (docs/spikes/factory.md). A script exits 0 only when it prints a report;
Refused, raised when no judgement can be made, ends it with status 1.
"""
import hashlib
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


# For every git this process starts, and those make and the scripts it runs
# start: no graft, no replaced object and no commit-graph, each of which can give
# a commit another history or tree than its own bytes name.
GIT_ENV = {"GIT_GRAFT_FILE": os.devnull, "GIT_NO_REPLACE_OBJECTS": "1", "GIT_CONFIG_COUNT": "1",
           "GIT_CONFIG_KEY_0": "core.commitGraph", "GIT_CONFIG_VALUE_0": "false"}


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


def report(outcome, summary, **outputs):
    print(json.dumps({"outcome": outcome, "summary": one_line(summary, 2000), "outputs": outputs}))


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
        given = os.environ.get("STP_UNITS_STATE_DIR")
        if not given:
            base = os.environ.get("XDG_STATE_HOME") or os.path.join(os.path.expanduser("~"), ".local", "state")
            given = os.path.join(base, "stp-units")
        directory = pathlib.Path(given)
        if not directory.is_absolute():
            raise Refused(f"the state directory {given!r} is not an absolute path")
        # Checked before anything is created: nothing is made in the checkout.
        if directory.resolve().is_relative_to(root):
            raise Refused(f"the state directory {given!r} is inside the checkout")
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        info = directory.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise Refused(f"the state directory {given!r} is not a private directory of this user")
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
