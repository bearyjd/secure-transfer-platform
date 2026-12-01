#!/usr/bin/env python3
"""Write the request make unit-check or make next-unit hands to tools/unitloop.

  unit-input.py check SPEC_COMMIT SPEC UNIT BASE
      UNIT is PACKAGE:FUNCTION; changed lines are the working tree's, since it
      left BASE
  unit-input.py next SPEC_COMMIT SPEC COMMIT
      COMMIT is what next-unit judges

The unit spec is read from git and never from the working tree: SPEC is its path
from the repository root, SPEC_COMMIT the full id of the tests author's commit,
which must be in the history of what is judged (HEAD for check). Whoever builds
the functions can then change the file without changing what the loop reads.
Which commit is the tests author's is the caller's to say: nothing here can tell.

Runs on the host, where git is, and writes to standard output, for the make
target to pipe into the container: one line holding one JSON object, followed,
for next, by a tar stream of COMMIT's tree under head/ (scripts/export-tree.py).
It writes no file. Exits 1, writing nothing on standard output, on a bad unit
spec or commit, an unknown unit or a git error.

A unit spec is a TOML file listing the functions of one task, in the order they
are built:

  task = "T-020"

  [[unit]]
  package = "internal/authz"          # directory, from the repository root
  function = "Verify"                 # or "Type.Method"
  tests = ["TestVerify", "FuzzVerify"]

Every key above is required and no other is read: an unknown key fails, so that
a misspelt one is not silently ignored.
"""
import importlib.util
import io
import json
import os
import pathlib
import re
import stat
import subprocess
import sys
import tomllib

ROOT = pathlib.Path(__file__).resolve().parent.parent
# D-30 (provisional, ADR 0014): at most 20 functions in a task's unit spec.
MAX_UNITS = 20
MAX_TESTS = 50
MAX_SPEC_BYTES = 64 * 1024
MAX_NAME = 200

TASK = re.compile(r"T-[0-9]{3}")
# A full object id, SHA-1 or SHA-256, and nothing that can come to name another.
COMMIT_ID = re.compile(r"[0-9a-f]{40}(?:[0-9a-f]{24})?")
SEGMENT = r"[A-Za-z0-9][A-Za-z0-9_.-]*"
PACKAGE = re.compile(rf"\.|{SEGMENT}(?:/{SEGMENT})*")
FUNCTION = re.compile(r"(?:[A-Za-z_][A-Za-z0-9_]*\.)?[A-Za-z_][A-Za-z0-9_]*")
# go test's own rule: the prefix, then nothing or no lower-case letter.
TEST = re.compile(r"(?:Test|Fuzz)(?:[A-Z0-9_][A-Za-z0-9_]*)?")
ACCEPTANCE_TEST = re.compile(r"Test_AT_[0-9]+")
HUNK = re.compile(rb"@@ -[0-9]+(?:,[0-9]+)? \+([0-9]+)(?:,([0-9]+))? @@")


class InputError(Exception):
    pass


def name(value, pattern, what):
    if not isinstance(value, str) or len(value) > MAX_NAME or not pattern.fullmatch(value):
        raise InputError(f"{what}: {value!r} is not allowed")
    return value


def keys(table, wanted, what):
    if not isinstance(table, dict):
        raise InputError(f"{what} must be a table")
    missing, unknown = sorted(wanted - table.keys()), sorted(table.keys() - wanted)
    if missing or unknown:
        raise InputError(f"{what}: missing keys {missing}, unknown keys {unknown}")


def parse_unit(table, what):
    keys(table, {"package", "function", "tests"}, what)
    package = name(table["package"], PACKAGE, f"{what}: package")
    if "..." in package:
        # The go command reads it as a pattern for many packages.
        raise InputError(f"{what}: package {package!r} is not allowed")
    parts = package.split("/")
    if parts[0] == "tests" or "testdata" in parts or "vendor" in parts:
        # tests/ holds the tests that judge tasks, not functions to build.
        raise InputError(f"{what}: package {package!r}: tests/, testdata/ and vendor/ hold no units")
    function = name(table["function"], FUNCTION, f"{what}: function")
    if function.split(".")[-1] in ("_", "init"):
        raise InputError(f"{what}: function {function!r} cannot be a unit")
    tests = table["tests"]
    if not isinstance(tests, list) or not tests or len(tests) > MAX_TESTS:
        raise InputError(f"{what}: tests must be a list of 1 to {MAX_TESTS} test names")
    for t in tests:
        name(t, TEST, f"{what}: test")
        if t == "TestMain" or ACCEPTANCE_TEST.fullmatch(t):
            raise InputError(f"{what}: {t} cannot be a unit test")
    if len(set(tests)) != len(tests):
        raise InputError(f"{what}: a test is listed twice")
    return {"package": package, "function": function, "tests": list(tests)}


def parse_spec(data):
    """The unit spec in data (bytes), checked. Raises InputError on anything
    that is not exactly a unit spec."""
    if len(data) > MAX_SPEC_BYTES:
        raise InputError(f"the unit spec is over {MAX_SPEC_BYTES} bytes")
    try:
        doc = tomllib.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError, RecursionError, ValueError) as e:
        raise InputError(f"the unit spec is not UTF-8 TOML: {e}") from e
    keys(doc, {"task", "unit"}, "unit spec")
    task = name(doc["task"], TASK, "task")
    tables = doc["unit"]
    if not isinstance(tables, list) or not tables:
        # No units must never read as "all units finished".
        raise InputError("the unit spec lists no [[unit]]")
    if len(tables) > MAX_UNITS:
        raise InputError(f"{len(tables)} units: D-30 allows {MAX_UNITS}; split the task or file a request")
    units = [parse_unit(t, f"unit {i}") for i, t in enumerate(tables, 1)]
    functions, tests = set(), set()
    for i, u in enumerate(units, 1):
        key = (u["package"], u["function"])
        if key in functions:
            raise InputError(f"unit {i}: {u['package']}:{u['function']} is listed twice")
        functions.add(key)
        for t in u["tests"]:
            if (u["package"], t) in tests:
                raise InputError(f"unit {i}: {t} already belongs to another unit of {u['package']}")
            tests.add((u["package"], t))
    return {"task": task, "units": units}


def git(root, *args):
    # --no-optional-locks: nothing here may write the index.
    out = subprocess.run(["git", "--no-optional-locks", "--no-replace-objects", "--literal-pathspecs", *args],
                         cwd=root, capture_output=True)
    if out.returncode != 0:
        said = out.stderr.decode("utf-8", errors="replace").strip()
        raise InputError(said or f"git {args[0]} failed with status {out.returncode}")
    return out.stdout


def commit(root, ref):
    rev = git(root, "rev-parse", "--verify", "--quiet", "--end-of-options", ref + "^{commit}")
    return rev.decode("ascii").strip()


def spec_commit(root, given, judged):
    """The commit id given, which must be a commit in the history of judged."""
    if not COMMIT_ID.fullmatch(given):
        raise InputError(f"SPEC_COMMIT must be the full id of the tests author's commit, not {given[:MAX_NAME]!r}")
    if commit(root, given) != given:
        raise InputError(f"SPEC_COMMIT {given} is not a commit")
    # merge-base exits 0 only if the one is the other or comes before it.
    out = subprocess.run(["git", "--no-optional-locks", "--no-replace-objects", "merge-base", "--is-ancestor",
                          given, judged], cwd=root, capture_output=True)
    if out.returncode == 1:
        raise InputError(f"SPEC_COMMIT {given} is not in the history of {judged}")
    if out.returncode != 0:
        raise InputError(out.stderr.decode("utf-8", errors="replace").strip() or "git merge-base failed")
    return given


def read_spec(root, rev, path):
    """The unit spec at path in commit rev, from git's objects."""
    if any(part in ("", ".", "..") for part in path.split("/")):
        raise InputError(f"SPEC {path[:MAX_NAME]!r} must be a path from the repository root")
    # --literal-pathspecs (git): no pattern or magic in path can pick another file.
    entries = [e for e in git(root, "ls-tree", "-z", "--full-tree", rev, "--", path).split(b"\0") if e]
    found = [e.partition(b"\t") for e in entries]
    if len(found) != 1 or found[0][2] != os.fsencode(path):
        raise InputError(f"commit {rev} holds no file {path!r}")
    mode, kind, oid = found[0][0].decode("ascii").split()
    if kind != "blob" or mode not in ("100644", "100755"):
        raise InputError(f"{path!r} in commit {rev} is not a regular file")
    if int(git(root, "cat-file", "-s", oid)) > MAX_SPEC_BYTES:
        raise InputError(f"the unit spec is over {MAX_SPEC_BYTES} bytes")
    return parse_spec(git(root, "cat-file", "blob", oid))


def paths(raw):
    out = []
    for p in raw.split(b"\0"):
        if not p:
            continue
        try:
            out.append(p.decode("utf-8"))
        except UnicodeDecodeError as e:
            raise InputError(f"{p!r}: a changed file's name is not UTF-8") from e
    return out


def source(path):
    """Whether path is Go code that tests are measured against."""
    return path.endswith(".go") and not path.endswith("_test.go")


def hunk_ranges(diff):
    """The [first, last] line ranges a diff with no context adds or changes, in
    the new file's numbering. Only hunk headers are read: no line of a file can
    start with "@@" there, as each is prefixed."""
    ranges = []
    for line in diff.split(b"\n"):
        if not line.startswith(b"@@"):
            continue
        m = HUNK.match(line)
        if not m:
            raise InputError(f"cannot read the diff line {line[:80]!r}")
        first, count = int(m.group(1)), 1 if m.group(2) is None else int(m.group(2))
        if count == 0:
            continue
        if first < 1:
            raise InputError(f"cannot read the diff line {line[:80]!r}")
        ranges.append([first, first + count - 1])
    return ranges


def line_count(data):
    return data.count(b"\n") + (1 if data and not data.endswith(b"\n") else 0)


def changed_lines(root, fork):
    """{path: [[first, last], ...]} of every Go source line of the working tree
    that is not in fork: lines added or changed in tracked files, and every line
    of a file git does not track, ignored or not, since go builds it."""
    changed = {}
    for path in paths(git(root, "diff", "--name-only", "-z", "--no-renames", "--no-ext-diff", fork, "--")):
        if not source(path):
            continue
        # --text and --no-textconv: no attribute can hide a file's lines.
        diff = git(root, "diff", "-U0", "--no-color", "--no-ext-diff", "--no-textconv", "--text",
                   "--no-renames", "--inter-hunk-context=0", fork, "--", path)
        ranges = hunk_ranges(diff)
        if ranges:
            changed[path] = ranges
    for path in paths(git(root, "ls-files", "-z", "--others")):
        if not source(path):
            continue
        file = pathlib.Path(root, path)
        try:
            if not stat.S_ISREG(file.lstat().st_mode):
                raise InputError(f"{path} is not a regular file")
            count = line_count(file.read_bytes())
        except OSError as e:
            raise InputError(f"cannot read {path}: {e}") from e
        if count:
            changed[path] = [[1, count]]
    return changed


def check_request(root, rev, path, unit, base):
    spec = read_spec(root, spec_commit(root, rev, commit(root, "HEAD")), path)
    wanted = [f"{u['package']}:{u['function']}" for u in spec["units"]]
    if unit not in wanted:
        raise InputError(f"{unit!r} is not a unit of the spec; it has: {' '.join(wanted)}")
    base_commit = commit(root, base)
    fork = git(root, "merge-base", base_commit, "HEAD").decode("ascii").strip()
    return {"mode": "check", **spec, "unit": unit, "base": fork, "changed": changed_lines(root, fork)}


def next_request(root, rev, path, head):
    judged = commit(root, head)
    spec = read_spec(root, spec_commit(root, rev, judged), path)
    dirty = git(root, "status", "--porcelain", "-z", "--no-renames", "--untracked-files=normal")
    uncommitted = sum(1 for entry in dirty.split(b"\0") if entry)
    return {"mode": "next", **spec, "head": judged, "uncommitted": uncommitted}


def export_tree(rev):
    """The tar stream of commit rev's tree under head/, as export-tree.py
    writes it, which ends with its "complete" marker."""
    # Loading the script by its path must not leave compiled files beside it.
    sys.dont_write_bytecode = True
    spec = importlib.util.spec_from_file_location("export_tree", ROOT / "scripts" / "export-tree.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    stream = io.BytesIO()
    try:
        module.export([("head", rev)], stream)
    except (module.ExportError, OSError, ValueError) as e:
        raise InputError(f"cannot export the tree of {rev}: {e}") from e
    return stream.getvalue()


def main(argv):
    tree = b""
    try:
        if len(argv) == 6 and argv[1] == "check":
            request = check_request(ROOT, *argv[2:])
        elif len(argv) == 5 and argv[1] == "next":
            request = next_request(ROOT, *argv[2:])
            tree = export_tree(request["head"])
        else:
            print("usage: unit-input.py check SPEC_COMMIT SPEC UNIT BASE | next SPEC_COMMIT SPEC COMMIT",
                  file=sys.stderr)
            return 2
    except InputError as e:
        print(f"unit-input: {e}", file=sys.stderr)
        return 1
    # json.dumps writes no newline, so the line ends where this one is added.
    sys.stdout.buffer.write(json.dumps(request).encode("ascii") + b"\n" + tree)
    sys.stdout.buffer.flush()
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
