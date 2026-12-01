#!/usr/bin/env python3
"""Write what a check of make verify-quality or make verify-mutation judges to
standard output.

  quality-input.py BASE COMMIT

Runs on the host, where git is, for the make target to pipe into the check's
container. The change judged is COMMIT, compared with the fork: the commit where
it left BASE. The output is one line holding one JSON object,

  {"base": BASE, "fork": id, "head": id, "uncommitted": paths not committed,
   "changed": {path: [[first, last], ...]}}

followed by a tar stream of the two whole trees under fork/ and head/, as git
holds them (scripts/export-tree.py). "changed" lists, for each Go file, test
files apart, the lines head has and fork does not, in head's numbering. A
renamed file is a new one, so all of its lines are listed.

It writes no file. Fails closed, exit status 1 with nothing on standard output:
a BASE or COMMIT that does not resolve, no single merge base of the two, a
shallow clone, a git error, or a tree that cannot be exported whole. Nothing but
the output is written when it succeeds, so that a caller that merges the two
output streams does not spoil what is piped.
"""
import importlib.util
import io
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent


def load(name):
    """A sibling script as a module, leaving no compiled file beside it."""
    sys.dont_write_bytecode = True
    spec = importlib.util.spec_from_file_location(name.replace("-", "_"), ROOT / "scripts" / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# unit-input.py reads git for the unit loop, export-tree.py takes whole trees.
units = load("unit-input")
export = load("export-tree")
InputError = units.InputError


def fork_of(root, base, head):
    """The commit where head left base."""
    shallow = units.git(root, "rev-parse", "--is-shallow-repository").decode("ascii").strip()
    if shallow != "false":
        raise InputError("shallow repository: cannot tell where the change left base; fetch the full history")
    forks = units.git(root, "merge-base", "--all", units.commit(root, base), head).decode("ascii").split()
    if len(forks) != 1:
        # With several, which lines are the change's depends on the one taken.
        raise InputError(f"{base} and the change have {len(forks)} merge bases; rebase the change on {base}")
    return forks[0]


def changed_lines(root, fork, head):
    """{path: [[first, last], ...]} of every line of a Go file, test files
    apart, that head adds or changes."""
    changed = {}
    for path in units.paths(units.git(root, "diff", "--name-only", "-z", "--no-renames", "--no-ext-diff",
                                      fork, head, "--")):
        if not units.source(path):
            continue
        # --text and --no-textconv: no attribute can hide a file's lines. The
        # algorithm is named so that no configuration chooses which lines of a
        # change are new.
        diff = units.git(root, "diff", "-U0", "--no-color", "--no-ext-diff", "--no-textconv", "--text",
                         "--no-renames", "--inter-hunk-context=0", "--diff-algorithm=myers", "--indent-heuristic",
                         fork, head, "--", path)
        ranges = units.hunk_ranges(diff)
        if ranges:
            changed[path] = ranges
    return changed


def stream(root, base, commit):
    """Everything the script writes, as bytes."""
    head = units.commit(root, commit)
    fork = fork_of(root, base, head)
    dirty = units.git(root, "status", "--porcelain", "-z", "--no-renames", "--untracked-files=normal")
    request = {"base": base, "fork": fork, "head": head,
               "uncommitted": sum(1 for entry in dirty.split(b"\0") if entry),
               "changed": changed_lines(root, fork, head)}
    trees = io.BytesIO()
    try:
        export.export([("fork", fork), ("head", head)], trees)
    except export.ExportError as e:
        raise InputError(f"cannot export the trees: {e}") from e
    # json.dumps writes no newline, so the line ends where this one is added.
    return json.dumps(request).encode("ascii") + b"\n" + trees.getvalue()


def main(argv):
    if len(argv) != 3 or not argv[1] or not argv[2]:
        print("usage: quality-input.py BASE COMMIT", file=sys.stderr)
        return 2
    try:
        data = stream(ROOT, argv[1], argv[2])
    except (InputError, OSError, ValueError) as e:
        print(f"quality-input: {e}", file=sys.stderr)
        return 1
    sys.stdout.buffer.write(data)
    sys.stdout.buffer.flush()
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
