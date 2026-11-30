#!/usr/bin/env python3
"""Write the whole trees of commits to standard output as one tar stream.

  export-tree.py NAME=COMMIT...

Runs on the host, for make verify-red, which pipes the stream into a check
container: nothing is written on the host. Each commit's files are under
NAME/, read as git objects, so no attribute (export-ignore, line endings,
filters) can leave one out or change it. The last entry is a file called
"complete": a stream cut short does not have it. Fails closed, writing
nothing: a name that is not one commit, a git error, an entry that is not a
regular file, a path that is not a plain path inside the tree, or a commit with
no files fails.
"""
import io
import os
import pathlib
import re
import subprocess
import sys
import tarfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
COMPLETE = "complete"


class ExportError(Exception):
    pass


def git(*args, stdin=None):
    out = subprocess.run(["git", "--no-replace-objects", *args], cwd=ROOT, input=stdin, capture_output=True)
    if out.returncode != 0:
        raise ExportError(out.stderr.decode("utf-8", errors="replace").strip() or f"git {args[0]} failed")
    return out.stdout


def blobs(oids):
    """The contents of each blob, in order, from one git cat-file --batch."""
    data = git("cat-file", "--batch", stdin=b"".join(oid.encode("ascii") + b"\n" for oid in oids))
    at = 0
    for oid in oids:
        end = data.find(b"\n", at)
        header = data[at:end].split() if end >= 0 else []
        if len(header) != 3 or header[0] != oid.encode("ascii") or header[1] != b"blob":
            raise ExportError(f"git cat-file did not give blob {oid}")
        size = int(header[2])
        body = data[end + 1:end + 1 + size]
        if len(body) != size or data[end + 1 + size:end + 2 + size] != b"\n":
            raise ExportError(f"git cat-file cut blob {oid} short")
        yield body
        at = end + 2 + size
    if at != len(data):
        raise ExportError("git cat-file printed more than was asked for")


def tree(commit):
    """(the commit's id, [(mode, path, contents)]) of every file of commit."""
    rev = git("rev-parse", "--verify", "--quiet", "--end-of-options", commit + "^{commit}").decode("ascii").strip()
    if not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", rev):
        raise ExportError(f"{commit!r} is not one commit")
    entries = []
    for entry in git("ls-tree", "-r", "-z", "--full-tree", rev).split(b"\0"):
        if not entry:
            continue
        meta, raw = entry.split(b"\t", 1)
        mode, kind, oid = meta.decode("ascii").split()
        path = os.fsdecode(raw)
        if kind != "blob" or mode not in ("100644", "100755"):
            raise ExportError(f"{path!r} is not a regular file (mode {mode})")
        if any(p in ("", ".", "..") or p.lower() == ".git" for p in path.split("/")):
            raise ExportError(f"{path!r} is not a plain path inside the tree")
        entries.append((mode, oid, path))
    if not entries:
        raise ExportError(f"{commit!r} holds no files")
    bodies = blobs([oid for _mode, oid, _path in entries])
    return rev, [(mode, path, body) for (mode, _oid, path), body in zip(entries, bodies, strict=True)]


def add(tar, name, data, mode):
    info = tarfile.TarInfo(name)
    info.size, info.mode = len(data), mode
    tar.addfile(info, io.BytesIO(data))


def export(wanted, out):
    """Write the trees of wanted, [(name, commit)], to out; [(name, commit id,
    number of files)]. Every tree is read before anything is written."""
    names = [name for name, _commit in wanted]
    if len(set(names)) != len(names) or COMPLETE in names or not all(
            re.fullmatch(r"[a-z][a-z0-9-]*", n) for n in names):
        raise ExportError(f"the names {names!r} must be distinct plain words, and not {COMPLETE!r}")
    trees = [(name, *tree(commit)) for name, commit in wanted]
    with tarfile.open(fileobj=out, mode="w|", format=tarfile.PAX_FORMAT) as tar:
        for name, _rev, files in trees:
            for mode, path, body in files:
                add(tar, f"{name}/{path}", body, 0o755 if mode == "100755" else 0o644)
        add(tar, COMPLETE, b"", 0o644)
    return [(name, rev, len(files)) for name, rev, files in trees]


def main(argv):
    wanted = [a.split("=", 1) for a in argv[1:]]
    if not wanted or any(len(w) != 2 or not w[1] for w in wanted):
        print("usage: export-tree.py NAME=COMMIT...", file=sys.stderr)
        return 2
    try:
        done = export(wanted, sys.stdout.buffer)
        sys.stdout.buffer.flush()
    except (ExportError, OSError, ValueError, tarfile.TarError) as e:
        print(f"verify-red: could not export the trees: {e}", file=sys.stderr)
        return 1
    for name, rev, count in done:
        print(f"verify-red: {name} is {rev}, {count} file(s)", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
