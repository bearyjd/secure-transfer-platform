#!/usr/bin/env python3
"""Write a commit's tests/acceptance/ into an empty directory, byte for byte.

  export-base-tests.py COMMIT DEST

Runs on the host, for make verify-judged. The files are read as git objects, so
no attribute (export-ignore, line endings, filters) can leave one out or change
it. Fails closed: a git error, an entry that is not a regular file, or a
destination that is not an empty directory fails. A commit without
tests/acceptance/ exports nothing.
"""
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
TESTS = "tests/acceptance"


class ExportError(Exception):
    pass


def git(*args):
    out = subprocess.run(["git", "--no-replace-objects", *args], cwd=ROOT, capture_output=True)
    if out.returncode != 0:
        raise ExportError(out.stderr.decode("utf-8", errors="replace").strip() or f"git {args[0]} failed")
    return out.stdout


def export(commit, dest):
    """The number of files written under dest."""
    if not dest.is_dir() or any(dest.iterdir()):
        raise ExportError(f"{dest} is not an empty directory")
    count = 0
    for entry in git("ls-tree", "-r", "-z", "--full-tree", commit, "--", TESTS).split(b"\0"):
        if not entry:
            continue
        meta, raw = entry.split(b"\t", 1)
        mode, kind, oid = meta.decode("ascii").split()
        path = raw.decode("utf-8", errors="surrogateescape")
        parts = path.split("/")
        if kind != "blob" or mode not in ("100644", "100755"):
            raise ExportError(f"{path!r} is not a regular file (mode {mode})")
        if not path.startswith(TESTS + "/") or any(p in ("", ".", "..") for p in parts):
            raise ExportError(f"{path!r} is not a file under {TESTS}/")
        target = dest.joinpath(*parts)
        target.parent.mkdir(parents=True, exist_ok=True)
        with open(target, "xb") as f:
            f.write(git("cat-file", "blob", oid))
        count += 1
    return count


def main(argv):
    if len(argv) != 3:
        print("usage: export-base-tests.py COMMIT DEST", file=sys.stderr)
        return 2
    try:
        count = export(argv[1], pathlib.Path(argv[2]))
    except (ExportError, OSError, ValueError) as e:
        print(f"verify-judged: could not take {TESTS} at {argv[1]}: {e}", file=sys.stderr)
        return 1
    print(f"verify-judged: comparing with {count} file(s) of {TESTS} at {argv[1]}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
