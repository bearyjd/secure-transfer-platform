#!/usr/bin/env python3
"""Write the directories of the Go packages a change touches, on one line, for
make verify-repeat.

  changed-packages.py BASE

Runs on the host, where git is. A package is changed when a Go file in it
differs between where HEAD left BASE and HEAD; a directory that is gone is left
out. Names are read with NUL separators, so no file name is read as syntax.

Fails closed, exit status 1 with nothing on standard output: a git error, or a
directory whose name holds a character that the recipe's shell or make could
read as syntax (no Go import path holds one).
"""
import os
import re
import subprocess
import sys

SAFE = re.compile(rb"[A-Za-z0-9._+~/-]+")


def main(args):
    if len(args) != 1:
        print("usage: changed-packages.py BASE", file=sys.stderr)
        return 2
    diff = subprocess.run(["git", "diff", "--name-only", "-z", f"{args[0]}...HEAD", "--", "*.go"],
                          capture_output=True)
    if diff.returncode != 0:
        sys.stderr.buffer.write(diff.stderr)
        print("changed-packages: git diff failed", file=sys.stderr)
        return 1
    packages = set()
    for name in filter(None, diff.stdout.split(b"\0")):
        directory = os.path.dirname(name) or b"."
        if not os.path.isdir(directory):
            continue
        if not SAFE.fullmatch(directory):
            print(f"changed-packages: {directory!r} is not a package directory name", file=sys.stderr)
            return 1
        packages.add("./" + directory.decode("ascii"))
    if packages:
        print(*sorted(packages))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
