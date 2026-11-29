#!/usr/bin/env python3
"""Fail unless each given path is a mount point mounted read-only, and so is
every mount below it.

  check-readonly-mounts.py PATH...

Reads /proc/self/mountinfo. Runs inside the toolchain image before any code
from the change, so a writable mount nested under the checkout (or the module
cache) cannot let the change's tests rewrite what later gate steps read.
Fails closed: an unreadable or malformed mount table fails.
"""
import re
import sys


def unescape(field):
    # mountinfo escapes space, tab, newline and backslash as \ooo.
    return re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), field)


def mounts(text):
    out = []
    for line in text.splitlines():
        parts = line.split(" ")
        # id parent major:minor root mount_point options [optional...] - type source super
        if len(parts) < 10 or "-" not in parts[6:]:
            raise ValueError(f"malformed mountinfo line: {line!r}")
        out.append((unescape(parts[4]), parts[5].split(",")))
    return out


def under(mount_point, path):
    return mount_point == path or mount_point.startswith(path.rstrip("/") + "/")


def main(argv):
    paths = argv[1:]
    if not paths or any(not p.startswith("/") for p in paths):
        print("usage: check-readonly-mounts.py ABSOLUTE_PATH...", file=sys.stderr)
        return 2
    try:
        with open("/proc/self/mountinfo", encoding="utf-8") as f:
            table = mounts(f.read())
    except (OSError, ValueError) as e:
        print(f"check-readonly-mounts: cannot read the mount table: {e}", file=sys.stderr)
        return 1
    bad = []
    for p in paths:
        if not any(mp == p for mp, _ in table):
            bad.append(f"{p} is not a mount point")
        for mp, opts in table:
            if under(mp, p) and "ro" not in opts:
                bad.append(f"{mp} is mounted writable ({','.join(opts)})")
    for b in bad:
        print(f"checks must run with the checkout and module cache read-only: {b}", file=sys.stderr)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
