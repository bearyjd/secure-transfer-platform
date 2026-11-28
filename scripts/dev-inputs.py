"""Print the SHA-256 that identifies a toolchain image build context.

    python3 -I scripts/dev-inputs.py DIR

The hash covers every regular file under DIR: its path relative to DIR and
the SHA-256 of its contents, in byte order of the paths, each field ended by
a NUL byte so no path can be confused with another. Exits non-zero, and
prints nothing on stdout, if DIR or anything in it cannot be read, or if it
holds anything other than regular files and directories (a symbolic link,
for example), or no file at all.
"""

import hashlib
import os
import stat
import sys

CHUNK = 1 << 16


def fail(msg):
    sys.exit("dev-inputs: " + msg)


def file_digest(path):
    digest = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(CHUNK)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def walk(root):
    """Yield (relative path as bytes, absolute path) for every file under root."""
    pending = [b""]
    while pending:
        rel_dir = pending.pop()
        abs_dir = os.path.join(root, rel_dir) if rel_dir else root
        with os.scandir(abs_dir) as entries:
            for entry in entries:
                rel = os.path.join(rel_dir, entry.name) if rel_dir else entry.name
                mode = entry.stat(follow_symlinks=False).st_mode
                if stat.S_ISDIR(mode):
                    pending.append(rel)
                elif stat.S_ISREG(mode):
                    yield rel, entry.path
                else:
                    fail(f"{os.fsdecode(entry.path)!r} is not a regular file or directory")


def main():
    if len(sys.argv) != 2:
        fail("usage: dev-inputs.py DIR")
    root = os.fsencode(sys.argv[1])
    try:
        if not stat.S_ISDIR(os.stat(root, follow_symlinks=False).st_mode):
            fail(f"{sys.argv[1]!r} is not a directory")
        files = sorted(walk(root))
        if not files:
            fail(f"{sys.argv[1]!r} holds no files")
        total = hashlib.sha256()
        for rel, path in files:
            total.update(rel + b"\0" + file_digest(path).encode() + b"\0")
    except OSError as e:
        fail(f"cannot read {sys.argv[1]!r}: {e}")
    print(total.hexdigest())


if __name__ == "__main__":
    main()
