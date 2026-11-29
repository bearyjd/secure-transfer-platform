#!/usr/bin/env python3
"""Stand-in program inside the bench's appliance containers.

This is not a platform service. It does the few file operations bench.py
needs, from inside a container, so that every check sees only what that
container's mounts and network allow.

Exit status: 0 success, 2 usage, 3 the flow directory is unavailable or
unwritable (nothing was submitted anywhere else), 4 no such file.
"""
import json
import os
import signal
import socket
import sys

MARKER_PREFIX = ".bench-spool-marker-"
EXIT_USAGE = 2
EXIT_UNAVAILABLE = 3
EXIT_ABSENT = 4


def idle():
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: sys.exit(0))
    while True:
        signal.pause()


def interfaces():
    """Every network interface this container's network namespace has."""
    names = {name for _, name in socket.if_nameindex()}
    with open("/proc/net/dev", encoding="ascii") as fh:
        for line in fh.readlines()[2:]:
            names.add(line.split(":", 1)[0].strip())
    print(json.dumps(sorted(names)))


def mark(directories):
    for directory in directories:
        spool = os.path.basename(directory.rstrip("/"))
        with open(os.path.join(directory, MARKER_PREFIX + spool), "x", encoding="ascii") as fh:
            fh.write(spool + "\n")


def markers():
    """Which spools are visible anywhere in this container's file system."""
    found = set()
    for top, dirs, files in os.walk("/"):
        if top == "/":
            dirs[:] = [d for d in dirs if d not in ("proc", "sys")]
        for name in files:
            if name.startswith(MARKER_PREFIX):
                found.add(name[len(MARKER_PREFIX):])
    print(json.dumps(sorted(found)))


def submit(spool, flow, name, size=None):
    """Hand one file to clapet: temporary name, then rename, in one flow only.

    The content is read from standard input, or is a sparse file of `size`
    bytes. The flow directory is never created and no other flow is ever
    tried: if it cannot be used, the submission fails.
    """
    data = sys.stdin.buffer.read() if size is None else None
    try:
        dfd = os.open(os.path.join(spool, flow), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        tmp = f".{name}.tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o640, dir_fd=dfd)
        with os.fdopen(fd, "wb") as fh:
            if data is None:
                fh.truncate(size)
            else:
                fh.write(data)
        os.rename(tmp, name, src_dir_fd=dfd, dst_dir_fd=dfd)
    except OSError as exc:
        print(f"submit: flow {flow} cannot be used: {exc.strerror}", file=sys.stderr)
        sys.exit(EXIT_UNAVAILABLE)


def listing(directory):
    """Transfer files (not hidden, ending .pkg) directly in a directory."""
    print(json.dumps(sorted(
        entry.name for entry in os.scandir(directory)
        if entry.name.endswith(".pkg") and not entry.name.startswith(".")
    )))


def find(root, text):
    """Every path under root whose name contains text. Fails if any is unreadable."""
    def fail(exc):
        raise exc

    hits = []
    for top, dirs, files in os.walk(root, onerror=fail):
        hits += [os.path.join(top, name) for name in dirs + files if text in name]
    print(json.dumps(sorted(hits)))


def read(path):
    try:
        with open(path, "rb") as fh:
            sys.stdout.buffer.write(fh.read())
    except FileNotFoundError:
        sys.exit(EXIT_ABSENT)


def main(argv):
    command, args = (argv[0], argv[1:]) if argv else ("", [])
    if command == "idle" and not args:
        idle()
    elif command == "interfaces" and not args:
        interfaces()
    elif command == "mark" and args:
        mark(args)
    elif command == "markers" and not args:
        markers()
    elif command == "submit" and len(args) == 3:
        submit(*args)
    elif command == "submit-sparse" and len(args) == 4:
        submit(*args[:3], size=int(args[3]))
    elif command == "list" and len(args) == 1:
        listing(args[0])
    elif command == "find" and len(args) == 2:
        find(*args)
    elif command == "read" and len(args) == 1:
        read(args[0])
    elif command == "rename" and len(args) == 2:
        os.rename(*args)
    elif command == "chmod" and len(args) == 2:
        os.chmod(args[1], int(args[0], 8))
    else:
        print("appliance: unknown command", file=sys.stderr)
        return EXIT_USAGE
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
