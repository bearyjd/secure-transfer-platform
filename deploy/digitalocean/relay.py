#!/usr/bin/env python3
"""Copy standard input to a log file and, while that works, to standard output.

    relay.py LOG

lib.sh puts this between OpenTofu and the caller. An engine that cannot write
is cut short, so this reads its input to the end whatever happens on the other
side: an output that fails is dropped and the rest carry on.

(tee -p is meant to do this. The tee of uutils coreutils 0.10.0 was seen to
abort while copying a large burst of output, which ended the writer.)
"""
import os
import select
import sys


def write_all(fd, data):
    while data:
        try:
            data = data[os.write(fd, data):]
        except BlockingIOError:   # someone else made the terminal non-blocking
            select.select([], [fd], [])


def relay(source, outputs):
    """Copy source to every output, in order, until source ends."""
    outputs = list(outputs)
    while chunk := os.read(source, 65536):
        for fd in list(outputs):
            try:
                write_all(fd, chunk)
            except OSError:   # Python ignores SIGPIPE, so a gone reader is one
                outputs.remove(fd)


def main(argv):
    if len(argv) != 1:
        print("relay: usage: relay.py LOG", file=sys.stderr)
        return 2
    outputs = [sys.stdout.fileno()]
    try:
        outputs.insert(0, os.open(argv[0], os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600))
    except OSError:
        pass   # without a log, still keep the writer going
    relay(sys.stdin.fileno(), outputs)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
