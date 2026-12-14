#!/usr/bin/env python3
"""Run a command for at most so long, with everything it starts.

    deadline.py [--kill-after SECONDS] SECONDS -- COMMAND [ARGUMENT...]

The command runs in a session of its own. When SECONDS have passed, its whole
group is sent SIGTERM, and SIGKILL after --kill-after seconds (default 30). A
SIGINT, SIGTERM or SIGHUP sent to this program is passed to that group too.
Whatever the command left running is removed when it has ended, so that nothing
of it holds on to the pipes it shared. A killed process takes a moment to stop
(a large one, to give back its memory), so this program returns only when no
process of the group is running any more, or after SETTLE seconds, which it then
reports. A process that has ended but not yet been collected by its parent is not
running. Where /proc is not there, the group is killed but not watched.

Exit status: the command's, or 128 plus the signal that ended it; 124 if the
deadline was reached; 2 if it could not be started, the arguments are wrong, or
a process of the group was still running after SETTLE seconds.
Standard input, output and error are the command's.
"""
import os
import signal
import subprocess
import sys
import time

DEADLINE_STATUS = 124
MAX_SECONDS = 7 * 24 * 3600
POLL = 0.05
# How long to wait, after SIGKILL, for the group to stop running. A SIGKILLed
# process that does not stop within this is stuck in the kernel, not slow.
SETTLE = 10.0
SETTLE_POLL = 0.005


def _kill_group(group, number):
    try:
        os.killpg(group, number)
    except ProcessLookupError:
        pass


def _running_in_group(group):
    """The processes of the group that are still running. Ended ones that nobody
    has collected yet (zombies) are not."""
    found = []
    try:
        names = os.listdir("/proc")
    except OSError:
        return found
    for name in names:
        if not name.isdigit():
            continue
        try:
            with open(f"/proc/{name}/stat") as stat:
                # The fields follow the command name, which may itself contain ")".
                fields = stat.read().rsplit(")", 1)[1].split()
        except (OSError, IndexError):
            continue  # gone since it was listed
        if int(fields[2]) == group and fields[0] not in ("Z", "X"):
            found.append(int(name))
    return found


def _settle(group):
    """Wait until nothing of the group runs. Returns what still does."""
    end = time.monotonic() + SETTLE
    while True:
        left = _running_in_group(group)
        if not left or time.monotonic() >= end:
            return left
        _kill_group(group, signal.SIGKILL)
        time.sleep(SETTLE_POLL)


def run(seconds, kill_after, command):
    received = []
    previous = {}

    def note(number, _frame):
        received.append(number)

    for number in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        previous[number] = signal.signal(number, note)
    try:
        # close_fds=False: what the caller passed on is the command's.
        child = subprocess.Popen(command, start_new_session=True, close_fds=False)
    except OSError as exc:
        print(f"deadline: cannot start {command[0]}: {exc.strerror}", file=sys.stderr)
        return 2
    end = time.monotonic() + seconds
    asked = None
    killed = False
    timed_out = False
    # Waiting without collecting: until it is collected, the child's number and
    # so its group's cannot belong to anything else.
    while os.waitid(os.P_PID, child.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT) is None:
        now = time.monotonic()
        if asked is None and received:
            asked = now
            _kill_group(child.pid, received[0])
        elif asked is None and now >= end:
            asked, timed_out = now, True
            print(f"deadline: {seconds} seconds are up; stopping {command[0]} and what it started",
                  file=sys.stderr, flush=True)
            _kill_group(child.pid, signal.SIGTERM)
        elif asked is not None and not killed and now - asked >= kill_after:
            killed = True
            _kill_group(child.pid, signal.SIGKILL)
        time.sleep(POLL)
    _kill_group(child.pid, signal.SIGKILL)
    _, status = os.waitpid(child.pid, 0)
    # The child is collected, but its number cannot be reused while a process of
    # its group exists, so the group can be watched by it.
    left = _settle(child.pid)
    if left:
        print(f"deadline: {len(left)} process(es) of {command[0]} still running after "
              f"{SETTLE:g} seconds of SIGKILL", file=sys.stderr)
        return 2
    if timed_out:
        return DEADLINE_STATUS
    if received and os.WIFSIGNALED(status):
        return 128 + os.WTERMSIG(status)
    if received:
        return 128 + received[0]
    return os.waitstatus_to_exitcode(status) if os.WIFEXITED(status) else 128 + os.WTERMSIG(status)


def main(argv):
    kill_after = 30
    rest = list(argv)
    try:
        if rest[:1] == ["--kill-after"]:
            kill_after = int(rest[1])
            rest = rest[2:]
        seconds, separator, command = int(rest[0]), rest[1], rest[2:]
    except (IndexError, ValueError):
        separator, command, seconds = None, [], 0
    if (separator != "--" or not command or not 1 <= seconds <= MAX_SECONDS
            or not 0 <= kill_after <= 3600):
        print("usage: deadline.py [--kill-after SECONDS] SECONDS -- COMMAND [ARGUMENT...]",
              file=sys.stderr)
        return 2
    return run(seconds, kill_after, command)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
