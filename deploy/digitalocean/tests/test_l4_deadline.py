"""Tests of deadline.py, which stops a command that runs too long, with whatever
it started, and says so."""
import os
import pathlib
import signal
import subprocess
import sys
import tempfile
import time
import unittest

DEADLINE = pathlib.Path(__file__).resolve().parent.parent / "deadline.py"
# A shell that starts a grandchild holding standard output open, then waits.
HANG = "sleep 300 & echo $! >\"$1\"; wait"


def run(args, **kwargs):
    return subprocess.run([sys.executable, "-I", "-B", str(DEADLINE), *args],
                          capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL,
                          **kwargs)


def running(pid):
    """Whether the process is still running. A process that has ended but has not
    yet been collected by its parent (a zombie) is not running, though kill(pid, 0)
    still finds it."""
    try:
        with open(f"/proc/{pid}/stat") as stat:
            # The state follows the command name, which may itself contain ")".
            state = stat.read().rsplit(")", 1)[1].split()[0]
    except FileNotFoundError:
        return False
    return state not in ("Z", "X")


# A shell that starts two grandchildren, each holding a gigabyte of touched memory,
# which takes a moment to give back when it ends; it leaves when they have all
# reported their numbers in the file named by $1.
HEAVY = 2
HEAVY_GRANDCHILD = ("import os, sys, time; blob = b'x' * (1 << 30); "
                    "open(sys.argv[1], 'a').write(str(os.getpid()) + '\\n'); time.sleep(300)")
HEAVY_SHELL = (f"for i in $(seq {HEAVY}); do {sys.executable} -I -c \"{HEAVY_GRANDCHILD}\" \"$1\" & done; "
               f"while [ \"$(wc -l <\"$1\")\" -lt {HEAVY} ]; do sleep 0.05; done; exit 3")


class Deadline(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory(prefix="stp-vtest-deadline-")
        self.addCleanup(scratch.cleanup)
        self.pidfile = pathlib.Path(scratch.name) / "pid"

    def test_a_command_that_finishes_keeps_its_status_and_output(self):
        for status in (0, 1, 7):
            done = run(["30", "--", "sh", "-c", f"echo out; echo err >&2; exit {status}"])
            self.assertEqual((done.returncode, done.stdout, done.stderr),
                             (status, "out\n", "err\n"))

    def test_a_command_that_runs_too_long_is_stopped_with_what_it_started(self):
        done = run(["--kill-after", "5", "1", "--", "sh", "-c", HANG, "sh", str(self.pidfile)])
        self.assertEqual(done.returncode, 124, done.stderr)
        self.assertIn("deadline", done.stderr)
        grandchild = int(self.pidfile.read_text())
        self.assertFalse(running(grandchild), "a process of the command is still running")

    def test_a_command_that_ignores_termination_is_killed_after_the_grace_time(self):
        started = time.monotonic()
        done = run(["--kill-after", "1", "1", "--", "sh", "-c", "trap '' TERM; while :; do sleep 1; done"])
        self.assertEqual(done.returncode, 124, done.stderr)
        self.assertLess(time.monotonic() - started, 30)

    def test_what_a_finished_command_left_running_is_removed(self):
        done = run(["30", "--", "sh", "-c", HANG.replace("wait", "exit 3"), "sh",
                    str(self.pidfile)])
        self.assertEqual(done.returncode, 3)
        self.assertFalse(running(int(self.pidfile.read_text())))

    def test_signals_are_passed_on_and_the_status_says_which(self):
        for number in (signal.SIGINT, signal.SIGTERM):
            with self.subTest(number):
                process = subprocess.Popen(
                    [sys.executable, "-I", "-B", str(DEADLINE), "300", "--", "sh", "-c", HANG,
                     "sh", str(self.pidfile)],
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                    stdin=subprocess.DEVNULL)
                # The command is running once its grandchild has been recorded.
                while not (self.pidfile.exists() and self.pidfile.read_text().strip()):
                    self.assertIsNone(process.poll())
                    time.sleep(0.05)
                grandchild = int(self.pidfile.read_text())
                process.send_signal(number)
                process.communicate(timeout=60)
                self.assertEqual(process.returncode, 128 + number)
                self.assertFalse(running(grandchild))
                self.pidfile.unlink()

    def test_what_is_still_giving_back_its_memory_has_stopped_when_the_command_returns(self):
        self.pidfile.write_text("")
        # Output goes nowhere: were a pipe shared with the grandchildren, reading it to
        # its end would wait for them and hide the moment at which deadline.py returns.
        done = subprocess.run([sys.executable, "-I", "-B", str(DEADLINE), "60", "--", "sh", "-c",
                               HEAVY_SHELL, "sh", str(self.pidfile)], timeout=60,
                              stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL)
        self.assertEqual(done.returncode, 3)
        pids = [int(number) for number in self.pidfile.read_text().split()]
        self.assertEqual(len(pids), HEAVY)
        self.assertEqual([pid for pid in pids if running(pid)], [])

    def test_a_process_that_ended_but_was_not_yet_collected_is_not_running(self):
        child = subprocess.Popen(["true"])
        self.addCleanup(child.wait)
        while os.waitid(os.P_PID, child.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT) is None:
            time.sleep(0.01)
        # Ended, not collected: it is still found by number, but it is not running.
        os.kill(child.pid, 0)
        self.assertFalse(running(child.pid))
        sleeper = subprocess.Popen(["sleep", "300"])
        self.addCleanup(sleeper.wait)
        self.addCleanup(sleeper.kill)
        self.assertTrue(running(sleeper.pid))

    def test_bad_arguments_start_nothing(self):
        marker = self.pidfile
        for args in ([], ["30"], ["30", "--"], ["0", "--", "touch", str(marker)],
                     ["x", "--", "touch", str(marker)], ["99999999", "--", "touch", str(marker)],
                     ["30", "touch", str(marker)], ["--kill-after", "x", "30", "--", "true"]):
            with self.subTest(args):
                self.assertEqual(run(args).returncode, 2)
        self.assertFalse(marker.exists())

    def test_a_command_that_cannot_start_is_an_error(self):
        self.assertEqual(run(["30", "--", "/nonexistent/program"]).returncode, 2)


if __name__ == "__main__":
    unittest.main()
