"""Offline tests of relay.py.

    python3 -B -m unittest discover -s deploy/digitalocean/tests
"""
import os
import pathlib
import stat
import subprocess
import sys
import tempfile
import threading
import unittest

RELAY = pathlib.Path(__file__).resolve().parent.parent / "relay.py"
# Far more than a pipe holds, in lines that show any loss or change of order.
DATA = b"".join(b"line %07d\n" % number for number in range(200_000))


class Relay(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory(prefix="stp-vtest-relay-")
        self.addCleanup(scratch.cleanup)
        self.scratch = pathlib.Path(scratch.name)
        self.log = self.scratch / "run.log"

    def start(self, stdout, log=None):
        return subprocess.Popen(
            [sys.executable, "-I", "-B", str(RELAY), str(log or self.log)],
            stdin=subprocess.PIPE, stdout=stdout, stderr=subprocess.PIPE)

    def test_copies_to_both_and_appends(self):
        self.log.write_bytes(b"before\n")
        process = self.start(subprocess.PIPE)
        out, err = process.communicate(DATA, timeout=60)
        self.assertEqual((process.returncode, err), (0, b""))
        self.assertEqual(out, DATA)
        self.assertEqual(self.log.read_bytes(), b"before\n" + DATA)

    def test_a_new_log_is_private(self):
        self.start(subprocess.PIPE).communicate(b"x", timeout=60)
        self.assertEqual(stat.S_IMODE(self.log.stat().st_mode) & 0o077, 0)

    def gone_reader(self, read_first):
        read_end, write_end = os.pipe()
        process = self.start(write_end)
        os.close(write_end)
        self.addCleanup(process.stderr.close)
        if read_first:
            process.stdin.write(b"first\n")
            process.stdin.flush()
            self.assertEqual(os.read(read_end, 100), b"first\n")
        os.close(read_end)
        # Every byte is taken: the writer is never cut short.
        process.stdin.write(DATA)
        process.stdin.close()
        self.assertEqual(process.wait(timeout=60), 0, process.stderr.read())
        self.assertEqual(self.log.read_bytes(), (b"first\n" if read_first else b"") + DATA)

    def test_a_reader_that_was_never_there(self):
        self.gone_reader(read_first=False)

    def test_a_reader_that_goes_away(self):
        self.gone_reader(read_first=True)

    def test_a_slow_reader_gets_everything(self):
        read_end, write_end = os.pipe()
        process = self.start(write_end)
        os.close(write_end)
        self.addCleanup(process.stderr.close)
        received = []

        def read():
            while chunk := os.read(read_end, 100):
                received.append(chunk)

        reader = threading.Thread(target=read)
        reader.start()
        process.stdin.write(DATA[:300_000])
        process.stdin.close()
        self.assertEqual(process.wait(timeout=60), 0)
        reader.join(timeout=60)
        os.close(read_end)
        self.assertEqual(b"".join(received), DATA[:300_000])

    def test_a_log_that_cannot_be_opened_or_written(self):
        for log in (self.scratch / "no/such/dir", pathlib.Path("/dev/full")):
            with self.subTest(str(log)):
                process = self.start(subprocess.PIPE, log)
                out, _ = process.communicate(DATA, timeout=60)
                self.assertEqual((process.returncode, out), (0, DATA))

    def test_a_terminal_that_fails(self):
        full = os.open("/dev/full", os.O_WRONLY)
        self.addCleanup(os.close, full)
        process = self.start(full)
        process.communicate(DATA, timeout=60)
        self.assertEqual(process.returncode, 0)
        self.assertEqual(self.log.read_bytes(), DATA)


if __name__ == "__main__":
    unittest.main()
