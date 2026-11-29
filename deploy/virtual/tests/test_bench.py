"""Offline tests of parts of the bench, with a stand-in for podman.

    python3 -B -m unittest discover -s deploy/virtual/tests

No container is run. Whether the bench's checks can fail is shown by running it:
python3 deploy/virtual/bench.py --negative-control.
"""
import contextlib
import hashlib
import importlib.util
import io
import json
import pathlib
import re
import subprocess
import sys
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve().parent


def load(name):
    spec = importlib.util.spec_from_file_location(name, HERE.parent / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


appliance = load("appliance")
bench = load("bench")


def digest(data):
    return hashlib.sha256(data).hexdigest()


class EgressSpool(unittest.TestCase):
    """Anything on an egress spool beyond what was released is seen."""

    def setUp(self):
        scratch = tempfile.TemporaryDirectory(prefix="stp-bench-test-")
        self.addCleanup(scratch.cleanup)
        self.root = pathlib.Path(scratch.name)
        (self.root / ".bench-spool-marker-low").write_text("low\n")
        (self.root / ".partial").mkdir()
        (self.root / "aaaa.pkg").write_bytes(b"released")
        self.expected = bench.expected_tree("low", {
            "aaaa": ("low", digest(b"released")), "bbbb": ("high", digest(b"other"))})

    def differences(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            appliance.tree(str(self.root))
        return bench.differences(json.loads(out.getvalue()), self.expected)

    def test_a_spool_with_its_released_files_only(self):
        self.assertEqual(self.differences(), [])

    def test_a_file_anywhere(self):
        for path in (".partial/bbbb.part", "sub/bbbb.pkg", "bbbb.bin", ".bbbb.pkg", "bbbb.pkg"):
            with self.subTest(path):
                target = self.root / path
                made = not target.parent.exists()
                target.parent.mkdir(exist_ok=True)
                target.write_bytes(b"other")
                self.assertIn(f"+{path}", self.differences())
                target.unlink()
                if made:
                    target.parent.rmdir()

    def test_a_link(self):
        (self.root / "bbbb.pkg").symlink_to("aaaa.pkg")
        self.assertEqual(self.differences(), ["+bbbb.pkg"])

    def test_changed_or_missing_content(self):
        (self.root / "aaaa.pkg").write_bytes(b"released and more")
        (self.root / ".bench-spool-marker-low").unlink()
        self.assertEqual(self.differences(), ["-.bench-spool-marker-low", "~aaaa.pkg"])


class FakeEngine:
    """Records what the bench asks of podman. `start --attach` prints `ready`."""

    def __init__(self, directory, listed=()):
        self.exe = str(directory / "podman")
        lines = "".join(f"1.000 {c} ready\\n" for c in
                        ("ingress:source", "guard", "egress:high", "egress:low"))
        pathlib.Path(self.exe).write_text(
            f"#!{sys.executable}\nimport sys\nsys.stdout.write('{lines}')\n")
        pathlib.Path(self.exe).chmod(0o700)
        self.calls = []
        self.listed = list(listed)

    def run(self, *args, data=None, timeout=120, check=True):
        self.calls.append(args)
        out = b""
        if "--policy" in args:
            out = b"version=1 sha256=stand-in\n"
        elif args[:2] == ("ps", "--all") and self.listed:
            out = self.listed.pop(0)
        return subprocess.CompletedProcess(args, 0, out, b"")


class Removal(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory(prefix="stp-bench-test-")
        self.addCleanup(scratch.cleanup)
        self.directory = pathlib.Path(scratch.name)

    def test_no_container_can_leave_an_unnamed_volume(self):
        declared = (bench.REPO / "clapet/Containerfile").read_text()
        volumes = set(json.loads(re.search(r"^VOLUME (\[.*\])$", declared, re.M).group(1)))
        engine = FakeEngine(self.directory)
        run = bench.Bench(engine, {"clapet": "clapet-image", "appliance": "appliance-image"}, 60)
        run.start()
        run.close()
        started = [c for c in engine.calls
                   if c[0] in ("run", "create") and "clapet-image" in c]
        self.assertEqual(len(started), 2)
        for call in started:
            mounted = {call[i + 1].split(":")[1] for i, a in enumerate(call) if a == "-v"}
            self.assertTrue("--image-volume=ignore" in call or volumes <= mounted, call)

    def test_containers_are_removed_with_their_unnamed_volumes(self):
        engine = FakeEngine(self.directory, listed=[b"c1\nc2\n", b""])
        run = bench.Bench(engine, {}, 60)
        self.assertEqual(run.close(), [])
        (removal,) = [c for c in engine.calls if c[0] == "rm"]
        self.assertIn("--volumes", removal)
        self.assertEqual(removal[-2:], ("c1", "c2"))
        for call in engine.calls:
            if call[0] != "rm":
                self.assertIn(f"label=stp.bench.run={run.run_id}", call)


class Faults(unittest.TestCase):
    def test_every_fault_expects_something_to_fail(self):
        for name, fault in bench.FAULTS.items():
            self.assertTrue(fault.expected, name)


if __name__ == "__main__":
    unittest.main()
