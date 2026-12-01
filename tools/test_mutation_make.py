#!/usr/bin/env python3
"""Tests of the recipes of make verify-mutation, on the host and in the
container.

    python3 -I tools/test_mutation_make.py

The recipes run with stand-ins for the container engine and for go, in the
throwaway repository of tools/test_quality_input.py. Offline; no third-party
packages. `make verify` runs this.
"""
import importlib.util
import json
import pathlib
import subprocess
import sys
import unittest

HERE = pathlib.Path(__file__).resolve().parent
# Loading the other tests must leave nothing in the checkout.
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("quality_input_tests", HERE / "test_quality_input.py")
shared = importlib.util.module_from_spec(spec)
spec.loader.exec_module(shared)


class Host(shared.MakeTarget):
    """The host side of make verify-mutation, with a stand-in for the container
    engine."""

    def setUp(self):
        super().setUp()
        for name in ("MUTATION", "MUTATION_BIN", "MUTATION_TMP", "MUTATION_JOBS"):
            self.env.pop(name, None)

    def make(self, *args):
        return subprocess.run(["make", "-s", "--no-print-directory", f"ENGINE={self.engine}",
                               f"DEV_CACHE={self.cache}", *args, "verify-mutation"], cwd=self.repo, env=self.env,
                              capture_output=True, text=True)


# The tests of the base class are of verify-quality: they are not run again.
for name in [n for n in dir(shared.MakeTarget) if n.startswith("test_")]:
    setattr(Host, name, None)


class HostSide(Host):
    def test_runs_one_container_offline_with_nothing_of_the_host_writable(self):
        out = self.make("BASE=origin/main")
        self.assertEqual(out.returncode, 0, out.stdout + out.stderr)
        self.assertEqual(out.stdout.splitlines()[-1], "verify-mutation: PASS")
        runs = self.runs()
        self.assertEqual(len(runs), 1)
        argv = runs[0]["argv"]
        self.assertEqual([a for a in argv if a.startswith("--net")], ["--network=none"])
        self.assertEqual([argv[i + 1] for i, a in enumerate(argv) if a == "-v"],
                         [f"{self.repo}:/src:ro,z", f"{self.cache}/mod:/go/pkg/mod:ro,z"])
        self.assertIn("/cache:rw,exec,mode=1777", argv)
        self.assertIn("GOPROXY=off", argv)
        self.assertIn("GOTOOLCHAIN=local", argv)
        self.assertIn(self.image, argv)
        request = json.loads(runs[0]["stdin"].partition("\n")[0])
        self.assertEqual((request["head"], request["fork"]), (self.head, self.start))
        self.assertEqual(argv[-1], "", "no number of jobs was asked for")
        self.assertEqual(list((self.cache / "build").iterdir()), [], "something was written on the host")
        self.assertEqual(self.git("status", "--porcelain"), "")

    def test_passes_the_number_of_jobs_on(self):
        self.assertEqual(self.make("BASE=origin/main", "MUTATION_JOBS=3").returncode, 0)
        self.env["MUTATION_JOBS"] = "2"
        self.assertEqual(self.make("BASE=origin/main").returncode, 0)
        self.assertEqual([r["argv"][-1] for r in self.runs()], ["3", "2"])

    def test_refuses_a_number_of_jobs_that_is_not_one(self):
        for jobs in ("-1", "two", "1 2", "1;true", "$(true)x"):
            self.env["MUTATION_JOBS"] = jobs
            out = self.make("BASE=origin/main")
            self.assertNotEqual(out.returncode, 0, jobs)
            self.assertIn("MUTATION_JOBS must be a number", out.stdout, jobs)
        self.assertEqual(self.runs(), [])

    def test_a_failing_run_fails_the_target(self):
        self.env["FAKE_FAIL"] = "7"
        out = self.make("BASE=origin/main", "MUTATION_JOBS=7")
        self.assertNotEqual(out.returncode, 0)
        self.assertIn("verify-mutation: FAIL", out.stdout.splitlines())
        self.assertNotIn("verify-mutation: PASS", out.stdout)

    def test_without_a_base_nothing_is_started(self):
        for args in ((), ("BASE=",)):
            out = self.make(*args)
            self.assertNotEqual(out.returncode, 0, args)
            self.assertIn("verify-mutation: BASE is required", out.stdout)
        self.assertEqual(self.runs(), [])

    def test_a_base_that_does_not_resolve_sends_the_container_nothing(self):
        out = self.make("BASE=origin/gone")
        self.assertIn("quality-input:", out.stderr)
        self.assertEqual([c["stdin"] for c in self.runs()], [""])


class ContainerSide(unittest.TestCase):
    """The side of make verify-mutation that runs in the image, with a stand-in
    for go and directories of its own. All but one test leave out in-image, the
    check that this is the toolchain image."""

    def setUp(self):
        # The set-up of the quality checks' tests, taken as it is.
        shared.ContainerTarget.setUp(self)
        self.work = self.tmp / "work"
        self.env.pop("MUTATION_JOBS", None)
        self.env.pop("TMPDIR", None)

    def variables(self):
        return ["STP_DEV_CONTAINER=1", f"MUTATION={self.input}", f"MUTATION_BIN={self.bin}",
                f"MUTATION_TMP={self.work}"]

    def make(self, *args, skip=("-o", "in-image")):
        return subprocess.run(["make", "-s", "--no-print-directory", *self.variables(), *skip, *args,
                               "verify-mutation"], cwd=self.repo, env=self.env, capture_output=True, text=True)

    calls = shared.ContainerTarget.calls

    def ran(self, directory, jobs):
        return [{"go": ["build", "-o", str(self.bin), "./tools/mutation"]},
                {"tool": ["-input", str(directory), "-jobs", jobs]}]

    def test_by_default_it_uses_the_directory_the_host_fills_and_writes_on_the_tmpfs(self):
        out = subprocess.run(["make", "-n", "STP_DEV_CONTAINER=1", "-o", "in-image", "verify-mutation"],
                             cwd=self.repo, env=self.env, capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertIn("TMPDIR='/cache/t' '/tmp/mutation' -input '/cache/mutation'", out.stdout)

    def test_builds_the_tool_from_the_checkout_and_runs_it(self):
        (self.input / "complete").write_text("")
        for args, jobs in (((), "0"), (("MUTATION_JOBS=",), "0"), (("MUTATION_JOBS=4",), "4")):
            out = self.make(*args)
            self.assertEqual(out.returncode, 0, out.stdout + out.stderr)
            self.assertEqual(self.calls(), self.ran(self.input, jobs))
            self.assertTrue(self.work.is_dir())

    def test_runs_nothing_for_an_input_that_is_not_complete(self):
        out = self.make()
        self.assertNotEqual(out.returncode, 0)
        self.assertIn("no complete input", out.stdout)
        self.assertEqual(self.calls(), [])

    def test_a_failing_tool_fails_the_target(self):
        (self.input / "complete").write_text("")
        for status in ("1", "2"):
            self.env["TOOL_STATUS"] = status
            self.assertNotEqual(self.make().returncode, 0, status)
            self.assertEqual([list(c) for c in self.calls()], [["go"], ["tool"]], status)

    def test_a_tool_that_does_not_build_fails_the_target_and_is_not_run(self):
        (self.input / "complete").write_text("")
        self.bin.write_text("#!/bin/sh\nexit 0\n")
        self.bin.chmod(0o755)
        self.env["BUILD_STATUS"] = "1"
        self.assertNotEqual(self.make().returncode, 0)
        self.assertEqual([list(c) for c in self.calls()], [["go"]])

    def test_runs_nothing_unless_this_is_the_toolchain_image(self):
        (self.input / "complete").write_text("")
        out = self.make("STP_DEV_INPUTS=not-the-inputs", skip=())
        self.assertNotEqual(out.returncode, 0)
        self.assertIn("toolchain image", out.stdout)
        self.assertEqual(self.calls(), [])


class BothSides(unittest.TestCase):
    """What the host's side sends, handed to the shell it asks the container to
    run, and on to the container's side of the target."""

    host = HostSide
    container = ContainerSide

    def test_the_tool_gets_the_request_both_trees_and_the_number_of_jobs(self):
        host = self.host("test_without_a_base_nothing_is_started")
        host.setUp()
        self.addCleanup(host.doCleanups)
        self.assertEqual(host.make("BASE=origin/main", "MUTATION_JOBS=5").returncode, 0)
        run = host.runs()[0]
        inside = self.container("test_builds_the_tool_from_the_checkout_and_runs_it")
        inside.setUp()
        self.addCleanup(inside.doCleanups)
        cache = inside.tmp / "cache"
        cache.mkdir()
        # Cleanups run last first: the tree is made writable, then removed.
        self.addCleanup(subprocess.run, ["chmod", "-R", "u+w", str(cache)], check=True)
        script, jobs = run["argv"][-2:]
        last = ('exec make --no-print-directory verify-mutation MUTATION=/cache/mutation '
                'MUTATION_JOBS="$0"')
        self.assertTrue(script.endswith(last), script)
        words = [w for w in inside.variables() if not w.startswith("MUTATION=")]
        make = " ".join(["exec make --no-print-directory", *words, "-o in-image verify-mutation",
                         f'MUTATION={cache}/mutation MUTATION_JOBS="$0"'])
        script = script.removesuffix(last).replace("/cache", str(cache)) + make
        sent = run["stdin"].encode("latin-1")
        out = subprocess.run(["bash", "-euc", script, jobs], cwd=inside.repo, env=inside.env, input=sent,
                             capture_output=True)
        self.assertEqual(out.returncode, 0, out.stdout + out.stderr)
        got = cache / "mutation"
        self.assertEqual((got / "request.json").read_bytes(), sent.partition(b"\n")[0] + b"\n")
        self.assertEqual((got / "fork/a/old.go").read_bytes(), b"package a\n\nfunc Old() {}\n")
        self.assertEqual((got / "head/a/renamed.go").read_bytes(), b"package a\n\nfunc Old() {}\n")
        # The tests that are run cannot rewrite what they are judged in.
        self.assertEqual([str(p) for p in (got, *got.rglob("*")) if p.stat().st_mode & 0o222], [])
        self.assertEqual(inside.calls(), inside.ran(got, "5"))

    def test_the_container_refuses_a_stream_that_is_not_whole(self):
        host = self.host("test_without_a_base_nothing_is_started")
        host.setUp()
        self.addCleanup(host.doCleanups)
        self.assertEqual(host.make("BASE=origin/main").returncode, 0)
        run = host.runs()[0]
        script, stream = run["argv"][-2], run["stdin"].encode("latin-1")
        line = stream.partition(b"\n")[0]
        for name, cut in (("empty", b""), ("request", line + b"\n"), ("half", stream[:len(stream) // 2])):
            cache = host.tmp / f"cache-{name}"
            cache.mkdir()
            local = script.replace("/cache", str(cache)).replace("exec make", "echo reached; : make")
            out = subprocess.run(["bash", "-euc", local, ""], input=cut, capture_output=True)
            self.assertNotEqual(out.returncode, 0, name)
            self.assertNotIn(b"reached", out.stdout, name)


class Gate(unittest.TestCase):
    """The gate does not run the mutation check (PROVISIONAL, see
    docs/requests/T-221.md)."""

    def test_the_gate_does_not_call_it(self):
        self.assertNotIn("verify-mutation", (HERE.parent / "scripts/gate.sh").read_text())


if __name__ == "__main__":
    unittest.main()
