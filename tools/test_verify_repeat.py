#!/usr/bin/env python3
"""Tests of the host side of make verify-repeat: which packages it repeats.

    python3 -I tools/test_verify_repeat.py

The recipe runs with a stand-in for the container engine, in the throwaway
repository of tools/test_quality_input.py. Offline; no third-party packages.
`make verify` runs this.
"""
import importlib.util
import pathlib
import shutil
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
    def setUp(self):
        super().setUp()
        shutil.copytree(HERE.parent / "scripts", self.repo / "scripts", dirs_exist_ok=True,
                        ignore=shutil.ignore_patterns("__pycache__"))
        self.write("go.mod", "module x\n")
        self.commit("a module")
        self.env.pop("PKGS", None)
        self.env.pop("REPEAT", None)

    def make(self, *args):
        return subprocess.run(["make", "-s", "--no-print-directory", f"ENGINE={self.engine}",
                               f"DEV_CACHE={self.cache}", *args, "verify-repeat"], cwd=self.repo, env=self.env,
                              capture_output=True, text=True,
                              stdin=subprocess.DEVNULL)

    def repeated(self):
        return [a for r in self.runs() for a in r["argv"] if a.startswith("PKGS=")]


# The tests of the base class are of verify-quality: they are not run again.
for name in [n for n in dir(shared.MakeTarget) if n.startswith("test_")]:
    setattr(Host, name, None)


class VerifyRepeat(Host):
    def test_a_quote_in_a_file_name_does_not_empty_the_list(self):
        # xargs read the quote as syntax, and its failure was lost.
        for name in ("a/a'_test.go", 'a/a"b.go', "a/a b.go"):
            self.write(name, "package a\n")
        self.commit("odd names")
        out = self.make("BASE=origin/main")
        self.assertEqual(out.returncode, 0, out.stdout + out.stderr)
        self.assertEqual(self.repeated(), ["PKGS=./a ./b"])

    def test_a_directory_name_that_is_no_package_fails_the_target(self):
        start = self.git("rev-parse", "HEAD").strip()
        for name in ("c'd", "c d", "c;d", "c&d"):
            self.git("checkout", "-q", "--detach", start)
            self.write(f"{name}/x.go", "package c\n")
            self.commit("odd directory")
            out = self.make("BASE=origin/main")
            self.assertNotEqual(out.returncode, 0, name)
            self.assertNotIn("no changed Go packages", out.stdout, name)
            self.assertEqual(self.runs(), [], name)

    def test_a_base_that_does_not_resolve_fails_the_target(self):
        out = self.make("BASE=origin/gone")
        self.assertNotEqual(out.returncode, 0)
        self.assertEqual(self.runs(), [])

    def test_no_go_change_repeats_nothing(self):
        out = self.make("BASE=HEAD")
        self.assertEqual(out.returncode, 0, out.stdout + out.stderr)
        self.assertIn("verify-repeat: no changed Go packages", out.stdout)
        self.assertEqual(self.runs(), [])


if __name__ == "__main__":
    unittest.main()
