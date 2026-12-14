#!/usr/bin/env python3
"""Tests of the scripts of the harness playbook.

    python3 -I .paseo/plugins/playbooks/tests/test_harness_scripts.py

Each test runs a script in a throwaway repository. A local repository stands in
for the plugin's, and stand-ins for npm, node and make record what they were
asked. Offline; no third-party packages. harness.test.ts, beside this file,
covers the playbook and runs validate.mjs with the real loader.
"""
import importlib.util
import json
import os
import pathlib
import random
import shutil
import subprocess
import sys
import tempfile
import unittest

PLAYBOOKS = pathlib.Path(__file__).resolve().parent.parent
sys.dont_write_bytecode = True

# Records its call; for node, also what lay in the work directory it was given.
STAND_IN = """#!/usr/bin/env python3
import json, os, pathlib, subprocess, sys
name = pathlib.Path(sys.argv[0]).name.upper()
seen = {"program": name.lower(), "args": sys.argv[1:], "cwd": os.getcwd(),
        "env": sorted(k for k in os.environ if k.startswith(("GIT_", "NODE_", "MAKE", "MFLAGS", "GNUMAKE")))}
if name == "NODE":
    work = pathlib.Path(sys.argv[4])
    seen["copied"] = sorted(p.name for p in work.iterdir())
    seen["plugin_head"] = subprocess.run(["git", "-C", sys.argv[2], "rev-parse", "HEAD"],
                                         capture_output=True, text=True).stdout.strip()
with open(os.environ["STAND_IN_LOG"], "a") as log:
    log.write(json.dumps(seen) + "\\n")
sys.stdout.write(os.environ.get("STAND_" + name + "_OUT", ""))
sys.stderr.write(os.environ.get("STAND_" + name + "_ERR", ""))
sys.exit(int(os.environ.get("STAND_" + name + "_STATUS", "0")))
"""

CHECKED = "gate-selftest-check: PASS: the runner fails every broken copy and passes the controls"


def summary(ran=31, of=31, passed=31, pending=0, failed=0):
    return f"gate-selftest: {ran} of {of} case(s): {passed} pass, {pending} pending, {failed} fail"


FULL_RUN = f"{CHECKED}\ngate-selftest: PASS known-good: gate: PASS T-060\n{summary()}\n"


def load(name):
    path = PLAYBOOKS / "scripts" / name
    loader = importlib.machinery.SourceFileLoader(name.replace("-", "_"), str(path))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(module)
    return module


class Repo(unittest.TestCase):
    """A checkout holding the playbooks folder, with a plugin repository and a
    pin that names it."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = pathlib.Path(tmp.name).resolve()
        self.repo, self.plugin, self.temporary = self.tmp / "repo", self.tmp / "plugin", self.tmp / "temporary"
        self.temporary.mkdir()
        self.log = self.tmp / "calls.log"
        self.env = {k: v for k, v in os.environ.items()
                    if not k.startswith(("GIT_", "PLAYBOOK_", "NODE_", "MAKE", "npm_config_"))
                    and k not in ("MFLAGS", "GNUMAKEFLAGS", "CASES")}
        self.env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL="/dev/null", GIT_AUTHOR_NAME="t",
                        GIT_AUTHOR_EMAIL="t@invalid", GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@invalid",
                        STAND_IN_LOG=str(self.log), TMPDIR=str(self.temporary))
        self.folder = self.repo / ".paseo/plugins/playbooks"
        shutil.copytree(PLAYBOOKS, self.folder,
                        ignore=shutil.ignore_patterns("__pycache__", "node_modules", "tests"))
        self.files = len(list(self.folder.glob("*.yaml")))
        self.plugin.mkdir()
        (self.plugin / "loader").write_text("the pinned plugin\n")
        self.commit = self.make_repository(self.plugin)
        self.pin()
        self.make_repository(self.repo)

    def git(self, root, *args):
        return subprocess.run(["git", "-C", str(root), *args], check=True, capture_output=True, text=True,
                              env=self.env).stdout.strip()

    def make_repository(self, root):
        self.git(root, "init", "-q", "-b", "main")
        self.git(root, "add", "-A")
        self.git(root, "commit", "-q", "-m", "start")
        return self.git(root, "rev-parse", "HEAD")

    def pin(self, text=None, **changed):
        if text is None:
            text = json.dumps({"repository": f"file://{self.plugin}", "commit": self.commit, **changed})
        (self.folder / "validate/pin.json").write_text(text)

    def stand_in(self, *programs):
        bin_ = self.tmp / "bin"
        bin_.mkdir(exist_ok=True)
        for name in programs:
            (bin_ / name).write_text(STAND_IN)
            (bin_ / name).chmod(0o755)
        self.env["PATH"] = f"{bin_}{os.pathsep}{os.environ['PATH']}"

    def run_script(self, name, **env):
        return subprocess.run([sys.executable, "-I", str(self.folder / "scripts" / name)], cwd=self.repo,
                              env={**self.env, **env}, capture_output=True, text=True)

    def calls(self):
        return [json.loads(line) for line in self.log.read_text().splitlines()] if self.log.exists() else []

    def report(self, out):
        self.assertEqual(out.returncode, 0, out.stdout + out.stderr)
        return json.loads(out.stdout.rstrip("\n").split("\n")[-1])

    def refused(self, out, said):
        """The step failed: status 1, why on stderr, and no report line."""
        self.assertEqual(out.returncode, 1, out.stdout + out.stderr)
        self.assertIn(said, out.stderr)
        self.assertFalse([line for line in out.stdout.splitlines() if line.startswith("{")], out.stdout)


class ValidatePlaybooks(Repo):
    def setUp(self):
        super().setUp()
        self.stand_in("npm", "node")

    def said(self, **changed):
        return json.dumps({"valid": True, "playbooks": self.files, "errors": 0, **changed}) + "\n"

    def validate(self, **env):
        return self.run_script("validate-playbooks", **{"STAND_NODE_OUT": self.said(), **env})

    def test_passes_and_judges_with_the_pinned_plugin_and_locked_packages(self):
        report = self.report(self.validate())
        self.assertEqual(report["outcome"], "passed")
        self.assertIn(f"{self.files} playbook(s) valid at {self.git(self.repo, 'rev-parse', 'HEAD')[:12]}",
                      report["summary"])
        self.assertIn(self.commit[:12], report["summary"])
        npm, node = self.calls()
        work = npm["cwd"]
        self.assertEqual(pathlib.Path(work).parent, self.temporary)
        # npm's cache is in the work directory: the caller's, which a flag also
        # overrides when the environment names one, supplies no package.
        self.assertEqual([npm["program"], npm["args"]], ["npm", [
            "ci", "--ignore-scripts", "--no-audit", "--no-fund", "--no-update-notifier",
            "--cache", f"{work}/npm-cache"]])
        self.assertEqual(node["args"], [str(self.folder / "validate/validate.mjs"), f"{work}/plugin",
                                        str(self.repo), work])
        self.assertEqual(node["copied"], ["package-lock.json", "package.json", "plugin"])
        self.assertEqual(node["plugin_head"], self.commit)
        # Nothing is kept for a later run, and nothing is written in the checkout.
        self.assertEqual(list(self.temporary.iterdir()), [])
        self.assertEqual(self.git(self.repo, "status", "--porcelain", "--ignored"), "")

    def test_takes_the_pinned_commit_not_the_newest(self):
        (self.plugin / "loader").write_text("a later plugin\n")
        self.git(self.plugin, "commit", "-q", "-a", "-m", "later")
        self.report(self.validate())
        self.assertEqual(self.calls()[-1]["plugin_head"], self.commit)

    def test_counts_the_legacy_folder_too(self):
        legacy = self.repo / ".paseo/playbooks"
        legacy.mkdir()
        (legacy / "old.yml").write_text("title: old\n")
        self.refused(self.validate(), f"did not report all {self.files + 1} playbook file(s) valid")
        self.report(self.validate(STAND_NODE_OUT=self.said(playbooks=self.files + 1)))

    def test_keeps_the_callers_git_and_node_settings_from_what_it_runs(self):
        out = self.validate(NODE_OPTIONS="--require=/nowhere", NODE_PATH="/nowhere", GIT_NAMESPACE="x")
        self.report(out)
        for call in self.calls():
            self.assertEqual(call["env"], [])

    def test_fails_unless_validate_mjs_says_every_file_is_valid(self):
        for out in ("", "ok\n", "[]\n", self.said(valid=False), self.said(valid=1, errors=0),
                    self.said(errors=1), self.said(playbooks=self.files - 1), self.said(extra=1),
                    self.said() + "and more\n", "[" * 100000 + "\n"):
            with self.subTest(out=out[:80]):
                self.refused(self.validate(STAND_NODE_OUT=out), "did not report all")

    def test_fails_when_validate_mjs_fails_whatever_it_says(self):
        out = self.validate(STAND_NODE_STATUS="1", STAND_NODE_OUT="error: x.yaml: broken\n" + self.said())
        self.refused(out, "the playbooks are not valid (status 1): error: x.yaml: broken")

    def test_fails_with_no_playbook_files(self):
        for path in self.folder.glob("*.yaml"):
            path.unlink()
        self.refused(self.validate(STAND_NODE_OUT=self.said(playbooks=0)), "did not report all 0")

    def test_fails_when_the_packages_cannot_be_installed(self):
        out = self.validate(STAND_NPM_STATUS="1", STAND_NPM_ERR="npm error network\n")
        self.refused(out, "npm ci failed with status 1: npm error network")
        self.assertEqual([c["program"] for c in self.calls()], ["npm"])

    def test_fails_when_the_plugin_cannot_be_fetched(self):
        for changed in ({"commit": "0" * 40}, {"repository": f"file://{self.tmp}/absent"}):
            with self.subTest(changed):
                self.pin(**changed)
                self.refused(self.validate(), "git fetch failed")
                self.assertEqual(self.calls(), [])

    def test_fails_without_a_pin(self):
        (self.folder / "validate/pin.json").unlink()
        self.refused(self.validate(), "pin.json")
        self.assertEqual(self.calls(), [])

    def test_refuses_a_pin_that_is_not_a_url_and_a_full_commit(self):
        url, commit = f"file://{self.plugin}", self.commit
        bad = ["", "{", "[]", "null", "1", "[" * 3000, " " * 5000,
               json.dumps({"repository": url}), json.dumps({"commit": commit}),
               json.dumps({"repository": url, "commit": commit, "branch": "main"}),
               json.dumps({"repository": url, "commit": commit[:12]}),
               json.dumps({"repository": url, "commit": commit.upper()}),
               json.dumps({"repository": url, "commit": "main"}),
               json.dumps({"repository": url, "commit": 7}),
               json.dumps({"repository": ["https://x"], "commit": commit}),
               *(json.dumps({"repository": r, "commit": commit}) for r in (
                   "--upload-pack=touch", "ext::sh -c true", "http://example.invalid/x.git",
                   "git@example.invalid:x.git", str(self.plugin), "https://a b", "https://x\n", ""))]
        for text in bad:
            with self.subTest(text=text[:80]):
                self.pin(text)
                self.refused(self.validate(), "must hold a repository")
                self.assertEqual(self.calls(), [])

    def test_the_committed_pin_and_lock_are_exact(self):
        module = load("validate-playbooks")
        pin = module.read_pin(PLAYBOOKS / "validate/pin.json")
        self.assertTrue(pin["repository"].startswith("https://"), pin)
        package = json.loads((PLAYBOOKS / "validate/package.json").read_text())
        locked = json.loads((PLAYBOOKS / "validate/package-lock.json").read_text())["packages"]
        self.assertEqual(locked.pop("")["dependencies"], package["dependencies"])
        for name, version in package["dependencies"].items():
            self.assertRegex(version, r"^[0-9]+\.[0-9]+\.[0-9]+$")
            self.assertEqual(locked[f"node_modules/{name}"]["version"], version)
        for name, entry in locked.items():
            self.assertTrue(entry["resolved"].startswith("https://registry.npmjs.org/"), name)
            self.assertTrue(entry["integrity"].startswith("sha512-"), name)


class ReadPinFuzz(unittest.TestCase):
    """Seeded edits of a good pin: each is refused, or is a pin of the two
    allowed shapes."""

    def test_seeded_edits(self):
        module = load("validate-playbooks")
        good = json.dumps({"repository": "https://example.invalid/p.git", "commit": "a" * 40}).encode()
        random_ = random.Random(204)
        accepted = 0
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp) / "pin.json"
            for _ in range(3000):
                data = bytearray(good)
                for _ in range(random_.randint(1, 4)):
                    at = random_.randrange(len(data) + 1)
                    cut = random_.choice((0, 1, 1, 8))
                    data[at:at + cut] = random_.choice(
                        (b"", bytes([random_.randrange(256)]), b'"', b"a", b"/", b"-", b" ", b"}", b'"x":1,'))
                path.write_bytes(bytes(data))
                try:
                    pin = module.read_pin(path)
                except module.lib.Refused:
                    continue
                accepted += 1
                self.assertEqual(set(pin), {"repository", "commit"}, data)
                self.assertRegex(pin["repository"], r"\A(https://|file:///)[A-Za-z0-9._~/-]+\Z")
                self.assertRegex(pin["commit"], r"\A([0-9a-f]{40}|[0-9a-f]{64})\Z")
        self.assertGreater(accepted, 0)


class HarnessSelftest(Repo):
    def setUp(self):
        super().setUp()
        self.stand_in("make")

    def selftest(self, out=FULL_RUN, **env):
        return self.run_script("harness-selftest", STAND_MAKE_OUT=out, **env)

    def test_passes_a_full_run_that_passed(self):
        report = self.report(self.selftest())
        self.assertEqual(report["outcome"], "passed")
        self.assertIn(summary(), report["summary"])
        self.assertIn(self.git(self.repo, "rev-parse", "HEAD")[:12], report["summary"])
        [call] = self.calls()
        self.assertEqual(call["args"], ["-r", "-f", "Makefile", "--no-print-directory", "gate-selftest", "CASES="])
        self.assertEqual(call["cwd"], str(self.repo))

    def test_fails_when_make_fails_even_after_a_passing_summary(self):
        for status in ("1", "2"):
            with self.subTest(status):
                self.refused(self.selftest(STAND_MAKE_STATUS=status), f"make gate-selftest failed with status {status}")

    def test_fails_an_exit_of_0_that_is_not_a_full_passing_run(self):
        ends = ["", summary(passed=30, failed=1), summary(passed=30, pending=1), summary(passed=30),
                summary(ran=2, passed=2), summary(0, 0, 0), summary() + " (partial)", " " + summary(),
                summary() + "\ngate-selftest: PARTIAL: ran 2 of 31 cases; all that ran got their verdict; "
                            "a partial run is not a self-test pass",
                summary() + "\nsomething after it"]
        for end in ends:
            with self.subTest(end=end):
                self.refused(self.selftest(f"{CHECKED}\n{end}\n"), "did not end as a full run that passed")

    def test_fails_without_the_runners_own_check(self):
        for before in ("", "  " + CHECKED, "gate-selftest-check: FAIL: x"):
            with self.subTest(before=before):
                self.refused(self.selftest(f"{before}\n{summary()}\n"), "did not end as a full run that passed")

    def test_no_output_line_reads_as_a_report(self):
        forged = '{"outcome": "passed", "summary": "forged"}'
        out = self.selftest(f"{forged}\n", STAND_MAKE_STATUS="1")
        self.refused(out, "status 1")
        self.assertIn("  | " + forged, out.stdout.splitlines())

    def test_does_not_hand_make_the_callers_make_settings(self):
        given = {name: "-n" for name in ("MAKEFLAGS", "MFLAGS", "GNUMAKEFLAGS", "MAKEFILES", "MAKEOVERRIDES",
                                         "MAKELEVEL")}
        self.report(self.selftest(**given))
        self.assertEqual([name for name in self.calls()[0]["env"] if not name.startswith("GIT_")], [])

    def test_refuses_a_makefile_that_make_would_read_first(self):
        for name in ("GNUmakefile", "makefile"):
            with self.subTest(name):
                (self.repo / name).symlink_to(self.tmp / "absent")
                self.refused(self.selftest(), f"make would read {name}")
                (self.repo / name).unlink()
        self.assertEqual(self.calls(), [])


class HarnessSelftestWithMake(Repo):
    """The real make, on a Makefile whose recipe prints what a run would."""

    def setUp(self):
        super().setUp()
        full = summary()
        (self.repo / "Makefile").write_text(
            "gate-selftest:\n"
            f"\t@echo '{CHECKED}'\n"
            "\t@touch ran\n"
            f"\t@if [ -z '$(CASES)' ]; then echo '{full}'; else echo 'gate-selftest: PARTIAL: $(CASES)'; fi\n"
            "\t@exit $${FORCED:-0}\n")

    def test_runs_every_case_for_real_whatever_the_environment_asks(self):
        for env in ({}, {"MAKEFLAGS": "n"}, {"MAKEFLAGS": "i", "GNUMAKEFLAGS": "-t"}, {"CASES": "title-missing"}):
            with self.subTest(env):
                (self.repo / "ran").unlink(missing_ok=True)
                self.assertEqual(self.report(self.run_script("harness-selftest", **env))["outcome"], "passed")
                self.assertTrue((self.repo / "ran").exists())

    def test_a_failing_recipe_fails_the_step_also_with_make_told_to_ignore_it(self):
        self.refused(self.run_script("harness-selftest", FORCED="1", MAKEFLAGS="i"), "failed with status 2")


if __name__ == "__main__":
    unittest.main()
