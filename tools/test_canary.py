#!/usr/bin/env python3
"""Tests of scripts/canary.py, its catalog (tools/canary/canaries.toml) and the
step script of the canary playbook.

    python3 -I tools/test_canary.py

Each run is made against a throwaway repository that stands in for main, whose
scripts/gate.sh is a small stand-in: no test runs the real gate, make or a
container. Offline; no third-party packages. A test that waits for a process
reads a pipe it holds, never the clock; the tests of a time limit give a gate
that never ends a limit of one second, and a git call that never ends one of
five.
"""
import datetime
import hashlib
import importlib.util
import json
import os
import pathlib
import random
import re
import select
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import tomllib
import unittest
import unittest.mock
import warnings

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.dont_write_bytecode = True


def load_module():
    spec = importlib.util.spec_from_file_location("canary", ROOT / "scripts/canary.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules["canary"] = module
    spec.loader.exec_module(module)
    return module


canary = load_module()

GIT_ENV = {
    **{k: v for k, v in os.environ.items() if not k.startswith("GIT_")},
    "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull,
    "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid",
    "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.invalid",
}

# The stand-in gate: it notes how it was run, then rejects what GATE_CHECKS says.
GATE = """#!/usr/bin/env bash
set -eu
cd "$(dirname "$0")/.."
task="$1"
{
  echo "run task=$task base=$2 remotes=$(git remote | wc -l) base_sha=$(git rev-parse "$2")"
  echo "changed=$(git diff --name-only "$2" HEAD | tr '\\n' ' ')"
  echo "subject=$(git log -1 --format=%s)"
  echo "env=$(env | cut -d= -f1 | tr '\\n' ' ')"
  echo "tree=$(pwd)"
} >>'@LOG@'
@CHECKS@
echo "gate: PASS $task"
"""
CHECKS = """
if grep -q BROKEN internal/value.txt; then echo "check: value is broken"; exit 1; fi
if [ -e internal/extra.txt ]; then echo "check: extra file" >&2; exit 3; fi
"""
CATALOG = """
[[canary]]
name = "broken-value"
bug = "the value is broken"
task = "T-010"
file = "internal/value.txt"
old = "good"
new = "BROKEN"
expect = ["check: value is broken"]

[[canary]]
name = "extra-file"
bug = "a file too many"
task = "T-010"
file = "internal/extra.txt"
create = "extra\\n"
expect = ["check: extra file"]
"""


def git(cwd, *args):
    return subprocess.run(["git", *args], cwd=cwd, env=GIT_ENV, check=True, capture_output=True, text=True).stdout


def put(path, text, mode=None):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    if mode:
        path.chmod(mode)


def snapshot(top):
    """Every entry under top, .git included, with its mode and content."""
    found = {}
    for folder, folders, files in os.walk(top):
        for name in folders + files:
            path = os.path.join(folder, name)
            info = os.lstat(path)
            content = ""
            if stat.S_ISREG(info.st_mode):
                content = hashlib.sha256(pathlib.Path(path).read_bytes()).hexdigest()
            elif stat.S_ISLNK(info.st_mode):
                content = os.readlink(path)
            found[os.path.relpath(path, top)] = (info.st_mode, content)
    return found


class Fixture(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = pathlib.Path(tmp.name).resolve()
        self.log = self.tmp / "gate.log"
        self.state = self.tmp / "state"
        self.source = self.tmp / "source"
        self.checkout = self.tmp / "checkout"
        self.checkout.mkdir()
        git(self.tmp, "init", "-q", "-b", "main", str(self.source))
        put(self.source / "internal/value.txt", "first\ngood\nlast\n")
        put(self.source / "tools/canary/canaries.toml", CATALOG)
        self.main(CHECKS)
        self.said = []
        self.ticks = 0

    def main(self, checks=None):
        """Commit the source's tree as its main, with this stand-in gate."""
        if checks is not None:
            put(self.source / "scripts/gate.sh", GATE.replace("@LOG@", str(self.log)).replace("@CHECKS@", checks),
                0o755)
        git(self.source, "add", "-A")
        git(self.source, "commit", "-q", "--allow-empty", "-m", "start")
        self.sha = git(self.source, "rev-parse", "HEAD").strip()

    def clock(self):
        self.ticks += 1
        return datetime.datetime(2026, 12, 1, 3, 17, tzinfo=datetime.timezone.utc) + datetime.timedelta(
            seconds=self.ticks)

    def canary(self, *args, environ=None, source=True, state=True):
        argv = ["run", *(["--source", str(self.source)] if source else []),
                *(["--state", str(self.state)] if state else []), *args]
        self.said = []
        return canary.main(argv, environ=dict(GIT_ENV if environ is None else environ), root=self.checkout,
                           clock=self.clock, token=lambda: f"{self.ticks:08x}", say=self.said.append)

    def records(self, event=None):
        lines = (self.state / "results.jsonl").read_text().splitlines()
        found = [json.loads(line) for line in lines]
        return [r for r in found if event is None or r["event"] == event]

    def runs(self):
        text = self.log.read_text() if self.log.exists() else ""
        return [line for line in text.splitlines() if line.startswith("run ")]

    def logged(self, key):
        return [line[len(key) + 1:] for line in self.log.read_text().splitlines() if line.startswith(key + "=")]

    def verdicts(self):
        return {r["canary"]: r["verdict"] for r in self.records("result")}


class RunTest(Fixture):
    def test_every_bug_rejected_is_detected(self):
        self.assertEqual(self.canary(), 0, self.said)
        self.assertEqual(self.said[-1], "canary: DETECTED: 2 of 2 injected bug(s) rejected by the pipeline")
        self.assertEqual([r["event"] for r in self.records()],
                         ["start", "main", "control", "result", "result", "end"])
        self.assertEqual(self.verdicts(), {"broken-value": "detected", "extra-file": "detected"})
        self.assertEqual([r["status"] for r in self.records("result")], [1, 3])
        self.assertEqual({r["commit"] for r in self.records("result")}, {self.sha})
        end = self.records("end")[0]
        self.assertEqual((end["verdict"], end["reason"]), ("detected", ""))
        self.assertEqual(len({r["run"] for r in self.records()}), 1)
        logs = self.state / "logs" / end["run"]
        self.assertEqual(sorted(p.name for p in logs.iterdir()),
                         ["broken-value.log", "control-t-010.log", "extra-file.log"])
        self.assertIn("check: value is broken", (logs / "broken-value.log").read_text())
        self.assertIn("check: extra file", (logs / "extra-file.log").read_text())
        self.assertEqual(stat.S_IMODE((self.state / "results.jsonl").stat().st_mode), 0o600)

    def test_each_run_of_the_pipeline_is_main_plus_the_one_bug(self):
        self.assertEqual(self.canary(), 0, self.said)
        self.assertEqual(self.runs(), [f"run task=T-010 base=origin/main remotes=0 base_sha={self.sha}"] * 3)
        self.assertEqual([c.strip() for c in self.logged("changed")],
                         ["", "internal/value.txt", "internal/extra.txt"])
        self.assertEqual(self.logged("subject"), ["T-010: canary control, no change", "T-010: canary broken-value",
                                                  "T-010: canary extra-file"])
        trees = self.logged("tree")
        self.assertEqual(len(set(trees)), 3, "each run has a scratch copy of its own")
        for tree in trees:
            self.assertFalse(os.path.exists(tree), "the scratch copy is removed")

    def test_nothing_of_main_or_the_checkout_changes(self):
        put(self.checkout / "tools/canary/canaries.toml", "not the catalog that is read\n")
        before = snapshot(self.source), snapshot(self.checkout)
        self.assertEqual(self.canary(), 0, self.said)
        self.assertEqual((snapshot(self.source), snapshot(self.checkout)), before)
        self.assertEqual(git(self.source, "rev-parse", "main").strip(), self.sha)

    def test_the_pipeline_sees_only_the_kept_environment(self):
        environ = {**GIT_ENV, "REPEAT": "1", "MAKEFLAGS": "-n", "GIT_DIR": "/nowhere", "VULNDB_MAX_AGE_DAYS": "999",
                   "ENGINE": "true", "STP_DEV_CONTAINER": "1", "CASES": "x", "SECRET_TOKEN": "x"}
        self.assertEqual(self.canary(environ=environ), 0, self.said)
        for line in self.logged("env"):
            names = set(line.split())
            self.assertIn("PATH", names)
            self.assertFalse(names & {"REPEAT", "MAKEFLAGS", "GIT_DIR", "VULNDB_MAX_AGE_DAYS", "ENGINE",
                                      "STP_DEV_CONTAINER", "CASES", "SECRET_TOKEN", "GIT_CONFIG_GLOBAL"}, names)

    def test_an_accepted_bug_is_missed(self):
        self.main('if [ -e internal/extra.txt ]; then echo "check: extra file"; exit 3; fi')
        self.assertEqual(self.canary(), 1, self.said)
        self.assertEqual(self.said[-1], "canary: MISSED: the pipeline accepted: broken-value")
        self.assertEqual(self.verdicts(), {"broken-value": "missed", "extra-file": "detected"})
        self.assertEqual(self.records("end")[0]["verdict"], "missed")

    def test_a_bug_accepted_after_the_expected_line_is_missed(self):
        self.main('if grep -q BROKEN internal/value.txt; then echo "check: value is broken"; fi')
        self.assertEqual(self.canary("--case", "broken-value"), 1, self.said)
        self.assertEqual(self.verdicts(), {"broken-value": "missed"})

    def test_a_miss_outweighs_a_canary_without_a_verdict(self):
        self.main('if [ -e internal/extra.txt ]; then echo "something else"; exit 3; fi')
        self.assertEqual(self.canary(), 1, self.said)
        self.assertEqual(self.said[-1],
                         "canary: MISSED: the pipeline accepted: broken-value; no verdict for: extra-file")

    def test_a_rejection_without_the_expected_line_is_not_detected(self):
        self.main('if grep -q BROKEN internal/value.txt; then echo "x check: value is broken"; exit 1; fi\n'
                  'if [ -e internal/extra.txt ]; then echo "check: extra file"; exit 3; fi')
        self.assertEqual(self.canary(), 2, self.said)
        self.assertEqual(self.said[-1], "canary: NO VERDICT: no verdict for: broken-value")
        self.assertEqual(self.verdicts(), {"broken-value": "error", "extra-file": "detected"})
        self.assertIn("no line matches check: value is broken", self.records("result")[0]["reason"])

    def test_every_expected_line_is_needed(self):
        catalog = CATALOG.replace('expect = ["check: value is broken"]',
                                  'expect = ["check: value is broken", "check: and more"]')
        put(self.tmp / "catalog.toml", catalog)
        self.assertEqual(self.canary("--catalog", str(self.tmp / "catalog.toml")), 2, self.said)
        self.assertEqual(self.verdicts()["broken-value"], "error")

    def assert_control_stops_the_run(self, words):
        self.assertEqual(self.canary(), 2, self.said)
        self.assertTrue(self.said[-1].startswith("canary: NO VERDICT: "), self.said)
        self.assertEqual(len(self.runs()), 1, "no bug is run after a control that did not pass")
        self.assertEqual(self.verdicts(), {"broken-value": "error", "extra-file": "error"})
        control = self.records("control")[0]
        self.assertFalse(control["passed"])
        self.assertIn(words, control["reason"])

    def test_a_pipeline_that_rejects_everything_detects_nothing(self):
        self.main('echo "check: value is broken"; exit 1')
        self.assert_control_stops_the_run("does not pass for T-010 without a bug")

    def test_a_control_that_ends_without_the_pass_line_does_not_pass(self):
        self.main('echo "nothing was run"; exit 0')
        self.assert_control_stops_the_run("does not pass for T-010 without a bug")

    def test_a_control_that_prints_an_expected_line_judges_nothing(self):
        self.main('echo "check: value is broken"\n' + CHECKS)
        self.assert_control_stops_the_run("expected only with the bug of: broken-value")

    def test_a_gate_that_cannot_be_started_judges_nothing(self):
        (self.source / "scripts/gate.sh").unlink()
        self.main()
        self.assertEqual(self.canary(), 2, self.said)
        self.assertEqual(self.verdicts(), {"broken-value": "error", "extra-file": "error"})

    def test_a_canary_main_has_moved_past_has_no_verdict(self):
        for text, words in (("first\nfine\nlast\n", "not at all"), ("good\ngood\n", "more than once")):
            with self.subTest(words):
                shutil.rmtree(self.state, ignore_errors=True)
                put(self.source / "internal/value.txt", text)
                self.main()
                self.assertEqual(self.canary(), 2, self.said)
                self.assertEqual(self.verdicts(), {"broken-value": "error", "extra-file": "detected"})
                self.assertIn(words, self.records("result")[0]["reason"])

    def test_a_file_to_create_that_main_holds_has_no_verdict(self):
        put(self.source / "internal/extra.txt", "here already\n")
        self.main('if grep -q BROKEN internal/value.txt; then echo "check: value is broken"; exit 1; fi')
        self.assertEqual(self.canary(), 2, self.said)
        self.assertIn("main already holds internal/extra.txt", self.records("result")[1]["reason"])

    def test_no_bug_is_written_through_a_symbolic_link(self):
        outside = self.tmp / "outside"
        put(outside / "value.txt", "good\n")
        put(outside / "keep", "")
        shutil.rmtree(self.source / "internal")
        (self.source / "internal").symlink_to(outside)
        self.main('true')
        before = snapshot(outside)
        self.assertEqual(self.canary(), 2, self.said)
        self.assertEqual(snapshot(outside), before)
        for result in self.records("result"):
            self.assertIn("symbolic link", result["reason"])

    def test_a_created_file_that_main_ignores_is_still_committed(self):
        put(self.source / ".gitignore", "extra.txt\n")
        self.main()
        self.assertEqual(self.canary(), 0, self.said)

    def test_main_without_a_catalog_judges_nothing(self):
        (self.source / "tools/canary/canaries.toml").unlink()
        self.main()
        self.assertEqual(self.canary(), 2, self.said)
        self.assertIn("holds no catalog", self.said[-1])
        self.assertEqual(self.runs(), [])
        self.assertEqual([r["event"] for r in self.records()], ["start", "end"])

    def test_a_catalog_main_holds_as_a_link_is_not_read(self):
        path = self.source / "tools/canary/canaries.toml"
        path.unlink()
        path.symlink_to("../../internal/value.txt")
        self.main()
        self.assertEqual(self.canary(), 2, self.said)
        self.assertIn("holds no catalog", self.said[-1])

    def test_a_catalog_given_by_file_is_used(self):
        put(self.tmp / "one.toml", CATALOG.split("[[canary]]")[0] + "[[canary]]" + CATALOG.split("[[canary]]")[2])
        self.assertEqual(self.canary("--catalog", str(self.tmp / "one.toml")), 0, self.said)
        self.assertEqual(self.verdicts(), {"extra-file": "detected"})

    def test_chosen_cases_are_marked_partial(self):
        self.assertEqual(self.canary("--case", "extra-file"), 0, self.said)
        main = self.records("main")[0]
        self.assertEqual((main["canaries"], main["partial"], main["commit"]), (["extra-file"], True, self.sha))
        shutil.rmtree(self.state)
        self.assertEqual(self.canary(), 0, self.said)
        self.assertFalse(self.records("main")[0]["partial"])

    def test_an_unknown_case_judges_nothing(self):
        self.assertEqual(self.canary("--case", "extra-file", "--case", "absent"), 2, self.said)
        self.assertIn("no canary named absent", self.said[-1])
        self.assertEqual(self.runs(), [])

    def test_the_default_source_is_the_checkouts_origin(self):
        git(self.tmp, "init", "-q", str(self.checkout))
        for url in (str(self.source), "../source", f"file://{self.source}"):
            with self.subTest(url):
                subprocess.run(["git", "config", "remote.origin.url", url], cwd=self.checkout, env=GIT_ENV,
                               check=True)
                self.assertEqual(self.canary(source=False), 0, self.said)

    def test_a_checkout_without_an_origin_judges_nothing(self):
        git(self.tmp, "init", "-q", str(self.checkout))
        self.assertEqual(self.canary(source=False), 2, self.said)
        self.assertEqual(self.records("end")[0]["verdict"], "error")

    def test_the_ref_chooses_what_is_judged(self):
        git(self.source, "branch", "old")
        self.main('true')
        self.assertEqual(self.canary("--ref", "refs/heads/old"), 0, self.said)
        self.assertEqual(self.canary(), 1, self.said)

    def test_a_source_or_ref_that_is_not_plain_is_refused(self):
        for args in (["--source=--upload-pack=touch x"], ["--source", str(self.tmp / "absent")],
                     ["--source", "ext::sh -c true"], ["--ref", "main"], ["--ref", "refs/heads/main:refs/heads/x"],
                     ["--ref", "refs/heads/absent"]):
            with self.subTest(args):
                before = snapshot(self.source)
                self.assertEqual(self.canary(*args), 2, self.said)
                self.assertTrue(self.said[-1].startswith("canary: NO VERDICT: "), self.said)
                self.assertEqual(snapshot(self.source), before)
                self.assertEqual(self.runs(), [])

    def test_a_crash_is_not_a_miss(self):
        with unittest.mock.patch.object(canary, "judged_run", side_effect=ZeroDivisionError("boom")):
            self.assertEqual(self.canary(), 2, self.said)
        self.assertEqual(self.said[-1], "canary: NO VERDICT: ZeroDivisionError: boom")
        self.assertEqual(self.records("end")[0]["reason"], "ZeroDivisionError: boom")

    def test_a_run_told_to_stop_ends_without_a_verdict(self):
        whole = canary.run_pipeline

        def stopping(tree, *args):
            if tree.name == "bug-extra-file":
                raise canary.Stopped()
            return whole(tree, *args)

        with unittest.mock.patch.object(canary, "run_pipeline", stopping):
            self.assertEqual(self.canary(), 2, self.said)
        self.assertEqual(self.verdicts(), {"broken-value": "detected"})
        end = self.records("end")[0]
        self.assertEqual((end["verdict"], end["reason"]), ("error", "the run was told to stop"))

    def test_a_temporary_directory_in_the_checkout_is_refused(self):
        inside = self.checkout / "tmp"
        inside.mkdir()
        with unittest.mock.patch.object(tempfile, "tempdir", str(inside)):
            self.assertEqual(self.canary(), 2, self.said)
        self.assertIn("inside the checkout", self.said[-1])
        self.assertEqual(self.runs(), [])


class GitLimitTest(Fixture):
    """A git call that cannot finish: a fetch over ssh whose ssh command, a
    stand-in, waits on a pipe that is never written. Nothing is contacted."""

    SOURCE = "ssh://stalled.invalid/main.git"

    def setUp(self):
        super().setUp()
        self.started, self.alive, never = self.tmp / "started", self.tmp / "alive", self.tmp / "never"
        for fifo in (self.started, self.alive, never):
            os.mkfifo(fifo)
        # Holds the write end of alive until it dies.
        ssh = self.tmp / "ssh"
        put(ssh, f"#!/bin/sh\nexec 9>'{self.alive}'\necho go >'{self.started}'\nexec cat '{never}'\n", 0o755)
        self.home = self.tmp / "home"
        put(self.home / ".gitconfig", f"[core]\n\tsshCommand = {ssh}\n[ssh]\n\tvariant = simple\n")
        # The user's settings are the ones in home.
        self.environ = {k: v for k, v in GIT_ENV.items() if not k.startswith("GIT_")}
        self.environ["HOME"] = str(self.home)
        self.environ.pop("XDG_CONFIG_HOME", None)
        self.addCleanup(self.release, never)
        # Both opened before ssh starts, so none of its own opens waits.
        self.reader = os.open(self.alive, os.O_RDONLY | os.O_NONBLOCK)
        self.addCleanup(os.close, self.reader)
        self.go = os.open(self.started, os.O_RDONLY | os.O_NONBLOCK)
        self.addCleanup(os.close, self.go)

    def release(self, never):
        """Let a stand-in a failed test left behind end."""
        try:
            os.close(os.open(never, os.O_WRONLY | os.O_NONBLOCK))
        except OSError:
            pass  # Nothing waits on it.

    def assert_nothing_is_left(self):
        # End of file only once every process holding the write end is gone.
        ready, _, _ = select.select([self.reader], [], [], 60)
        self.assertEqual(ready, [self.reader], "a process of the git call is left")
        self.assertEqual(os.read(self.reader, 1), b"")

    def test_a_git_call_over_its_time_ends_the_run_without_a_verdict(self):
        def hung(signum, frame):
            raise AssertionError("the run was still going after 60 seconds")

        self.addCleanup(signal.signal, signal.SIGALRM, signal.signal(signal.SIGALRM, hung))
        self.addCleanup(signal.alarm, 0)
        signal.alarm(60)
        with unittest.mock.patch.object(canary, "GIT_TIMEOUT", 5):
            status = self.canary("--source", self.SOURCE, source=False, environ=self.environ)
        signal.alarm(0)
        self.assertEqual(status, 2, self.said)
        self.assertEqual(self.said[-1], "canary: NO VERDICT: Refused: git fetch did not finish in 5 seconds")
        self.assertEqual(self.records("end")[0]["verdict"], "error")
        self.assertEqual(os.read(self.go, 8), b"go\n", "the fetch was running")
        self.assert_nothing_is_left()
        self.assertEqual(self.runs(), [])

    def test_a_run_stopped_while_git_waits_leaves_no_process(self):
        put(self.checkout / "repo/scripts/canary.py", (ROOT / "scripts/canary.py").read_text())
        with subprocess.Popen(
                [sys.executable, "-I", str(self.checkout / "repo/scripts/canary.py"), "run", "--source", self.SOURCE,
                 "--state", str(self.state)],
                env=self.environ, stdout=subprocess.PIPE, text=True) as run:
            os.set_blocking(self.go, False)
            ready, _, _ = select.select([self.go], [], [], 600)
            self.assertEqual(ready, [self.go])
            run.send_signal(signal.SIGTERM)
            out, _ = run.communicate(timeout=600)
        self.assertEqual(run.returncode, 2, out)
        self.assertEqual(out.splitlines()[-1], "canary: NO VERDICT: the run was told to stop")
        self.assert_nothing_is_left()


class JudgedRecordTest(Fixture):
    """The main record says what was judged, and whether this was the run a
    clock starts."""

    def blob(self):
        return git(self.source, "rev-parse", "HEAD:tools/canary/canaries.toml").strip()

    def origin(self, url):
        git(self.tmp, "init", "-q", str(self.checkout))
        subprocess.run(["git", "config", "remote.origin.url", url], cwd=self.checkout, env=GIT_ENV, check=True)

    def last(self, event):
        return self.records(event)[-1]

    def test_a_run_without_options_is_nightly(self):
        self.origin(str(self.source))
        self.assertEqual(self.canary(source=False), 0, self.said)
        main = self.last("main")
        self.assertEqual((main["source"], main["ref"], main["catalog"], main["partial"], main["nightly"]),
                         (str(self.source), "refs/heads/main", {"from": "main", "blob": self.blob()}, False, True))
        self.assertIs(self.last("end")["nightly"], True)

    def test_a_run_given_what_to_judge_is_not_nightly(self):
        self.origin(str(self.source))
        put(self.tmp / "same.toml", CATALOG)
        for args in (["--source", str(self.source)], ["--ref", "refs/heads/main"],
                     ["--catalog", str(self.tmp / "same.toml")], ["--case", "extra-file"]):
            with self.subTest(args):
                self.assertEqual(self.canary(*args, source=False), 0, self.said)
                self.assertIs(self.last("main")["nightly"], False)
                self.assertIs(self.last("end")["nightly"], False)

    def test_a_run_that_reads_nothing_still_says_whether_it_was_nightly(self):
        self.assertEqual(self.canary("--ref", "refs/heads/absent"), 2, self.said)
        self.assertIs(self.last("end")["nightly"], False)

    def test_a_catalog_given_by_file_is_recorded_by_its_digest(self):
        one = CATALOG.split("[[canary]]")[0] + "[[canary]]" + CATALOG.split("[[canary]]")[2]
        put(self.tmp / "one.toml", one)
        self.assertEqual(self.canary("--catalog", str(self.tmp / "one.toml")), 0, self.said)
        main = self.last("main")
        self.assertEqual(main["catalog"], {"from": "file", "sha256": hashlib.sha256(one.encode()).hexdigest()})
        self.assertEqual((main["source"], main["nightly"]), (str(self.source), False))

    def rewritten(self, url, to):
        """An environment whose user's git settings read url as to."""
        put(self.tmp / "home/.gitconfig", f'[url "{to}"]\n\tinsteadOf = {url}\n')
        environ = {k: v for k, v in GIT_ENV.items() if not k.startswith("GIT_")}
        environ.pop("XDG_CONFIG_HOME", None)
        return {**environ, "HOME": str(self.tmp / "home")}

    def assert_not_kept(self, secret):
        self.assertNotIn(secret, (self.state / "results.jsonl").read_text())
        self.assertNotIn(secret, "\n".join(self.said))

    def test_credentials_in_the_source_are_not_recorded(self):
        url = "https://someone:hunter2@example.invalid/main.git"
        self.assertEqual(self.canary("--source", url, source=False,
                                     environ=self.rewritten(url, str(self.source))), 0, self.said)
        self.assertEqual(self.last("main")["source"], "https://example.invalid/main.git")
        self.assert_not_kept("hunter2")
        self.assert_not_kept("someone")

    def test_credentials_are_not_in_what_a_failed_run_says(self):
        for url in ("https://someone:hunter2@example.invalid/main.git",
                    "https://example.invalid/main.git?token=hunter2",
                    "someone:hunter2@example.invalid:main.git"):
            for source in (url, url + "\n"):
                with self.subTest(source):
                    environ = self.rewritten(url, str(self.tmp / "hunter2-absent"))
                    self.assertEqual(self.canary("--source", source, source=False, environ=environ), 2, self.said)
                    self.assert_not_kept("hunter2")

    def test_how_a_source_is_shown(self):
        for source, shown in (
                ("/srv/main.git", "/srv/main.git"),
                ("/srv/a@b.git", "/srv/a@b.git"),
                ("file:///srv/main.git", "file:///srv/main.git"),
                ("https://example.invalid/a.git", "https://example.invalid/a.git"),
                ("https://u@example.invalid/a.git", "https://example.invalid/a.git"),
                ("https://u:p@ss@example.invalid/a.git", "https://example.invalid/a.git"),
                ("https://u:p/ss@example.invalid/a.git", "https://example.invalid/a.git"),
                ("https://example.invalid/a.git?t=s#f", "https://example.invalid/a.git"),
                ("https://example.invalid/a.git#s", "https://example.invalid/a.git"),
                ("https://u:p?ss@example.invalid/a.git", "https://(withheld)"),
                ("https://u:p#ss@example.invalid/a.git", "https://(withheld)"),
                ("https://example.invalid/a.git?t=s@x", "https://(withheld)"),
                ("hg::https://u:p@example.invalid/a", "hg::https://example.invalid/a"),
                ("git@example.invalid:a.git", "example.invalid:a.git"),
                ("u:p/ss@example.invalid:a.git", "example.invalid:a.git"),
                ("example.invalid:a.git", "example.invalid:a.git")):
            with self.subTest(source):
                self.assertEqual(canary.shown_source(source), shown)

    def test_any_source_is_shown_without_raising(self):
        chance = random.Random(240)
        for _ in range(2000):
            source = "".join(chance.choice("ab:/@?#.\n\0 ") for _ in range(chance.randrange(24)))
            shown = canary.shown_source(source)
            self.assertLessEqual(len(shown), len(source) + len("(withheld)"), repr(source))
            if "://" in source:
                self.assertNotRegex(shown.partition("://")[2], r"[@?#]", repr(source))


class RecordTest(Fixture):
    def test_a_state_directory_in_the_checkout_is_refused_and_not_made(self):
        for given in (self.checkout, self.checkout / "state"):
            with self.subTest(given):
                self.state = given
                self.assertEqual(self.canary(), 2, self.said)
                self.assertIn("inside the checkout", self.said[-1])
                self.assertEqual(snapshot(self.checkout), {})
                self.assertEqual(self.runs(), [])

    def test_a_relative_state_directory_is_refused(self):
        self.assertEqual(self.canary("--state", "relative", state=False), 2, self.said)
        self.assertIn("not an absolute path", self.said[-1])

    def test_a_state_directory_others_can_read_is_refused(self):
        self.state.mkdir(mode=0o700)
        self.state.chmod(0o755)
        self.assertEqual(self.canary(), 2, self.said)
        self.assertIn("not a private directory", self.said[-1])
        self.assertEqual(self.runs(), [])

    def test_the_state_directory_from_the_environment(self):
        for environ, where in (({"STP_CANARY_STATE_DIR": str(self.tmp / "a")}, self.tmp / "a"),
                               ({"XDG_STATE_HOME": str(self.tmp / "b")}, self.tmp / "b/stp-canary"),
                               ({"HOME": str(self.tmp / "c")}, self.tmp / "c/.local/state/stp-canary")):
            with self.subTest(where):
                environ = {**{k: v for k, v in GIT_ENV.items() if k not in ("XDG_STATE_HOME",
                                                                            "STP_CANARY_STATE_DIR")}, **environ}
                self.assertEqual(self.canary(environ=environ, state=False), 0, self.said)
                self.assertTrue((where / "results.jsonl").is_file())

    def test_records_are_added_and_an_unfinished_line_is_ended(self):
        self.assertEqual(self.canary(), 0, self.said)
        with open(self.state / "results.jsonl", "a") as f:
            f.write('{"event": "resu')
        self.assertEqual(self.canary(), 0, self.said)
        lines = (self.state / "results.jsonl").read_text().splitlines()
        self.assertEqual(lines.count('{"event": "resu'), 1)
        whole = [json.loads(line) for line in lines if line != '{"event": "resu']
        self.assertEqual([r["event"] for r in whole].count("end"), 2)
        self.assertEqual(len({r["run"] for r in whole}), 2)

    def test_a_record_file_that_is_not_a_regular_file_is_refused(self):
        elsewhere = self.tmp / "elsewhere"
        elsewhere.write_text("")
        for make in (lambda p: p.symlink_to(elsewhere), os.mkfifo, os.mkdir):
            shutil.rmtree(self.state, ignore_errors=True)
            self.state.mkdir(mode=0o700)
            make(self.state / "results.jsonl")
            self.assertEqual(self.canary(), 2, self.said)
            self.assertTrue(self.said[-1].startswith("canary: NO VERDICT: the run could not be recorded: "),
                            self.said)
            self.assertEqual(self.runs(), [])
        self.assertEqual(elsewhere.read_text(), "")

    def test_a_miss_stays_a_miss_when_it_cannot_be_recorded(self):
        self.main('true')
        write = canary.Records.write

        def failing(records, event, **fields):
            if event in ("result", "end"):
                raise OSError("disk full")
            write(records, event, **fields)

        with unittest.mock.patch.object(canary.Records, "write", failing):
            self.assertEqual(self.canary(), 1, self.said)
        self.assertTrue(self.said[-1].startswith("canary: MISSED: "), self.said)

    def test_a_detection_that_cannot_be_recorded_is_not_claimed(self):
        write = canary.Records.write

        def failing(records, event, **fields):
            if event == "end":
                raise OSError("disk full")
            write(records, event, **fields)

        with unittest.mock.patch.object(canary.Records, "write", failing):
            self.assertEqual(self.canary(), 2, self.said)
        self.assertTrue(self.said[-1].startswith("canary: NO VERDICT: "), self.said)


class PipelineTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = pathlib.Path(tmp.name).resolve()

    def pipeline(self, script, patterns=(), timeout=600, grace=600):
        put(self.tmp / "scripts/gate.sh", "#!/usr/bin/env bash\n" + script + "\n", 0o755)
        log = self.tmp / "log"
        log.unlink(missing_ok=True)
        found = [re.compile(p) for p in patterns]
        outcome = canary.run_pipeline(self.tmp, "T-010", dict(os.environ), log, found, timeout, grace)
        return outcome, {p.pattern for p in outcome.matched}, log.read_bytes()

    def test_whole_lines_only_are_matched(self):
        outcome, matched, log = self.pipeline(
            "printf 'one\\r\\n'; echo ' two'; echo 'three four' >&2; printf last; exit 4",
            ["one", "two", " two", "three", "three four", "last"])
        self.assertEqual((outcome.status, outcome.timed_out, outcome.last), (4, False, "last"))
        self.assertEqual(matched, {"one", " two", "three four", "last"})
        self.assertIn(b"three four", log)

    def test_a_piece_of_a_long_line_is_not_a_line(self):
        long = canary.MAX_LINE_BYTES
        outcome, matched, log = self.pipeline(
            f"head -c {long} /dev/zero | tr '\\0' a; echo tail; echo next", ["tail", "next", "a+"])
        self.assertEqual(matched, {"next"})
        self.assertEqual(len(log), long + len("tail\nnext\n"))

    def test_the_log_is_bounded_and_matching_goes_on(self):
        with unittest.mock.patch.object(canary, "MAX_LOG_BYTES", 8):
            outcome, matched, log = self.pipeline("echo 0123456789; echo found", ["found"])
        self.assertEqual((matched, log), ({"found"}, b"01234567"))

    def blocked(self, before=""):
        """A gate that never ends: it waits on a pipe nobody writes to."""
        os.mkfifo(self.tmp / "never")
        return f"{before}\ncat '{self.tmp}/never'"

    def test_a_pipeline_over_its_time_is_stopped_and_has_no_verdict(self):
        outcome, _, _ = self.pipeline(self.blocked("echo started"), timeout=1)
        self.assertTrue(outcome.timed_out)
        case = canary.Canary("n", "b", "T-010", "f", None, None, "x", ())
        self.assertEqual(canary.judge(case, outcome)[0], "error")
        self.assertIn("did not finish", canary.judge_control("T-010", [case], outcome))

    def test_a_pipeline_that_ignores_the_stop_is_killed(self):
        outcome, _, _ = self.pipeline(self.blocked("trap '' TERM"), timeout=1, grace=1)
        self.assertEqual((outcome.timed_out, outcome.status), (True, -signal.SIGKILL))

    def test_judgement(self):
        pattern = re.compile("x")
        case = canary.Canary("n", "b", "T-010", "f", None, None, "x", (pattern,))
        for status, timed_out, matched, verdict in (
                (0, False, {pattern}, "missed"), (0, False, set(), "missed"), (1, False, {pattern}, "detected"),
                (1, False, set(), "error"), (-9, False, {pattern}, "error"), (0, True, set(), "error"),
                (1, True, {pattern}, "error"), (127, False, set(), "error")):
            with self.subTest((status, timed_out, bool(matched))):
                outcome = canary.Outcome(status, timed_out, frozenset(matched), "")
                self.assertEqual(canary.judge(case, outcome)[0], verdict)

    def test_the_whole_run_is_never_detected_without_a_detection(self):
        self.assertEqual(canary.overall({}, None), "error")
        self.assertEqual(canary.overall({"a": "detected"}, "stopped"), "error")
        self.assertEqual(canary.overall({"a": "detected", "b": "error"}, None), "error")
        self.assertEqual(canary.overall({"a": "missed"}, "stopped"), "missed")
        self.assertEqual(canary.overall({"a": "detected"}, None), "detected")


class SignalTest(Fixture):
    def test_a_run_stopped_by_a_signal_records_it_and_leaves_no_process(self):
        started, alive = self.tmp / "started", self.tmp / "alive"
        os.mkfifo(started)
        os.mkfifo(alive)
        # The gate says it runs, then holds the write end of alive until it dies.
        self.main(f"exec 9>'{alive}'\necho go >'{started}'\nexec cat '{self.tmp}/never'")
        os.mkfifo(self.tmp / "never")
        put(self.checkout / "repo/scripts/canary.py", (ROOT / "scripts/canary.py").read_text())
        # Opened before the gate starts, so its own open of alive does not wait.
        reader = os.open(alive, os.O_RDONLY | os.O_NONBLOCK)
        self.addCleanup(os.close, reader)
        scratch = self.tmp / "scratch"
        scratch.mkdir()
        with subprocess.Popen(
                [sys.executable, "-I", str(self.checkout / "repo/scripts/canary.py"), "run", "--source",
                 str(self.source), "--state", str(self.state)],
                env={**GIT_ENV, "TMPDIR": str(scratch)}, stdout=subprocess.PIPE, text=True) as run:
            with open(started) as f:
                self.assertEqual(f.read(), "go\n")
            run.send_signal(signal.SIGTERM)
            out, _ = run.communicate(timeout=600)
        self.assertEqual(run.returncode, 2, out)
        self.assertEqual(out.splitlines()[-1], "canary: NO VERDICT: the run was told to stop")
        self.assertEqual(self.records("end")[0]["verdict"], "error")
        os.set_blocking(reader, True)
        # End of file only once every process holding the write end is gone.
        self.assertEqual(os.read(reader, 1), b"")
        self.assertEqual(list(scratch.iterdir()), [])


ENTRY = {"name": "a", "bug": "b", "task": "T-010", "file": "internal/a.go", "old": "x", "new": "y",
         "expect": ["z"]}


def toml(*entries):
    return "".join("[[canary]]\n" + "".join(f"{k} = {json.dumps(v)}\n" for k, v in e.items()) for e in entries)


class CatalogTest(unittest.TestCase):
    def test_a_well_formed_catalog(self):
        create = {k: v for k, v in ENTRY.items() if k not in ("old", "new")}
        got = canary.load_catalog(toml(ENTRY, {**create, "name": "c", "create": "text\n"}).encode())
        self.assertEqual([(c.name, c.old, c.new, c.create) for c in got],
                         [("a", "x", "y", None), ("c", None, None, "text\n")])
        self.assertEqual(canary.load_catalog(toml({**ENTRY, "new": ""}).encode())[0].new, "")

    def test_everything_else_is_refused(self):
        without = lambda key: {k: v for k, v in ENTRY.items() if k != key}
        bad = [b"", b"\xff", b"canary = 1", b"canary = []", b"canary = [1]", b"[canary]\nname = 'a'",
               b"x = " + b"[" * 5000, toml(ENTRY).encode() + b"\n[other]\n", b"top = 1\n" + toml(ENTRY).encode(),
               b"#" * (canary.MAX_CATALOG_BYTES + 1),
               toml(ENTRY, ENTRY).encode(),
               toml(*[{**ENTRY, "name": f"n{i}"} for i in range(canary.MAX_CANARIES + 1)]).encode()]
        entries = [without(key) for key in ENTRY] + [
            {**ENTRY, "other": "x"}, {**ENTRY, "create": "x"}, {**without("old"), "create": "x"},
            {**ENTRY, "name": "A"}, {**ENTRY, "name": "../a"}, {**ENTRY, "name": "control-t-010"},
            {**ENTRY, "name": 1}, {**ENTRY, "bug": ""}, {**ENTRY, "bug": "two\nlines"},
            {**ENTRY, "task": "T-10"}, {**ENTRY, "task": "T-0100"}, {**ENTRY, "old": ""}, {**ENTRY, "old": "a\0"},
            {**ENTRY, "new": "x"}, {**ENTRY, "new": 1}, {**without("old"), "new": None, "create": ""},
            {**ENTRY, "expect": []}, {**ENTRY, "expect": "z"}, {**ENTRY, "expect": [1]}, {**ENTRY, "expect": [""]},
            {**ENTRY, "expect": ["("]}, {**ENTRY, "expect": [".*"]}, {**ENTRY, "expect": ["z|"]},
            {**ENTRY, "expect": [" *"]}, {**ENTRY, "expect": ["z"] * (canary.MAX_PATTERNS + 1)},
            {**ENTRY, "expect": ["z" * (canary.MAX_PATTERN_CHARS + 1)]}, {**ENTRY, "expect": ["a{99999999999}"]}]
        for path in ("/etc/x", "../x", "a/../x", "a//x", "a/", ".git/config", "a/.git/x", ".paseo/x", ".github/x",
                     "-x", "a b", "a\\b", "scripts/gate.sh", "scripts", "tools/plan.py", "deploy/dev/Containerfile",
                     "tasks/tasks.toml", "acceptance/matrix.toml", "clapet/Makefile", "Makefile", "makefile",
                     "GNUmakefile", "go.work"):
            entries.append({**ENTRY, "file": path})
        for data in bad + [toml({k: v for k, v in e.items() if v is not None}).encode() for e in entries]:
            with self.subTest(data[:200]):
                self.assertRaises(canary.Refused, canary.load_catalog, data)

    def test_random_input_is_refused_or_read(self):
        """Fuzz with a fixed seed: nothing but Refused comes out."""
        random_ = random.Random(240)
        seed = (ROOT / canary.CATALOG).read_bytes()
        pieces = [b'"', b"'", b"[", b"]", b"{", b"}", b"=", b"\n", b"\\", b"#", b".", b"*", b"(", b"|", b"\0",
                  b"\xff", b"9" * 40, b"[[canary]]", b'"""']
        for _ in range(3000):
            data = bytearray(seed if random_.random() < 0.8 else random_.randbytes(random_.randrange(400)))
            for _ in range(random_.randrange(1, 6)):
                at = random_.randrange(len(data) + 1)
                data[at:at + random_.randrange(0, 20)] = random_.choice(pieces)
            try:
                # A random pattern can be one that re warns about.
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore", FutureWarning)
                    got = canary.load_catalog(bytes(data))
            except canary.Refused:
                continue
            for case in got:
                self.assertRegex(case.name, canary.NAME)
                self.assertNotIn(case.file.split("/")[0], canary.JUDGE_TOPS)


class RealCatalogTest(unittest.TestCase):
    """The catalog of this repository still fits the files it changes. Whether
    the gate rejects each bug is shown only by a run of the canary."""

    def setUp(self):
        self.cases = canary.load_catalog((ROOT / canary.CATALOG).read_bytes())

    def test_it_holds_the_canaries(self):
        self.assertEqual([c.name for c in self.cases], ["outside-task-paths", "skipped-test", "signature-accepted",
                                                        "digest-accepted", "untested-code"])

    def test_each_applies_to_this_tree_once(self):
        for case in self.cases:
            with self.subTest(case.name), tempfile.TemporaryDirectory() as made:
                tree = pathlib.Path(made)
                if os.path.lexists(ROOT / case.file):
                    (tree / case.file).parent.mkdir(parents=True, exist_ok=True)
                    shutil.copyfile(ROOT / case.file, tree / case.file)
                canary.inject(case, tree)
                self.assertTrue((tree / case.file).is_file())

    def test_each_names_a_task_and_the_tests_it_expects(self):
        tasks = {t["id"] for t in tomllib.loads((ROOT / "tasks/tasks.toml").read_text())["task"]}
        for case in self.cases:
            with self.subTest(case.name):
                self.assertIn(case.task, tasks)
                for pattern in case.expect:
                    named = re.match(r"--- FAIL: (Test\w+)", pattern.pattern)
                    if named:
                        sources = (ROOT / case.file).parent.glob("*_test.go")
                        declared = f"func {named[1]}("
                        self.assertEqual(sum(s.read_text().count(declared) for s in sources), 1, declared)


class ScheduleTest(unittest.TestCase):
    def said(self, *args, root=pathlib.Path("/srv/stp")):
        lines = []
        status = canary.main(["schedule", *args], root=root, say=lines.append)
        return status, "\n".join(lines)

    def test_it_prints_a_nightly_timer_and_installs_nothing(self):
        with tempfile.TemporaryDirectory() as home, unittest.mock.patch.dict(os.environ, {"HOME": home}):
            status, text = self.said()
            self.assertEqual(os.listdir(home), [])
        self.assertEqual(status, 0)
        for line in ("Type=oneshot", "WorkingDirectory=/srv/stp",
                     f"ExecStart={sys.executable} -I /srv/stp/scripts/canary.py run", "OnCalendar=*-*-* 03:17:00",
                     "Persistent=true", "WantedBy=timers.target"):
            self.assertIn(line, text.splitlines())
        self.assertIn("OnCalendar=*-*-* 23:59:00", self.said("--at", "23:59")[1])

    def test_the_service_has_a_time_limit_over_what_a_whole_run_may_take(self):
        # systemd gives a oneshot service none unless the unit says one.
        text = self.said()[1]
        service = text[text.index("[Service]"):text.index("[Timer]")]
        found = re.findall(r"^TimeoutStartSec=([0-9]+)h$", service, re.MULTILINE)
        self.assertEqual(len(found), 1, service)
        entries = tomllib.loads((ROOT / "tools/canary/canaries.toml").read_text())["canary"]
        pipelines = len(entries) + len({e["task"] for e in entries})
        self.assertGreater(int(found[0]) * 3600, pipelines * (canary.TIMEOUT + canary.GRACE))

    def test_the_playbook_step_has_the_same_limit_as_the_service(self):
        step = (ROOT / ".paseo/plugins/playbooks/canary.yaml").read_text()
        self.assertEqual(re.findall(r"^    timeout: (\S+)$", step, re.MULTILINE), [canary.UNIT_TIMEOUT])

    def test_one_pipeline_run_has_time_over_a_measured_gate_run(self):
        # CI runs of the gate took up to 77 minutes on 2026-12-14.
        self.assertGreaterEqual(canary.TIMEOUT, 2 * 77 * 60)

    def test_a_time_or_a_path_it_cannot_write_is_refused(self):
        for at in ("24:00", "3:17", "03:60", "03:17:00", "daily", "03:17\nExecStartPre=/bin/true"):
            with self.subTest(at):
                status, text = self.said("--at", at)
                self.assertEqual(status, 2)
                self.assertNotIn("ExecStart", text)
        for root in ("/srv/a b", "/srv/%h", "/srv/$HOME", '/srv/"x', "/srv/a\nb", "relative"):
            with self.subTest(root):
                self.assertEqual(self.said(root=pathlib.Path(root))[0], 2)


class StepScriptTest(unittest.TestCase):
    """.paseo/plugins/playbooks/scripts/canary, with a stand-in for canary.py."""

    def step(self, status, last):
        with tempfile.TemporaryDirectory() as made:
            repo = pathlib.Path(made)
            git(repo, "init", "-q", ".")
            for name in ("canary", "units_lib.py"):
                target = repo / ".paseo/plugins/playbooks/scripts" / name
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy(ROOT / ".paseo/plugins/playbooks/scripts" / name, target)
            put(repo / "scripts/canary.py",
                f"import sys\nprint('canary: control')\nprint({last!r}, end='')\n"
                f"assert sys.argv[1:] == ['run']\nsys.exit({status})\n")
            out = subprocess.run([sys.executable, "-I", ".paseo/plugins/playbooks/scripts/canary"], cwd=repo,
                                 env=GIT_ENV, capture_output=True, text=True)
            lines = out.stdout.splitlines()
            report = json.loads(lines[-1]) if out.returncode == 0 else None
            return out.returncode, report

    def test_a_verdict_is_reported(self):
        for status, word, last in ((0, "detected", "canary: DETECTED: 5 of 5"),
                                   (1, "missed", "canary: MISSED: the pipeline accepted: x")):
            with self.subTest(word):
                code, report = self.step(status, last)
                self.assertEqual((code, report["outcome"], report["outputs"]), (0, word, {"reason": last}))

    def test_anything_else_gives_no_report(self):
        for status, last in ((2, "canary: NO VERDICT: x"), (2, "canary: DETECTED: x"), (0, "canary: MISSED: x"),
                             (1, "canary: DETECTED: x"), (0, ""), (1, "Traceback (most recent call last):"),
                             (0, "canary: DETECTED: x\nmore"), (3, "canary: MISSED: x")):
            with self.subTest((status, last)):
                self.assertEqual(self.step(status, last), (1, None))


if __name__ == "__main__":
    unittest.main()
