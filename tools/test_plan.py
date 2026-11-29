#!/usr/bin/env python3
"""Tests of plan.py's acceptance ratchet and cloud level.

    python3 -I tools/test_plan.py

Each test copies plan.py into a throwaway repository with a plan of its own and
runs it there. Offline; no third-party packages. `make verify` runs this.
"""

import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest

PLAN = pathlib.Path(__file__).resolve().parent / "plan.py"

# T-001 writes the tests; T-002 to T-004 implement; T-005 is a person's.
# AT-03 and AT-06 need the cloud (L4); AT-05 is physical (L6).
TASKS = [
    ("T-001", "tests", [], []),
    ("T-002", "implementer", ["T-001"], ["AT-01", "AT-02", "AT-03"]),
    ("T-003", "implementer", ["T-001"], ["AT-04"]),
    ("T-004", "implementer", ["T-001"], ["AT-06", "AT-07"]),
    ("T-005", "human", [], ["AT-05"]),
]
LEVELS = {"AT-01": "L2", "AT-02": "L3", "AT-03": "L4", "AT-04": "L3",
          "AT-05": "L6", "AT-06": "L4", "AT-07": "L3"}


class PlanCase(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = pathlib.Path(tmp.name).resolve()
        self.repo = self.tmp / "repo"
        self.env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        self.env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull,
                        GIT_CEILING_DIRECTORIES=str(self.tmp),
                        GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@invalid",
                        GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@invalid")
        for d in ("tools", "tasks", "acceptance"):
            (self.repo / d).mkdir(parents=True)
        shutil.copy(PLAN, self.repo / "tools/plan.py")
        owner = {a: tid for tid, _, _, ids in TASKS for a in ids}
        (self.repo / "tasks/tasks.toml").write_text('protected = ["tools/"]\n' + "".join(
            f'[[task]]\nid = "{tid}"\ntitle = "{tid}"\nrole = "{role}"\ndepends = {deps}\n'
            f'paths = ["tests/"]\nacceptance = {ids}\ndone = "done"\n'
            for tid, role, deps, ids in TASKS))
        (self.repo / "acceptance/matrix.toml").write_text("".join(
            f'[[test]]\nid = "{a}"\nname = "name {a}"\nexpect = "expect"\nlevel = "{level}"\n'
            f'task = "{owner[a]}"\n' for a, level in LEVELS.items()))
        self.passing("")

    def passing(self, text):
        (self.repo / "acceptance/passing.txt").write_text(text)

    def git(self, *args, cwd=None):
        return subprocess.run(["git", *args], cwd=cwd or self.repo, env=self.env, check=True,
                              capture_output=True, text=True).stdout

    def init(self, *subjects, origin=True):
        """A repository whose history is these commit subjects, oldest first,
        with origin/main at its head unless origin is false."""
        self.git("init", "-q", "-b", "main")
        self.git("add", "-A")
        for s in ("start", *subjects):
            self.git("commit", "-q", "--allow-empty", "-m", s)
        if origin:
            self.git("update-ref", "refs/remotes/origin/main", "HEAD")

    def plan(self, *args, repo=None, env=None):
        return subprocess.run([sys.executable, "-I", "tools/plan.py", *args], cwd=repo or self.repo,
                              env=env or self.env, capture_output=True, text=True)

    def required(self, task):
        out = self.plan("required", task)
        self.assertEqual(out.returncode, 0, out.stderr)
        return out.stdout.split()

    def assert_fails_closed(self, out, why):
        self.assertNotEqual(out.returncode, 0, out.stdout)
        self.assertEqual(out.stdout, "", "a failing run must print no ids")
        self.assertIn(why, out.stderr)


class Ratchet(PlanCase):
    def test_the_plan_used_here_is_valid(self):
        self.init()
        self.assertEqual(self.plan("check").returncode, 0)

    def test_nothing_merged_requires_only_the_tasks_own(self):
        self.init()
        self.assertEqual(self.required("T-003"), ["AT-04"])
        self.assertEqual(self.required("T-001"), [])

    def test_merged_tasks_are_required_of_every_task(self):
        self.init("T-001: tests", "T-002: implement (#2)")
        self.assertEqual(self.required("T-001"), ["AT-01", "AT-02"])
        self.assertEqual(self.required("T-003"), ["AT-01", "AT-02", "AT-04"])

    def test_merged_ids_are_joined_with_passing_txt(self):
        self.passing("AT-07\nAT-990\n")
        self.init("T-003: implement")
        self.assertEqual(self.required("T-001"), ["AT-04", "AT-07", "AT-990"])

    def test_only_a_subject_starting_with_the_id_and_a_colon_counts(self):
        self.init("plan: T-002: mention", "T-002 no colon", "T-0020: longer id", 'Revert "T-002: x"')
        self.assertEqual(self.required("T-001"), [])

    def test_a_commit_not_on_origin_main_does_not_count(self):
        self.init()
        self.git("commit", "-q", "--allow-empty", "-m", "T-002: on the branch only")
        self.assertEqual(self.required("T-001"), [])


class FailsClosed(PlanCase):
    def test_no_origin_main(self):
        self.init("T-002: implement", origin=False)
        self.assert_fails_closed(self.plan("required", "T-003"), "refs/remotes/origin/main")

    def test_a_local_branch_or_tag_called_origin_main_does_not_stand_in(self):
        self.init(origin=False)
        self.git("branch", "origin/main")
        self.git("tag", "origin/main")
        self.assert_fails_closed(self.plan("required", "T-003"), "refs/remotes/origin/main")

    def test_not_a_repository(self):
        self.assert_fails_closed(self.plan("required", "T-003"), "not a git repository")

    def test_no_git(self):
        self.init()
        empty = self.tmp / "no-programs"
        empty.mkdir()
        out = self.plan("required", "T-003", env=dict(self.env, PATH=str(empty)))
        self.assert_fails_closed(out, "git")

    def test_shallow_clone(self):
        # The merged task is below the cut, so the log alone would not show it.
        self.init("T-002: implement", "plan: later")
        shallow = self.tmp / "shallow"
        self.git("clone", "-q", "--depth", "1", self.repo.as_uri(), str(shallow), cwd=self.tmp)
        self.assertNotIn("T-002", self.git("log", "--format=%s", "origin/main", cwd=shallow))
        self.assert_fails_closed(self.plan("required", "T-003", repo=shallow), "shallow repository")
        self.assert_fails_closed(self.plan("done", repo=shallow), "shallow repository")


class CloudLevel(PlanCase):
    def test_l4_and_l6_are_never_required(self):
        self.passing("AT-03\nAT-05\n")
        self.init("T-004: implement", "T-005: evaluate")
        self.assertEqual(self.required("T-002"), ["AT-01", "AT-02", "AT-07"])

    def test_required_prints_the_ids_and_nothing_on_either_stream(self):
        # gate.sh reads the ids from this output, and the gate self-test's
        # recording python3 joins stderr into stdout.
        self.init()
        out = self.plan("required", "T-002")
        self.assertEqual((out.returncode, out.stdout, out.stderr), (0, "AT-01 AT-02\n", ""))

    def test_check_says_what_is_not_proven(self):
        self.init()
        out = self.plan("check")
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertIn("plan: NOT PROVEN: AT-03 AT-06 (L4, cloud system test)", out.stdout)

    def test_cloud_lists_the_l4_ids(self):
        out = self.plan("cloud")
        self.assertEqual((out.returncode, out.stdout), (0, "AT-03 AT-06\n"), out.stderr)
        self.assertIn("unproven until a cloud run exists", out.stderr)

    def test_promote_adds_no_l4_or_l6_id(self):
        self.passing("AT-04\n")
        out = self.plan("promote", "T-002")
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertIn("NOT PROVEN: AT-03 AT-06", out.stdout)
        self.plan("promote", "T-005")
        self.assertEqual((self.repo / "acceptance/passing.txt").read_text(), "AT-01\nAT-02\nAT-04\n")

    def test_the_brief_does_not_ask_the_gate_for_l4(self):
        brief = self.plan("prompt", "T-002").stdout
        offline, cloud = brief.split("The offline gate does not judge these L4 tests")
        self.assertIn("AT-01", offline)
        self.assertNotIn("AT-03", offline)
        self.assertIn("AT-03", cloud)


if __name__ == "__main__":
    unittest.main()
