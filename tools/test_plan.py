#!/usr/bin/env python3
"""Tests of plan.py's acceptance ratchet, cloud level and change check.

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

    def test_every_subject_the_ci_title_step_accepts_counts(self):
        # gate.yml takes '^T-[0-9]{3}': no colon needed, and a longer number
        # is read as its first three digits.
        for subject in ("T-002 no colon (#2)", "T-002", "T-0020: read by CI as T-002"):
            with self.subTest(subject):
                shutil.rmtree(self.repo / ".git", ignore_errors=True)
                self.init(subject)
                self.assertEqual(self.required("T-001"), ["AT-01", "AT-02"])

    def test_a_subject_not_starting_with_the_id_does_not_count(self):
        self.init("plan: T-002: mention", 'Revert "T-002: x"', " t-002: lower case", "T-02: short")
        self.assertEqual(self.required("T-001"), [])

    def test_done_and_ready_still_need_the_colon(self):
        self.init("T-001 no colon")
        self.assertEqual(self.plan("done").stdout.split(), [])
        self.assertNotIn("T-002", self.plan("ready", "--git").stdout)
        self.git("commit", "-q", "--allow-empty", "-m", "T-001: tests")
        self.git("update-ref", "refs/remotes/origin/main", "HEAD")
        self.assertEqual(self.plan("done").stdout.split(), ["T-001"])
        self.assertIn("T-002", self.plan("ready", "--git").stdout)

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


GOMOD = "module example.invalid/m\n\ngo 1.27.0\n"


class Changes(PlanCase):
    """What a change may touch. T-001 is a tests task, T-002 an implementer,
    T-006 a lead task and T-007 a human one."""

    def setUp(self):
        super().setUp()
        plan = self.repo / "tasks/tasks.toml"
        extra = [("T-006", "lead"), ("T-007", "human")]
        text = plan.read_text().replace(
            'paths = ["tests/"]', 'paths = ["tests/", "go.mod", "go.sum", "internal/q/"]')
        plan.write_text(text + "".join(
            f'[[task]]\nid = "{tid}"\ntitle = "{tid}"\nrole = "{role}"\ndepends = []\n'
            f'paths = ["go.mod", "go.sum", "internal/q/"]\nacceptance = []\ndone = "done"\n' for tid, role in extra))
        self.write("go.mod", GOMOD)
        self.init()

    def write(self, path, text):
        f = self.repo / path
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_bytes(text.encode())

    def commit(self):
        self.git("add", "-A")
        self.git("commit", "-q", "--allow-empty", "-m", "change")

    def changes(self, task):
        return self.plan("changes", task, "origin/main")

    def assert_rejected(self, task, *why):
        out = self.changes(task)
        self.assertEqual(out.returncode, 1, out.stdout + out.stderr)
        for w in why:
            self.assertIn(w, out.stderr)

    def assert_accepted(self, task):
        out = self.changes(task)
        self.assertEqual(out.returncode, 0, out.stderr)

    def test_require_lines_may_change(self):
        self.write("go.mod", GOMOD + "\nrequire example.org/a v1.2.3\n\nrequire ( // deps\n"
                   "\texample.org/b/v2 v2.0.0+incompatible // indirect\n"
                   "\tgolang.org/x/c v0.0.0-20260101000000-0123456789ab\n)\n")
        self.write("go.sum", "example.org/a v1.2.3 h1:x=\n")
        self.commit()
        for task in ("T-002", "T-007"):
            self.assert_accepted(task)

    def test_no_other_directive_may_be_added(self):
        for added in ("ignore ./tests/end-to-end", "ignore (\n\t./tests/end-to-end\n)",
                      "ignore(\n./a\n)", "replace example.org/a => ./internal/q",
                      "replace (\n\texample.org/a v1.0.0 => example.org/b v1.0.0\n)",
                      "exclude example.org/a v1.0.0", "exclude (\n\texample.org/a v1.0.0\n)",
                      "godebug rsa1024min=0", "tool example.org/a/cmd", "retract v1.0.0",
                      "toolchain go1.99.0", "ignore v1.0.0",
                      "require (\n\tignore ./a\n)", "require (\n\texample.org/a v1.0.0\n",
                      "require (\n)\nignore ./a", "// note\rignore ./a\nignore ./b",
                      'require "example.org/a" v1.0.0', "require (\n\tignore v1.0.0\n)",
                      "require (\n\texample.org/a v1.0.0\rexample.org/b v1.0.0\n)"):
            with self.subTest(added):
                self.write("go.mod", GOMOD + "\n" + added + "\n")
                self.commit()
                for task in ("T-001", "T-002", "T-007"):
                    self.assert_rejected(task, "plan: go.mod: added ")

    def test_the_module_and_go_lines_stay_as_on_base(self):
        for text in (GOMOD.replace("1.27.0", "1.21"), GOMOD.replace("/m", "/other"),
                     "module example.invalid/m\n"):
            with self.subTest(text):
                self.write("go.mod", text)
                self.commit()
                self.assert_rejected("T-002", "plan: go.mod: removed ")

    def test_a_removed_symlinked_or_unreadable_go_mod_is_rejected(self):
        (self.repo / "go.mod").unlink()
        self.commit()
        self.assert_rejected("T-002", "plan: go.mod: removed 'go 1.27.0'")
        (self.repo / "go.mod").symlink_to("internal/q/mod")
        self.commit()
        self.assert_rejected("T-002", "plan: go.mod: not a readable UTF-8 regular file")
        (self.repo / "go.mod").unlink()
        (self.repo / "go.mod").write_bytes(GOMOD.encode() + b"// \xff\n")
        self.commit()
        self.assert_rejected("T-002", "plan: go.mod: not a readable UTF-8 regular file")

    def test_a_lead_task_may_change_any_directive(self):
        self.write("go.mod", GOMOD.replace("1.27.0", "1.28.0") + "\nignore ./a\n")
        self.write("internal/q/go.mod", GOMOD)
        self.commit()
        self.assert_accepted("T-006")

    def test_go_mod_is_compared_with_the_fork_point(self):
        # A lead change that lands on main after the branch forked is not this change's.
        self.git("checkout", "-q", "-b", "task")
        self.write("internal/q/a.go", "package q\n")
        self.commit()
        self.git("checkout", "-q", "main")
        self.write("go.mod", GOMOD.replace("1.27.0", "1.28.0"))
        self.commit()
        self.git("update-ref", "refs/remotes/origin/main", "HEAD")
        self.git("checkout", "-q", "task")
        self.assert_accepted("T-002")

    def test_a_nested_go_mod_is_rejected(self):
        self.write("internal/q/go.mod", GOMOD)
        self.commit()
        for task in ("T-001", "T-002", "T-007"):
            self.assert_rejected(task, "plan: internal/q/go.mod: a nested go.mod hides")

    def test_a_file_entry_covers_only_that_file(self):
        self.write("go.sumx/a.go", "package a\n")
        self.write("go.mod.orig", "x\n")
        self.write("internal/q/deep/a.go", "package deep\n")
        self.commit()
        out = self.changes("T-002")
        self.assertEqual(out.returncode, 1, out.stdout)
        self.assertEqual(out.stderr.splitlines(), [
            "plan: go.mod.orig: outside the paths of T-002",
            "plan: go.sumx/a.go: outside the paths of T-002"])

    def test_a_tasks_own_unit_spec_is_within_its_change(self):
        # Added, changed, then removed, for every role.
        for text in ('task = "T-002"\n', 'task = "T-002" # again\n', None):
            with self.subTest(text):
                for task in ("T-001", "T-002", "T-006", "T-007"):
                    if text is None:
                        (self.repo / f"docs/units/{task}.toml").unlink()
                    else:
                        self.write(f"docs/units/{task}.toml", text)
                    self.commit()
                    self.assert_accepted(task)
                    self.git("update-ref", "refs/remotes/origin/main", "HEAD")

    def test_no_other_file_under_docs_units_is(self):
        paths = ["docs/units/T-001.toml", "docs/units/T-002.toml.orig", "docs/units/T-002.json",
                 "docs/units/T-002", "docs/units/t-002.toml", "docs/units/T-002/a.toml",
                 "docs/units/sub/T-002.toml", "docs/T-002.toml", "units/T-002.toml",
                 "x/docs/units/T-002.toml"]
        for path in paths:
            with self.subTest(path):
                self.git("checkout", "-q", "-B", "task", "origin/main")
                self.write(path, "x\n")
                self.commit()
                self.assert_rejected("T-002", f"plan: {path}: outside the paths of T-002")

    def test_a_unit_spec_that_is_not_a_regular_file_is_rejected(self):
        spec = self.repo / "docs/units/T-002.toml"
        spec.parent.mkdir(parents=True)
        spec.symlink_to("../../tasks/tasks.toml")
        self.commit()
        self.assert_rejected("T-002", "plan: docs/units/T-002.toml: the unit spec must be a regular file")
        spec.unlink()
        self.git("add", "-A")
        head = self.git("rev-parse", "HEAD").strip()
        # A submodule entry, which needs no submodule to be committed.
        self.git("update-index", "--add", "--cacheinfo", f"160000,{head},docs/units/T-002.toml")
        self.git("commit", "-q", "-m", "a submodule")
        self.assert_rejected("T-002", "plan: docs/units/T-002.toml: the unit spec must be a regular file")

    def test_an_unreadable_head_does_not_pass_a_unit_spec(self):
        self.write("docs/units/T-002.toml", "x\n")
        self.commit()
        self.assert_accepted("T-002")
        self.assertNotEqual(self.plan("changes", "T-002", "origin/gone").returncode, 0)

    def test_a_rename_into_the_tasks_paths_shows_where_it_came_from(self):
        self.git("config", "diff.renames", "true")
        (self.repo / "internal/q").mkdir(parents=True)
        self.git("mv", "tools/plan.py", "internal/q/plan.txt")
        self.git("commit", "-q", "-m", "move")
        shutil.copy(PLAN, self.repo / "tools/plan.py")
        self.assert_rejected("T-002", "plan: tools/plan.py: outside the paths of T-002")


if __name__ == "__main__":
    unittest.main()
