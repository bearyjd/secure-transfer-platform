#!/usr/bin/env python3
"""Tests of the scripts of the factory playbook: factory-plan and
factory-integrate.

    python3 -I .paseo/plugins/playbooks/tests/test_factory_scripts.py

Each test runs a script in a throwaway repository, with this repository's own
tools/plan.py and a plan of its own. A local bare repository stands in for
origin, and a stand-in for make records what it was asked and what the tree it
ran in held. Offline; no third-party packages. harness.test.ts, beside this
file, runs the playbook in the plugin's runtime.
"""
import contextlib
import importlib.machinery
import importlib.util
import json
import os
import pathlib
import random
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
import unittest.mock

PLAYBOOKS = pathlib.Path(__file__).resolve().parent.parent
PLAN_PY = PLAYBOOKS.parents[2] / "tools/plan.py"
sys.dont_write_bytecode = True

MAKE_STAND_IN = """#!/usr/bin/env python3
import json, os, pathlib, subprocess, sys
here = pathlib.Path.cwd()
tracked = subprocess.run(["git", "ls-files"], capture_output=True, text=True).stdout.split()
with open(os.environ["STAND_IN_LOG"], "a") as log:
    log.write(json.dumps({"args": sys.argv[1:], "cwd": str(here), "tracked": tracked,
                          "env": sorted(k for k in os.environ if k.startswith(("MAKE", "MFLAGS", "GNUMAKE")))}) + "\\n")
target = [a for a in sys.argv[1:] if a.startswith("verify")]
print("stand-in output of", *target)
sys.exit(2 if target and target[0] == os.environ.get("STAND_MAKE_FAILS") else 0)
"""

PROTECTED = ["acceptance/", "tasks/", "tools/", "scripts/", "Makefile", ".paseo/"]


def task(task_id, role="implementer", depends=(), paths=(), acceptance=()):
    letter = task_id.lower().replace("-", "")
    return {"id": task_id, "role": role, "depends": list(depends),
            "paths": list(paths) or [f"internal/{letter}/", "internal/shared.txt"], "acceptance": list(acceptance)}


# Two tasks to build, one for a person, one that waits on a dependency, and one
# that is a person's by its role.
TASKS = (task("T-020", acceptance=["AT-01"]), task("T-021"), task("T-022", "lead", paths=["docs/"]),
         task("T-030", depends=["T-020"], acceptance=["AT-02"]), task("T-040", "human"))
MATRIX = "".join(f'[[test]]\nid = "{i}"\nlevel = "L2"\ntask = "{t}"\n' for i, t in (("AT-01", "T-020"), ("AT-02", "T-030")))


def toml(tasks):
    text = f"protected = {json.dumps(PROTECTED)}\n"
    for t in tasks:
        text += "[[task]]\n" + "".join(f"{k} = {json.dumps(v)}\n" for k, v in t.items()) + 'title = "t"\ndone = "d"\n'
    return text


def load(name):
    path = PLAYBOOKS / "scripts" / name
    loader = importlib.machinery.SourceFileLoader(name.replace("-", "_"), str(path))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(module)
    return module


class Repo(unittest.TestCase):
    """A checkout of a small plan, its bare origin, and a second clone in which
    the commits of pull requests are made."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = pathlib.Path(tmp.name).resolve()
        self.repo, self.origin, self.author = self.tmp / "repo", self.tmp / "origin.git", self.tmp / "author"
        self.temporary = self.tmp / "temporary"
        self.temporary.mkdir()
        self.log = self.tmp / "calls.log"
        self.env = {k: v for k, v in os.environ.items()
                    if not k.startswith(("GIT_", "PLAYBOOK_", "MAKE")) and k not in ("MFLAGS", "GNUMAKEFLAGS")}
        self.env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL="/dev/null", GIT_AUTHOR_NAME="t",
                        GIT_AUTHOR_EMAIL="t@invalid", GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@invalid",
                        STAND_IN_LOG=str(self.log), TMPDIR=str(self.temporary))
        bin_ = self.tmp / "bin"
        bin_.mkdir()
        (bin_ / "make").write_text(MAKE_STAND_IN)
        (bin_ / "make").chmod(0o755)
        self.env["PATH"] = f"{bin_}{os.pathsep}{os.environ['PATH']}"
        shutil.copytree(PLAYBOOKS, self.repo / ".paseo/plugins/playbooks",
                        ignore=shutil.ignore_patterns("__pycache__", "node_modules", "tests"))
        self.write(self.repo, {"tools/plan.py": PLAN_PY.read_text(), "tasks/tasks.toml": toml(TASKS),
                               "acceptance/matrix.toml": MATRIX, "Makefile": "", "internal/shared.txt": "start\n"})
        self.git(self.tmp, "init", "-q", "--bare", "-b", "main", str(self.origin))
        self.git(self.repo, "init", "-q", "-b", "main")
        self.git(self.repo, "add", "-A")
        self.git(self.repo, "commit", "-q", "-m", "start")
        self.git(self.repo, "remote", "add", "origin", str(self.origin))
        self.git(self.repo, "push", "-q", "origin", "main")
        self.git(self.repo, "fetch", "-q", "origin")
        self.git(self.tmp, "clone", "-q", str(self.origin), str(self.author))

    def git(self, root, *args):
        return subprocess.run(["git", "-C", str(root), *args], check=True, capture_output=True, text=True,
                              env=self.env).stdout.strip()

    def write(self, root, files):
        for name, text in files.items():
            (root / name).parent.mkdir(parents=True, exist_ok=True)
            (root / name).write_text(text)

    def commit(self, files, message, branch):
        """A commit on top of origin's main, pushed to branch; returns its id."""
        self.git(self.author, "fetch", "-q", "origin")
        self.git(self.author, "checkout", "-q", "--detach", "origin/main")
        self.write(self.author, files)
        self.git(self.author, "add", "-A")
        self.git(self.author, "commit", "-q", "--allow-empty", "-m", message)
        if branch:
            self.git(self.author, "push", "-q", "origin", f"HEAD:refs/heads/{branch}")
        return self.git(self.author, "rev-parse", "HEAD")

    def pull_request(self, task_id, files=None, branch=None):
        letter = task_id.lower().replace("-", "")
        files = {f"internal/{letter}/code.go": f"package {letter}\n"} if files is None else files
        return self.commit(files, f"{task_id}: built", branch or f"pr/{task_id}")

    def on_main(self, files, message="decision: moved"):
        return self.commit(files, message, "main")

    def plan_of(self, *tasks):
        """The plan, on origin's main and in the checkout."""
        self.on_main({"tasks/tasks.toml": toml(tasks)}, "plan: changed")
        self.git(self.repo, "pull", "-q", "--ff-only", "origin", "main")

    def run_script(self, name, **env):
        return subprocess.run([sys.executable, "-I", str(self.repo / ".paseo/plugins/playbooks/scripts" / name)],
                              cwd=self.repo, env={**self.env, **env}, capture_output=True, text=True)

    def calls(self):
        return [json.loads(line) for line in self.log.read_text().splitlines()] if self.log.exists() else []

    def made(self):
        return [[a for a in c["args"] if a.startswith(("verify", "IDS="))] for c in self.calls()]

    def report(self, out):
        self.assertEqual(out.returncode, 0, out.stdout + out.stderr)
        line = out.stdout.rstrip("\n").split("\n")[-1]
        self.assertLessEqual(len(line), 3800)
        return json.loads(line)

    def refused(self, out, said):
        """The step failed: status 1, why on stderr, and no report line."""
        self.assertEqual(out.returncode, 1, out.stdout + out.stderr)
        self.assertIn(said, out.stderr)
        self.assertFalse([line for line in out.stdout.splitlines() if line.startswith("{")], out.stdout)

    def state(self):
        """Everything a script could have changed in the checkout or on origin,
        but the remote-tracking refs a fetch moves."""
        return (self.git(self.repo, "rev-parse", "HEAD"), self.git(self.repo, "status", "--porcelain", "--ignored"),
                self.git(self.repo, "worktree", "list"),
                self.git(self.repo, "for-each-ref", "refs/heads", "refs/tags"),
                self.git(self.origin, "for-each-ref"))


class Plan(Repo):
    def plan(self):
        return self.run_script("factory-plan")

    def test_lists_the_ready_tasks_it_builds_and_names_the_ones_it_leaves(self):
        before = self.state()
        said = self.report(self.plan())
        self.assertEqual(said["outcome"], "ready")
        self.assertEqual(said["outputs"], {"items": [{"id": "T-020"}, {"id": "T-021"}], "left": "T-022 (lead)"})
        self.assertEqual(self.state(), before)
        self.assertEqual(self.calls(), [])

    def test_a_task_merged_on_origin_since_the_checkout_is_done_and_frees_its_dependants(self):
        self.on_main({"internal/t020/code.go": "package t020\n"}, "T-020: built (#1)")
        said = self.report(self.plan())
        self.assertEqual(said["outputs"]["items"], [{"id": "T-021"}, {"id": "T-030"}])

    def test_builds_an_implementer_task_of_documents_and_says_it_has_no_go(self):
        self.plan_of(task("T-020"), task("T-025", paths=["docs/guide/", "docs/NOTE.md"]))
        said = self.report(self.plan())
        self.assertEqual(said["outcome"], "ready")
        self.assertEqual(said["outputs"], {"items": [{"id": "T-020"}, {"id": "T-025"}], "left": "none"})
        self.assertTrue(said["summary"].endswith("; without a Go package: T-025"), said["summary"])

    def test_leaves_a_lead_task_of_the_makefile_for_a_person_and_says_it_has_no_go(self):
        self.plan_of(task("T-020"), task("T-026", "lead", paths=["Makefile"]))
        said = self.report(self.plan())
        self.assertEqual(said["outputs"], {"items": [{"id": "T-020"}], "left": "T-026 (lead)"})
        self.assertTrue(said["summary"].endswith("; without a Go package: T-026"), said["summary"])

    def test_refuses_a_plan_in_which_an_implementer_claims_a_protected_path(self):
        # Ready or not: such a plan is not one tools/plan.py check accepts.
        for paths, depends in ((["Makefile"], []), (["docs/NOTE.md", "Makefile"], []), (["tools/x/"], []),
                               ([".paseo/plugins/"], []), (["Makefile"], ["T-020"])):
            with self.subTest(paths=paths, depends=depends):
                self.setUp()
                self.plan_of(task("T-020"), task("T-025", depends=depends, paths=paths))
                self.refused(self.plan(), f"claim protected paths: T-025 ({paths[-1]})")

    def test_the_wave_starts_the_playbook_that_takes_the_route(self):
        text = (PLAYBOOKS / "factory.yaml").read_text()
        self.assertEqual(re.findall(r"(?m)^      playbook: (\S+)$", text), ["route_task"])

    def test_says_when_only_tasks_it_does_not_build_are_ready(self):
        self.plan_of(task("T-022", "lead", paths=["docs/"]), task("T-023", "infra", paths=["deploy/"]),
                     task("T-024", "tests", paths=["tests/"]))
        said = self.report(self.plan())
        self.assertEqual(said["outcome"], "none_buildable")
        self.assertEqual(said["outputs"], {"items": [], "left": "T-022 (lead), T-023 (infra), T-024 (tests)"})

    def test_says_when_nothing_is_ready(self):
        self.plan_of(task("T-040", "human"))
        said = self.report(self.plan())
        self.assertEqual(said["outcome"], "nothing_ready")
        self.assertEqual(said["outputs"], {"items": [], "left": "none"})

    def test_refuses_when_origin_moved_what_was_judged_or_what_the_plan_is_read_from(self):
        for path in ("tasks/tasks.toml", "acceptance/matrix.toml", "tools/plan.py", "tools/new.py",
                     "scripts/gate.sh", "Makefile", ".paseo/plugins/playbooks/task.yaml", "deploy/dev/image",
                     "go.work", "tests/gate-selftest/cases.toml"):
            with self.subTest(path=path):
                self.setUp()
                self.on_main({path: "moved\n"})
                self.refused(self.plan(), path)

    def test_goes_on_when_origin_moved_only_product_files(self):
        self.on_main({"internal/other/code.go": "package other\n", "docs/NOTE.md": "n\n", "go.mod": "module x\n"})
        self.assertEqual(self.report(self.plan())["outcome"], "ready")

    def test_refuses_a_checkout_whose_judged_files_were_changed(self):
        for path in ("tasks/tasks.toml", "tools/plan.py", ".paseo/plugins/playbooks/task.yaml"):
            with self.subTest(path=path):
                self.setUp()
                with open(self.repo / path, "a") as f:
                    f.write("\n# changed\n")
                self.refused(self.plan(), path)

    def test_refuses_when_origin_cannot_be_fetched(self):
        self.git(self.repo, "remote", "set-url", "origin", str(self.tmp / "no-origin.git"))
        self.refused(self.plan(), "no-origin")

    def test_refuses_a_second_makefile(self):
        (self.repo / "GNUmakefile").write_text("")
        self.refused(self.plan(), "GNUmakefile")

    def test_refuses_an_answer_of_the_plan_it_does_not_understand(self):
        line = "T-020  implementer  t"
        for printed, status, why in (
                ("plan: something else", 0, "not understood"), (f"{line}\nT-021 implementer t", 0, "not understood"),
                (f"{line}\n{line}", 0, "not understood"), ("T-020  human        t", 0, "not understood"),
                ("T-20  implementer  t", 0, "not understood"), (line, 1, "failed with status 1")):
            with self.subTest(printed=printed, status=status):
                self.setUp()
                stand_in = f"import sys\nprint({printed!r})\nsys.exit({status})\n"
                self.on_main({"tools/plan.py": stand_in}, "plan: changed")
                self.git(self.repo, "pull", "-q", "--ff-only", "origin", "main")
                self.refused(self.plan(), why)


class Integrate(Repo):
    def entry(self, task_id, commit=None, url=True, outcome="completed", **more):
        found = {"key": task_id, "runId": "run_x", "outcome": outcome, **more}
        if commit is not None:
            found["output_commit"] = commit
        if url:
            found["output_pr_url"] = f"https://example.invalid/pr/{task_id}"
        return found

    def integrate(self, results, items=None, left="none", **env):
        items = [{"id": r["key"]} for r in results] if items is None else items
        return self.run_script("factory-integrate", PLAYBOOK_INPUT_ITEMS=json.dumps(items),
                               PLAYBOOK_INPUT_RESULTS=json.dumps(results), PLAYBOOK_INPUT_LEFT=left, **env)

    def both(self):
        return [self.entry(t, self.pull_request(t)) for t in ("T-020", "T-021")]

    def judged(self, out, outcome, *said):
        report = self.report(out)
        reason = report["outputs"]["reason"]
        self.assertEqual(report["outcome"], outcome, reason)
        for text in said:
            self.assertIn(text, reason)
        # The temporary clone is removed.
        self.assertEqual(list(self.temporary.iterdir()), [])
        return reason

    def test_merges_every_commit_and_runs_the_checks_on_the_merged_tree(self):
        results = self.both()
        before = self.state()
        self.judged(self.integrate(results, MAKEFLAGS="-n"), "integrated", "T-020 at ", "T-021 at ", "AT-01",
                    "https://example.invalid/pr/T-021", "Without a pull request: none")
        self.assertEqual(self.made(), [["verify"], ["verify-acceptance", "IDS=AT-01"]])
        for call in self.calls():
            self.assertLessEqual({"internal/t020/code.go", "internal/t021/code.go"}, set(call["tracked"]))
            self.assertTrue(pathlib.Path(call["cwd"]).is_relative_to(self.temporary))
            self.assertEqual(call["env"], [])
            self.assertEqual(call["args"][:3], ["-r", "-f", "Makefile"])
        self.assertEqual(self.state(), before)

    def test_merges_onto_main_as_it_is_now(self):
        results = self.both()
        self.on_main({"internal/later/code.go": "package later\n"})
        self.judged(self.integrate(results), "integrated")
        self.assertIn("internal/later/code.go", self.calls()[0]["tracked"])

    def test_requires_no_acceptance_run_when_no_id_is_required(self):
        self.judged(self.integrate([self.entry("T-021", self.pull_request("T-021"))]), "integrated")
        self.assertEqual(self.made(), [["verify"]])

    def test_requires_the_ids_of_every_task_of_the_wave(self):
        # Each task owns an id that the other does not.
        self.plan_of(task("T-020", acceptance=["AT-01"]), task("T-021", acceptance=["AT-02"]))
        self.on_main({"acceptance/matrix.toml": MATRIX.replace("T-030", "T-021")})
        self.judged(self.integrate(self.both()), "integrated", "verify-acceptance for AT-01 AT-02 passed")
        self.assertEqual(self.made(), [["verify"], ["verify-acceptance", "IDS=AT-01 AT-02"]])

    def test_gives_no_judgement_when_the_required_ids_cannot_be_read(self):
        # origin/main's plan.py, but for what it answers to "required" about one
        # task. A failure that printed nothing is not "no ids".
        for failing, printed, status in (
                ("T-020", "", 1), ("T-021", "", 1), ("T-020", "AT-01", 1),
                ("T-020", "plan: no ids", 0), ("T-021", "AT-01 AT-1", 0)):
            with self.subTest(failing=failing, printed=printed, status=status):
                self.setUp()
                results = self.both()
                stand_in = (f"import sys\nif sys.argv[1:] == ['required', {failing!r}]:\n"
                            f"    print({printed!r})\n    sys.exit({status})\n")
                self.on_main({"tools/plan.py": stand_in + PLAN_PY.read_text()}, "plan: changed")
                self.refused(self.integrate(results), f"plan.py required {failing} gave no list of ids")
                self.assertEqual(self.calls(), [])
                self.assertEqual(list(self.temporary.iterdir()), [])

    def test_lets_a_task_add_its_request_and_its_unit_spec(self):
        commit = self.pull_request("T-021", {"docs/requests/T-021.md": "r\n", "docs/units/T-021.toml": "u\n"})
        self.judged(self.integrate([self.entry("T-021", commit)]), "integrated")

    def test_is_incomplete_when_a_ready_task_was_left_out(self):
        self.judged(self.integrate(self.both(), left="T-022 (lead)"), "incomplete", "T-022 (lead)", "passed")
        self.assertEqual(len(self.calls()), 2)

    def test_is_incomplete_when_a_task_has_no_pull_request_and_checks_the_others(self):
        good = self.entry("T-020", self.pull_request("T-020"))
        commit = self.pull_request("T-021")
        for other, why in (
                (self.entry("T-021", commit, url=False), "reported no pull request"),
                (self.entry("T-021", url=False), "reported no pull request"),
                (self.entry("T-021", commit, url=False, output_pr_url="  "), "reported no pull request"),
                (self.entry("T-021", commit, outcome="failed", error="boom"), "its run was failed: boom"),
                (self.entry("T-021", commit, outcome="canceled"), "its run was canceled"),
                (self.entry("T-021", url=False, outcome="not_started"), "its run was not_started"),
                (self.entry("T-021"), "gave no commit"),
                (self.entry("T-021", commit[:12]), "gave no commit"),
                (self.entry("T-021", "HEAD"), "gave no commit"),
                (self.entry("T-021", f"{commit}\n"), "gave no commit")):
            with self.subTest(other=other):
                self.log.unlink(missing_ok=True)
                self.judged(self.integrate([good, other]), "incomplete", f"T-021: ", why)
                self.assertEqual(self.made(), [["verify"], ["verify-acceptance", "IDS=AT-01"]])
                self.assertNotIn("internal/t021/code.go", self.calls()[0]["tracked"])

    def without_go(self, task_id, commit):
        """The result of a run that took the route without Go."""
        return self.entry(task_id, url=False, output_without_go_commit=commit,
                          output_without_go_pr_url=f"https://example.invalid/pr/{task_id}")

    def test_takes_the_commit_of_either_route(self):
        results = [self.entry("T-020", self.pull_request("T-020")),
                   self.without_go("T-021", self.pull_request("T-021"))]
        self.judged(self.integrate(results), "integrated", "https://example.invalid/pr/T-021")
        self.assertLessEqual({"internal/t020/code.go", "internal/t021/code.go"}, set(self.calls()[0]["tracked"]))

    def test_takes_no_commit_from_a_run_that_does_not_say_which_one_is_its_pull_requests(self):
        commit = self.pull_request("T-021")
        both = {**self.entry("T-021", commit), **self.without_go("T-021", commit)}
        crossed = self.entry("T-021", commit, url=False, output_without_go_pr_url="https://example.invalid/pr/1")
        for entry, why in ((both, "on both routes"), (crossed, "gave no commit")):
            with self.subTest(why=why):
                self.judged(self.integrate([entry]), "incomplete", "T-021: ", why)
        self.assertEqual(self.calls(), [])

    def test_checks_nothing_and_says_so_when_there_is_no_pull_request(self):
        results = [self.entry(t, url=False) for t in ("T-020", "T-021")]
        self.judged(self.integrate(results), "incomplete", "nothing to check")
        self.assertEqual(self.calls(), [])

    def test_does_not_merge_a_task_already_on_main_but_still_requires_its_ids(self):
        commit = self.pull_request("T-020")
        self.on_main({"internal/t020/code.go": "package t020 // squashed\n"}, "T-020: built (#1)")
        self.git(self.author, "push", "-q", "origin", ":refs/heads/pr/T-020")
        self.judged(self.integrate([self.entry("T-020", commit)]), "integrated", "already on origin/main: T-020",
                    "with nothing merged")
        self.assertEqual(self.made(), [["verify"], ["verify-acceptance", "IDS=AT-01"]])

    def broken(self, results, *said, make=()):
        before = self.state()
        reason = self.judged(self.integrate(results), "broken", "Not to be merged as they are", *said)
        self.assertEqual(self.made(), list(make))
        self.assertEqual(self.state(), before)
        return reason

    def test_is_broken_when_origin_does_not_hold_the_commit(self):
        unpushed = self.commit({"internal/t020/code.go": "package t020\n"}, "T-020: built", None)
        self.broken([self.entry("T-020", unpushed)], "origin does not hold its commit")
        self.broken([self.entry("T-020", "0" * 40)], "origin does not hold its commit")

    def test_is_broken_when_no_branch_has_the_commit_as_its_head(self):
        commit = self.pull_request("T-020")
        self.git(self.author, "commit", "-q", "--allow-empty", "-m", "T-020: more, not gated")
        self.git(self.author, "push", "-q", "origin", "HEAD:refs/heads/pr/T-020")
        self.broken([self.entry("T-020", commit)], "no branch on origin has its commit")

    def test_does_not_take_the_head_of_main_for_a_pull_request(self):
        head = self.git(self.origin, "rev-parse", "main")
        self.broken([self.entry("T-020", head)], "no branch on origin has its commit")

    def test_is_broken_and_runs_nothing_when_a_commit_changes_what_it_may_not(self):
        good = self.entry("T-021", self.pull_request("T-021"))
        for path in ("Makefile", "tools/plan.py", "tasks/tasks.toml", "scripts/gate.sh", ".paseo/x",
                     "internal/t021/other.go", "go.mod", "GNUmakefile"):
            with self.subTest(path=path):
                text = "import sys\nsys.exit(0)\n" if path == "tools/plan.py" else "changed\n"
                bad = self.entry("T-020", self.pull_request("T-020", {path: text}, f"pr/{path.replace('.', '_')}"))
                self.broken([bad, good], "T-020: ", "changes what the task may not", path)

    def test_reports_every_commit_that_may_not_be_merged(self):
        results = [self.entry("T-020", self.pull_request("T-020", {"Makefile": "x\n"})), self.entry("T-021", "1" * 40)]
        self.broken(results, "T-020: ", "T-021: origin does not hold")

    def test_is_broken_when_two_commits_conflict(self):
        results = [self.entry(t, self.pull_request(t, {"internal/shared.txt": f"{t}\n"})) for t in ("T-020", "T-021")]
        reason = self.broken(results, "T-021: its commit", "conflicts", "internal/shared.txt")
        self.assertNotIn("T-020: its commit", reason)

    def test_is_broken_when_a_commit_conflicts_with_main(self):
        commit = self.pull_request("T-020", {"internal/shared.txt": "task\n"})
        self.on_main({"internal/shared.txt": "main\n"})
        self.broken([self.entry("T-020", commit)], "T-020: its commit", "internal/shared.txt")

    def test_is_broken_when_a_check_of_the_merged_tree_fails(self):
        results = self.both()
        for target, made in (("verify", [["verify"]]),
                             ("verify-acceptance", [["verify"], ["verify-acceptance", "IDS=AT-01"]])):
            with self.subTest(target=target):
                self.log.unlink(missing_ok=True)
                self.judged(self.integrate(results, STAND_MAKE_FAILS=target), "broken",
                            f"make {target} on the merged tree failed (status 2)", "stand-in output")
                self.assertEqual(self.made(), made)

    def test_a_long_report_fits_and_starts_with_what_is_broken(self):
        tasks = [task(f"T-{n}") for n in range(100, 140)]
        self.plan_of(*tasks)
        results = [self.entry(t["id"], url=False, outcome="failed", error="é \"x\"\n" * 40) for t in tasks]
        results[0] = self.entry("T-100", "2" * 40, output_pr_url="u" * 3000)
        reason = self.judged(self.integrate(results), "broken", "T-100: origin does not hold")
        self.assertTrue(reason.startswith("Not to be merged"))
        self.assertIn("characters cut", reason)

    def test_gives_no_judgement_on_inputs_it_does_not_understand(self):
        ok = [self.entry("T-020", url=False)]
        item = [{"id": "T-020"}]
        for items, results, why in (
                ([], ok, "ITEMS"), ([{"id": "T-20"}], ok, "ITEMS"), (item * 2, ok, "ITEMS"),
                ([{"id": 20}], ok, "ITEMS"), (["T-020"], ok, "ITEMS"), ({"id": "T-020"}, ok, "ITEMS"),
                # What the plugin gives when the list is too long to keep.
                (item, [], "no result for T-020"),
                (item + [{"id": "T-021"}], ok, "no result for T-021"),
                (item, ok * 2, "not understood"), (item, ok + [self.entry("T-021")], "not understood"),
                (item, [self.entry("T-020", outcome="success")], "not understood"),
                (item, [{"outcome": "completed"}], "not understood"), (item, ["T-020"], "RESULTS"),
                (item, "x", "RESULTS")):
            with self.subTest(items=items, results=results):
                self.refused(self.integrate(results, items=items), why)
        for name in ("PLAYBOOK_INPUT_ITEMS", "PLAYBOOK_INPUT_RESULTS"):
            for text in ("", "{", "[" * 100000):
                with self.subTest(name=name, text=text[:3]):
                    env = {"PLAYBOOK_INPUT_ITEMS": json.dumps(item), "PLAYBOOK_INPUT_RESULTS": json.dumps(ok),
                           "PLAYBOOK_INPUT_LEFT": "none", name: text}
                    self.refused(self.run_script("factory-integrate", **env), name)
        self.refused(self.integrate(ok, left=""), "LEFT")
        self.assertEqual(self.calls(), [])

    def test_gives_no_judgement_when_origin_cannot_be_cloned(self):
        commit = self.pull_request("T-020")
        self.git(self.repo, "remote", "set-url", "origin", str(self.tmp / "no-origin.git"))
        self.refused(self.integrate([self.entry("T-020", commit)]), "no-origin")
        self.assertEqual(list(self.temporary.iterdir()), [])

    def test_gives_no_judgement_when_its_temporary_directory_is_in_the_checkout(self):
        commit = self.pull_request("T-020")
        (self.repo / "tmp").mkdir()
        self.refused(self.integrate([self.entry("T-020", commit)], TMPDIR=str(self.repo / "tmp")), "inside")
        self.assertEqual(list((self.repo / "tmp").iterdir()), [])


class Results(unittest.TestCase):
    """The parser of what the child runs gave, on seeded random input: it
    refuses, or it has one result for each task and takes for a pull request
    only a completed run with an address and a full commit id."""

    def test_random_results(self):
        script = load("factory-integrate")
        random_ = random.Random(231)
        good = "a" * 40
        values = {"key": ["T-020", "T-021", "T-022", "", 1, None],
                  "outcome": ["completed", "failed", "canceled", "not_started", "success", "", None],
                  "output_commit": [good, "b" * 64, "a" * 39, "A" * 40, "HEAD", "", 1, None, good + " "],
                  "output_pr_url": ["https://example.invalid/1", "", " ", 1, None], "error": ["e", 1, None]}
        items = json.dumps([{"id": "T-020"}, {"id": "T-021"}])
        refused = accepted = 0
        for _ in range(4000):
            results = []
            for key in random_.sample(["T-020", "T-021", "T-022"], random_.choice([1, 2, 2, 2, 3])):
                entry = {name: random_.choice(found) for name, found in values.items() if random_.random() < 0.7}
                if random_.random() < 0.8:
                    entry["key"] = key
                    entry["outcome"] = random_.choice(values["outcome"][:4])
                results.append(entry)
            with unittest.mock.patch.dict(os.environ, {"PLAYBOOK_INPUT_ITEMS": items,
                                                       "PLAYBOOK_INPUT_RESULTS": json.dumps(results)}):
                with contextlib.suppress(script.lib.Refused):
                    tasks, found = script.wave()
                    self.assertEqual((tasks, sorted(found)), (["T-020", "T-021"], tasks))
                    for t in tasks:
                        commit, url, why = script.published(found[t])
                        if why is None:
                            self.assertEqual(found[t]["outcome"], "completed")
                            self.assertRegex(commit, r"\A([0-9a-f]{40}|[0-9a-f]{64})\Z")
                            self.assertTrue(url.strip())
                        else:
                            self.assertEqual((commit, url), (None, None))
                    accepted += 1
                    continue
                refused += 1
        self.assertGreater(accepted, 300)
        self.assertGreater(refused, 300)


if __name__ == "__main__":
    unittest.main()
