"""Offline scope checks using real commits in a temporary repository."""
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest


def task(tid, role, paths, deps=()):
    return (f'\n[[task]]\nid = "{tid}"\ntitle = "Example"\nrole = "{role}"\n'
            f'depends = {list(deps)!r}\npaths = {paths!r}\nacceptance = []\ndone = "Verified"\n')


BASE = ('protected = ["tasks/", "tools/"]\n'
        + task("T-008", "lead", ["README.md"])
        + "".join(task(tid, "lead", ["doc/"]) for tid in
                  ("T-011", "T-041", "T-120", "T-140", "T-231", "T-202", "T-220",
                   "T-271", "T-155", "T-263")))
APPEND = (
    task("T-272", "lead", ["internal/crypto/mtls/", "tests/acceptance/netkit/",
                           "tests/acceptance/at14_test.go", "tests/acceptance/control_test.go",
                           "tests/acceptance/gateway_test.go", "tests/acceptance/promotion_test.go",
                           "tests/acceptance/receiver_test.go", "tests/soak/world_test.go",
                           "tests/end-to-end/bench_test.go", "deploy/podman/appliance.py",
                           "deploy/podman/tests/test_appliance.py"], ["T-011", "T-041", "T-120", "T-140"])
    + task("T-274", "lead", [".paseo/plugins/playbooks/", "docs/PROCESS.md", "Makefile"], ["T-231"])
    + task("T-275", "tests", ["tests/gate-selftest/"], ["T-202", "T-220", "T-271"])
    + task("T-277", "infra", ["deploy/release/"], ["T-120", "T-155", "T-263"])
)


class Roadmap(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.repo = Path(tmp.name)
        self.env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        self.env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull,
                        GIT_AUTHOR_NAME="test", GIT_AUTHOR_EMAIL="test@invalid",
                        GIT_COMMITTER_NAME="test", GIT_COMMITTER_EMAIL="test@invalid")
        for directory in ("tools", "tasks", "acceptance"):
            (self.repo / directory).mkdir()
        shutil.copy(Path(__file__).with_name("plan.py"), self.repo / "tools")
        (self.repo / "acceptance/matrix.toml").write_text("")
        self.plan = self.repo / "tasks/tasks.toml"
        self.plan.write_text(BASE)
        self.git("init", "-q")
        self.commit()
        self.git("tag", "base")

    def git(self, *args):
        subprocess.run(["git", *args], cwd=self.repo, env=self.env, check=True, capture_output=True)

    def commit(self):
        self.git("add", "-A")
        self.git("commit", "-qm", "fixture")

    def scope(self, ok, tid="T-008"):
        result = subprocess.run([sys.executable, "-I", "tools/plan.py", "changes", tid, "base"],
                                cwd=self.repo, env=self.env, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0 if ok else 1, result.stdout + result.stderr)
        self.assertNotIn("Traceback", result.stderr)

    def test_plan_only(self):
        self.plan.write_text(BASE + APPEND)
        self.commit()
        self.scope(True)
        self.scope(False, "T-011")
        self.plan.write_text(BASE)
        self.scope(False)

    def test_batch_cannot_be_reused(self):
        self.plan.write_text(BASE + APPEND)
        self.commit()
        self.git("tag", "-f", "base")
        self.plan.write_text(BASE + APPEND + APPEND)
        self.commit()
        self.scope(False)

    def test_requires_lead_at_base(self):
        base = BASE.replace('role = "lead"', 'role = "human"', 1)
        self.plan.write_text(base)
        self.commit()
        self.git("tag", "-f", "base")
        self.plan.write_text(base + APPEND)
        self.commit()
        self.scope(False)

    def test_existing_scope_and_mixed_change(self):
        (self.repo / "README.md").write_text("docs")
        self.commit()
        self.scope(True)
        self.plan.write_text(BASE + APPEND)
        self.commit()
        self.scope(False)

    def test_changed_plan(self):
        for name, text in {
            "prefix bytes": "\n" + BASE + APPEND,
            "protections": BASE.replace('"tools/"', '"other/"') + APPEND,
            "self grant": BASE.replace("README.md", "tasks/tasks.toml") + APPEND,
            "extend last table": BASE + "extra = true\n" + APPEND,
            "unexpected id": BASE + APPEND.replace("T-272", "T-273"),
            "missing": BASE + APPEND.split('id = "T-277"')[0].rsplit("[[task]]", 1)[0],
            "extra": BASE + APPEND + task("T-278", "lead", ["tools/"]),
            "path": BASE + APPEND.replace("Makefile", "tools/"),
            "role": BASE + APPEND.replace('"infra"', '"lead"'),
            "dependency": BASE + APPEND.replace("T-271", "T-011"),
            "acceptance": BASE + APPEND.replace("acceptance = []", 'acceptance = ["AT-01"]'),
            "unknown field": BASE + APPEND + "extra = true\n",
            "repeat": BASE + APPEND + APPEND,
        }.items():
            with self.subTest(name=name):
                self.plan.write_text(text)
                self.commit()
                self.scope(False)

    def test_file_type(self):
        self.plan.write_text(BASE + APPEND)
        self.plan.chmod(0o755)
        self.commit()
        self.scope(False)
        self.plan.unlink()
        self.plan.symlink_to("../README.md")
        self.commit()
        self.scope(False)


if __name__ == "__main__":
    unittest.main()
