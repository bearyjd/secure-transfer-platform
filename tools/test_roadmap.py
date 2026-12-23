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
    base_text = BASE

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
        self.plan.write_text(self.base_text)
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


BASE_2 = BASE + "".join(task(tid, "lead", ["doc/"]) for tid in ("T-040", "T-042", "T-269"))
T273 = task("T-273", "tests", ["tests/acceptance/"], ["T-040", "T-041", "T-042"])
T276 = task("T-276", "infra", ["THIRD-PARTY-NOTICES.md", "deploy/podman/Containerfile",
                               "deploy/podman/Containerfile.containerignore", "deploy/podman/README.md",
                               "deploy/podman/tests/test_notices.py", "CHANGELOG.md", "docs/ROADMAP.md"],
            ["T-120", "T-269"])


class SecondBatch(unittest.TestCase):
    base_text = BASE_2
    setUp = Roadmap.setUp
    git = Roadmap.git
    commit = Roadmap.commit
    scope = Roadmap.scope

    def write(self, text):
        self.plan.write_text(text)
        self.commit()

    def test_accepted_as_a_standalone_t008_change(self):
        self.write(BASE_2 + T273 + T276)
        self.scope(True)
        for tid in ("T-003", "T-273", "T-276"):
            self.scope(False, tid)

    def test_refused(self):
        batch = T273 + T276
        for name, text in {
            "another id": BASE_2 + batch.replace('"T-276"', '"T-278"'),
            "tests role": BASE_2 + T273.replace('"tests"', '"lead"') + T276,
            "infra role": BASE_2 + T273 + T276.replace('"infra"', '"lead"'),
            "tests depends": BASE_2 + T273.replace("'T-042'", "'T-269'") + T276,
            "infra depends": BASE_2 + T273 + T276.replace("'T-269'", "'T-040'"),
            "tests path": BASE_2 + T273.replace("tests/acceptance/", "tests/") + T276,
            "infra path": BASE_2 + T273 + T276.replace("docs/ROADMAP.md", "tools/"),
            "added path": BASE_2 + T273 + T276.replace("'docs/ROADMAP.md'", "'docs/ROADMAP.md', 'Makefile'"),
            "first missing": BASE_2 + T276,
            "second missing": BASE_2 + T273,
            "order": BASE_2 + T276 + T273,
            "extra entry": BASE_2 + batch + task("T-278", "lead", ["tools/"]),
            "two batches": BASE_2 + APPEND + batch,
            "acceptance": BASE_2 + batch.replace("acceptance = []", 'acceptance = ["AT-01"]'),
            "unknown field": BASE_2 + batch + "extra = true\n",
            "existing task": BASE_2.replace("README.md", "tools/") + batch,
            "protections": BASE_2.replace('"tools/"', '"other/"') + batch,
        }.items():
            with self.subTest(name=name):
                self.write(text)
                self.scope(False)

    def test_no_other_file(self):
        (self.repo / "README.md").write_text("otherwise allowed")
        self.write(BASE_2 + T273 + T276)
        self.scope(False)

    def test_no_replay(self):
        self.write(BASE_2 + T273 + T276)
        self.git("tag", "-f", "base")
        self.write(BASE_2 + T273 + T276 + T273 + T276)
        self.scope(False)


T278 = task("T-278", "lead", ["clapet/sim/egress.c", "clapet/tests/test_egress.c", "clapet/Makefile",
                              "clapet/docs/CDS-INTEGRATION.md"], ["T-120"])
T279 = task("T-279", "implementer", [
    "cmd/control/", "cmd/gateway/", "cmd/opener/", "cmd/promotion/", "cmd/receiver/", "cmd/source/",
    "cmd/transferctl/", "internal/audit/", "internal/authorization/check/", "internal/fileio/",
    "internal/routing/", "internal/storage/", "deploy/podman/demotool/", "docs/CODEMAP.md",
    "docs/requests/T-011.md", "docs/reviews/dossiers/crypto-mtls.md"], ["T-011", "T-120"])
T280 = task("T-280", "lead", ["clapet/sim/egress.c"], ["T-278"])
BATCH_3 = T278 + T279 + T280


class ThirdBatch(unittest.TestCase):
    base_text = BASE_2
    setUp = Roadmap.setUp
    git = Roadmap.git
    commit = Roadmap.commit
    scope = Roadmap.scope
    write = SecondBatch.write

    def test_accepted_as_a_standalone_t008_change(self):
        self.write(BASE_2 + BATCH_3)
        self.scope(True)
        for tid in ("T-003", "T-278", "T-279", "T-280"):
            self.scope(False, tid)

    def test_refused(self):
        for name, text in {
            "another id": BASE_2 + BATCH_3.replace('"T-280"', '"T-281"'),
            "first role": BASE_2 + T278.replace('"lead"', '"infra"') + T279 + T280,
            "second role": BASE_2 + T278 + T279.replace('"implementer"', '"lead"') + T280,
            "third role": BASE_2 + T278 + T279 + T280.replace('"lead"', '"infra"'),
            "first depends": BASE_2 + T278.replace("'T-120'", "'T-040'") + T279 + T280,
            "second depends": BASE_2 + T278 + T279.replace("'T-011', ", "") + T280,
            "third depends": BASE_2 + T278 + T279 + T280.replace("'T-278'", "'T-120'"),
            "wider first path": BASE_2 + T278.replace("clapet/sim/egress.c", "clapet/") + T279 + T280,
            "wider second path": BASE_2 + T278 + T279.replace("cmd/control/", "cmd/") + T280,
            "wider third path": BASE_2 + T278 + T279 + T280.replace("clapet/sim/egress.c", "clapet/sim/"),
            "added path": BASE_2 + T278 + T279.replace("'docs/CODEMAP.md'", "'docs/CODEMAP.md', 'internal/crypto/'") + T280,
            "missing path": BASE_2 + T278.replace("'clapet/Makefile', ", "") + T279 + T280,
            "only the first": BASE_2 + T278,
            "only the others": BASE_2 + T279 + T280,
            "order": BASE_2 + T278 + T280 + T279,
            "extra entry": BASE_2 + BATCH_3 + task("T-281", "lead", ["tools/"]),
            "two batches": BASE_2 + T273 + T276 + BATCH_3,
            "acceptance": BASE_2 + T278.replace("acceptance = []", 'acceptance = ["AT-01"]') + T279 + T280,
            "unknown field": BASE_2 + BATCH_3 + "extra = true\n",
            "existing task": BASE_2.replace("README.md", "tools/") + BATCH_3,
            "protections": BASE_2.replace('"tools/"', '"other/"') + BATCH_3,
        }.items():
            with self.subTest(name=name):
                self.assertNotEqual(text, BASE_2 + BATCH_3)
                self.write(text)
                self.scope(False)

    def test_no_other_file(self):
        (self.repo / "README.md").write_text("otherwise allowed")
        self.write(BASE_2 + BATCH_3)
        self.scope(False)

    def test_no_replay(self):
        self.write(BASE_2 + BATCH_3)
        self.git("tag", "-f", "base")
        self.write(BASE_2 + BATCH_3 + BATCH_3)
        self.scope(False)


if __name__ == "__main__":
    unittest.main()
