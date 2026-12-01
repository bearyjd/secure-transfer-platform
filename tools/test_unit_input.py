#!/usr/bin/env python3
"""Tests of scripts/unit-input.py and of the recipes of make unit-check and
make next-unit, on the host and in the container.

    python3 -I tools/test_unit_input.py

The spec parser is tested in this process; the commands run on a copy of the
script in a throwaway repository, where a commit holds the unit spec. The make recipes run with stand-ins for the
container engine and for go. Offline; no third-party packages. `make verify`
runs this.
"""

import importlib.util
import io
import json
import os
import pathlib
import random
import shutil
import subprocess
import sys
import tarfile
import tempfile
import tomllib
import unittest

SCRIPTS = pathlib.Path(__file__).resolve().parent.parent / "scripts"
# Loading the script by its path must not leave compiled files beside it.
sys.dont_write_bytecode = True
_spec = importlib.util.spec_from_file_location("unit_input", SCRIPTS / "unit-input.py")
ui = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ui)

# Where the throwaway repository keeps its unit spec, and what the commands say
# when they are not given the full id of the commit that holds it.
PATH = "docs/units/T-020.toml"
NOT_AN_ID = "SPEC_COMMIT must be the full id"

SPEC = b'''task = "T-020"

[[unit]]
package = "internal/a"
function = "Parse"
tests = ["TestParse", "FuzzParse"]

[[unit]]
package = "internal/a"
function = "Store.Put"
tests = ["Test_store_put"]
'''


def spec(task='"T-020"', package='"p"', function='"F"', tests='["TestF"]', more=""):
    return (f"task = {task}\n[[unit]]\npackage = {package}\nfunction = {function}\n"
            f"tests = {tests}\n{more}").encode()


def unit(package, function, test):
    return f'[[unit]]\npackage = "{package}"\nfunction = "{function}"\ntests = ["{test}"]\n'


class ParseSpec(unittest.TestCase):
    def refused(self, data, why):
        with self.assertRaises(ui.InputError) as caught:
            ui.parse_spec(data)
        self.assertIn(why, str(caught.exception))

    def test_reads_the_units_in_order(self):
        self.assertEqual(ui.parse_spec(SPEC), {"task": "T-020", "units": [
            {"package": "internal/a", "function": "Parse", "tests": ["TestParse", "FuzzParse"]},
            {"package": "internal/a", "function": "Store.Put", "tests": ["Test_store_put"]},
        ]})

    def test_reads_the_root_package_and_one_test_name_in_two_packages(self):
        got = ui.parse_spec(spec(package='"."', more=unit("q", "F", "TestF")))
        self.assertEqual([u["package"] for u in got["units"]], [".", "q"])

    def test_a_spec_without_units_never_reads_as_done(self):
        self.refused(b'task = "T-020"\n', "missing keys ['unit']")
        self.refused(b'task = "T-020"\nunit = []\n', "lists no [[unit]]")
        self.refused(b"", "missing keys")

    def test_refuses_what_is_not_a_unit_spec(self):
        self.refused(b"task = ", "not UTF-8 TOML")
        self.refused(b"\xff\xfe", "not UTF-8 TOML")
        self.refused(b"a = " + b"[" * 5000 + b"]" * 5000, "not UTF-8 TOML")
        self.refused(b'task = "T-020"\nunit = 3\n', "lists no [[unit]]")
        self.refused(b'task = "T-020"\nunit = [3]\n', "unit 1 must be a table")
        self.refused(b'task = "T-020"\n[unit]\npackage = "p"\n', "lists no [[unit]]")
        self.refused(b'extra = 1\n' + spec(), "unknown keys ['extra']")
        self.refused(spec(more='extra = 1\n'), "unknown keys ['extra']")
        self.refused(b'task = "T-020"\n[[unit]]\npackage = "p"\nfunction = "F"\n', "missing keys ['tests']")

    def test_refuses_bad_values(self):
        for task in ('"T-20"', '"t-020"', '"T-0200"', '"T-020 "', "20"):
            self.refused(spec(task=task), "task")
        for package in ('""', '"../a"', '"/a"', '"a/"', '"a//b"', '"./a"', '"-x"', '"a b"', '"a/..."',
                        '"a..."', '"a/.b"', '"_a"', '"a\\n"', '"a$b"', '"a\'b"', "1", '"' + "a" * 201 + '"'):
            self.refused(spec(package=package), "package")
        for package in ('"tests"', '"tests/acceptance"', '"a/testdata"', '"vendor/a"'):
            self.refused(spec(package=package), "hold no units")
        for function in ('""', '"a b"', '"a.b.c"', '"(*T).F"', '"F;"', '"F\\n"', "[]"):
            self.refused(spec(function=function), "function")
        for function in ('"init"', '"_"', '"T._"'):
            self.refused(spec(function=function), "cannot be a unit")
        for tests in ("[]", '"TestF"', "[" + ", ".join(f'"TestF{i}"' for i in range(51)) + "]"):
            self.refused(spec(tests=tests), "tests must be a list")
        for test in ('"Testing"', '"testF"', '"BenchmarkF"', '"ExampleF"', '"TestF/sub"', '"TestF|TestG"',
                     '"Test.*"', '"TestF\\n"', '""', "1"):
            self.refused(spec(tests=f"[{test}]"), "test")
        for test in ('"TestMain"', '"Test_AT_01"'):
            self.refused(spec(tests=f"[{test}]"), "cannot be a unit test")

    def test_refuses_repeats(self):
        self.refused(spec(tests='["TestF", "TestF"]'), "listed twice")
        self.refused(spec(more=unit("p", "F", "TestG")), "p:F is listed twice")
        self.refused(spec(more=unit("p", "G", "TestF")), "already belongs to another unit")

    def test_holds_the_d30_limit_of_twenty_units(self):
        def many(n):
            return ('task = "T-020"\n' + "".join(unit("p", f"F{i}", f"TestF{i}") for i in range(n))).encode()
        self.assertEqual(ui.MAX_UNITS, 20)
        self.assertEqual(len(ui.parse_spec(many(20))["units"]), 20)
        self.refused(many(21), "D-30 allows 20")

    def test_refuses_a_spec_over_the_size_limit(self):
        self.refused(spec(more="#" * ui.MAX_SPEC_BYTES), "over")

    def test_damaged_specs_are_read_or_refused(self):
        """Random damage to a good spec, from a fixed seed: whatever comes back
        is a spec within the rules, and nothing else is raised."""
        rng = random.Random(211)
        pieces = [b'"', b"[", b"]", b"\n", b".", b"=", b"/", b"..", b"\\", b"\x00", b"\xff", b"{", b"}",
                  b"tests", b"[[unit]]", b"task", b"T-021", b"Test", b" "]
        read = 0
        for _ in range(3000):
            data = bytearray(SPEC)
            for _ in range(rng.randint(1, 4)):
                at = rng.randrange(len(data) + 1)
                data[at:at + rng.randint(0, 6)] = rng.choice(pieces) * rng.randint(0, 3)
            try:
                got = ui.parse_spec(bytes(data))
            except ui.InputError:
                continue
            read += 1
            self.assertRegex(got["task"], r"\AT-[0-9]{3}\Z")
            self.assertTrue(1 <= len(got["units"]) <= 20)
            for u in got["units"]:
                self.assertRegex(u["package"], r"\A(\.|[A-Za-z0-9][A-Za-z0-9_./-]*)\Z")
                self.assertNotIn("..", u["package"].split("/"))
                self.assertTrue(u["tests"])
                for t in u["tests"]:
                    self.assertRegex(t, r"\A(Test|Fuzz)[A-Za-z0-9_]*\Z")
            self.assertEqual(got, ui.parse_spec(bytes(data)))
        self.assertGreater(read, 0, "no damaged spec was still readable; the check above judged nothing")


class HunkRanges(unittest.TestCase):
    def test_reads_the_new_side_of_each_hunk(self):
        diff = (b"diff --git a/f b/f\n--- a/f\n+++ b/f\n"
                b"@@ -1 +1 @@\n-a\n+b\n"
                b"@@ -3,0 +4,3 @@ func x() {\n+c\n+@@ -9 +9 @@\n+d\n"
                b"@@ -8,2 +10,0 @@\n-e\n-f\n")
        self.assertEqual(ui.hunk_ranges(diff), [[1, 1], [4, 6]])

    def test_refuses_a_hunk_header_it_cannot_read(self):
        for line in (b"@@@ -1 -1 +1 @@@", b"@@ -1 +x @@", b"@@ -1 @@", b"@@ -0,0 +0 @@"):
            with self.assertRaises(ui.InputError, msg=line):
                ui.hunk_ranges(line + b"\n")

    def test_counts_lines(self):
        for data, n in ((b"", 0), (b"a", 1), (b"a\n", 1), (b"a\nb", 2), (b"\n\n", 2)):
            self.assertEqual(ui.line_count(data), n, data)


class Commands(unittest.TestCase):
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
        (self.repo / "scripts").mkdir(parents=True)
        for name in ("unit-input.py", "export-tree.py"):
            shutil.copy(SCRIPTS / name, self.repo / "scripts" / name)
        self.spec = PATH
        self.write(PATH, SPEC)
        self.write("internal/a/a.go", "package a\n\nfunc A() {}\n\nfunc B() {}\n")
        self.write("internal/a/gone.go", "package a\n")
        self.write("internal/a/a_test.go", "package a\n")
        self.write("notes.txt", "one\n")
        self.write(".gitignore", "ignored.go\n")
        self.git("init", "-q", "-b", "main")
        self.commit("start")
        self.start = self.git("rev-parse", "HEAD").strip()
        # The commit that holds the unit spec, standing in for the tests author's.
        self.spec_commit = self.start
        self.git("update-ref", "refs/remotes/origin/main", "HEAD")

    def write(self, name, text):
        path = self.repo / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(text.encode() if isinstance(text, str) else text)

    def git(self, *args):
        return subprocess.run(["git", *args], cwd=self.repo, env=self.env, check=True,
                              capture_output=True, text=True).stdout

    def commit(self, subject):
        self.git("add", "-A")
        self.git("commit", "-q", "-m", subject)
        return self.git("rev-parse", "HEAD").strip()

    def run_script(self, *args):
        # The limit only turns a read that hangs into a failure.
        return subprocess.run([sys.executable, "-I", "scripts/unit-input.py", *args], cwd=self.repo,
                              env=self.env, capture_output=True, timeout=60)

    def check_args(self, unit="internal/a:Parse", base="origin/main", commit=None, spec=None):
        return ("check", commit or self.spec_commit, spec or self.spec, unit, base)

    def next_args(self, head="HEAD", commit=None, spec=None):
        return ("next", commit or self.spec_commit, spec or self.spec, head)

    def request(self, *args):
        out = self.run_script(*args)
        self.assertEqual(out.returncode, 0, out.stderr)
        line, _, rest = out.stdout.partition(b"\n")
        return json.loads(line), rest

    def check(self, base="origin/main"):
        got, rest = self.request(*self.check_args(base=base))
        self.assertEqual(rest, b"")
        return got

    def refused(self, why, *args):
        out = self.run_script(*args)
        self.assertEqual(out.returncode, 1, out.stderr)
        self.assertEqual(out.stdout, b"", "a refused request must write nothing")
        self.assertIn(why, out.stderr.decode())

    def test_check_request_for_an_unchanged_tree(self):
        self.assertEqual(self.check(), {"mode": "check", **ui.parse_spec(SPEC), "unit": "internal/a:Parse",
                                        "base": self.start, "changed": {}})

    def test_changed_lines_are_committed_uncommitted_and_untracked(self):
        self.write("internal/a/a.go", "package a\n\nfunc A() { B() }\n\nfunc B() {}\n")
        self.commit("T-020: committed")
        self.write("internal/a/a.go", "package a\n\nfunc A() { B() }\n\nfunc B() {}\n\nfunc C() {}\n")
        self.write("internal/a/staged.go", "package a\n\nvar S = 1\n")
        self.git("add", "internal/a/staged.go")
        self.write("internal/a/new.go", "package a\n\nvar N = 1")
        self.write("internal/a/ignored.go", "package a\n")
        self.write("other/space name.go", "package other\n")
        self.write("internal/a/new_test.go", "package a\n")
        self.write("internal/a/empty.go", "")
        self.write("notes.txt", "two\n")
        (self.repo / "internal/a/gone.go").unlink()
        self.assertEqual(self.check()["changed"], {
            "internal/a/a.go": [[3, 3], [6, 7]],
            "internal/a/staged.go": [[1, 3]],
            "internal/a/new.go": [[1, 3]],
            "internal/a/ignored.go": [[1, 1]],
            "other/space name.go": [[1, 1]],
        })

    def test_changes_are_counted_from_where_the_branch_left_base(self):
        self.git("checkout", "-q", "-b", "work")
        self.write("internal/a/mine.go", "package a\n")
        self.commit("T-020: mine")
        self.git("checkout", "-q", "main")
        self.write("internal/a/theirs.go", "package a\n")
        self.commit("someone else's")
        self.git("update-ref", "refs/remotes/origin/main", "HEAD")
        self.git("checkout", "-q", "work")
        got = self.check()
        self.assertEqual(got["base"], self.start)
        self.assertEqual(got["changed"], {"internal/a/mine.go": [[1, 1]]})

    def test_no_attribute_or_setting_hides_changed_lines(self):
        self.write(".gitattributes", "*.go -diff\n")
        self.git("config", "diff.external", "false")
        self.git("config", "diff.noprefix", "true")
        self.write("internal/a/a.go", "package a\n\nfunc A() { B() }\n\nfunc B() {}\n")
        self.assertEqual(self.check()["changed"], {"internal/a/a.go": [[3, 3]]})

    def test_a_link_for_a_new_source_file_is_refused(self):
        (self.repo / "internal/a/link.go").symlink_to("a.go")
        self.refused("not a regular file", *self.check_args())

    def test_check_refuses_an_unknown_unit_or_base(self):
        self.refused("is not a unit of the spec", *self.check_args(unit="internal/a:Other"))
        self.refused("unit-input:", *self.check_args(base="origin/gone"))
        self.refused("unit-input:", *self.check_args(base="--all"))

    def test_refuses_a_spec_it_cannot_read(self):
        self.refused("holds no file", *self.check_args(spec="docs/units/none.toml"))
        self.refused("not a regular file", *self.next_args(spec="docs/units"))
        link = "docs/units/link.toml"
        (self.repo / link).symlink_to("T-020.toml")
        linked = self.commit("a link to the spec")
        self.refused("not a regular file", *self.next_args(commit=linked, spec=link))
        self.write(PATH, "task = 1\n")
        bad = self.commit("a bad spec")
        self.refused("unit spec", *self.next_args(commit=bad))
        self.write(PATH, SPEC + b"#" * ui.MAX_SPEC_BYTES)
        big = self.commit("a spec over the limit")
        self.refused("is over", *self.next_args(commit=big))

    def test_the_spec_is_named_by_its_path_in_the_repository(self):
        for path in (str(self.repo / PATH), "", "./" + PATH, "docs/../" + PATH, "docs//units/T-020.toml",
                     PATH + "/", "../repo/" + PATH, ":(top)" + PATH, "docs/units/*.toml"):
            with self.subTest(path):
                out = self.run_script("next", self.spec_commit, path, "HEAD")
                self.assertEqual((out.returncode, out.stdout), (1, b""), out.stderr)
                self.assertIn(b"unit-input:", out.stderr)

    def weakened(self):
        """What an implementer might make of the spec: one unit, one test."""
        return spec(package='"internal/a"', function='"Parse"', tests='["TestParse"]')

    def test_the_spec_is_read_from_the_given_commit_only(self):
        # Changed in a later commit, then again on disk: neither is read.
        self.write(PATH, self.weakened())
        self.commit("T-020: change the spec")
        self.write(PATH, "task = 1\n")
        self.assertEqual(self.check()["unit"], "internal/a:Parse")
        self.assertEqual(self.check()["units"], ui.parse_spec(SPEC)["units"])
        got, _ = self.request(*self.next_args())
        self.assertEqual(got["units"], ui.parse_spec(SPEC)["units"])

    def test_a_pipe_or_no_file_on_disk_changes_nothing(self):
        (self.repo / PATH).unlink()
        self.assertEqual(self.check()["units"], ui.parse_spec(SPEC)["units"])
        os.mkfifo(self.repo / PATH)
        self.assertEqual(self.check()["units"], ui.parse_spec(SPEC)["units"])

    def test_a_replaced_object_does_not_stand_in_for_the_spec(self):
        old = self.git("rev-parse", f"HEAD:{PATH}").strip()
        (self.tmp / "other").write_bytes(self.weakened())
        new = self.git("hash-object", "-w", str(self.tmp / "other")).strip()
        self.git("replace", old, new)
        self.assertEqual(self.check()["units"], ui.parse_spec(SPEC)["units"])

    def test_the_commit_is_given_by_its_full_id(self):
        self.git("tag", "-a", "-m", "tag", "spec")
        tag = self.git("rev-parse", "spec").strip()
        for given in ("HEAD", "main", "spec", self.start[:12], self.start.upper(), self.start + "^",
                      "--all", "", " " + self.start):
            with self.subTest(given):
                for args in (("check", given, PATH, "internal/a:Parse", "origin/main"),
                             ("next", given, PATH, "HEAD")):
                    self.refused(NOT_AN_ID, *args)
        self.refused("is not a commit", *self.next_args(commit=tag))
        self.refused("unit-input:", *self.next_args(commit="0" * 40))
        tree = self.git("rev-parse", "HEAD^{tree}").strip()
        self.refused("unit-input:", *self.next_args(commit=tree))

    def test_the_commit_is_in_the_history_of_what_is_judged(self):
        self.git("checkout", "-q", "-b", "side")
        self.write(PATH, self.weakened())
        side = self.commit("a spec on another branch")
        self.git("checkout", "-q", "main")
        for args in (self.check_args(commit=side), self.next_args(commit=side)):
            self.refused("is not in the history of", *args)
        # A commit that comes after the one judged is not in its history either.
        self.write(PATH, self.weakened())
        later = self.commit("T-020: later")
        self.refused("is not in the history of", *self.next_args(head=self.start, commit=later))
        got, _ = self.request(*self.next_args(commit=later))
        self.assertEqual(len(got["units"]), 1)

    def test_next_streams_the_request_then_the_commit_only(self):
        self.write("internal/a/a.go", "package a // not committed\n")
        self.write("internal/a/untracked.go", "package a\n")
        got, stream = self.request(*self.next_args())
        self.assertEqual(got, {"mode": "next", **ui.parse_spec(SPEC), "head": self.start, "uncommitted": 2})
        with tarfile.open(fileobj=io.BytesIO(stream), mode="r:") as tar:
            names = tar.getnames()
            body = tar.extractfile("head/internal/a/a.go").read()
        self.assertEqual(body, b"package a\n\nfunc A() {}\n\nfunc B() {}\n")
        self.assertNotIn("head/internal/a/untracked.go", names)
        self.assertEqual(names[-1], "complete")

    def test_next_counts_no_change_in_a_clean_tree_and_writes_nothing(self):
        before = self.snapshot()
        got, _ = self.request(*self.next_args(head=self.start))
        self.assertEqual(got["uncommitted"], 0)
        self.check()
        self.assertEqual(self.snapshot(), before)

    def snapshot(self):
        """Every file of the repository, .git included, with its contents."""
        return {str(p.relative_to(self.repo)): p.read_bytes() for p in sorted(self.repo.rglob("*")) if p.is_file()}

    def test_next_refuses_a_commit_that_is_not_there_or_cannot_be_exported(self):
        self.refused("unit-input:", *self.next_args(head="0" * 40))
        (self.repo / "link").symlink_to("notes.txt")
        self.commit("a link")
        self.refused("cannot export the tree", *self.next_args())

    def test_usage(self):
        for args in ((), ("check", "a", "b"), ("next", "a"), ("list", "a", "b"),
                     # Without a commit for the spec, as before there was one.
                     ("check", "a", "b", "c"), ("next", "a", "b")):
            out = self.run_script(*args)
            self.assertEqual((out.returncode, out.stdout), (2, b""), args)
            self.assertIn(b"usage:", out.stderr)


FAKE_ENGINE = """#!/usr/bin/env python3
import json, os, sys
body = sys.stdin.buffer.read() if sys.argv[1] == "run" else b""
with open(os.environ["FAKE_LOG"], "a") as log:
    log.write(json.dumps({"argv": sys.argv[1:], "stdin": body.decode("latin-1")}) + "\\n")
if sys.argv[1:3] == ["image", "inspect"]:
    print(sys.argv[-1], os.environ["FAKE_INPUTS"])
sys.exit(int(os.environ.get("FAKE_STATUS", "0")) if sys.argv[1] == "run" else 0)
"""


class MakeTargets(unittest.TestCase):
    """The host side of make unit-check and make next-unit, with a stand-in for
    the container engine that records what it is asked to do."""

    make_repository = Commands.setUp
    write, git, commit = Commands.write, Commands.git, Commands.commit

    def setUp(self):
        self.make_repository()
        shutil.copy(SCRIPTS.parent / "Makefile", self.repo / "Makefile")
        shutil.copytree(SCRIPTS.parent / "deploy/dev", self.repo / "deploy/dev")
        for name in ("dev-inputs.py", "dev-image-id.sh"):
            shutil.copy(SCRIPTS / name, self.repo / "scripts" / name)
        self.commit("the make targets")
        self.git("update-ref", "refs/remotes/origin/main", "HEAD")
        self.engine, self.cache, self.log = self.tmp / "engine", self.tmp / "cache", self.tmp / "log"
        self.engine.write_text(FAKE_ENGINE)
        self.engine.chmod(0o755)
        inputs = subprocess.run([sys.executable, "-I", "scripts/dev-inputs.py", "deploy/dev"], cwd=self.repo,
                                check=True, capture_output=True, text=True).stdout.strip()
        self.cache.mkdir()
        self.image = "sha256:" + "a" * 64
        self.record = self.cache / f"image-{inputs}.id"
        self.record.write_text(self.image + "\n")
        # make verify runs these tests under a make of its own, in the image.
        for name in ("STP_DEV_CONTAINER", "MAKEFLAGS", "MFLAGS", "MAKELEVEL", "MAKEOVERRIDES",
                     "SPEC", "SPEC_COMMIT", "UNIT", "BASE"):
            self.env.pop(name, None)
        self.env.update(FAKE_LOG=str(self.log), FAKE_INPUTS=inputs)

    def make(self, *args):
        return subprocess.run(["make", "-s", "--no-print-directory", f"ENGINE={self.engine}",
                               f"DEV_CACHE={self.cache}", *args], cwd=self.repo, env=self.env,
                              capture_output=True, text=True)

    def spec_args(self, commit=None):
        return (f"SPEC={self.spec}", f"SPEC_COMMIT={commit or self.spec_commit}")

    def calls(self):
        if not self.log.exists():
            return []
        return [json.loads(line) for line in self.log.read_text().splitlines()]

    def runs(self):
        return [c for c in self.calls() if c["argv"][0] == "run"]

    def one_run(self):
        """The one container started, after checking that nothing else was asked
        of the engine but to inspect the image: no build, no download."""
        other = [c["argv"] for c in self.calls() if c["argv"][:2] != ["image", "inspect"]]
        self.assertEqual([argv[0] for argv in other], ["run"], other)
        argv = other[0]
        self.assertEqual([a for a in argv if a.startswith("--net")], ["--network=none"])
        self.assertIn(f"{self.repo}:/src:ro,z", argv)
        self.assertIn(f"{self.cache}/mod:/go/pkg/mod:ro,z", argv)
        self.assertIn("/judge:rw,exec,mode=1777", argv)
        self.assertIn("GOPROXY=off", argv)
        self.assertIn("GOTOOLCHAIN=local", argv)
        self.assertIn(self.image, argv)
        mounts = [argv[i + 1] for i, a in enumerate(argv) if a == "-v"]
        self.assertEqual(len(mounts), 3, mounts)
        # The build cache that is kept is one no other target mounts.
        self.assertRegex(mounts[2], rf"\A{self.cache}/unit/[0-9a-f]{{32}}:/cache:z\Z")
        return self.runs()[0]

    def test_unit_check_sends_the_request_to_one_offline_container(self):
        self.write("internal/a/new.go", "package a\n")
        out = self.make("unit-check", *self.spec_args(), "UNIT=internal/a:Parse")
        self.assertEqual(out.returncode, 0, out.stderr)
        run = self.one_run()
        self.assertIn("make --no-print-directory unit-check", run["argv"][-1])
        request = json.loads(run["stdin"])
        self.assertEqual((request["mode"], request["unit"]), ("check", "internal/a:Parse"))
        self.assertEqual(request["changed"], {"internal/a/new.go": [[1, 1]]})

    def test_next_unit_sends_the_request_and_the_commit(self):
        out = self.make("next-unit", *self.spec_args())
        self.assertEqual(out.returncode, 0, out.stderr)
        run = self.one_run()
        self.assertIn("make --no-print-directory next-unit", run["argv"][-1])
        line, _, stream = run["stdin"].encode("latin-1").partition(b"\n")
        self.assertEqual(json.loads(line)["head"], self.git("rev-parse", "HEAD").strip())
        with tarfile.open(fileobj=io.BytesIO(stream), mode="r:") as tar:
            self.assertIn("complete", tar.getnames())
        self.assertEqual(self.git("status", "--porcelain"), "")

    def test_the_spec_sent_is_the_commits_not_the_one_on_disk(self):
        self.write(PATH, spec(package='"internal/a"', function='"Parse"', tests='["TestParse"]'))
        self.commit("T-020: change the spec")
        self.write(PATH, "task = 1\n")
        self.assertEqual(self.make("unit-check", *self.spec_args(), "UNIT=internal/a:Parse").returncode, 0)
        self.assertEqual(self.make("next-unit", *self.spec_args()).returncode, 0)
        sent = [json.loads(run["stdin"].partition("\n")[0]) for run in self.runs()]
        self.assertEqual([r["units"] for r in sent], [ui.parse_spec(SPEC)["units"]] * 2)

    def test_a_failing_container_fails_the_target(self):
        self.env["FAKE_STATUS"] = "1"
        for args in (("next-unit",), ("unit-check", "UNIT=internal/a:Parse")):
            self.assertNotEqual(self.make(*args, *self.spec_args()).returncode, 0, args)
        self.assertEqual(len(self.runs()), 2)

    def test_a_refused_request_fails_the_target(self):
        self.write(PATH, "task = 1\n")
        bad = self.commit("a bad spec")
        out = self.make("unit-check", *self.spec_args(bad), "UNIT=internal/a:Parse")
        self.assertNotEqual(out.returncode, 0)
        self.assertIn("unit-input:", out.stderr)
        self.assertEqual(self.runs(), [])
        # next-unit pipes into the container, which gets nothing; it is the
        # container that then fails the target.
        self.env["FAKE_STATUS"] = "1"
        out = self.make("next-unit", *self.spec_args(bad))
        self.assertNotEqual(out.returncode, 0)
        self.assertIn("unit-input:", out.stderr)
        self.assertEqual([c["stdin"] for c in self.runs()], [""])

    def test_missing_arguments_start_nothing(self):
        spec, commit = self.spec_args()
        for args in (("next-unit",), ("unit-check",), ("unit-check", spec, commit),
                     ("next-unit", spec), ("next-unit", commit),
                     ("unit-check", spec, "UNIT=internal/a:Parse"),
                     ("unit-check", commit, "UNIT=internal/a:Parse")):
            out = self.make(*args)
            self.assertNotEqual(out.returncode, 0, args)
            self.assertIn("usage:", out.stdout)
        self.assertEqual(self.calls(), [])

    def test_without_an_image_nothing_is_built_or_started(self):
        self.record.unlink()
        for args in (("next-unit",), ("unit-check", "UNIT=internal/a:Parse")):
            out = self.make(*args, *self.spec_args())
            self.assertNotEqual(out.returncode, 0)
            self.assertIn("run make dev-deps once", out.stdout)
        self.assertEqual(self.calls(), [])

    def test_the_bytes_the_container_runs_check_what_it_was_given(self):
        """The shell next-unit runs inside the container, run here on a pipe:
        it must fail on a stream that was cut short."""
        self.assertEqual(self.make("next-unit", *self.spec_args()).returncode, 0)
        script = self.runs()[0]["argv"][-1]
        stream = self.runs()[0]["stdin"].encode("latin-1")
        for name, cut in (("empty", b""), ("request only", stream.partition(b"\n")[0] + b"\n"),
                          ("half", stream[:len(stream) // 2])):
            judge = self.tmp / f"judge-{name.split()[0]}"
            judge.mkdir()
            local = script.replace("/judge", str(judge)).replace("exec make --no-print-directory next-unit",
                                                                 "echo reached")
            out = subprocess.run(["bash", "-euc", local], input=cut, capture_output=True)
            self.assertNotEqual(out.returncode, 0, name)
            self.assertNotIn(b"reached", out.stdout, name)


# A stand-in for go. "go build -o OUT PACKAGE" writes OUT, a stand-in for the
# tool, which records its arguments and exits with TOOL_STATUS.
FAKE_GO = """#!/usr/bin/env python3
import json, os, sys

def record(entry):
    with open(os.environ["FAKE_LOG"], "a") as log:
        log.write(json.dumps(entry) + "\\n")

args = sys.argv[1:]
record({"go": args})
if os.environ.get("BUILD_STATUS", "0") != "0":
    sys.exit(int(os.environ["BUILD_STATUS"]))
if args[:2] != ["build", "-o"] or len(args) != 4:
    sys.exit(97)
with open(args[2], "w") as tool:
    tool.write('#!/usr/bin/env python3\\n'
               'import json, os, sys\\n'
               'with open(os.environ["FAKE_LOG"], "a") as log:\\n'
               '    log.write(json.dumps({"tool": sys.argv[1:]}) + chr(10))\\n'
               'sys.exit(int(os.environ.get("TOOL_STATUS", "0")))\\n')
os.chmod(args[2], 0o755)
"""


class ContainerTargets(unittest.TestCase):
    """The side of make unit-check and make next-unit that runs in the image,
    with a stand-in for go and a directory of its own for /judge. All but one
    test leave out in-image, the check that this is the toolchain image."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = pathlib.Path(tmp.name).resolve()
        self.repo, self.judge, self.bin = self.tmp / "repo", self.tmp / "judge", self.tmp / "unitloop"
        for d in (self.repo, self.judge, self.tmp / "path"):
            d.mkdir()
        shutil.copy(SCRIPTS.parent / "Makefile", self.repo / "Makefile")
        go = self.tmp / "path" / "go"
        go.write_text(FAKE_GO)
        go.chmod(0o755)
        self.log = self.tmp / "log"
        self.env = {k: v for k, v in os.environ.items()
                    if k not in ("MAKEFLAGS", "MFLAGS", "MAKELEVEL", "MAKEOVERRIDES", "STP_DEV_INPUTS")}
        self.env.update(PATH=f"{go.parent}{os.pathsep}{os.environ['PATH']}", FAKE_LOG=str(self.log))

    def variables(self):
        return ["STP_DEV_CONTAINER=1", f"JUDGE={self.judge}", f"UNITLOOP_BIN={self.bin}"]

    def make(self, target, *args, skip=("-o", "in-image")):
        return subprocess.run(["make", "-s", "--no-print-directory", *self.variables(), *skip, *args, target],
                              cwd=self.repo, env=self.env, capture_output=True, text=True)

    def calls(self):
        if not self.log.exists():
            return []
        calls = [json.loads(line) for line in self.log.read_text().splitlines()]
        self.log.unlink()
        return calls

    def given(self, request=True, complete=True):
        """What the host's side leaves in /judge before it runs make."""
        if request:
            (self.judge / "request.json").write_text("{}\n")
        if complete:
            (self.judge / "complete").write_text("")

    def ran(self, mode, root):
        return [{"go": ["build", "-o", str(self.bin), "./tools/unitloop"]},
                {"tool": ["-input", str(self.judge / "request.json"), "-mode", mode, "-root", str(root)]}]

    def test_by_default_they_use_the_directory_the_host_mounts(self):
        for target, root in (("unit-check", '"{}"'.format(self.repo)), ("next-unit", "'/judge/head'")):
            out = subprocess.run(["make", "-n", "STP_DEV_CONTAINER=1", "-o", "in-image", target], cwd=self.repo,
                                 env=self.env, capture_output=True, text=True)
            self.assertEqual(out.returncode, 0, out.stderr)
            self.assertIn("'/tmp/unitloop' -input '/judge/request.json'", out.stdout, target)
            self.assertIn(f"-root {root}", out.stdout, target)

    def test_unit_check_judges_the_checkout(self):
        self.given(complete=False)
        out = self.make("unit-check")
        self.assertEqual(out.returncode, 0, out.stdout + out.stderr)
        self.assertEqual(self.calls(), self.ran("check", self.repo))

    def test_next_unit_judges_the_tree_that_was_piped_in_and_not_the_checkout(self):
        self.given()
        out = self.make("next-unit")
        self.assertEqual(out.returncode, 0, out.stdout + out.stderr)
        self.assertEqual(self.calls(), self.ran("next", self.judge / "head"))

    def test_a_failing_tool_fails_the_target(self):
        self.given()
        for target in ("unit-check", "next-unit"):
            for status in ("1", "2"):
                self.env["TOOL_STATUS"] = status
                self.assertNotEqual(self.make(target).returncode, 0, (target, status))
                self.assertEqual([list(c) for c in self.calls()], [["go"], ["tool"]], (target, status))

    def test_a_tool_that_does_not_build_fails_the_target_and_is_not_run(self):
        self.given()
        # One that an earlier run left behind must not stand in for it.
        self.bin.write_text("#!/bin/sh\nexit 0\n")
        self.bin.chmod(0o755)
        self.env["BUILD_STATUS"] = "1"
        for target in ("unit-check", "next-unit"):
            self.assertNotEqual(self.make(target).returncode, 0, target)
            self.assertEqual([list(c) for c in self.calls()], [["go"]], target)

    def test_nothing_is_judged_without_a_request(self):
        self.given(request=False)
        for empty in (False, True):
            if empty:
                (self.judge / "request.json").write_text("")
            for target in ("unit-check", "next-unit"):
                self.assertNotEqual(self.make(target).returncode, 0, (target, empty))
                self.assertEqual(self.calls(), [], (target, empty))

    def test_next_unit_judges_no_tree_that_is_not_complete(self):
        self.given(complete=False)
        (self.judge / "head").mkdir()
        out = self.make("next-unit")
        self.assertNotEqual(out.returncode, 0)
        self.assertIn("no complete tree", out.stdout)
        self.assertEqual(self.calls(), [])

    def test_neither_target_runs_unless_this_is_the_toolchain_image(self):
        self.given()
        # On a host there is no image record; in the image these are not the
        # inputs it was built from.
        for target in ("unit-check", "next-unit"):
            out = self.make(target, "STP_DEV_INPUTS=not-the-inputs", skip=())
            self.assertNotEqual(out.returncode, 0, target)
            self.assertIn("toolchain image", out.stdout, target)
            self.assertEqual(self.calls(), [], target)


class BothSides(unittest.TestCase):
    """What the host's side sends, handed to the shell it asks the container to
    run, and on to the container's side of the target."""

    host = MakeTargets
    container = ContainerTargets

    def run_both(self, target, *args):
        host = self.host("test_missing_arguments_start_nothing")
        host.setUp()
        self.addCleanup(host.doCleanups)
        inside = self.container("test_unit_check_judges_the_checkout")
        inside.setUp()
        self.addCleanup(inside.doCleanups)
        out = host.make(target, *host.spec_args(), *args)
        self.assertEqual(out.returncode, 0, out.stderr)
        run = host.runs()[0]
        script = run["argv"][-1]
        last = f"exec make --no-print-directory {target}"
        self.assertTrue(script.endswith(last), script)
        make = " ".join(["exec make --no-print-directory", *inside.variables(), "-o in-image", target])
        script = script.removesuffix(last).replace("/judge", str(inside.judge)) + make
        # Cleanups run last first: the tree is made writable, then removed.
        self.addCleanup(subprocess.run, ["chmod", "-R", "u+w", str(inside.judge)], check=True)
        sent = run["stdin"].encode("latin-1")
        out = subprocess.run(["bash", "-euc", script], cwd=inside.repo, env=inside.env, input=sent,
                             capture_output=True)
        self.assertEqual(out.returncode, 0, out.stdout + out.stderr)
        return inside, sent

    def test_unit_check(self):
        inside, sent = self.run_both("unit-check", "UNIT=internal/a:Parse")
        self.assertEqual((inside.judge / "request.json").read_bytes(), sent)
        self.assertEqual(inside.calls(), inside.ran("check", inside.repo))

    def test_next_unit(self):
        inside, sent = self.run_both("next-unit")
        self.assertEqual((inside.judge / "request.json").read_bytes(), sent.partition(b"\n")[0] + b"\n")
        head = inside.judge / "head"
        self.assertEqual((head / "internal/a/a.go").read_bytes(), b"package a\n\nfunc A() {}\n\nfunc B() {}\n")
        # The tests that are run cannot rewrite the tree they are judged in.
        writable = [str(p) for p in (head, *head.rglob("*")) if p.stat().st_mode & 0o222]
        self.assertEqual(writable, [])
        self.assertEqual(inside.calls(), inside.ran("next", head))


class ExampleInTheDocstring(unittest.TestCase):
    def test_the_documented_spec_is_accepted(self):
        lines = ui.__doc__.split("are built:\n\n", 1)[1].split("\n\nEvery key", 1)[0]
        example = "\n".join(line[2:] for line in lines.split("\n"))
        self.assertEqual(tomllib.loads(example)["task"], "T-020")
        self.assertEqual(ui.parse_spec(example.encode())["units"][0]["function"], "Verify")


if __name__ == "__main__":
    unittest.main()
