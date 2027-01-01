#!/usr/bin/env python3
"""Tests of the scripts of the spec_tests, units, quality, gate, deliver and task
playbooks, and of their toys.

    python3 -I .paseo/plugins/playbooks/tests/test_scripts.py

Each test runs a script in a throwaway repository that holds this checkout's
tools/plan.py and scripts/unit-input.py, with a stand-in for make. Offline; no
third-party packages. harness.test.ts, beside this file, covers the playbooks.
"""
import contextlib
import importlib.util
import io
import json
import os
import pathlib
import py_compile
import random
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
import unittest
import zlib

PLAYBOOKS = pathlib.Path(__file__).resolve().parent.parent
SCRIPTS = PLAYBOOKS / "scripts"
ROOT = PLAYBOOKS.parents[2]
sys.dont_write_bytecode = True

SPEC_PATH = "docs/units/T-020.toml"


def unit(function, *tests):
    return (f'[[unit]]\npackage = "internal/a"\nfunction = "{function}"\n'
            f"tests = {json.dumps(list(tests))}\n")


SPEC = 'task = "T-020"\n' + unit("Parse", "TestParse", "FuzzParse") + unit("Store.Put", "TestPut")
TESTS = {
    "internal/a/parse_test.go": "package a\n\nfunc TestParse(t *testing.T) {}\n\nfunc FuzzParse(f *testing.F) {}\n",
    "internal/a/put_test.go": "package a\n\nfunc TestPut(t *testing.T) {}\n",
    "internal/a/helpers_test.go": "package a\n\nfunc helper() {}\n",
}

FAKE_MAKE = """#!/usr/bin/env python3
import json, os, sys
with open(os.environ["FAKE_LOG"], "a") as log:
    log.write(json.dumps(sys.argv[1:]) + "\\n")
if os.environ.get("FAKE_TOUCH"):
    with open(os.environ["FAKE_TOUCH"], "a") as f:
        f.write("// written while the loop judged\\n")
with open(os.environ["FAKE_OUT"], "rb") as f:
    sys.stdout.buffer.write(f.read())
sys.stderr.write(os.environ.get("FAKE_STDERR", ""))
sys.exit(int(os.environ.get("FAKE_STATUS", "0")))
"""


def next_report(item="internal/a:Parse", outcome="item"):
    return json.dumps({"outcome": outcome, "summary": "s", "outputs": {"item": item}})


def plant_compiled(tmp, source):
    """Puts a compiled file where Python looks for source's cache, compiled from
    other code and marked never to be checked against it. Returns the file that
    code would create if it ran."""
    marker, planted = tmp / "planted-ran", tmp / "planted.py"
    planted.write_text(f"open({str(marker)!r}, 'w').close()\nraise SystemExit('planted code ran')\n")
    target = source.parent / "__pycache__" / f"{source.stem}.{sys.implementation.cache_tag}.pyc"
    py_compile.compile(str(planted), cfile=str(target), doraise=True,
                       invalidation_mode=py_compile.PycInvalidationMode.UNCHECKED_HASH)
    return marker


# The paseo-playbooks plugin keeps this much of a script's output, from its end,
# and reads the report from the last line of that.
PLUGIN_KEEPS = 4000
# A line of test output that takes several times its length in JSON.
NOISY = '    a_test.go:12: got "\\x00\\x00" want "' + "\u00e9" * 40 + "\U0001f600" + '"'


def load_lib():
    found = importlib.util.spec_from_file_location("units_lib_under_test", SCRIPTS / "units_lib.py")
    lib = importlib.util.module_from_spec(found)
    found.loader.exec_module(lib)
    return lib


class Repo(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = pathlib.Path(tmp.name).resolve()
        self.repo, self.state = self.tmp / "repo", self.tmp / "state"
        self.env = {k: v for k, v in os.environ.items()
                    if not k.startswith(("GIT_", "PLAYBOOK_", "SPIKE_", "XDG_", "STP_UNITS", "STP_METRICS", "MAKE"))}
        # T-241: the judging scripts record what they saw, outside the checkout.
        self.env["STP_METRICS_STATE_DIR"] = str(self.tmp / "metrics")
        self.env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull,
                        GIT_CEILING_DIRECTORIES=str(self.tmp),
                        GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@invalid",
                        GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@invalid")
        shutil.copytree(SCRIPTS, self.repo / ".paseo/plugins/playbooks/scripts",
                        ignore=shutil.ignore_patterns("__pycache__"))
        for name in ("tools/plan.py", "scripts/unit-input.py"):
            (self.repo / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(ROOT / name, self.repo / name)
        self.write("tasks/tasks.toml", 'protected = ["tasks/", "tools/", "scripts/", ".paseo/", "Makefile"]\n'
                   '[[task]]\nid = "T-020"\ntitle = "t"\nrole = "implementer"\ndepends = []\n'
                   'paths = ["internal/a/"]\nacceptance = []\ndone = "d"\n')
        self.write("acceptance/matrix.toml", "")
        self.write("Makefile", "next-unit:\n")
        self.write("internal/a/a.go", "package a\n")
        self.write("internal/a/old_test.go", "package a\n")
        self.git("init", "-q", "-b", "main")
        self.commit("start")
        self.git("update-ref", "refs/remotes/origin/main", "HEAD")
        self.git("checkout", "-q", "-b", "task")

    def write(self, name, text):
        path = self.repo / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)

    def git(self, *args):
        return subprocess.run(["git", *args], cwd=self.repo, env=self.env, check=True,
                              capture_output=True, text=True).stdout

    def commit(self, subject="T-020: change"):
        self.git("add", "-A")
        self.git("commit", "-q", "-m", subject)
        return self.git("rev-parse", "HEAD").strip()

    def author(self, spec=SPEC, files=TESTS, subject="T-020: unit spec and tests"):
        """The tests author's commit."""
        if spec is not None:
            self.write(SPEC_PATH, spec)
        for name, text in files.items():
            self.write(name, text)
        return self.commit(subject)

    def script(self, name, step="pick", attempt=1, run="run_1", env=(), **inputs):
        given = dict(self.env, PLAYBOOK_RUN_ID=run, PLAYBOOK_STEP_ID=step, PLAYBOOK_ATTEMPT=str(attempt),
                     STP_UNITS_STATE_DIR=str(self.state))
        given.update({f"PLAYBOOK_INPUT_{k.upper()}": v for k, v in inputs.items()})
        given.update(env)
        # Run as the plugin runs it: by its path, through its shebang.
        return subprocess.run([f".paseo/plugins/playbooks/scripts/{name}"], cwd=self.repo, env=given,
                              capture_output=True, text=True, timeout=60)

    def reported(self, out):
        self.assertEqual(out.returncode, 0, out.stdout + out.stderr)
        return json.loads(out.stdout.rstrip("\n").split("\n")[-1])

    def readable(self, out):
        """The report as the plugin reads it, from the end of the output it keeps."""
        self.assertEqual(out.returncode, 0, out.stdout + out.stderr)
        line = out.stdout[-PLUGIN_KEEPS:].rstrip().split("\n")[-1]
        self.assertTrue(line.startswith("{"), f"the plugin would read no report: {line[:200]!r}")
        return json.loads(line)

    def hide_edit(self, name, old_text, new_text):
        """A same-size edit of a committed file that git status does not see."""
        file = self.repo / name
        self.git("config", "core.trustctime", "false")
        self.git("config", "core.checkStat", "minimal")
        old = file.stat().st_mtime_ns - 100 * 10**9
        os.utime(file, ns=(old, old))
        self.git("update-index", "--refresh")
        text = file.read_text()
        self.assertEqual(len(old_text), len(new_text))
        self.assertIn(old_text, text)
        file.write_text(text.replace(old_text, new_text))
        os.utime(file, ns=(old, old))
        self.assertEqual(self.git("status", "--porcelain"), "")

    def assert_no_judgement(self, out, why):
        self.assertEqual(out.returncode, 1, out.stdout + out.stderr)
        self.assertNotIn('"outcome"', out.stdout)
        self.assertIn(why, out.stderr)


class SpecCheck(Repo):
    def judge(self, commit):
        return self.reported(self.script("spec-check", step="spec.check", task_id="T-020", spec_commit=commit))

    def rejected(self, commit, why):
        got = self.judge(commit)
        self.assertEqual(got["outcome"], "rejected", got)
        self.assertEqual(got["outputs"], {"spec_commit": "none", "units": 0})
        self.assertIn(why, got["summary"])

    def test_the_tests_authors_commit_is_accepted(self):
        commit = self.author(files={**TESTS, "internal/a/testdata/x.bin": "x",
                                    "docs/requests/T-020.md": "a question\n"})
        got = self.judge(commit)
        self.assertEqual((got["outcome"], got["outputs"]), ("success", {"spec_commit": commit, "units": 2}))
        self.assertEqual(self.git("status", "--porcelain", "--ignored").strip(), "")

    def test_only_the_full_id_of_head_is_taken(self):
        first = self.author()
        for given in ("HEAD", first[:12], "", "none", first + "\n" + first):
            with self.subTest(given):
                self.rejected(given, "full commit id")
        self.write("internal/a/more_test.go", "package a\n")
        self.commit()
        self.rejected(first, "is not HEAD")

    def test_what_is_not_committed_is_refused(self):
        commit = self.author()
        self.write("internal/a/late_test.go", "package a\n")
        self.rejected(commit, "uncommitted changes")
        (self.repo / "internal/a/late_test.go").unlink()
        (self.repo / ".git/info/exclude").write_text("*.go\n")
        self.write("internal/a/hidden.go", "package a\n")
        self.rejected(commit, "uncommitted changes")

    def test_every_commit_carries_the_task_id(self):
        self.rejected(self.author(subject="tests"), "every commit must start with")
        self.git("commit", "-q", "--amend", "-m", "T-021: tests")
        self.rejected(self.git("rev-parse", "HEAD").strip(), "every commit must start with")

    def test_a_branch_with_no_commit_is_refused(self):
        self.rejected(self.git("rev-parse", "HEAD").strip(), "there must be one")

    def refuse_change(self, files, why, spec=SPEC):
        self.git("checkout", "-q", "-B", "task", "origin/main")
        self.rejected(self.author(spec=spec, files=files), why)

    def test_only_new_tests_and_the_spec_are_added(self):
        only = "the tests author adds only"
        self.refuse_change({**TESTS, "internal/a/code.go": "package a\n"}, only)
        self.refuse_change({**TESTS, "internal/a/old_test.go": "package a // weaker\n"}, only)
        self.refuse_change({**TESTS, "internal/a/a.go": "package a // changed\n"}, only)
        self.refuse_change({**TESTS, "docs/units/T-021.toml": SPEC}, only)
        self.refuse_change({**TESTS, "Makefile": "x:\n"}, only)
        self.git("checkout", "-q", "-B", "task", "origin/main")
        (self.repo / "internal/a/old_test.go").unlink()
        self.rejected(self.author(), only)

    def test_the_change_stays_inside_the_task(self):
        self.refuse_change({**TESTS, "internal/b/b_test.go": "package b\n"}, "outside the paths of T-020")
        self.refuse_change(TESTS, "the package is outside the paths",
                           spec=SPEC.replace('"internal/a"', '"internal/b"', 1))

    def test_the_spec_is_there_and_good(self):
        self.refuse_change(TESTS, "is not added", spec=None)
        self.refuse_change(TESTS, "is for T-021", spec=SPEC.replace("T-020", "T-021"))
        self.refuse_change(TESTS, "not UTF-8 TOML", spec="task = ")
        many = 'task = "T-020"\n' + "".join(unit(f"F{i}", f"TestF{i}") for i in range(21))
        self.refuse_change(TESTS, "D-30 allows 20", spec=many)

    def test_twenty_units_are_accepted(self):
        spec = 'task = "T-020"\n' + "".join(unit(f"F{i}", f"TestF{i}") for i in range(20))
        files = {f"internal/a/f{i}_test.go": f"package a\n\nfunc TestF{i}(t *testing.T) {{}}\n" for i in range(20)}
        self.assertEqual(self.judge(self.author(spec, files))["outputs"]["units"], 20)

    def test_every_listed_test_is_written_in_a_file_of_its_units_own(self):
        without = {k: v for k, v in TESTS.items() if "put" not in k}
        self.refuse_change(without, "no added test file declares: internal/a:TestPut")
        # Declared only in a comment or as a method: not a test.
        self.refuse_change({**without, "internal/a/put_test.go":
                            "package a\n\n// func TestPut(t *testing.T) {}\nfunc (s) TestPut(t *testing.T) {}\n"},
                           "TestPut")
        for extra in ("func TestParse2(t *testing.T) {}\n", "func TestPut(t *testing.T) {}\n"):
            with self.subTest(extra):
                files = {**TESTS, "internal/a/parse_test.go": TESTS["internal/a/parse_test.go"] + extra}
                self.refuse_change(files, "a file of their own")

    def beside_parse(self, extra):
        return {**TESTS, "internal/a/parse_test.go": TESTS["internal/a/parse_test.go"] + extra}

    def test_testmain_and_examples_stay_out_of_a_listed_tests_file(self):
        # tools/unitloop counts them as tests no unit lists, and cannot judge a
        # file that holds one beside the test of a later unit.
        for extra in ("func TestMain(m *testing.M) {}\n", "func Example() {}\n", "func ExampleParse() {}\n",
                      "func Example_second() {}\n", "func Example\u00c9() {}\n", "func Test\u00c9(t *testing.T) {}\n"):
            with self.subTest(extra):
                self.refuse_change(self.beside_parse(extra), "a file of their own")

    def test_testmain_and_examples_are_allowed_in_a_helper_file(self):
        helpers = "package a\n\nfunc TestMain(m *testing.M) {}\n\nfunc ExampleParse() {}\n"
        files = {**self.beside_parse("func Examplefoo() {}\n\nfunc Testify() {}\n\nfunc Fuzzy\u00e9() {}\n"),
                 "internal/a/helpers_test.go": helpers}
        self.assertEqual(self.judge(self.author(files=files))["outcome"], "success")

    def test_a_listed_test_is_declared_in_one_file(self):
        files = {**TESTS, "internal/a/parse_again_test.go": "package a\n\nfunc TestParse(t *testing.T) {}\n"}
        self.refuse_change(files, "declared in more than one file")

    def test_a_file_go_does_not_build_declares_nothing(self):
        for name in ("_put_test.go", ".put_test.go"):
            with self.subTest(name):
                files = {k: v for k, v in TESTS.items() if "put" not in k}
                files[f"internal/a/{name}"] = TESTS["internal/a/put_test.go"]
                self.refuse_change(files, "no added test file declares: internal/a:TestPut")

    def test_a_path_check_that_cannot_run_gives_no_judgement(self):
        commit = self.author()
        (self.repo / "acceptance/matrix.toml").unlink()
        # Not committed, but skip-worktree keeps the checkout reading as clean.
        self.git("update-index", "--skip-worktree", "acceptance/matrix.toml")
        self.assert_no_judgement(self.script("spec-check", task_id="T-020", spec_commit=commit),
                                 "tools/plan.py changes failed")

    def test_a_bad_task_id_gives_no_judgement(self):
        commit = self.author()
        self.assert_no_judgement(self.script("spec-check", task_id="../T", spec_commit=commit), "TASK_ID")
        self.assert_no_judgement(self.script("spec-check", task_id="", spec_commit=commit), "TASK_ID")


HIDDEN = "differs on disk from the tests author's commit, though git reports no change: "


class Picking(Repo):
    """A repository ready for units-next, with a stand-in for make."""

    def setUp(self):
        super().setUp()
        self.spec_commit = self.author()
        self.make = self.tmp / "path"
        self.make.mkdir()
        (self.make / "make").write_text(FAKE_MAKE)
        (self.make / "make").chmod(0o755)
        self.log, self.out = self.tmp / "log", self.tmp / "out"
        self.env.update(PATH=f"{self.make}{os.pathsep}{os.environ['PATH']}", FAKE_LOG=str(self.log),
                        FAKE_OUT=str(self.out))
        self.says(next_report())

    def says(self, text):
        self.out.write_bytes(text if isinstance(text, bytes) else f"next-unit: working\n{text}\n".encode())

    def pick(self, attempt=1, commit=None, **kw):
        return self.script("units-next", attempt=attempt, task_id="T-020",
                           spec_commit=commit or self.spec_commit, **kw)

    def got(self, *args, **kw):
        return self.reported(self.pick(*args, **kw))

    def calls(self):
        return [json.loads(x) for x in self.log.read_text().splitlines()] if self.log.exists() else []

    def stops(self, why, *args, **kw):
        got = self.got(*args, **kw)
        self.assertEqual(got["outcome"], "stop", got)
        self.assertIn(why, got["outputs"]["reason"])
        self.assertEqual([got["outputs"][k] for k in ("item", "attempt")], ["none", 0])


class UnitsNext(Picking):
    def test_hands_out_the_unit_make_names_with_what_the_spec_says_of_it(self):
        got = self.got()
        self.assertEqual((got["outcome"], got["outputs"]), ("item", {
            "item": "internal/a:Parse", "package": "internal/a", "function": "Parse",
            "tests": "TestParse,FuzzParse", "attempt": 1, "reason": "none"}))
        self.assertEqual(self.calls(), [["-r", "-f", "Makefile", "-s", "--no-print-directory", "next-unit",
                                         f"SPEC={SPEC_PATH}", f"SPEC_COMMIT={self.spec_commit}"]])

    def test_reports_empty_when_make_does(self):
        self.says(next_report("none", "empty"))
        got = self.got()
        self.assertEqual((got["outcome"], got["outputs"]["item"]), ("empty", "none"))

    def test_five_attempts_for_each_function_then_a_stop(self):
        for attempt in range(1, 6):
            self.assertEqual(self.got(attempt)["outputs"]["attempt"], attempt)
        self.stops("D-30: internal/a:Parse is not finished after 5 attempts", 6)
        # Run again, as after a restart, and a pass later: still stopped.
        self.stops("D-30", 6)
        self.stops("D-30", 7)
        # Another function has attempts of its own.
        self.says(next_report("internal/a:Store.Put"))
        self.assertEqual(self.got(8)["outputs"]["attempt"], 1)

    def test_a_check_run_again_counts_once(self):
        for _ in range(8):
            self.assertEqual(self.got(1)["outputs"]["attempt"], 1)
        self.assertEqual(self.got(2)["outputs"]["attempt"], 2)

    def test_an_attempt_counts_for_one_function_only(self):
        self.got(1)
        self.says(next_report("internal/a:Store.Put"))
        self.assertEqual(self.got(1)["outputs"]["attempt"], 1)
        self.says(next_report())
        self.assertEqual(self.got(2)["outputs"]["attempt"], 1)

    def test_each_run_counts_for_itself(self):
        for attempt in range(1, 6):
            self.got(attempt)
        self.assertEqual(self.got(1, run="run_2")["outputs"]["attempt"], 1)

    def test_a_lost_or_damaged_record_hands_out_nothing(self):
        self.assert_no_judgement(self.pick(2), "no record of the attempts")
        self.got(1)
        record = self.state / "run_1--pick.json"
        for text in ("", "[]", "{", '{"a": 1}', '{"a": [0]}', '{"a": [true]}', '{"a": [1, 1]}',
                     "[" * 100000, '{"a": [' + "1," * 40000 + "2]}"):
            with self.subTest(text[:20]):
                record.write_text(text)
                self.assert_no_judgement(self.pick(2), "does not hold a record")
        record.unlink()
        record.symlink_to(self.out)
        self.assert_no_judgement(self.pick(2), "is not a regular file")
        record.unlink()
        self.assert_no_judgement(self.pick(2), "no record of the attempts")

    def test_the_record_is_kept_privately_and_outside_the_checkout(self):
        self.got()
        self.assertEqual(self.state.stat().st_mode & 0o777, 0o700)
        for bad, why in ((str(self.repo / "state"), "inside the checkout"), ("state", "not an absolute path")):
            self.assert_no_judgement(self.pick(env={"STP_UNITS_STATE_DIR": bad}), why)
        self.assertFalse((self.repo / "state").exists())
        self.state.chmod(0o755)
        self.assert_no_judgement(self.pick(), "not a private directory")

    def test_the_default_record_is_under_the_state_home(self):
        home = self.tmp / "xdg"
        self.assertEqual(self.reported(self.pick(env={"STP_UNITS_STATE_DIR": "", "XDG_STATE_HOME": str(home)}))
                         ["outcome"], "item")
        self.assertTrue((home / "stp-units" / "run_1--pick.json").is_file())

    def test_bad_inputs_give_no_judgement(self):
        for kw in ({"commit": "HEAD"}, {"commit": self.spec_commit[:12]}, {"run": "../x"}, {"run": ".x"},
                   {"attempt": 0}, {"attempt": "x"}, {"step": "a/b"}):
            with self.subTest(kw):
                self.assertEqual(self.pick(**kw).returncode, 1)
        self.assertEqual(self.calls(), [])

    def test_work_on_the_functions_does_not_stop_the_loop(self):
        self.write("internal/a/a.go", "package a\n\nfunc Parse() {}\n")
        self.write("internal/a/extra_test.go", "package a\n")
        self.commit()
        self.write("internal/a/wip.go", "package a\n")
        self.assertEqual(self.got()["outcome"], "item")

    def test_a_change_to_what_the_tests_author_committed_stops_the_loop(self):
        for path in (*TESTS, SPEC_PATH):
            with self.subTest(path):
                self.git("reset", "-q", "--hard", self.spec_commit)
                self.write(path, "package a // weaker\n")
                self.stops(f"uncommitted changes to files the loop depends on:  M {path}", run=f"r{len(path)}a")
                self.commit()
                self.stops(f"changed since the tests author's commit: {path}", run=f"r{len(path)}b")
        self.git("reset", "-q", "--hard", self.spec_commit)
        (self.repo / "internal/a/put_test.go").unlink()
        self.commit()
        self.stops("changed since", run="r_gone")
        self.assertEqual(self.calls(), [])

    def test_a_change_to_what_judges_the_loop_stops_it(self):
        for i, path in enumerate(("Makefile", "scripts/unit-input.py", "scripts/new.py", "tools/unitloop/x.go",
                                  "deploy/dev/Containerfile", ".paseo/plugins/playbooks/scripts/units-next",
                                  ".paseo/plugins/playbooks/units.yaml", "go.work")):
            with self.subTest(path):
                self.git("reset", "-q", "--hard", self.spec_commit)
                self.git("clean", "-qfd")
                file = self.repo / path
                before = file.read_text() if file.exists() else ""
                self.write(path, before + "# changed\n")
                self.stops("uncommitted changes", run=f"u{i}")
                self.commit()
                self.stops(f"changed since the tests author's commit: {path}", run=f"c{i}")
        self.assertEqual(self.calls(), [])

    def test_an_ignored_file_in_what_judges_the_loop_stops_it(self):
        (self.repo / ".git/info/exclude").write_text("*.go\n")
        self.write("tools/unitloop/planted.go", "package main\n")
        self.stops("planted.go")

    def test_a_planted_compiled_file_is_not_run(self):
        scripts = self.repo / ".paseo/plugins/playbooks/scripts"
        marker = plant_compiled(self.tmp, scripts / "units_lib.py")
        plant_compiled(self.tmp, self.repo / "scripts/unit-input.py")
        out = self.pick()
        self.assertEqual(self.reported(out)["outcome"], "stop")
        self.assertIn("__pycache__", self.reported(out)["outputs"]["reason"])
        self.assertFalse(marker.exists(), out.stdout + out.stderr)
        self.assertEqual(self.calls(), [])

    def test_any_compiled_file_among_what_judges_the_loop_stops_it(self):
        for i, (path, ignore) in enumerate((("scripts/__pycache__/export-tree.cpython-0.pyc", ""),
                                            ("scripts/__pycache__/x.pyc", "__pycache__/\n"),
                                            ("tools/unitloop/__pycache__/x.pyc", "*.pyc\n"),
                                            (".paseo/plugins/playbooks/scripts/__pycache__/x.pyc", ""))):
            with self.subTest(path):
                self.git("clean", "-qfdx")
                (self.repo / ".git/info/exclude").write_text(ignore)
                self.write(path, "x")
                self.stops("__pycache__", run=f"p{i}")
        self.assertEqual(self.calls(), [])

    def test_a_compiled_file_the_tests_author_committed_stops_the_loop(self):
        # git sees nothing changed here: only the search for such folders does.
        self.write("scripts/__pycache__/x.pyc", "x")
        self.commit()
        self.stops("compiled Python files", commit=self.git("rev-parse", "HEAD").strip())
        self.assertEqual(self.calls(), [])

    def test_an_index_flag_that_hides_edits_stops_the_loop(self):
        paths = ("Makefile", "scripts/unit-input.py", SPEC_PATH, *TESTS)
        for i, flag in enumerate(("--skip-worktree", "--assume-unchanged")):
            for j, path in enumerate(paths):
                with self.subTest(f"{flag} {path}"):
                    before = (self.repo / path).read_text()
                    self.git("update-index", flag, path)
                    self.write(path, before + "# hidden\n")
                    self.stops(f"{HIDDEN}{path}", run=f"f{i}_{j}")
                    self.write(path, before)
                    self.git("update-index", flag.replace("--", "--no-"), path)
        self.assertEqual(self.calls(), [])

    def test_a_clean_filter_that_hides_an_edit_stops_the_loop(self):
        saved = self.tmp / "saved"
        shutil.copy(self.repo / "Makefile", saved)
        self.git("config", "filter.h.clean", f"cat {saved}")
        (self.repo / ".git/info/attributes").write_text("Makefile filter=h\n")
        self.write("Makefile", "next-unit:\n\ttrue\n")
        self.git("add", "Makefile")
        self.assertEqual(self.git("status", "--porcelain"), "")
        self.stops(f"{HIDDEN}Makefile")
        self.assertEqual(self.calls(), [])

    def test_stat_settings_that_hide_an_edit_stop_the_loop(self):
        file = self.repo / "Makefile"
        self.git("config", "core.trustctime", "false")
        self.git("config", "core.checkStat", "minimal")
        old = file.stat().st_mtime_ns - 100 * 10**9
        os.utime(file, ns=(old, old))
        self.git("update-index", "--refresh")
        text = file.read_text()
        file.write_text(text.replace("next-unit", "next-unix"))
        os.utime(file, ns=(old, old))
        self.assertEqual(self.git("status", "--porcelain"), "")
        self.stops(f"{HIDDEN}Makefile")
        self.assertEqual(self.calls(), [])

    def test_a_filesystem_monitor_is_not_asked(self):
        hook = self.tmp / "monitor"
        hook.write_text("#!/bin/sh\nprintf 'tok\\0'\n")
        hook.chmod(0o755)
        self.git("config", "core.fsmonitor", str(hook))
        self.git("update-index", "--fsmonitor")
        self.git("status")
        self.git("status")
        self.write("Makefile", "next-unit:\n\ttrue\n")
        # The setup does hide it from a git that asks the monitor.
        self.assertEqual(self.git("status", "--porcelain"), "")
        self.stops("uncommitted changes to files the loop depends on:  M Makefile")
        self.assertEqual(self.calls(), [])

    def hide(self, path):
        self.git("update-index", "--skip-worktree", path)

    def test_a_file_that_is_gone_or_now_a_link_stops_the_loop(self):
        # The link leads to the same bytes: what differs is that it is one.
        copy = self.tmp / "copy"
        shutil.copy(self.repo / "Makefile", copy)
        self.hide("Makefile")
        (self.repo / "Makefile").unlink()
        self.stops(f"{HIDDEN}Makefile", run="gone")
        (self.repo / "Makefile").symlink_to(copy)
        self.stops(f"{HIDDEN}Makefile", run="link")
        self.assertEqual(self.calls(), [])

    def test_a_link_the_tests_author_committed_is_compared_by_where_it_leads(self):
        link = self.repo / "scripts/link"
        link.symlink_to("unit-input.py")
        commit = self.commit()
        self.assertEqual(self.got(run="same", commit=commit)["outcome"], "item")
        self.hide("scripts/link")
        link.unlink()
        link.symlink_to("elsewhere")
        self.stops(f"{HIDDEN}scripts/link", commit=commit, run="other")
        link.unlink()
        link.write_text("unit-input.py")
        self.stops(f"{HIDDEN}scripts/link", commit=commit, run="file")

    def test_a_folder_above_what_judges_swapped_for_a_link_stops_the_loop(self):
        self.write("tools/unitloop/x.go", "package main\n")
        commit = self.commit()
        shutil.move(self.repo / "tools", self.tmp / "tools")
        (self.repo / "tools").symlink_to(self.tmp / "tools")
        for path in self.git("ls-files", "tools").splitlines():
            self.hide(path)
        (self.tmp / "tools/unitloop/extra.go").write_text("package main\n")
        self.stops(f"{HIDDEN}tools/", commit=commit)
        self.assertEqual(self.calls(), [])

    def test_a_file_added_beside_one_that_differs_only_in_case_stops_the_loop(self):
        self.write("tools/unitloop/main.go", "package main\n")
        commit = self.commit()
        self.git("config", "core.ignorecase", "true")
        self.write("tools/unitloop/Main.go", "package main\n")
        self.assertEqual(self.git("status", "--porcelain"), "")
        self.stops("Main.go", commit=commit)
        self.assertEqual(self.calls(), [])

    def test_a_makefile_read_before_makefile_stops_the_loop(self):
        for i, name in enumerate(("GNUmakefile", "makefile")):
            with self.subTest(name):
                self.git("reset", "-q", "--hard", self.spec_commit)
                self.git("clean", "-qfdx")
                (self.repo / ".git/info/exclude").write_text("")
                self.write(name, "next-unit:\n")
                self.stops(name, run=f"u{i}")
                (self.repo / ".git/info/exclude").write_text(name + "\n")
                self.stops(name, run=f"i{i}")
                self.git("add", "-f", name)
                self.git("commit", "-q", "-m", "T-020: change")
                self.stops(name, run=f"c{i}")
                (self.repo / name).unlink()
                (self.repo / name).symlink_to("nowhere")
                self.commit()
                self.stops(name, run=f"l{i}")
        self.assertEqual(self.calls(), [])

    def test_such_a_makefile_stops_the_loop_even_unchanged_since_the_tests_authors_commit(self):
        for i, name in enumerate(("GNUmakefile", "makefile")):
            with self.subTest(name):
                self.git("checkout", "-q", "-B", f"m{i}", "origin/main")
                self.write(name, "next-unit:\n")
                self.commit()
                self.git("update-ref", "refs/remotes/origin/main", "HEAD")
                self.stops(name, commit=self.author(), run=f"r{i}")
        self.assertEqual(self.calls(), [])

    def test_a_judge_file_written_while_judging_stops_the_loop(self):
        self.stops("uncommitted changes", env={"FAKE_TOUCH": str(self.repo / "Makefile")})

    def test_the_tests_authors_commit_must_be_behind_head_and_add_the_spec(self):
        self.git("checkout", "-q", "-B", "other", "origin/main")
        self.write("internal/a/other.go", "package a\n")
        self.commit()
        self.stops("is not in the history of HEAD")
        self.stops("does not add docs/units/T-020.toml", commit=self.git("rev-parse", "HEAD").strip(), run="r2")
        self.stops("is not in the history of HEAD", commit="0" * 40, run="r3")

    def test_a_spec_the_loop_cannot_use_stops_it(self):
        for i, (spec, why) in enumerate((("task = 1\n", "cannot read the unit spec"),
                                         (SPEC.replace("T-020", "T-021"), "is for T-021"))):
            self.git("checkout", "-q", "-B", f"b{i}", "origin/main")
            self.stops(why, commit=self.author(spec=spec), run=f"r{i}")

    def test_no_judgement_from_make_stops_the_loop(self):
        self.stops("status 2): unitloop: cannot judge: it passed once",
                   env={"FAKE_STATUS": "2", "FAKE_STDERR": "x\nunitloop: cannot judge: it passed once\n"})

    def test_anything_but_a_report_of_a_unit_or_empty_stops_the_loop(self):
        bad = ["", "not json", "[]", "1", "null", '{"outcome": "empty"}', next_report("none", "item"),
               next_report("internal/a:Other"), next_report("internal/a:Parse", "empty"),
               next_report("internal/a:Parse", "success"), next_report(["internal/a:Parse"]),
               next_report() + "\ntrailing words", "[" * 100000]
        for i, text in enumerate(bad):
            with self.subTest(text[:40]):
                self.says(text)
                self.stops("report", run=f"r{i}")

    def test_what_make_prints_cannot_pose_as_the_scripts_report(self):
        self.says(next_report("none", "empty") + "\n" + next_report())
        out = self.pick()
        self.assertEqual(self.reported(out)["outcome"], "item")
        reports = [line for line in out.stdout.split("\n") if line.startswith("{")]
        self.assertEqual(len(reports), 1, out.stdout)


class UnitsNextTrust(Picking):
    """What the check trusts, moved by whoever builds the functions."""
    GUTTED = "package a\n\nfunc TestPut(t *testing.T) {} // gutted\n"
    PUT = "internal/a/put_test.go"

    def gut(self):
        self.write(self.PUT, self.GUTTED)
        self.commit("T-020: gut")

    def test_moving_origin_main_into_the_tests_authors_commits_hides_nothing(self):
        first = self.spec_commit
        self.write(SPEC_PATH, SPEC + "# second\n")
        second = self.commit()
        self.git("update-ref", "refs/remotes/origin/main", first)
        self.gut()
        self.stops(f"changed since the tests author's commit: {self.PUT}", commit=second)
        self.assertEqual(self.calls(), [])

    def test_a_graft_hides_nothing(self):
        spec = self.spec_commit
        self.git("rm", "-q", "--cached", SPEC_PATH)
        fake = self.git("commit-tree", self.git("write-tree").strip(), "-m", "x").strip()
        self.git("reset", "-q")
        (self.repo / ".git/info/grafts").write_text(f"{spec} {fake}\n")
        self.git("update-ref", "refs/remotes/origin/main", fake)
        self.gut()
        self.stops(f"changed since the tests author's commit: {self.PUT}")
        self.assertEqual(self.calls(), [])

    def test_a_shallow_file_and_a_moved_origin_main_hide_nothing(self):
        (self.repo / ".git/shallow").write_text(self.spec_commit + "\n")
        self.git("update-ref", "refs/remotes/origin/main", self.spec_commit)
        self.gut()
        self.stops(f"changed since the tests author's commit: {self.PUT}")

    def test_tests_and_test_data_from_before_the_tests_authors_commit_are_kept(self):
        self.write("internal/a/testdata/golden", "good\n")
        before = self.commit()
        self.write(SPEC_PATH, SPEC + "# second\n")
        spec = self.commit()
        for i, path in enumerate(("internal/a/old_test.go", "internal/a/testdata/golden")):
            with self.subTest(path):
                self.git("reset", "-q", "--hard", spec)
                self.write(path, "package a // weaker\n")
                self.stops("uncommitted changes", commit=spec, run=f"u{i}")
                self.commit()
                self.stops(f"changed since the tests author's commit: {path}", commit=spec, run=f"c{i}")
        self.assertNotEqual(before, spec)
        self.assertEqual(self.calls(), [])

    def test_a_change_to_the_modules_stops_the_loop(self):
        for i, path in enumerate(("go.mod", "go.sum", "vendor/modules.txt")):
            with self.subTest(path):
                self.git("reset", "-q", "--hard", self.spec_commit)
                self.git("clean", "-qfd")
                self.write(path, "x\n")
                self.stops("uncommitted changes", run=f"u{i}")
                self.commit()
                self.stops(f"changed since the tests author's commit: {path}", run=f"c{i}")
        self.assertEqual(self.calls(), [])

    def overwrite(self, oid, kind, data):
        """Replaces the stored object oid by other contents."""
        path = self.repo / ".git/objects" / oid[:2] / oid[2:]
        path.chmod(0o644)
        path.write_bytes(zlib.compress(b"%s %d\0" % (kind.encode(), len(data)) + data))

    def raw(self, kind, rev):
        return subprocess.run(["git", "cat-file", kind, rev], cwd=self.repo, env=self.env, check=True,
                              capture_output=True).stdout

    def test_a_rewritten_tree_object_hides_nothing(self):
        old = self.git("rev-parse", f"{self.spec_commit}:internal/a").strip()
        self.gut()
        self.overwrite(old, "tree", self.raw("tree", "HEAD:internal/a"))
        self.stops(f"the object {old} does not hold what its id says")
        self.assertEqual(self.calls(), [])

    def test_a_rewritten_blob_object_is_not_judged(self):
        oid = self.git("rev-parse", f"{self.spec_commit}:{self.PUT}").strip()
        self.overwrite(oid, "blob", self.GUTTED.encode())
        self.stops(f"the object {oid} does not hold what its id says")
        self.assertEqual(self.calls(), [])

    def test_make_and_what_it_runs_ask_no_graft_replacement_or_commit_graph(self):
        seen = self.tmp / "seen"
        (self.make / "make").write_text(
            f'#!/bin/sh\necho "$GIT_GRAFT_FILE $GIT_NO_REPLACE_OBJECTS $(git config core.commitGraph)" >{seen}\n'
            f"cat {self.out}\n")
        self.assertEqual(self.got()["outcome"], "item")
        self.assertEqual(seen.read_text().split(), [os.devnull, "1", "false"])


class RealMake(Repo):
    """units-next and units-deps with the real make, which chooses the file it
    reads, and the real unit-input.py."""

    def setUp(self):
        super().setUp()
        self.marker = self.tmp / "planted-ran"
        shutil.copy(ROOT / "scripts/export-tree.py", self.repo / "scripts/export-tree.py")
        self.write("Makefile", "next-unit:\n"
                   '\t@python3 -I scripts/unit-input.py next "$$SPEC_COMMIT" "$$SPEC" HEAD >/dev/null\n'
                   f"\t@echo '{next_report()}'\n"
                   "dev-deps:\n\t@true\n")
        self.commit()
        self.git("update-ref", "refs/remotes/origin/main", "HEAD")
        self.spec_commit = self.author()
        self.planted = (f"next-unit:\n\t@touch '{self.marker}'\n\t@echo '{next_report('none', 'empty')}'\n"
                        f"dev-deps:\n\t@touch '{self.marker}'\n")

    def pick(self, run="run_1"):
        return self.reported(self.script("units-next", run=run, task_id="T-020", spec_commit=self.spec_commit))

    def test_the_makefile_judges(self):
        got = self.pick()
        self.assertEqual((got["outcome"], got["outputs"]["item"]), ("item", "internal/a:Parse"), got)
        self.assertEqual(self.reported(self.script("units-deps"))["outcome"], "success")
        self.assertEqual(self.git("status", "--porcelain", "--ignored").strip(), "")

    def test_a_makefile_read_before_makefile_is_not_run(self):
        for i, name in enumerate(("GNUmakefile", "makefile")):
            with self.subTest(name):
                self.write(name, self.planted)
                got = self.pick(run=f"r{i}")
                self.assertEqual(got["outcome"], "stop", got)
                self.assertIn(name, got["outputs"]["reason"])
                self.assert_no_judgement(self.script("units-deps"), name)
                self.assertFalse(self.marker.exists())
                (self.repo / name).unlink()

    def test_make_does_not_remake_the_makefile_from_a_file_beside_it(self):
        # make's built-in rules copy Makefile.sh over an older Makefile.
        before = (self.repo / "Makefile").read_text()
        self.write("Makefile.sh", self.planted)
        os.utime(self.repo / "Makefile", (1_000_000_000, 1_000_000_000))
        for step in (self.pick, lambda: self.reported(self.script("units-deps"))):
            got = step()
            self.assertEqual((self.marker.exists(), (self.repo / "Makefile").read_text()), (False, before), got)

    def test_a_compiled_file_planted_for_a_script_make_runs_is_not_run(self):
        # unit-input.py loads export-tree.py by its path, which reads its cache.
        marker = plant_compiled(self.tmp, self.repo / "scripts/export-tree.py")
        got = self.pick()
        self.assertFalse(marker.exists(), got)
        self.assertEqual(got["outcome"], "stop", got)


class Planted(Repo):
    def test_no_file_beside_the_scripts_is_imported_in_place_of_a_module(self):
        commit = self.author()
        scripts = self.repo / ".paseo/plugins/playbooks/scripts"
        marker = self.tmp / "planted-ran"
        code = f"open({str(marker)!r}, 'w').close()\nraise SystemExit('planted code ran')\n"
        self.env.update(PATH=f"{self.tmp}{os.pathsep}{os.environ['PATH']}")
        (self.tmp / "make").write_text("#!/bin/sh\nexit 0\n")
        (self.tmp / "make").chmod(0o755)
        for planted in ("tempfile.py", "subprocess.py", "tomllib.py", "units_lib/__init__.py"):
            with self.subTest(planted):
                self.write(f".paseo/plugins/playbooks/scripts/{planted}", code)
                for name, step in (("spec-check", "check"), ("units-next", "pick"), ("units-deps", "deps"),
                                   ("toy-spec", "write"), ("toy-units-next", "pick")):
                    out = self.script(name, step=step, run=f"r{len(planted)}-{name}", task_id="T-020",
                                      spec_commit=commit, units="parse:1")
                    self.assertFalse(marker.exists(), f"{name}: {out.stdout}{out.stderr}")
                    outcome = self.reported(out)["outcome"]
                    self.assertEqual(outcome, {"spec-check": "rejected", "units-next": "stop",
                                               "units-deps": "success", "toy-spec": "success",
                                               "toy-units-next": "item"}[name], out.stdout)
                path = scripts / planted.split("/")[0]
                shutil.rmtree(path) if path.is_dir() else path.unlink()


class ReadReport(unittest.TestCase):
    """units-next's parser of make next-unit's output, on damaged input."""

    def setUp(self):
        from importlib.machinery import SourceFileLoader
        loader = SourceFileLoader("units_next", str(SCRIPTS / "units-next"))
        self.module = importlib.util.module_from_spec(importlib.util.spec_from_loader("units_next", loader))
        loader.exec_module(self.module)

    def test_damaged_output_names_a_unit_nothing_or_is_refused(self):
        units = {"internal/a:Parse": {}}
        rng = random.Random(212)
        seeds = [next_report().encode(), next_report("none", "empty").encode(), b"words\n" + next_report().encode()]
        for _ in range(4000):
            data = bytearray(rng.choice(seeds))
            for _ in range(rng.randint(1, 6)):
                at = rng.randrange(len(data) + 1)
                data[at:at + rng.randint(0, 4)] = rng.randbytes(rng.randint(0, 3)) or rng.choice(
                    [b"{", b"}", b"[", b'"', b"\n", b"null", b"empty", b"item"])
            try:
                got = self.module.read_report(bytes(data), units)
            except self.module.lib.Refused:
                continue
            self.assertIn(got, (None, "internal/a:Parse"), bytes(data))


class Others(Repo):
    def test_deps_is_make_dev_deps(self):
        self.write("Makefile", 'dev-deps:\n\t@echo built "$(FAIL)"; test -z "$(FAIL)"\n')
        self.assertEqual(self.reported(self.script("units-deps"))["outcome"], "success")
        self.assert_no_judgement(self.script("units-deps", env={"FAIL": "1"}), "make dev-deps failed")

    def test_the_other_steps_run_no_planted_compiled_file(self):
        commit = self.author()
        self.write("Makefile", "dev-deps:\n")
        scripts = self.repo / ".paseo/plugins/playbooks/scripts"
        for name, inputs in (("units-deps", {}), ("spec-check", {"task_id": "T-020", "spec_commit": commit})):
            with self.subTest(name):
                marker = plant_compiled(self.tmp, scripts / "units_lib.py")
                out = self.script(name, **inputs)
                self.assertFalse(marker.exists(), out.stdout + out.stderr)
                self.assertEqual(out.returncode, 0, out.stdout + out.stderr)

    def test_the_toy_pick_keeps_the_same_limit(self):
        def pick(attempt, units):
            return self.reported(self.script("toy-units-next", attempt=attempt, units=units))
        got = [pick(n, "parse:1,verify:9") for n in range(1, 8)]
        self.assertEqual([(g["outcome"], g["outputs"]["item"], g["outputs"]["attempt"]) for g in got], [
            ("item", "parse", 1), *(("item", "verify", n) for n in range(1, 6)), ("stop", "none", 0)])
        self.assertIn("D-30", got[-1]["outputs"]["reason"])


# T-230. Stands in for make in the quality checks: FAKE_PLAN says, for a target,
# what it prints, how it ends and what it does to the checkout meanwhile.
CHECK_MAKE = """#!/usr/bin/env python3
import json, os, pathlib, subprocess, sys
target = [a for a in sys.argv[1:] if a.startswith("verify-")][0]
with open(os.environ["FAKE_LOG"], "a") as log:
    log.write(json.dumps({"args": sys.argv[1:], "make": sorted(k for k in os.environ if k.startswith(("MAKE", "MFLAGS", "GNUMAKE")))}) + "\\n")
plan = json.loads(os.environ.get("FAKE_PLAN", "{}")).get(target, {})
if "write" in plan:
    pathlib.Path(plan["write"]).write_text("package a // written during the check\\n")
if plan.get("commit"):
    subprocess.run(["git", "commit", "-q", "--allow-empty", "-m", "T-020: moved"], check=True)
print(plan.get("out", target + ": PASS"))
sys.exit(plan.get("status", 0))
"""


class Quality(Repo):
    def setUp(self):
        super().setUp()
        self.spec_commit = self.author()
        self.write("internal/a/a.go", "package a // built\n")
        self.built = self.commit()
        self.stand_in()

    def stand_in(self):
        """A make that answers as FAKE_PLAN says."""
        bin_ = self.tmp / "path"
        bin_.mkdir()
        (bin_ / "make").write_text(CHECK_MAKE)
        (bin_ / "make").chmod(0o755)
        self.log = self.tmp / "log"
        self.env.update(PATH=f"{bin_}{os.pathsep}{os.environ['PATH']}", FAKE_LOG=str(self.log))

    def judge(self, plan=None, env=(), **inputs):
        given = {"task_id": "T-020", "spec_commit": self.spec_commit, **inputs}
        return self.script("quality", step="quality.check",
                           env={"FAKE_PLAN": json.dumps(plan or {}), **dict(env)}, **given)

    def calls(self):
        return [json.loads(x) for x in self.log.read_text().splitlines()] if self.log.exists() else []

    def rejected(self, why, plan=None):
        got = self.reported(self.judge(plan))
        self.assertEqual([got["outcome"], got["outputs"]["verdict"]], ["rejected", "rejected"], got)
        self.assertIn(why, got["outputs"]["reason"])

    def test_passes_when_both_checks_pass_against_origin_main(self):
        got = self.reported(self.judge())
        self.assertEqual([got["outcome"], got["outputs"]["verdict"], got["outputs"]["commit"]],
                         ["passed", "passed", self.built], got)
        self.assertEqual([c["args"] for c in self.calls()], [
            ["-r", "-f", "Makefile", "--no-print-directory", t, "BASE=origin/main"]
            for t in ("verify-quality", "verify-mutation")])

    def test_the_callers_make_settings_do_not_reach_make(self):
        env = {k: "-n" for k in ("MAKEFLAGS", "MFLAGS", "GNUMAKEFLAGS", "MAKEFILES", "MAKEOVERRIDES", "MAKELEVEL")}
        self.assertEqual(self.reported(self.judge(env=env))["outcome"], "passed")
        self.assertEqual([c["make"] for c in self.calls()], [[], []])

    def test_a_failed_check_rejects_and_the_slow_one_is_not_run_after_it(self):
        self.rejected("make verify-quality BASE=origin/main did not pass (status 2): 3 lines not run",
                      {"verify-quality": {"status": 2, "out": "3 lines not run"}})
        self.assertEqual(len(self.calls()), 1)

    def test_output_the_plugin_could_not_read_back_is_cut_in_the_middle(self):
        out = "first line\n" + "\n".join(NOISY for _ in range(19)) + "\nlast line"
        got = self.readable(self.judge({"verify-quality": {"status": 2, "out": out}}))
        self.assertEqual(got["outputs"]["verdict"], "rejected")
        reason = got["outputs"]["reason"]
        self.assertTrue(reason.startswith("make verify-quality BASE=origin/main did not pass"), reason[:200])
        self.assertTrue(reason.endswith("last line"), reason[-200:])
        self.assertIn("characters cut", reason)

    def test_a_surviving_mutant_rejects(self):
        self.rejected("make verify-mutation BASE=origin/main did not pass",
                      {"verify-mutation": {"status": 2, "out": "survived: a.go:1"}})

    def test_only_a_pass_line_and_status_zero_pass(self):
        for target in ("verify-quality", "verify-mutation"):
            for plan in ({"out": ""}, {"out": "done"}, {"out": f"{target}: PASS\nand then more"},
                         {"status": 1}, {"out": "verify-red: PASS"}):
                with self.subTest(target=target, plan=plan):
                    self.rejected(f"make {target} BASE=origin/main did not pass", {target: plan})

    def test_what_is_not_committed_is_rejected_before_make_runs(self):
        self.write("internal/a/new.go", "package a\n")
        self.rejected("uncommitted changes, which are not judged: ?? internal/a/new.go")
        self.assertEqual(self.calls(), [])

    def test_a_change_to_the_tests_writers_files_is_rejected(self):
        for name in ("internal/a/parse_test.go", SPEC_PATH):
            with self.subTest(name=name):
                self.git("reset", "-q", "--hard", self.built)
                self.write(name, "package a\n")
                self.commit()
                self.rejected(f"changed since the tests author's commit: {name}")
        self.assertEqual(self.calls(), [])

    def test_a_change_to_what_judges_is_rejected(self):
        for name in ("Makefile", "scripts/unit-input.py", "tools/quality/main.go", "tools/mutation/main.go",
                     ".paseo/plugins/playbooks/scripts/quality.orig", "deploy/dev/x", "go.work"):
            with self.subTest(name=name):
                self.git("reset", "-q", "--hard", self.built)
                self.write(name, "changed\n")
                self.commit()
                self.rejected("changed since the tests author's commit")
        self.assertEqual(self.calls(), [])

    def test_a_change_to_what_go_builds_with_is_rejected(self):
        for name in ("go.mod", "go.sum", "vendor/modules.txt"):
            with self.subTest(name=name):
                self.git("reset", "-q", "--hard", self.built)
                self.write(name, "replace example.com/x => ./x\n")
                self.commit()
                self.rejected(f"changed since the tests author's commit: {name}")
        self.assertEqual(self.calls(), [])

    def test_a_weakened_test_from_before_the_tests_writer_is_rejected(self):
        self.write("internal/a/old_test.go", "package a // weakened\n")
        self.commit()
        self.rejected("changed since the tests author's commit: internal/a/old_test.go")
        self.assertEqual(self.calls(), [])

    def test_new_tests_of_the_implementer_do_not_stop_it(self):
        self.write("internal/a/more_test.go", "package a\n")
        self.commit()
        self.assertEqual(self.reported(self.judge())["outcome"], "passed")

    def test_a_makefile_read_before_makefile_is_rejected(self):
        self.write("GNUmakefile", "verify-quality:\n")
        self.commit()
        self.rejected("make would read GNUmakefile")
        self.assertEqual(self.calls(), [])

    def test_a_check_that_changes_the_checkout_is_rejected(self):
        for plan, why in (({"write": "internal/a/a.go"}, "uncommitted changes"),
                          ({"write": "internal/a/parse_test.go"}, "uncommitted changes to files the loop depends on"),
                          ({"commit": True}, "HEAD moved")):
            with self.subTest(plan=plan):
                self.git("reset", "-q", "--hard", self.built)
                self.rejected(why, {"verify-mutation": plan})

    def test_bad_inputs_give_no_judgement(self):
        self.assert_no_judgement(self.judge(task_id="T-20"), "PLAYBOOK_INPUT_TASK_ID")
        self.assert_no_judgement(self.judge(spec_commit="HEAD"), "PLAYBOOK_INPUT_SPEC_COMMIT")
        self.assertEqual(self.calls(), [])


class TaskRoute(Repo):
    """task-route: which way route_task builds a task (T-274)."""

    PROTECTED = ["tasks/", "tools/", "scripts/", ".paseo/", "Makefile"]

    def plan(self, paths, role="implementer", files=()):
        """origin/main holds one task T-020 with these paths, and these files."""
        self.write("tasks/tasks.toml", f"protected = {json.dumps(self.PROTECTED)}\n"
                   f'[[task]]\nid = "T-020"\ntitle = "t"\nrole = "{role}"\ndepends = []\n'
                   f'paths = {json.dumps(list(paths))}\nacceptance = []\ndone = "as this test says"\n')
        for name in files:
            self.write(name, "x\n")
        base = self.commit("plan: changed")
        self.git("update-ref", "refs/remotes/origin/main", base)
        return base

    def route(self, task_id="T-020"):
        return self.script("task-route", step="route", task_id=task_id)

    def taken(self, outcome, paths, **plan):
        base = self.plan(paths, **plan)
        got = self.reported(self.route())
        self.assertEqual((got["outcome"], got["outputs"]), (outcome, {"base": base}), (paths, got))
        return got["summary"]

    def test_a_task_of_documents_takes_the_route_without_go(self):
        said = self.taken("without_go", ["docs/guide/", "docs/NOTE.md"], files=["docs/README.md"])
        self.assertIn("no Go package", said)

    def test_any_go_package_in_the_paths_takes_the_route_of_task(self):
        for paths, files in ((["internal/a/"], ()), (["docs/", "internal/a/"], ()), (["internal/a/a.go"], ()),
                             # Not written yet.
                             (["internal/new/"], ()), (["cmd/new/"], ()), (["internal/new/new.go"], ()),
                             (["deploy/new/"], ["deploy/hosts/hosts.go"]),
                             # Go deeper than the folder named, and around the packages.
                             (["deploy/"], ["deploy/hosts/hosts.go"]), (["internal/"], ()),
                             (["docs/NOTE.md", "go.mod", "go.sum"], ()), (["vendor/"], ())):
            with self.subTest(paths=paths):
                self.taken("go", paths, files=files)

    def test_paths_without_a_go_package_take_the_route_without_go(self):
        for paths, files in ((["web/control/"], ["web/control/index.html"]), (["web/new/"], ["web/index.html"]),
                             (["new/"], ()), (["config/a.example.yaml"], ()), (["internal/shared.txt"], ()),
                             (["cargo/"], ()), (["docs/go.md"], ())):
            with self.subTest(paths=paths):
                self.taken("without_go", paths, files=files)

    def test_the_go_tasks_of_this_repositorys_plan_keep_their_route(self):
        routes = importlib.util.spec_from_file_location("route_lib_under_test", SCRIPTS / "route_lib.py")
        module = importlib.util.module_from_spec(routes)
        routes.loader.exec_module(module)
        plan = {t["id"]: t for t in tomllib.loads((ROOT / "tasks/tasks.toml").read_text())["task"]}
        # As before their packages were written, too.
        for files in ([], ["README.md", "docs/NOTE.md"]):
            for task_id in ("T-010", "T-011", "T-020", "T-030", "T-050", "T-060", "T-070", "T-080", "T-090",
                            "T-100", "T-110", "T-152", "T-153", "T-154"):
                self.assertTrue(module.has_go(plan[task_id]["paths"], files), task_id)

    def test_a_lead_task_of_the_makefile_has_no_go_and_is_left_for_a_person(self):
        said = self.taken("left", ["Makefile"], role="lead")
        self.assertIn("no Go package in its paths and role lead", said)

    def test_no_task_of_another_role_is_built(self):
        for role in ("lead", "tests", "infra", "human"):
            for paths in (["docs/"], ["internal/a/"]):
                with self.subTest(role=role, paths=paths):
                    self.taken("left", paths, role=role)

    def test_an_implementer_that_claims_a_protected_path_is_refused(self):
        for path in ("Makefile", "tools/x/", ".paseo/plugins/playbooks/", "scripts/gate.sh"):
            with self.subTest(path=path):
                self.plan(["docs/", path])
                self.assert_no_judgement(self.route(), f"claims protected paths: {path}")

    def test_the_plan_is_read_from_where_the_branch_left_main(self):
        base = self.plan(["internal/a/"])
        self.write("tasks/tasks.toml", (self.repo / "tasks/tasks.toml").read_text().replace("internal/a/", "docs/"))
        self.assertEqual(self.reported(self.route())["outcome"], "go")
        self.commit()
        got = self.reported(self.route())
        self.assertEqual((got["outcome"], got["outputs"]["base"]), ("go", base))

    def test_what_cannot_be_read_gives_no_judgement(self):
        self.assert_no_judgement(self.route("T-20"), "PLAYBOOK_INPUT_TASK_ID")
        self.assert_no_judgement(self.route("T-021"), "holds no task T-021")
        self.plan([])
        self.assert_no_judgement(self.route(), "without paths")
        self.write("tasks/tasks.toml", "[[task")
        self.git("update-ref", "refs/remotes/origin/main", self.commit("plan: broken"))
        self.assert_no_judgement(self.route(), "tasks/tasks.toml cannot be read")

    def block(self, name, step):
        """The text of one step of a playbook."""
        text = (PLAYBOOKS / f"{name}.yaml").read_text()
        found = re.findall(rf"(?ms)^  - id: {step}\n(.*?)(?=^  - id: |^\S|\Z)", text)
        self.assertEqual(len(found), 1, f"{name}.{step}")
        return found[0]

    def test_each_route_leads_to_its_playbook(self):
        for step, needs, outcome, playbook in (("task", "route", "go", "task"),
                                               ("plain", "task", "without_go", "task_without_go")):
            text = self.block("route_task", step)
            self.assertIn(f"    needs: [{needs}]\n", text)
            self.assertIn(f"    when: {{ steps.route.outcome: {outcome} }}\n", text)
            self.assertIn(f"    playbook: {{ name: {playbook} }}\n", text)
        self.assertIn("      left: { end: blocked }\n", self.block("route_task", "route"))

    def test_the_route_without_go_is_one_implementation_step_and_then_every_check(self):
        text = (PLAYBOOKS / "task_without_go.yaml").read_text()
        order = ["sent_back", "build", "quality", "quality_verdict", "gate", "gate_verdict", "review",
                 "review_verdict", "approve", "deliver"]
        self.assertEqual(re.findall(r"(?m)^  - id: (\S+)$", text), order)
        # Each waits for the one before it.
        self.assertEqual(re.findall(r"(?m)^    needs: \[(\S+)\]$", text), order[:-1])
        self.assertEqual(re.findall(r"(?m)^      name: (\S+)$", text), ["implementer"])
        self.assertEqual(re.findall(r"(?m)^    playbook: \{ name: (\S+) \}$", text), ["gate", "review", "deliver"])
        self.assertNotRegex(text, r"(?m)^\s*(agent|provider|model|tier|when):")
        # From the verdict on the quality checks on, it is what task does.
        for step in order[3:]:
            self.assertEqual(self.block("task_without_go", step).rstrip(), self.block("task", step).rstrip(), step)


class QualityWithoutGo(Quality):
    """The quality step on the route without Go: handed the commit the task
    started from, and no tests author's commit. What it does with make is
    inherited from Quality."""

    def setUp(self):
        Repo.setUp(self)
        self.git("checkout", "-q", "main")
        self.write("docs/NOTE.md", "a note\n")
        self.write("web/testdata/page.html", "a page\n")
        self.base = self.commit("docs: a note")
        self.git("update-ref", "refs/remotes/origin/main", self.base)
        self.git("checkout", "-q", "-B", "task")
        self.write("docs/NOTE.md", "a better note\n")
        self.built = self.commit()
        self.stand_in()

    def judge(self, plan=None, env=(), **inputs):
        given = {"task_id": "T-020", "base_commit": self.base, **inputs}
        return self.script("quality", step="plain.quality",
                           env={"FAKE_PLAN": json.dumps(plan or {}), **dict(env)}, **given)

    def changed(self, name, why, text="changed\n"):
        with self.subTest(name=name):
            self.git("reset", "-q", "--hard", self.built)
            self.write(name, text)
            self.commit()
            self.rejected(why)

    def test_a_change_to_the_tests_writers_files_is_rejected(self):
        # There is no tests writer here: what was there before the task counts.
        for name in ("web/testdata/page.html",):
            self.changed(name, f"changed since the task started, and not this task's to change: {name}")
        self.assertEqual(self.calls(), [])

    def test_a_change_to_what_judges_is_rejected(self):
        for name in ("Makefile", "scripts/unit-input.py", ".paseo/plugins/playbooks/scripts/quality.orig",
                     "deploy/dev/x", "go.work", "tools/quality/notes.txt", "tools/mutation/notes.txt"):
            self.changed(name, "changed since the task started")
        self.assertEqual(self.calls(), [])

    def test_a_change_to_what_go_builds_with_is_rejected(self):
        for name in ("go.mod", "go.sum", "vendor/modules.txt"):
            self.changed(name, f"changed since the task started, and not this task's to change: {name}")
        self.assertEqual(self.calls(), [])

    def test_any_change_to_a_go_file_is_rejected(self):
        for name in ("internal/a/a.go", "internal/a/old_test.go", "docs/tool/main.go", "docs/tool/main_test.go"):
            self.changed(name, f"the change touches Go files: {name}")
        self.git("reset", "-q", "--hard", self.built)
        (self.repo / "internal/a/a.go").unlink()
        self.commit()
        self.rejected("the change touches Go files: internal/a/a.go")
        self.assertEqual(self.calls(), [])

    def test_a_weakened_test_from_before_the_tests_writer_is_rejected(self):
        self.changed("internal/a/old_test.go", "the change touches Go files: internal/a/old_test.go")

    def test_new_tests_of_the_implementer_do_not_stop_it(self):
        self.write("web/control/test_page.py", "import unittest\n")
        self.commit()
        self.assertEqual(self.reported(self.judge())["outcome"], "passed")

    def test_a_check_that_changes_the_checkout_is_rejected(self):
        for plan, why in (({"write": "docs/NOTE.md"}, "uncommitted changes"),
                          ({"write": "go.mod"}, "uncommitted changes to files that judge the change"),
                          ({"commit": True}, "HEAD moved")):
            with self.subTest(plan=plan):
                self.git("reset", "-q", "--hard", self.built)
                self.git("clean", "-q", "-f")
                self.rejected(why, {"verify-mutation": plan})

    def test_an_edit_git_status_does_not_see_is_rejected(self):
        self.hide_edit("scripts/unit-input.py", "import", "impart")
        self.rejected("though git reports no change: scripts/unit-input.py")
        self.assertEqual(self.calls(), [])

    def test_a_commit_that_is_not_behind_head_is_rejected(self):
        other = self.git("commit-tree", "-m", "other", f"{self.base}^{{tree}}").strip()
        got = self.reported(self.judge(base_commit=other))
        self.assertEqual(got["outcome"], "rejected")
        self.assertIn("is not in the history of HEAD", got["outputs"]["reason"])

    def test_bad_inputs_give_no_judgement(self):
        self.assert_no_judgement(self.judge(task_id="T-20"), "PLAYBOOK_INPUT_TASK_ID")
        self.assert_no_judgement(self.judge(base_commit="HEAD"), "PLAYBOOK_INPUT_BASE_COMMIT")
        self.assert_no_judgement(self.judge(base_commit=""), "PLAYBOOK_INPUT_BASE_COMMIT")
        # Never both ways at once: neither would say what the change is held to.
        self.assert_no_judgement(self.judge(spec_commit=self.base), "together with a tests author's commit")
        self.assert_no_judgement(self.judge(unit_spec="none"), "together with a tests author's commit")
        self.assertEqual(self.calls(), [])


GATE = """#!/usr/bin/env python3
import json, os, pathlib, subprocess, sys
with open(os.environ["FAKE_LOG"], "a") as log:
    log.write(json.dumps({"args": sys.argv[1:], "make": "MAKEFLAGS" in os.environ}) + "\\n")
if os.environ.get("FAKE_SEEN"):
    def said(*args):
        return subprocess.run(["git", *args], check=True, capture_output=True, text=True).stdout
    files = {str(p): p.read_text() for p in pathlib.Path(".").rglob("*")
             if p.is_file() and p.parts[0] != ".git"}
    pathlib.Path(os.environ["FAKE_SEEN"]).write_text(json.dumps({
        "at": os.getcwd(), "files": files, "head": said("rev-parse", "HEAD").strip(),
        "refs": said("for-each-ref", "--format=%(refname) %(objectname)").splitlines(),
        "hooks": os.path.lexists(".git/hooks"), "remotes": said("remote")}))
if os.environ.get("FAKE_TOUCH"):
    pathlib.Path(os.environ["FAKE_TOUCH"]).write_text("package a // written by the gate\\n")
if os.environ.get("FAKE_COMMIT"):
    subprocess.run(["git", "commit", "-q", "--allow-empty", "-m", "T-020: moved"], check=True)
print(os.environ.get("FAKE_OUT", "gate: PASS " + sys.argv[1]))
sys.exit(int(os.environ.get("FAKE_STATUS", "0")))
"""


class Gate(Repo):
    def setUp(self):
        super().setUp()
        self.git("checkout", "-q", "main")
        self.write("scripts/gate.sh", GATE)
        (self.repo / "scripts/gate.sh").chmod(0o755)
        self.commit("start the gate")
        self.origin = self.tmp / "origin.git"
        self.git("init", "-q", "--bare", "-b", "main", str(self.origin))
        self.git("remote", "add", "origin", str(self.origin))
        self.git("push", "-q", "origin", "main")
        self.git("checkout", "-q", "-B", "task")
        self.log = self.tmp / "log"
        self.env["FAKE_LOG"] = str(self.log)

    def work(self, subject="T-020: change"):
        self.write("internal/a/a.go", f"package a // {subject}\n")
        return self.commit(subject)

    def judge(self, task_id="T-020", checked=None, **env):
        checked = self.git("rev-parse", "HEAD").strip() if checked is None else checked
        return self.script("gate", step="gate.run", env=env, task_id=task_id, checked_commit=checked)

    def calls(self):
        return [json.loads(x) for x in self.log.read_text().splitlines()] if self.log.exists() else []

    def rejected(self, why, **env):
        got = self.reported(self.judge(**env))
        self.assertEqual([got["outcome"], got["outputs"]["verdict"]], ["rejected", "rejected"], got)
        self.assertIn(why, got["outputs"]["reason"])

    def test_passes_the_commit_the_gate_passed(self):
        commit = self.work()
        got = self.reported(self.judge(MAKEFLAGS="-n"))
        self.assertEqual([got["outcome"], got["outputs"]["verdict"], got["outputs"]["commit"]],
                         ["passed", "passed", commit], got)
        self.assertEqual(self.calls(), [{"args": ["T-020", "origin/main"], "make": False}])

    def test_a_commit_the_quality_checks_did_not_pass_is_rejected_before_the_gate_runs(self):
        checked = self.work()
        self.work("T-020: after the quality checks")
        now = self.git("rev-parse", "HEAD").strip()
        got = self.reported(self.judge(checked=checked))
        self.assertEqual(got["outputs"]["verdict"], "rejected", got)
        self.assertIn(f"HEAD is {now}, not {checked}, the commit the quality checks passed", got["outputs"]["reason"])
        self.assertEqual(self.calls(), [])

    def test_without_the_commit_the_quality_checks_passed_there_is_no_judgement(self):
        commit = self.work()
        for bad in ("", "HEAD", commit[:12]):
            with self.subTest(checked=bad):
                self.assert_no_judgement(self.judge(checked=bad), "PLAYBOOK_INPUT_CHECKED_COMMIT")
        self.assertEqual(self.calls(), [])

    def test_output_the_plugin_could_not_read_back_is_cut_in_the_middle(self):
        self.work()
        out = "first line\n" + "\n".join(NOISY for _ in range(19)) + "\nlast line"
        got = self.readable(self.judge(FAKE_OUT=out, FAKE_STATUS="1"))
        self.assertEqual(got["outputs"]["verdict"], "rejected")
        reason = got["outputs"]["reason"]
        self.assertTrue(reason.startswith("scripts/gate.sh T-020 origin/main did not pass"), reason[:200])
        self.assertTrue(reason.endswith("last line"), reason[-200:])
        self.assertIn("characters cut", reason)

    def hidden_source(self, how):
        """A commit, and beside it a source file git status leaves out."""
        self.write("internal/a/a.go", "package a\n")
        if how == "gitignore":
            self.write("internal/a/.gitignore", "zz.go\n")
        commit = self.commit("T-020: change")
        if how == "gitignore":
            self.write("internal/a/zz.go", "package a\n")
        elif how == "exclude":
            self.write(".git/info/exclude", "zz.go\n")
            self.write("internal/a/zz.go", "package a\n")
        else:
            self.git("update-index", how, "internal/a/a.go")
            self.write("internal/a/a.go", "package a // not what is committed\n")
        self.assertEqual(self.git("status", "--porcelain"), "")
        return commit

    def judged_alone(self, commit):
        """The gate passes commit, and saw its files and no other: whatever lies
        in the run's checkout neither stops it nor reaches it. The checkout is
        left as it was."""
        seen = self.tmp / "seen.json"
        before = self.git("status", "--porcelain", "--ignored", "--untracked-files=all"), self.git("for-each-ref")
        got = self.reported(self.judge(checked=commit, FAKE_SEEN=str(seen)))
        self.assertEqual([got["outcome"], got["outputs"]["commit"]], ["passed", commit], got)
        saw = json.loads(seen.read_text())
        names = self.git("ls-tree", "-r", "--name-only", commit).splitlines()
        self.assertEqual(saw["files"], {name: self.git("show", f"{commit}:{name}") for name in names})
        main = self.git("rev-parse", "refs/remotes/origin/main").strip()
        self.assertEqual((saw["head"], saw["refs"], saw["hooks"], saw["remotes"]),
                         (commit, [f"refs/heads/judged {commit}", f"refs/remotes/origin/main {main}"], False, ""))
        self.assertFalse(pathlib.Path(saw["at"]).is_relative_to(self.repo))
        self.assertFalse(os.path.lexists(saw["at"]))
        self.assertEqual((self.git("status", "--porcelain", "--ignored", "--untracked-files=all"),
                          self.git("for-each-ref")), before)

    def test_what_agents_hooks_leave_neither_stops_the_gate_nor_reaches_it(self):
        commit = self.work()
        self.write(".gitignore", "graft/\n")
        self.write(".ignore", "x\n")
        self.write("graft/notes.md", "x\n")
        self.write("internal/a/new.go", "package a\n")
        self.write("makefile", "verify:\n")
        self.judged_alone(commit)

    def test_a_file_git_status_leaves_out_does_not_reach_the_gate(self):
        start = self.work()
        for how in ("gitignore", "exclude"):
            with self.subTest(how=how):
                self.judged_alone(self.hidden_source(how))
                self.git("reset", "-q", "--hard", start)
                self.git("clean", "-qfdx")
                self.write(".git/info/exclude", "")

    def test_an_edited_file_of_the_commit_is_rejected_before_the_gate_runs(self):
        start = self.work()
        for how, said in (("--assume-unchanged", "h internal/a/a.go"), ("--skip-worktree", "S internal/a/a.go")):
            with self.subTest(how=how):
                self.hidden_source(how)
                self.rejected(said)
                self.git("update-index", how.replace("--", "--no-", 1), "internal/a/a.go")
                self.git("reset", "-q", "--hard", start)
        self.write("internal/a/a.go", "package b\n")
        self.rejected("uncommitted changes to files of the commit:  M internal/a/a.go")
        self.git("add", "-A")
        self.rejected("uncommitted changes to files of the commit: M  internal/a/a.go")
        self.git("reset", "-q", "--hard", start)
        self.write("internal/a/new.go", "package a\n")
        self.git("add", "-A")
        self.rejected("uncommitted changes to files of the commit: A  internal/a/new.go")
        self.assertEqual(self.calls(), [])

    def test_an_edit_git_status_does_not_see_is_rejected_before_the_gate_runs(self):
        self.work()
        self.hide_edit("internal/a/a.go", "change", "edited")
        self.rejected("differs from HEAD: internal/a/a.go")
        self.assertEqual(self.calls(), [])

    def test_cdpath_does_not_lead_the_gate_out_of_the_fresh_checkout(self):
        real = (ROOT / "scripts/gate.sh").read_text()
        line = 'cd "$(dirname "$0")/.."'
        self.assertIn(f"\n{line}\n", real)
        self.git("checkout", "-q", "main")
        self.write("scripts/gate.sh", f'#!/usr/bin/env bash\nset -e\n{line}\npwd -P > "$FAKE_SEEN"\n'
                   'echo "gate: PASS $1"\n')
        self.commit("a gate in bash")
        self.git("push", "-q", "origin", "main")
        self.git("checkout", "-q", "-B", "task")
        self.work()
        seen = self.tmp / "seen"
        self.assertEqual(self.reported(self.judge(FAKE_SEEN=str(seen), CDPATH=str(self.repo)))["outcome"], "passed")
        self.assertNotEqual(seen.read_text().strip(), str(self.repo))
        self.assertRegex(seen.read_text(), r"/stp-gate-[^/]+/tree\n$")

    def test_a_hook_or_a_ref_of_the_checkout_does_not_reach_the_gate(self):
        commit = self.work()
        self.write(".git/hooks/post-checkout", "#!/bin/sh\ntouch planted\n")
        (self.repo / ".git/hooks/post-checkout").chmod(0o755)
        self.git("config", "core.hooksPath", str(self.repo / ".git/hooks"))
        self.git("tag", "origin/main", commit)
        self.judged_alone(commit)

    def test_a_hook_the_users_git_settings_name_does_not_run_in_the_fresh_checkout(self):
        commit = self.work()
        ran, hooks = self.tmp / "ran", self.tmp / "hooks"
        hooks.mkdir()
        (hooks / "post-checkout").write_text(f"#!/bin/sh\ntouch '{ran}'\n")
        (hooks / "post-checkout").chmod(0o755)
        settings = self.tmp / "gitconfig"
        settings.write_text(f"[core]\n\thooksPath = {hooks}\n")
        got = self.reported(self.judge(checked=commit, GIT_CONFIG_GLOBAL=str(settings)))
        self.assertEqual(got["outcome"], "passed", got)
        self.assertFalse(ran.exists(), "the hook ran")

    def test_no_hook_the_users_git_settings_name_runs_in_the_fresh_repository(self):
        commit = self.work()
        ran, hooks = self.tmp / "ran", self.tmp / "hooks"
        hooks.mkdir()
        for name in ("reference-transaction", "post-checkout", "post-index-change"):
            (hooks / name).write_text(f"#!/bin/sh\necho \"{name} $(pwd -P)\" >> '{ran}'\n")
            (hooks / name).chmod(0o755)
        settings = self.tmp / "gitconfig"
        settings.write_text(f"[core]\n\thooksPath = {hooks}\n")
        # A commit only the remote has, so that the run's own fetch updates a ref.
        main = self.git("commit-tree", "-m", "on", "-p", "origin/main", "origin/main^{tree}").strip()
        before = self.git("rev-parse", "refs/remotes/origin/main").strip()
        self.git("push", "-q", "origin", f"{main}:main")
        # The push moved this checkout's record of the remote too.
        self.git("update-ref", "refs/remotes/origin/main", before)
        got = self.reported(self.judge(checked=commit, GIT_CONFIG_GLOBAL=str(settings)))
        self.assertEqual(got["outcome"], "passed", got)
        where = ran.read_text().splitlines()
        # The settings were in force: the run's own checkout ran the hook.
        self.assertIn(f"reference-transaction {self.repo}", where)
        self.assertEqual([line for line in where if "/stp-gate-" in line], [])

    def gate_that(self, *lines):
        """Makes origin/main's gate.sh run lines and pass, and commits work."""
        self.git("checkout", "-q", "main")
        self.write("scripts/gate.sh", "\n".join(["#!/bin/sh", "set -e", *lines, 'echo "gate: PASS $1"', ""]))
        self.commit("another gate")
        self.git("push", "-q", "origin", "main")
        self.git("checkout", "-q", "-B", "task")
        self.env["RUN_CHECKOUT"] = str(self.repo)
        return self.work()

    def test_a_file_of_the_commit_edited_in_the_runs_checkout_while_the_gate_runs_is_rejected(self):
        commit = self.gate_that('echo "// meanwhile" >> "$RUN_CHECKOUT/internal/a/a.go"')
        self.rejected("the checkout changed while the gate ran")
        self.assertNotEqual(self.git("status", "--porcelain"), "")
        self.assertEqual(self.git("rev-parse", "HEAD").strip(), commit)

    def test_a_head_of_the_runs_checkout_moved_while_the_gate_runs_is_rejected(self):
        commit = self.gate_that('git -C "$RUN_CHECKOUT" commit -q --allow-empty -m "T-020: meanwhile"')
        self.rejected("the checkout changed while the gate ran")
        self.assertNotEqual(self.git("rev-parse", "HEAD").strip(), commit)
        self.assertEqual(self.git("status", "--porcelain"), "")

    def test_an_untracked_or_ignored_file_written_in_the_runs_checkout_while_the_gate_runs_passes(self):
        self.write("internal/a/.gitignore", "zz.go\n")
        commit = self.gate_that('touch "$RUN_CHECKOUT/internal/a/zz.go" "$RUN_CHECKOUT/internal/a/new.go"')
        got = self.reported(self.judge())
        self.assertEqual([got["outcome"], got["outputs"]["commit"]], ["passed", commit], got)
        self.assertTrue((self.repo / "internal/a/new.go").exists() and (self.repo / "internal/a/zz.go").exists())

    def test_a_fresh_checkout_that_does_not_hold_the_commits_bytes_is_rejected(self):
        self.write("internal/a/.gitattributes", "a.go text eol=crlf\n")
        self.work()
        self.rejected("does not hold the files of the commit")
        self.assertEqual(self.calls(), [])

    def test_a_repository_named_by_the_environment_gives_no_judgement(self):
        self.work()
        self.assert_no_judgement(self.judge(GIT_DIR=str(self.repo / ".git"), GIT_WORK_TREE=str(self.repo)),
                                 "GIT_DIR is set")
        self.assertEqual(self.calls(), [])

    def test_a_temporary_directory_inside_the_checkout_gives_no_judgement(self):
        self.work()
        (self.repo / "tmp").mkdir()
        self.assert_no_judgement(self.judge(TMPDIR=str(self.repo / "tmp")), "is inside the checkout")
        self.assertEqual((self.calls(), os.listdir(self.repo / "tmp")), ([], []))

    def test_an_ignored_file_written_while_the_gate_runs_is_rejected(self):
        self.write("internal/a/.gitignore", "zz.go\n")
        self.work()
        self.rejected("the checkout changed while the gate ran", FAKE_TOUCH="internal/a/zz.go")

    def test_only_status_zero_and_the_gates_pass_line_for_this_task_pass(self):
        self.work()
        for env in ({"FAKE_STATUS": "1"}, {"FAKE_OUT": ""}, {"FAKE_OUT": "gate: PASS T-021"},
                    {"FAKE_OUT": "gate: PASS T-020\nmore"}):
            with self.subTest(env=env):
                self.rejected("scripts/gate.sh T-020 origin/main did not pass", **env)

    def test_the_gate_is_not_pointed_at_another_task(self):
        self.work("T-021: someone elses")
        self.rejected("every commit message must start with 'T-020: ': T-021: someone elses")
        self.work()
        self.rejected("every commit message must start with 'T-020: '")
        self.assertEqual(self.calls(), [])

    def test_a_subject_without_the_id_is_rejected(self):
        self.work("fix")
        self.rejected("every commit message must start with")
        self.assertEqual(self.calls(), [])

    def test_a_branch_with_no_commit_is_rejected(self):
        self.rejected("no commits on this branch yet")
        self.assertEqual(self.calls(), [])

    def test_origin_main_is_fetched_first(self):
        self.work()
        # The branch's commit reaches the remote's main behind this checkout's back.
        self.git("push", "-q", str(self.origin), "HEAD:main")
        self.rejected("no commits on this branch yet")

    def test_origin_main_is_fetched_whatever_the_remote_is_set_to_fetch(self):
        self.work()
        self.git("push", "-q", str(self.origin), "HEAD:main")
        self.git("config", "--unset-all", "remote.origin.fetch")
        self.rejected("no commits on this branch yet")

    def test_a_failed_fetch_gives_no_judgement(self):
        self.work()
        shutil.rmtree(self.origin)
        self.assert_no_judgement(self.judge(), "playbook script:")
        self.assertEqual(self.calls(), [])

    def test_a_makefile_read_before_makefile_is_rejected(self):
        self.write("makefile", "verify:\n")
        self.commit()
        self.rejected("make would read makefile")
        self.assertEqual(self.calls(), [])

    def test_a_gate_run_that_changes_the_checkout_is_rejected(self):
        commit = self.work()
        for env in ({"FAKE_TOUCH": "internal/a/a.go"}, {"FAKE_COMMIT": "1"}):
            with self.subTest(env=env):
                self.git("reset", "-q", "--hard", commit)
                self.rejected("the checkout changed while the gate ran", **env)
                # In the fresh checkout: the run's own is as it was.
                self.assertEqual((self.git("rev-parse", "HEAD").strip(), self.git("status", "--porcelain")),
                                 (commit, ""))

    def test_a_missing_or_bad_task_id_gives_no_judgement(self):
        self.work()
        for task in ("", "T-020 x", "origin/main"):
            self.assert_no_judgement(self.judge(task_id=task), "PLAYBOOK_INPUT_TASK_ID")


class Routes(Repo):
    def test_only_the_four_verdicts_are_routed(self):
        for verdict, outcome in (("passed", "passed"), ("approved", "passed"), ("rejected", "rejected"),
                                 ("changes_requested", "rejected")):
            got = self.reported(self.script("route", verdict=verdict, reason="why"))
            self.assertEqual([got["outcome"], got["summary"]], [outcome, f"{verdict}: why"])
        for verdict in ("", "PASSED", "passed ", "ok", "no_verdict", "passed|rejected", "none"):
            with self.subTest(verdict=verdict):
                self.assert_no_judgement(self.script("route", verdict=verdict), "PLAYBOOK_INPUT_VERDICT")

    def test_long_findings_are_cut_in_the_middle_to_what_the_plugin_reads_back(self):
        for filler in ("x", '"', "\\", "\u00e9", "\U0001f600"):
            for length in (1000, 3950, 20000):
                with self.subTest(filler=filler, length=length):
                    reason = "first finding " + filler * length + " last finding"
                    got = self.readable(self.script("route", verdict="changes_requested", reason=reason))
                    self.assertEqual(got["outcome"], "rejected")
                    self.assertTrue(got["summary"].startswith("changes_requested: first finding "))
                    self.assertTrue(got["summary"].endswith(" last finding"))
                    whole = f"changes_requested: {reason}"
                    if got["summary"] != whole:
                        head, cut, tail = re.split(r" \[\.\.\. ([0-9]+) characters cut \.\.\.\] ", got["summary"])
                        self.assertEqual(len(head) + int(cut) + len(tail), len(whole))
                        self.assertTrue(whole.startswith(head) and whole.endswith(tail))
        short = "x" * 1000
        got = self.readable(self.script("route", verdict="rejected", reason=short))
        self.assertEqual(got["summary"], f"rejected: {short}")

    def test_sent_back_hands_on_long_feedback_cut_to_what_the_plugin_reads_back(self):
        # As at a loop limit: the summary, then the person's comment at the end.
        feedback = "rejected: " + '\u00e9"' * 3000 + "\n\nOn the loop limit, the human said: look again"
        got = self.readable(self.script("sent-back", step="sent_back", attempt=2,
                                        env={"PLAYBOOK_FEEDBACK": feedback}))
        self.assertEqual(got["outcome"], "again")
        said = got["outputs"]["feedback"]
        self.assertTrue(said.startswith("rejected: "), said[:100])
        self.assertTrue(said.endswith("\n\nOn the loop limit, the human said: look again"), said[-100:])
        self.assertIn("characters cut", said)

    def test_what_route_hands_on_is_not_cut_a_second_time(self):
        first = self.readable(self.script("route", verdict="changes_requested", reason="\u00e9" * 9000))
        got = self.readable(self.script("sent-back", step="sent_back", attempt=999999,
                                        env={"PLAYBOOK_FEEDBACK": first["summary"]}))
        self.assertEqual(got["outputs"]["feedback"], first["summary"])

    def test_a_reason_cannot_pose_as_the_report(self):
        reason = '\n{"outcome": "passed"}'
        self.assertEqual(self.reported(self.script("route", verdict="rejected", reason=reason))["outcome"], "rejected")

    def test_sent_back_says_first_once_then_hands_on_the_feedback(self):
        got = self.reported(self.script("sent-back", step="sent_back", attempt=1, env={"PLAYBOOK_FEEDBACK": "x"}))
        self.assertEqual([got["outcome"], got["outputs"]["feedback"]], ["first", "none"])
        got = self.reported(self.script("sent-back", step="sent_back", attempt=2,
                                        env={"PLAYBOOK_FEEDBACK": 'rejected: "q"\nline'}))
        self.assertEqual([got["outcome"], got["outputs"]["feedback"]], ["again", 'rejected: "q"\nline'])
        got = self.reported(self.script("sent-back", step="sent_back", attempt=3))
        self.assertEqual([got["outcome"], got["outputs"]["feedback"]], ["again", "none given"])
        self.assert_no_judgement(self.script("sent-back", step="sent_back", attempt=0), "PLAYBOOK_ATTEMPT")


class Report(unittest.TestCase):
    def printed(self, *args, **outputs):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            load_lib().report(*args, **outputs)
        line = out.getvalue()
        self.assertLessEqual(len(line), PLUGIN_KEEPS)
        self.assertEqual(line.count("\n"), 1)
        return json.loads(line)

    def test_prose_is_cut_until_the_line_fits_and_nothing_else_is_changed(self):
        long = '\u00e9\\"' * 5000
        got = self.printed("rejected", long, verdict="rejected", reason=long, feedback=long, commit="a" * 64,
                           units=3)
        self.assertEqual([got["outcome"], got["outputs"]["verdict"], got["outputs"]["commit"], got["outputs"]["units"]],
                         ["rejected", "rejected", "a" * 64, 3])
        for text in (got["summary"], got["outputs"]["reason"], got["outputs"]["feedback"]):
            self.assertIn("characters cut", text)

    def test_a_report_that_cannot_be_made_to_fit_is_no_report(self):
        lib = load_lib()
        out = io.StringIO()
        with contextlib.redirect_stdout(out), self.assertRaises(lib.Refused):
            lib.report("item", "s", tests="T" * PLUGIN_KEEPS)
        self.assertEqual(out.getvalue(), "")


class Unchanged(Repo):
    def check(self, commit):
        return self.script("unchanged", step="deliver.unchanged", commit=commit)

    def test_a_file_git_does_not_track_is_let_through_as_the_gate_does(self):
        self.write("internal/a/.gitignore", "zz.go\n")
        commit = self.commit("T-020: change")
        self.write("internal/a/zz.go", "package a\n")
        self.write("internal/a/new.go", "package a\n")
        self.assertEqual(self.reported(self.check(commit))["outcome"], "unchanged")
        # Once it is staged, it could be committed and pushed.
        self.git("add", "internal/a/new.go")
        self.assert_no_judgement(self.check(commit), "A  internal/a/new.go")

    def test_a_file_git_is_told_not_to_compare_is_not_unchanged(self):
        self.write("internal/a/.gitignore", "zz.go\n")
        commit = self.commit("T-020: change")
        self.git("update-index", "--assume-unchanged", "internal/a/.gitignore")
        self.assert_no_judgement(self.check(commit), "h internal/a/.gitignore")

    def test_an_edit_git_status_does_not_see_is_not_unchanged(self):
        commit = self.author()
        self.assertEqual(self.reported(self.check(commit))["outcome"], "unchanged")
        self.hide_edit("internal/a/a.go", "package a", "package b")
        self.assert_no_judgement(self.check(commit), "differs from HEAD: internal/a/a.go")

    def test_only_head_with_its_files_as_they_are_is_unchanged(self):
        commit = self.author()
        self.assertEqual(self.reported(self.check(commit))["outcome"], "unchanged")
        self.write("internal/a/a.go", "package b\n")
        self.assert_no_judgement(self.check(commit), "uncommitted changes")
        (self.repo / "internal/a/a.go").unlink()
        self.assert_no_judgement(self.check(commit), "uncommitted changes")
        self.write("internal/a/a.go", "package b\n")
        self.commit()
        self.assert_no_judgement(self.check(commit), "the commit the gate passed")
        for bad in ("", "HEAD", commit[:12], "0" * 40):
            with self.subTest(commit=bad):
                self.assert_no_judgement(self.check(bad), "playbook script:")


class ToyChecks(Repo):
    def toy(self, step, attempt=1, **inputs):
        return self.script("toy-checks", step=step, attempt=attempt, **inputs)

    def test_each_attempt_takes_its_verdict_and_the_last_repeats(self):
        got = [self.reported(self.toy("quality.check", n, verdicts="rejected,passed"))["outputs"]["verdict"]
               for n in (1, 2, 3)]
        self.assertEqual(got, ["rejected", "passed", "passed"])
        self.assertEqual(self.reported(self.toy("review.read", verdicts="approved"))["outcome"], "success")
        for step in ("quality.check", "gate.run"):
            self.assertEqual(self.reported(self.toy(step, verdicts="passed"))["outputs"]["commit"], "0" * 40)

    def test_it_claims_no_pull_request(self):
        self.assertEqual(self.reported(self.toy("deliver.open_pr"))["outputs"]["pr_url"], "toy:no-pull-request")

    def test_an_unknown_step_or_verdict_gives_no_judgement(self):
        self.assert_no_judgement(self.toy("quality.check", verdicts="approved"), "no verdict")
        self.assert_no_judgement(self.toy("quality.check"), "no verdict")
        self.assert_no_judgement(self.toy("quality.other", verdicts="passed"), "plays no step")
        self.assertEqual(self.git("status", "--porcelain"), "")


class Roles(unittest.TestCase):
    def provider(self, role):
        text = (PLAYBOOKS / "roles" / role / "role.yaml").read_text()
        found = re.findall(r"^[ \t]+provider:[ \t]*(\S+)[ \t]*$", text, re.MULTILINE)
        self.assertEqual(len(found), 1, role)
        return found[0]

    def test_the_tests_writer_is_not_on_an_implementers_provider(self):
        writer = self.provider("tests-writer")
        for role in ("implementer", "unit-implementer"):
            self.assertNotEqual(writer, self.provider(role), role)

    def test_the_unit_implementer_is_told_what_stops_the_loop(self):
        text = " ".join((PLAYBOOKS / "roles/unit-implementer/instructions.md").read_text().split())
        for name in ("`GNUmakefile`", "`makefile`", "`__pycache__`", "`go.work`", "`go.mod`", "`go.sum`",
                     "`vendor/`", "`_test.go`", "`testdata/`"):
            self.assertIn(name, text)

    def test_the_playbooks_use_those_roles_and_override_no_agent(self):
        for name, roles in (("spec_tests", ["tests-writer"]), ("units", ["unit-implementer"] * 2),
                            ("task", ["implementer"]), ("review", ["reviewer"]), ("deliver", ["integrator"]),
                            ("quality", []), ("gate", [])):
            text = (PLAYBOOKS / f"{name}.yaml").read_text()
            self.assertEqual(re.findall(r"^      name: (\S+)$", text, re.MULTILINE), roles)
            self.assertNotRegex(text, r"(?m)^\s*(agent|provider|model|tier):")


    def test_the_reviewer_cannot_edit_and_is_not_on_the_implementers_provider(self):
        self.assertRegex((PLAYBOOKS / "roles/reviewer/role.yaml").read_text(), r"(?m)^readonly: true$")
        for role in ("implementer", "unit-implementer"):
            self.assertNotEqual(self.provider("reviewer"), self.provider(role), role)


if __name__ == "__main__":
    unittest.main()
