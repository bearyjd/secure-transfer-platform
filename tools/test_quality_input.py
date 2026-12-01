#!/usr/bin/env python3
"""Tests of scripts/quality-input.py and of the recipes of make verify-quality,
on the host and in the container, and of the gate's call of it.

    python3 -I tools/test_quality_input.py

The script runs on a copy of itself in a throwaway repository. The make recipes
run with stand-ins for the container engine and for go. Offline; no third-party
packages. `make verify` runs this.
"""
import io
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest

SCRIPTS = pathlib.Path(__file__).resolve().parent.parent / "scripts"
COPIED = ("quality-input.py", "unit-input.py", "export-tree.py")


class Repository(unittest.TestCase):
    """A repository with the scripts in it, a commit that origin/main names and
    a change of one commit on top of it."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = pathlib.Path(tmp.name).resolve()
        self.repo = self.tmp / "repo"
        (self.repo / "scripts").mkdir(parents=True)
        for name in COPIED:
            shutil.copy(SCRIPTS / name, self.repo / "scripts" / name)
        self.env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        self.env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull,
                        GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@invalid",
                        GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@invalid")
        self.git("init", "-q", "-b", "main")
        self.write("a/a.go", "package a\n\nfunc A() {}\n\nfunc B() {}\n")
        self.write("a/old.go", "package a\n\nfunc Old() {}\n")
        self.write("a/gone.go", "package a\n\nfunc Gone() {}\n")
        self.write("notes.txt", "one\n")
        self.start = self.commit("start")
        self.git("update-ref", "refs/remotes/origin/main", "HEAD")
        self.write("a/a.go", "package a\n\nfunc A() { println() }\n\nfunc B() {}\n\nfunc C() {}\n")
        (self.repo / "a/old.go").rename(self.repo / "a/renamed.go")
        (self.repo / "a/gone.go").unlink()
        self.write("a/a_test.go", "package a\n")
        self.write("b/b.go", "package b\n")
        self.write("notes.txt", "two\n")
        self.head = self.commit("the change")

    def write(self, name, text):
        path = self.repo / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)

    def git(self, *args, cwd=None):
        return subprocess.run(["git", *args], cwd=cwd or self.repo, env=self.env, check=True,
                              capture_output=True, text=True).stdout

    def commit(self, message):
        self.git("add", "-A")
        self.git("commit", "-q", "--allow-empty", "-m", message)
        return self.git("rev-parse", "HEAD").strip()

    def run_script(self, *args, cwd=None):
        root = cwd or self.repo
        return subprocess.run([sys.executable, "-I", str(root / "scripts/quality-input.py"), *args], cwd=root,
                              env=self.env, capture_output=True)

    def sent(self, *args):
        """The request and the files of the stream the script writes."""
        out = self.run_script(*(args or ("origin/main", "HEAD")))
        self.assertEqual((out.returncode, out.stderr), (0, b""), out.stderr)
        line, _, stream = out.stdout.partition(b"\n")
        with tarfile.open(fileobj=io.BytesIO(stream), mode="r:") as tar:
            files = {m.name: tar.extractfile(m).read() for m in tar.getmembers()}
            self.assertEqual(tar.getnames()[-1], "complete")
        return json.loads(line), files


class Script(Repository):
    def test_lists_the_lines_the_change_adds_or_changes(self):
        request, _ = self.sent()
        self.assertEqual(request, {
            "base": "origin/main", "fork": self.start, "head": self.head, "uncommitted": 0,
            # The renamed file is new in full; the deleted one, the test file
            # and the text file are not listed.
            "changed": {"a/a.go": [[3, 3], [6, 7]], "a/renamed.go": [[1, 3]], "b/b.go": [[1, 1]]},
        })

    def test_sends_both_trees_as_git_holds_them(self):
        _, files = self.sent()
        self.assertEqual(files["fork/a/old.go"], b"package a\n\nfunc Old() {}\n")
        self.assertNotIn("head/a/old.go", files)
        self.assertEqual(files["head/a/renamed.go"], b"package a\n\nfunc Old() {}\n")
        self.assertEqual(files["fork/notes.txt"], b"one\n")
        self.assertEqual(files["head/notes.txt"], b"two\n")
        self.assertEqual(files["head/a/a_test.go"], b"package a\n")

    def test_judges_the_commit_and_says_how_much_is_not_committed(self):
        self.write("a/a.go", "package a // not committed\n")
        self.write("a/untracked.go", "package a\n")
        request, files = self.sent()
        self.assertEqual((request["head"], request["uncommitted"]), (self.head, 2))
        self.assertNotIn("head/a/untracked.go", files)
        self.assertIn(b"func C()", files["head/a/a.go"])

    def test_writes_no_file(self):
        def snapshot():
            return {str(p.relative_to(self.repo)): p.read_bytes() for p in sorted(self.repo.rglob("*"))
                    if p.is_file()}
        before = snapshot()
        self.sent()
        self.assertEqual(snapshot(), before)

    def test_the_change_is_what_it_added_since_it_left_a_base_that_moved_on(self):
        self.git("checkout", "-q", "-b", "later", self.start)
        self.write("c/c.go", "package c\n")
        self.git("update-ref", "refs/remotes/origin/main", self.commit("main moved on"))
        self.git("checkout", "-q", "main")
        request, files = self.sent()
        self.assertEqual(request["fork"], self.start)
        self.assertNotIn("c/c.go", request["changed"])
        self.assertNotIn("head/c/c.go", files)
        # A merge of the change into the newer base, as CI checks out: the
        # change is still only its own lines.
        self.git("checkout", "-q", "--detach", "refs/remotes/origin/main")
        self.git("merge", "-q", "--no-ff", "-m", "merge", self.head)
        merged, files = self.sent()
        self.assertEqual(merged["changed"], request["changed"])
        self.assertIn("head/c/c.go", files)

    def test_no_attribute_or_setting_hides_a_changed_line(self):
        # One file's diff is turned off, the other's is read through a filter.
        self.write(".gitattributes", "*.go export-ignore\nb/*.go -diff\na/*.go diff=hide\n")
        self.write("b/b.go", "package b\n\nfunc New() {}\n")
        self.write("a/a.go", "package a\n\nfunc A() { println() }\n\nfunc B() {}\n\nfunc D() {}\n")
        self.commit("hide the lines")
        self.git("config", "diff.hide.textconv", "true")
        self.git("config", "diff.algorithm", "patience")
        self.git("config", "diff.noprefix", "true")
        request, files = self.sent()
        self.assertEqual(request["changed"]["b/b.go"], [[1, 3]])
        self.assertEqual(request["changed"]["a/a.go"], [[3, 3], [6, 7]])
        self.assertIn("head/b/b.go", files)

    def test_a_setting_does_not_choose_which_lines_are_new(self):
        # git's algorithms disagree about these two files.
        self.write("d/d.go", "y()\n{\n}\n{\n")
        self.git("update-ref", "refs/remotes/origin/main", self.commit("before"))
        self.write("d/d.go", "x()\n{\ny()\n")
        self.commit("after")
        self.git("config", "diff.algorithm", "patience")
        request, _ = self.sent()
        self.assertEqual(request["changed"], {"d/d.go": [[1, 1], [3, 3]]})

    def refused(self, why, *args, cwd=None):
        out = self.run_script(*args, cwd=cwd)
        self.assertEqual((out.returncode, out.stdout), (1, b""), out.stderr)
        self.assertIn(why.encode(), out.stderr)

    def test_refuses_a_base_or_a_commit_that_is_not_there(self):
        self.refused("quality-input:", "origin/gone", "HEAD")
        self.refused("quality-input:", "--all", "HEAD")
        self.refused("quality-input:", "origin/main", "0" * 40)
        self.refused("quality-input:", "origin/main", "--all")

    def test_refuses_a_base_with_no_history_in_common(self):
        self.git("checkout", "-q", "--orphan", "alone")
        self.git("update-ref", "refs/heads/other", self.commit("alone"))
        self.git("checkout", "-q", "main")
        self.refused("quality-input:", "other", "HEAD")

    def test_refuses_two_merge_bases(self):
        # Two branches that merged each other's first commit.
        self.git("checkout", "-q", "-b", "left", self.start)
        left = self.commit("left")
        self.git("checkout", "-q", "-b", "right", self.start)
        right = self.commit("right")
        self.git("merge", "-q", "--no-ff", "-m", "right takes left", left)
        self.git("checkout", "-q", "left")
        self.git("merge", "-q", "--no-ff", "-m", "left takes right", right)
        self.refused("2 merge bases", "right", "left")

    def test_refuses_a_shallow_clone(self):
        clone = self.tmp / "shallow"
        self.git("clone", "-q", "--depth", "1", f"file://{self.repo}", str(clone), cwd=self.tmp)
        self.refused("shallow repository", "HEAD", "HEAD", cwd=clone)

    def test_refuses_a_tree_it_cannot_export_whole(self):
        (self.repo / "link").symlink_to("notes.txt")
        self.commit("a link")
        self.refused("cannot export the trees", "origin/main", "HEAD")

    def test_usage(self):
        for args in ((), ("origin/main",), ("origin/main", "HEAD", "more"), ("", "HEAD"), ("origin/main", "")):
            out = self.run_script(*args)
            self.assertEqual((out.returncode, out.stdout), (2, b""), args)
            self.assertIn(b"usage:", out.stderr)


# A stand-in for the container engine: it records what it is asked to do and
# what it is piped, and a run fails for the checks named in FAKE_FAIL.
FAKE_ENGINE = """#!/usr/bin/env python3
import json, os, sys
body = sys.stdin.buffer.read() if sys.argv[1] == "run" else b""
with open(os.environ["FAKE_LOG"], "a") as log:
    log.write(json.dumps({"argv": sys.argv[1:], "stdin": body.decode("latin-1")}) + "\\n")
if sys.argv[1:3] == ["image", "inspect"]:
    print(sys.argv[-1], os.environ["FAKE_INPUTS"])
sys.exit(1 if sys.argv[1] == "run" and sys.argv[-1] in os.environ.get("FAKE_FAIL", "").split() else 0)
"""


class MakeTarget(Repository):
    """The host side of make verify-quality, with a stand-in for the container
    engine."""

    def setUp(self):
        super().setUp()
        shutil.copy(SCRIPTS.parent / "Makefile", self.repo / "Makefile")
        shutil.copytree(SCRIPTS.parent / "deploy/dev", self.repo / "deploy/dev")
        for name in ("dev-inputs.py", "dev-image-id.sh"):
            shutil.copy(SCRIPTS / name, self.repo / "scripts" / name)
        self.head = self.commit("the make targets")
        self.engine, self.cache, self.log = self.tmp / "engine", self.tmp / "cache", self.tmp / "log"
        self.engine.write_text(FAKE_ENGINE)
        self.engine.chmod(0o755)
        inputs = subprocess.run([sys.executable, "-I", "scripts/dev-inputs.py", "deploy/dev"], cwd=self.repo,
                                check=True, capture_output=True, text=True).stdout.strip()
        self.cache.mkdir()
        self.image = "sha256:" + "a" * 64
        (self.cache / f"image-{inputs}.id").write_text(self.image + "\n")
        # make verify runs these tests under a make of its own, in the image.
        for name in ("STP_DEV_CONTAINER", "MAKEFLAGS", "MFLAGS", "MAKELEVEL", "MAKEOVERRIDES", "BASE", "CHECK",
                     "QUALITY", "QUALITY_BIN"):
            self.env.pop(name, None)
        self.env.update(FAKE_LOG=str(self.log), FAKE_INPUTS=inputs)

    def make(self, *args):
        return subprocess.run(["make", "-s", "--no-print-directory", f"ENGINE={self.engine}",
                               f"DEV_CACHE={self.cache}", *args, "verify-quality"], cwd=self.repo, env=self.env,
                              capture_output=True, text=True)

    def runs(self):
        if not self.log.exists():
            return []
        calls = [json.loads(line) for line in self.log.read_text().splitlines()]
        # Nothing else is asked of the engine: no build and no download.
        self.assertEqual({c["argv"][0] for c in calls} - {"image", "run"}, set())
        return [c for c in calls if c["argv"][0] == "run"]

    def test_runs_the_fuzz_check_and_then_the_coverage_check_offline(self):
        out = self.make("BASE=origin/main")
        self.assertEqual(out.returncode, 0, out.stdout + out.stderr)
        self.assertEqual(out.stdout.splitlines()[-1], "verify-quality: PASS")
        runs = self.runs()
        self.assertEqual([c["argv"][-1] for c in runs], ["fuzz", "coverage"])
        for run in runs:
            argv = run["argv"]
            self.assertEqual([a for a in argv if a.startswith("--net")], ["--network=none"])
            # The checkout and the module cache, read-only, and nothing else
            # of the host: the trees arrive on standard input.
            self.assertEqual([argv[i + 1] for i, a in enumerate(argv) if a == "-v"],
                             [f"{self.repo}:/src:ro,z", f"{self.cache}/mod:/go/pkg/mod:ro,z"])
            self.assertIn("/cache:rw,exec,mode=1777", argv)
            self.assertIn("GOPROXY=off", argv)
            self.assertIn("GOTOOLCHAIN=local", argv)
            self.assertIn(self.image, argv)
            request = json.loads(run["stdin"].partition("\n")[0])
            self.assertEqual((request["head"], request["fork"]), (self.head, self.start))
        self.assertEqual(list((self.cache / "build").iterdir()), [], "something was written on the host")
        self.assertEqual(self.git("status", "--porcelain"), "")

    def test_either_check_failing_fails_the_target_and_both_run(self):
        for fail in ("fuzz", "coverage", "fuzz coverage"):
            self.log.unlink(missing_ok=True)
            self.env["FAKE_FAIL"] = fail
            out = self.make("BASE=origin/main")
            self.assertNotEqual(out.returncode, 0, fail)
            self.assertIn("verify-quality: FAIL", out.stdout.splitlines(), fail)
            self.assertNotIn("verify-quality: PASS", out.stdout, fail)
            self.assertEqual([c["argv"][-1] for c in self.runs()], ["fuzz", "coverage"], fail)

    def test_without_a_base_nothing_is_started(self):
        for args in ((), ("BASE=",)):
            out = self.make(*args)
            self.assertNotEqual(out.returncode, 0, args)
            self.assertIn("verify-quality: BASE is required", out.stdout)
        self.assertEqual(self.runs(), [])

    def test_a_base_that_does_not_resolve_sends_the_containers_nothing(self):
        # The stand-in passes whatever it is sent; the shell the real
        # container runs fails on nothing (the next test).
        out = self.make("BASE=origin/gone")
        self.assertIn("quality-input:", out.stderr)
        self.assertEqual([c["stdin"] for c in self.runs()], ["", ""])

    def test_the_container_refuses_a_stream_that_is_not_whole(self):
        self.assertEqual(self.make("BASE=origin/main").returncode, 0)
        run = self.runs()[0]
        script, stream = run["argv"][-2], run["stdin"].encode("latin-1")
        line, _, trees = stream.partition(b"\n")
        # A well-formed archive that lacks the marker written last.
        unmarked = io.BytesIO()
        with tarfile.open(fileobj=io.BytesIO(trees), mode="r:") as whole, \
                tarfile.open(fileobj=unmarked, mode="w") as part:
            for member in whole.getmembers():
                if member.name != "complete":
                    part.addfile(member, whole.extractfile(member))
        for name, cut in (("empty", b""), ("request", line + b"\n"), ("half", stream[:len(stream) // 2]),
                          ("unmarked", line + b"\n" + unmarked.getvalue())):
            cache = self.tmp / f"cache-{name}"
            cache.mkdir()
            local = script.replace("/cache", str(cache)).replace("exec make", "echo reached; : make")
            out = subprocess.run(["bash", "-euc", local, "fuzz"], input=cut, capture_output=True)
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


class ContainerTarget(unittest.TestCase):
    """The side of make verify-quality that runs in the image, with a stand-in
    for go and a directory of its own for the input. All but one test leave out
    in-image, the check that this is the toolchain image."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = pathlib.Path(tmp.name).resolve()
        self.repo, self.input, self.bin = self.tmp / "repo", self.tmp / "input", self.tmp / "quality"
        for d in (self.repo, self.input, self.tmp / "path"):
            d.mkdir()
        shutil.copy(SCRIPTS.parent / "Makefile", self.repo / "Makefile")
        go = self.tmp / "path" / "go"
        go.write_text(FAKE_GO)
        go.chmod(0o755)
        self.log = self.tmp / "log"
        self.env = {k: v for k, v in os.environ.items()
                    if k not in ("MAKEFLAGS", "MFLAGS", "MAKELEVEL", "MAKEOVERRIDES", "STP_DEV_INPUTS", "CHECK")}
        self.env.update(PATH=f"{go.parent}{os.pathsep}{os.environ['PATH']}", FAKE_LOG=str(self.log))

    def variables(self):
        return ["STP_DEV_CONTAINER=1", f"QUALITY={self.input}", f"QUALITY_BIN={self.bin}"]

    def make(self, *args, skip=("-o", "in-image")):
        return subprocess.run(["make", "-s", "--no-print-directory", *self.variables(), *skip, *args,
                               "verify-quality"], cwd=self.repo, env=self.env, capture_output=True, text=True)

    def calls(self):
        if not self.log.exists():
            return []
        calls = [json.loads(line) for line in self.log.read_text().splitlines()]
        self.log.unlink()
        return calls

    def ran(self, check, directory):
        return [{"go": ["build", "-o", str(self.bin), "./tools/quality"]},
                {"tool": ["-check", check, "-input", str(directory)]}]

    def test_by_default_it_uses_the_directory_the_host_fills(self):
        out = subprocess.run(["make", "-n", "STP_DEV_CONTAINER=1", "CHECK=fuzz", "-o", "in-image", "verify-quality"],
                             cwd=self.repo, env=self.env, capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertIn("'/tmp/quality' -check 'fuzz' -input '/cache/quality'", out.stdout)

    def test_runs_the_check_it_is_asked_for(self):
        (self.input / "complete").write_text("")
        for check in ("fuzz", "coverage"):
            out = self.make(f"CHECK={check}")
            self.assertEqual(out.returncode, 0, out.stdout + out.stderr)
            self.assertEqual(self.calls(), self.ran(check, self.input))

    def test_runs_nothing_for_another_check_or_an_input_that_is_not_complete(self):
        out = self.make("CHECK=fuzz")
        self.assertNotEqual(out.returncode, 0)
        self.assertIn("no complete input", out.stdout)
        (self.input / "complete").write_text("")
        for args in ((), ("CHECK=",), ("CHECK=all",), ("CHECK=fuzz coverage",)):
            out = self.make(*args)
            self.assertNotEqual(out.returncode, 0, args)
            self.assertIn("CHECK must be fuzz or coverage", out.stdout, args)
        self.assertEqual(self.calls(), [])

    def test_a_failing_tool_fails_the_target(self):
        (self.input / "complete").write_text("")
        for status in ("1", "2"):
            self.env["TOOL_STATUS"] = status
            self.assertNotEqual(self.make("CHECK=coverage").returncode, 0, status)
            self.assertEqual([list(c) for c in self.calls()], [["go"], ["tool"]], status)

    def test_a_tool_that_does_not_build_fails_the_target_and_is_not_run(self):
        (self.input / "complete").write_text("")
        # One that an earlier run left behind must not stand in for it.
        self.bin.write_text("#!/bin/sh\nexit 0\n")
        self.bin.chmod(0o755)
        self.env["BUILD_STATUS"] = "1"
        self.assertNotEqual(self.make("CHECK=fuzz").returncode, 0)
        self.assertEqual([list(c) for c in self.calls()], [["go"]])

    def test_runs_nothing_unless_this_is_the_toolchain_image(self):
        (self.input / "complete").write_text("")
        out = self.make("CHECK=fuzz", "STP_DEV_INPUTS=not-the-inputs", skip=())
        self.assertNotEqual(out.returncode, 0)
        self.assertIn("toolchain image", out.stdout)
        self.assertEqual(self.calls(), [])


class BothSides(unittest.TestCase):
    """What the host's side sends, handed to the shell it asks the container to
    run, and on to the container's side of the target."""

    host = MakeTarget
    container = ContainerTarget

    def test_each_check_gets_the_request_and_both_trees(self):
        host = self.host("test_without_a_base_nothing_is_started")
        host.setUp()
        self.addCleanup(host.doCleanups)
        self.assertEqual(host.make("BASE=origin/main").returncode, 0)
        for run in host.runs():
            inside = self.container("test_runs_the_check_it_is_asked_for")
            inside.setUp()
            self.addCleanup(inside.doCleanups)
            cache = inside.tmp / "cache"
            cache.mkdir()
            # Cleanups run last first: the tree is made writable, then removed.
            self.addCleanup(subprocess.run, ["chmod", "-R", "u+w", str(cache)], check=True)
            script, check = run["argv"][-2:]
            last = 'exec make --no-print-directory verify-quality CHECK="$0" QUALITY=/cache/quality'
            self.assertTrue(script.endswith(last), script)
            words = [w for w in inside.variables() if not w.startswith("QUALITY=")]
            make = " ".join(["exec make --no-print-directory", *words, "-o in-image verify-quality",
                             f'CHECK="$0" QUALITY={cache}/quality'])
            script = script.removesuffix(last).replace("/cache", str(cache)) + make
            sent = run["stdin"].encode("latin-1")
            out = subprocess.run(["bash", "-euc", script, check], cwd=inside.repo, env=inside.env, input=sent,
                                 capture_output=True)
            self.assertEqual(out.returncode, 0, out.stdout + out.stderr)
            got = cache / "quality"
            self.assertEqual((got / "request.json").read_bytes(), sent.partition(b"\n")[0] + b"\n")
            self.assertEqual((got / "fork/a/old.go").read_bytes(), b"package a\n\nfunc Old() {}\n")
            self.assertEqual((got / "head/a/renamed.go").read_bytes(), b"package a\n\nfunc Old() {}\n")
            # The tests that are run cannot rewrite what they are judged in.
            self.assertEqual([str(p) for p in (got, *got.rglob("*")) if p.stat().st_mode & 0o222], [])
            self.assertEqual(inside.calls(), inside.ran(check, got))


class Gate(unittest.TestCase):
    """The gate runs the quality checks of the change against its base, and
    passes only if they do."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = pathlib.Path(tmp.name).resolve()
        (self.tmp / "scripts").mkdir()
        (self.tmp / "path").mkdir()
        shutil.copy(SCRIPTS / "gate.sh", self.tmp / "scripts/gate.sh")
        self.log = self.tmp / "log"
        for name, text in (
                ("make", '#!/bin/sh\necho "make $*" >>"$FAKE_LOG"\n'
                         'case "$1" in "$FAKE_FAIL") exit 3;; esac\n'),
                ("python3", "#!/bin/sh\nexit 0\n")):
            program = self.tmp / "path" / name
            program.write_text(text)
            program.chmod(0o755)
        self.env = dict(os.environ, PATH=f"{self.tmp / 'path'}{os.pathsep}{os.environ['PATH']}",
                        FAKE_LOG=str(self.log))

    def gate(self, fail=""):
        self.log.unlink(missing_ok=True)
        return subprocess.run(["bash", str(self.tmp / "scripts/gate.sh"), "T-000", "origin/base"],
                              env=dict(self.env, FAKE_FAIL=fail), capture_output=True, text=True)

    def test_runs_the_quality_checks_against_the_base(self):
        out = self.gate()
        self.assertEqual(out.returncode, 0, out.stdout + out.stderr)
        self.assertIn("make verify-quality BASE=origin/base", self.log.read_text().splitlines())
        self.assertEqual(out.stdout.splitlines()[-1], "gate: PASS T-000")

    def test_fails_with_the_status_of_a_failing_quality_check(self):
        out = self.gate("verify-quality")
        self.assertEqual(out.returncode, 3, out.stdout + out.stderr)
        self.assertNotIn("gate: PASS", out.stdout)


if __name__ == "__main__":
    unittest.main()
