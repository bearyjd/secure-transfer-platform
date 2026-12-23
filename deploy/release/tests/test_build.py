"""Tests of build.py. No engine runs and nothing uses the network: `docker` and
`podman` are a stand-in, in this process, that records how it was called and
what it was given."""
import contextlib
import hashlib
import importlib.util
import io
import json
import os
import pathlib
import re
import shlex
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

HERE = pathlib.Path(__file__).resolve().parent
REPO = HERE.parents[2]
SPEC = importlib.util.spec_from_file_location("release_build", HERE.parent / "build.py")
build = importlib.util.module_from_spec(SPEC)
sys.modules["release_build"] = build
SPEC.loader.exec_module(build)

NINE = ["control", "source", "gateway", "receiver", "promotion", "transferctl", "demotool", "opener", "clapet"]
VERSION = "1.2.3"
MANIFEST_DIGEST = "sha256:" + "d" * 64


# The one way the shared Containerfile may take the license and the notices.
NOTICES_LINE = "COPY LICENSE THIRD-PARTY-NOTICES.md /notices/\n"


def without_root_files(text):
    """The Containerfile without NOTICES_LINE, which is in no stage or once in
    each of the two build stages. Any other line that copies these files stays."""
    parts = re.split(r"(?m)^(?=FROM )", text)
    builds = [part for part in parts if part.startswith("FROM ") and not part.startswith("FROM scratch ")]
    counts = [len(re.findall("(?m)^" + re.escape(NOTICES_LINE), part)) for part in builds]
    everywhere = len(re.findall("(?m)^" + re.escape(NOTICES_LINE), text))
    if everywhere and (counts != [1, 1] or everywhere != 2):
        raise AssertionError(f"not once in each build stage: {everywhere} lines, {counts} in the build stages")
    return re.sub("(?m)^" + re.escape(NOTICES_LINE), "", text)


def tree(top):
    return {path.relative_to(top).as_posix(): path.read_bytes().decode()
            for path in pathlib.Path(top).rglob("*") if path.is_file()}


class Engine:
    """The stand-in for both engines, in the place of subprocess.run. It fails
    on any command it does not know, and mode makes it misbehave."""

    def __init__(self):
        self.mode = ""
        self.calls = []
        self.images = {}

    def run(self, argv, **_):
        if self.mode == "no-engine":
            raise FileNotFoundError(f"no {argv[0]}")
        call = {"engine": argv[0], "args": argv[1:]}
        self.calls.append(call)
        status, out = self.answer(call, argv[0], argv[1:])
        return subprocess.CompletedProcess(argv, status, out.encode(), b"")

    def answer(self, call, engine, args):
        if args[:2] == ["image", "inspect"]:
            return self.inspect(args[-1])
        if args[0] == "build" and engine == "podman" or args[:2] == ["buildx", "build"] and engine == "docker":
            return self.build(call, engine, args)
        return 99, f"unexpected command {args}"

    def inspect(self, name):
        if "@sha256:" in name:
            return (1, "no such image") if self.mode == "no-base" else (0, "sha256:" + "b" * 64)
        if self.mode == "no-stored-id":
            return 0, ""
        return 0, "sha256:" + "e" * 64 if self.mode == "other-image" else self.images[name]

    def build(self, call, engine, args):
        def after(flag):
            return args[args.index(flag) + 1]

        target = after("--target")
        call["definition"] = pathlib.Path(after("--file")).read_text()
        call["context"] = tree(args[-1])
        call["modules"] = tree(after("--volume").split(":")[0] if engine == "podman"
                               else after("--build-context").partition("=")[2])
        if self.mode == "fail-" + target:
            return 7, "compile error"
        config = "sha256:" + hashlib.sha256(target.encode()).hexdigest()
        if engine == "podman":
            self.images[after("--tag")] = config.removeprefix("sha256:")
            result, text = after("--iidfile"), config
        else:
            self.images[after("--tag")] = MANIFEST_DIGEST if self.mode == "containerd" else config
            result = after("--metadata-file")
            text = json.dumps({"containerimage.config.digest": config, "containerimage.digest": MANIFEST_DIGEST})
        if self.mode == "bad-id":
            text = "{}" if engine == "docker" else "sha256:12"
        if self.mode != "no-id":
            pathlib.Path(result).write_text(text)
        return 0, ""


# Made here, not a key: the shape is all that build.py looks at.
PEM = "-----BEGIN " + "PRIVATE KEY-----\n" + "QUJD" * 16 + "\n-----END " + "PRIVATE KEY-----\n"
CERTIFICATE = PEM.replace("PRIVATE KEY", "CERTIFICATE")
AGE = "AGE-SECRET-" + "KEY-1" + "Q" * 58

MODULES = {
    ("example.org/Lib", "v1.0.0"): {
        "go.mod": "module example.org/Lib\n",
        "lib.go": 'package lib\n\nimport "example.org/deep/inner"\n',
        "lib_test.go": PEM,
        "testdata/keys.txt": AGE,
        "certs/ca.crt": CERTIFICATE,
        "certs/ca.key": PEM,
        "unused/unused.go": "package unused // " + AGE,
    },
    ("example.org/deep", "v0.2.0"): {
        "go.mod": "module example.org/deep\n",
        "inner/inner.go": "package inner\n",
        "inner/inner_amd64.s": "TEXT\n",
    },
    ("example.org/tool", "v0.3.0"): {"go.mod": "module example.org/tool\n", "tool.go": "package tool\n"},
}


class Case(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.top = pathlib.Path(directory.name).resolve()
        self.repo, self.cache = self.top / "repo", self.top / "mod"
        self.release, self.home = self.top / "release", self.top / "home"
        self.release.mkdir()
        self.manifest = self.release / "release-manifest.json"
        self.engine = Engine()
        self.make_repo()
        environment = {"PATH": "", "XDG_CACHE_HOME": str(self.home), "HOME": str(self.top)}
        patch = mock.patch.dict(os.environ, environment, clear=True)
        patch.start()
        self.addCleanup(patch.stop)
        patch = mock.patch.object(build.subprocess, "run", self.engine.run)
        patch.start()
        self.addCleanup(patch.stop)

    def put(self, path, text):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)

    def make_repo(self):
        # RootFiles adds the lines for the license and the notices itself.
        self.put(self.repo / build.CONTAINERFILE, without_root_files((REPO / build.CONTAINERFILE).read_text()))
        files = {
            "cmd/control/main.go": 'package main\n\nimport _ "example.org/Lib"\n',
            "cmd/control/main_test.go": PEM,
            "cmd/control/testdata/seed.json": AGE,
            "cmd/control/server.key": PEM,
            "cmd/control/server.pem": CERTIFICATE,
            "cmd/control/server.crt": "der",
            "integration/x/x.go": "package x\n",
            "internal/y/y.go": 'package y\n\nconst marker = "-----BEGIN PRIVATE KEY-----"\n',
            "deploy/podman/demotool/main.go": "package main\n",
            "deploy/hosts/certs/made/ca.key": PEM,
            "clapet/Makefile": "all:\n",
            "clapet/sim/main.c": "int main;\n",
            "clapet/tests/e2e.py": "pass\n",
            "clapet/policy/example.toml": "a = 1\n",
            "clapet/build/old.c": "old\n",
        }
        for name, text in files.items():
            self.put(self.repo / name, text)
        sums = []
        for (module, version), contents in MODULES.items():
            escaped = module.replace("Lib", "!lib")
            for name, text in contents.items():
                self.put(self.cache / f"{escaped}@{version}" / name, text)
            download = self.cache / f"cache/download/{escaped}/@v"
            self.put(download / f"{version}.mod", contents["go.mod"])
            self.put(download / f"{version}.zip", PEM)
            whole = build.h1([(f"{module}@{version}/{name}", text.encode()) for name, text in contents.items()])
            sums += [f"{module} {version} {whole}",
                     f"{module} {version}/go.mod {build.h1([('go.mod', contents['go.mod'].encode())])}"]
        self.put(self.repo / "go.sum", "\n".join(sums) + "\n")
        self.put(self.repo / "go.mod", "module example.org/main\n\ngo 1.27.0\n\nrequire example.org/Lib v1.0.0\n\n"
                 "require (\n\texample.org/deep v0.2.0 // indirect\n\texample.org/tool v0.3.0 // indirect\n)\n")
        # Another version, with a key, that nothing requires.
        self.put(self.cache / "example.org/deep@v0.1.0/old.key", PEM)

    def main(self, *args, mode=""):
        """Runs build.py; returns its status, output and errors."""
        out, err = io.StringIO(), io.StringIO()
        self.engine.mode = mode
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            status = build.main([*args, "--module-cache", str(self.cache)], repo=self.repo, release=self.release)
        return status, out.getvalue(), err.getvalue()

    def build(self, engine, mode="", version=VERSION):
        return self.main("--engine", engine, "--version", version, mode=mode)

    def builds(self):
        return [call for call in self.engine.calls if "context" in call]

    def assert_refused(self, engine, reason, mode="", builds=0):
        status, _, err = self.build(engine, mode)
        self.assertEqual(status, 2, err)
        self.assertIn(reason, err)
        self.assertFalse(self.manifest.exists())
        self.assertEqual(len(self.builds()), builds)
        self.assertFalse((self.home / "stp-release" / engine / "modules").exists())

    def each_engine(self):
        for engine in build.ENGINES:
            with self.subTest(engine=engine):
                yield engine
            # A subtest starts from the state that setUp left.
            self.doCleanups()
            self.setUp()


class DryRun(Case):
    def test_prints_all_nine_and_does_nothing(self):
        for engine in self.each_engine():
            before = sorted(self.top.rglob("*"))
            with mock.patch.object(build.subprocess, "run", side_effect=AssertionError("ran a program")):
                status, out, err = self.main("--engine", engine, "--version", VERSION, "--dry-run")
            self.assertEqual((status, err), (0, ""))
            lines = [shlex.split(line) for line in out.splitlines()]
            self.assertEqual([line[line.index("--target") + 1] for line in lines], NINE)
            self.assertEqual([line[line.index("--tag") + 1] for line in lines],
                             [f"ghcr.io/bearyjd/secure-transfer-platform/{name}:{VERSION}" for name in NINE])
            self.assertEqual({line[0] for line in lines}, {engine})
            self.assertEqual(sorted(self.top.rglob("*")), before)

    def test_prints_what_a_build_runs(self):
        for engine in self.each_engine():
            _, out, _ = self.main("--engine", engine, "--version", VERSION, "--dry-run")
            self.assertEqual(self.build(engine)[0], 0)
            self.assertEqual([shlex.split(line) for line in out.splitlines()],
                             [[call["engine"], *call["args"]] for call in self.builds()])

    def test_refuses_versions(self):
        for version in ("latest", "LATEST", "", "a b", "-1", ".1", "1:2", "1/2", "1\n", "x" * 129, "1+2"):
            with self.subTest(version=version):
                status, out, _ = self.main("--engine", "podman", f"--version={version}", "--dry-run")
                self.assertEqual((status, out), (2, ""))
        self.assertEqual(self.build("docker", version="latest")[0], 2)
        self.assertEqual(self.engine.calls, [])


class Build(unittest.TestCase):
    """One build with each engine, looked at from every side."""

    @classmethod
    def setUpClass(cls):
        cls.done = {}
        for engine in build.ENGINES:
            case = Case()
            case.setUp()
            try:
                status, _, err = case.build(engine)
                if status != 0:
                    raise AssertionError(err)
                work = case.home / "stp-release" / engine
                cls.done[engine] = (case.manifest.read_text(), case.engine.calls, work, [p.name for p in work.iterdir()])
            finally:
                case.doCleanups()

    def each_build(self):
        """The engine and the build commands it was given, for each engine."""
        for engine, (_, calls, _, _) in self.done.items():
            with self.subTest(engine=engine):
                builds = [call for call in calls if "context" in call]
                self.assertEqual(len(builds), len(NINE))
                yield engine, builds

    def test_writes_the_manifest(self):
        for engine, _ in self.each_build():
            text = self.done[engine][0]
            self.assertEqual(json.loads(text), {
                "engine": engine, "version": VERSION, "images": [{
                    "target": name, "image": f"ghcr.io/bearyjd/secure-transfer-platform/{name}", "tag": VERSION,
                    "local_image_id": "sha256:" + hashlib.sha256(name.encode()).hexdigest()} for name in NINE]})
            self.assertNotIn(MANIFEST_DIGEST, text)

    def test_neither_engine_logs_in_or_pushes(self):
        for engine, builds in self.each_build():
            for call in self.done[engine][1]:
                args = call["args"]
                self.assertIn(args[:2], (["image", "inspect"], ["buildx", "build"], ["build", "--pull=never"]))
                self.assertFalse([arg for arg in args if arg in ("login", "push", "pull", "--pull")
                                  or arg.startswith(("--push", "--output", "-o"))])

    def test_the_build_steps_have_no_network_and_pull_nothing(self):
        for engine, builds in self.each_build():
            for call in builds:
                self.assertIn("--network=none", call["args"])
                self.assertIn("--pull=never" if engine == "podman" else "--pull=false", call["args"])

    def test_the_modules_are_mounted_read_only(self):
        for engine, builds in self.each_build():
            modules = self.done[engine][2] / "modules"
            for call in builds:
                args, text = call["args"], call["definition"]
                if engine == "podman":
                    self.assertEqual(args[args.index("--volume") + 1], f"{modules}:/go/pkg/mod:ro,z")
                    self.assertNotIn("--mount", text)
                else:
                    self.assertEqual(args[args.index("--build-context") + 1], f"stp-modules={modules}")
                    self.assertEqual(text.count("--mount"), 1)
                    self.assertIn("RUN --mount=type=bind,from=stp-modules,source=/,target=/go/pkg/mod,readonly mkdir",
                                  text)

    def test_the_context_holds_the_sources_only(self):
        for engine, builds in self.each_build():
            for call in builds:
                self.assertEqual(sorted(call["context"]), [
                    "clapet/Makefile", "clapet/policy/example.toml", "clapet/sim/main.c", "clapet/tests/e2e.py",
                    "cmd/control/main.go", "deploy/podman/demotool/main.go", "go.mod", "go.sum",
                    "integration/x/x.go", "internal/y/y.go"])

    def test_the_module_cache_holds_the_imported_packages_only(self):
        for engine, builds in self.each_build():
            for call in builds:
                self.assertEqual(sorted(call["modules"]), [
                    "cache/download/example.org/!lib/@v/v1.0.0.mod",
                    "cache/download/example.org/!lib/@v/v1.0.0.ziphash",
                    "cache/download/example.org/deep/@v/v0.2.0.mod",
                    "cache/download/example.org/deep/@v/v0.2.0.ziphash",
                    "cache/download/example.org/tool/@v/v0.3.0.mod",
                    "example.org/!lib@v1.0.0/go.mod", "example.org/!lib@v1.0.0/lib.go",
                    "example.org/deep@v0.2.0/go.mod", "example.org/deep@v0.2.0/inner/inner.go",
                    "example.org/deep@v0.2.0/inner/inner_amd64.s"])

    def test_no_key_or_certificate_is_given_to_the_engine(self):
        for engine, builds in self.each_build():
            for call in builds:
                given = call["context"] | call["modules"]
                self.assertFalse([name for name in given if name.endswith((".key", ".pem", ".crt"))])
                for text in given.values():
                    for secret in (PEM, CERTIFICATE, AGE):
                        self.assertNotIn(secret, text)

    def test_leaves_no_copies_behind(self):
        for engine, builds in self.each_build():
            self.assertEqual(self.done[engine][3], ["lock"])


class Containerd(Case):
    def test_docker_with_the_containerd_store_records_the_config_digest(self):
        status, _, err = self.build("docker", "containerd")
        self.assertEqual(status, 0, err)
        self.assertNotIn(MANIFEST_DIGEST, self.manifest.read_text())


class Refusals(Case):
    def test_key_material_in_a_file_that_would_be_kept(self):
        for engine in self.each_engine():
            for secret in (PEM, CERTIFICATE, AGE, PEM.replace("\n", "\\n")):
                self.put(self.repo / "internal/y/z.go", f"package y\n\nconst z = `{secret}`\n")
                self.assert_refused(engine, "holds a key or a certificate")

    def test_key_material_with_headers_or_in_joined_literals(self):
        headers = PEM.replace("KEY-----\n", "KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-256-CBC,00FF\n\n", 1)
        lines = PEM.splitlines()
        for name, text in {
            "headers": f"const z = `{headers}`",
            "headers, escaped": 'const z = "' + headers.replace("\n", "\\n") + '"',
            "joined in Go": "const z = " + " +\n\t".join(f'"{line}\\n"' for line in lines),
            "joined in C": "char *z = " + "\n  ".join(f'"{line}\\n"' for line in lines) + ";",
        }.items():
            with self.subTest(name):
                self.assertIsNotNone(build.MATERIAL.search(text.encode()))
                self.put(self.repo / "internal/y/z.go", f"package y\n\n{text}\n")
                self.assert_refused("podman", "holds a key or a certificate")

    def test_a_marker_without_data_is_not_key_material(self):
        marker = PEM.splitlines()[0]
        for text in (f'const a = "{marker}"\n\nconst aLongEnoughIdentifier = 1',
                     f'f("{marker}", aLongEnoughIdentifier)', f'"{marker}\\n" + aLongEnoughIdentifier'):
            with self.subTest(text):
                self.assertIsNone(build.MATERIAL.search(text.encode()))

    def test_missing_inputs(self):
        cases = {
            "cmd/control/main.go": "nothing to build",
            "go.sum": "missing input",
            build.CONTAINERFILE: "cannot read",
        }
        for engine in self.each_engine():
            for name, reason in cases.items():
                path = self.repo / name
                text = path.read_text()
                path.unlink()
                self.assert_refused(engine, reason)
                self.put(path, text)

    def test_missing_dependencies(self):
        for engine in self.each_engine():
            for name in ("example.org/deep@v0.2.0", "cache/download/example.org/tool/@v/v0.3.0.mod", ""):
                path = self.cache / name
                path.rename(self.top / "aside")
                self.assert_refused(engine, "missing dependency")
                (self.top / "aside").rename(path)

    def test_a_dependency_without_a_recorded_hash(self):
        for engine in self.each_engine():
            sums = (self.repo / "go.sum").read_text().splitlines(keepends=True)
            self.put(self.repo / "go.sum", "".join(sums[1:]))
            self.assert_refused(engine, "go.sum has no hash")

    def test_a_changed_dependency(self):
        for engine in self.each_engine():
            # A file that would be left out counts too: the whole module is judged.
            for name in ("example.org/!lib@v1.0.0/lib.go", "example.org/!lib@v1.0.0/unused/unused.go",
                         "cache/download/example.org/deep/@v/v0.2.0.mod"):
                path = self.cache / name
                text = path.read_text()
                path.write_text(text + "\n")
                self.assert_refused(engine, "does not have the hash in go.sum")
                path.write_text(text)

    def test_a_symbolic_link(self):
        for engine in self.each_engine():
            (self.repo / "cmd/link.go").symlink_to(self.repo / "deploy/hosts/certs/made/ca.key")
            self.assert_refused(engine, "neither a file nor a directory")

    def test_a_missing_base_image(self):
        for engine in self.each_engine():
            self.assert_refused(engine, "missing dependency: base image", "no-base")

    def test_a_missing_engine(self):
        for engine in self.each_engine():
            self.assert_refused(engine, f"no {engine}", "no-engine")

    def test_a_failed_build(self):
        for engine in self.each_engine():
            self.manifest.write_text("of an earlier build")
            self.assert_refused(engine, "compile error", "fail-gateway", builds=3)

    def test_a_missing_or_wrong_id(self):
        modes = {"no-id": "reported no image ID", "bad-id": "reported no image ID",
                 "no-stored-id": "gives no image ID", "other-image": "does not name the image"}
        for engine in self.each_engine():
            for count, (mode, reason) in enumerate(modes.items(), 1):
                self.assert_refused(engine, reason, mode, builds=count)

    def test_a_second_build_at_the_same_time(self):
        work = self.home / "stp-release/podman"
        work.mkdir(parents=True)
        with open(work / "lock", "w", encoding="utf-8") as lock:
            build.fcntl.flock(lock, build.fcntl.LOCK_EX)
            self.assert_refused("podman", "another build is using")

    def test_a_containerfile_it_cannot_read(self):
        text = (self.repo / build.CONTAINERFILE).read_text()
        changes = {
            "go mod verify": text.replace("go mod verify", "true"),
            "too wide": text.replace("COPY cmd cmd", "COPY . ."),
            "not pinned": text.replace("@sha256:", ":"),
            "no final stage": text.replace("FROM scratch", "FROM other"),
        }
        for reason, changed in changes.items():
            with self.subTest(reason=reason):
                self.put(self.repo / build.CONTAINERFILE, changed)
                self.assert_refused("docker", reason)


class RootFiles(Case):
    """LICENSE and THIRD-PARTY-NOTICES.md of the repository root, and no other
    file of those names."""

    FILES = ("LICENSE", "THIRD-PARTY-NOTICES.md")

    def copy_in(self, *names):
        """The Containerfile, with its build stages copying names."""
        text = without_root_files((REPO / build.CONTAINERFILE).read_text())
        lines = "".join(f"COPY {name} /notices/\n" for name in names)
        self.put(self.repo / build.CONTAINERFILE, text.replace("COPY cmd cmd\n", "COPY cmd cmd\n" + lines))

    def given(self, engine):
        status, _, err = self.build(engine)
        self.assertEqual(status, 0, err)
        return self.builds()[-1]["context"]

    def test_given_when_the_containerfile_copies_them(self):
        for engine in self.each_engine():
            self.copy_in(*self.FILES)
            for name in self.FILES:
                self.put(self.repo / name, f"text of {name}\n")
            context = self.given(engine)
            self.assertEqual({name: context.get(name) for name in self.FILES},
                             {name: f"text of {name}\n" for name in self.FILES})

    def test_not_given_and_not_needed_when_it_does_not(self):
        for engine in self.each_engine():
            self.copy_in()
            # LICENSE is there and there are no notices yet, as before T-276.
            self.put(self.repo / "LICENSE", "text\n")
            self.assertFalse(set(self.FILES) & set(self.given(engine)))

    def test_a_copied_file_that_is_not_there(self):
        for engine in self.each_engine():
            self.copy_in(*self.FILES)
            self.put(self.repo / "LICENSE", "text\n")
            self.assert_refused(engine, "missing input")

    def test_key_material_in_them(self):
        for engine in self.each_engine():
            for name in self.FILES:
                self.copy_in(name)
                self.put(self.repo / name, PEM)
                self.assert_refused(engine, "holds a key or a certificate")

    def test_a_file_of_the_same_name_elsewhere_is_left_out(self):
        for engine in self.each_engine():
            self.copy_in()
            for name in self.FILES:
                self.put(self.repo / "internal/y" / name, "text\n")
            self.assertEqual([path for path in self.given(engine)
                              if path.rpartition("/")[2] in self.FILES], [])

    def test_a_file_of_the_same_name_elsewhere_cannot_be_copied(self):
        for engine in self.each_engine():
            for name in self.FILES:
                self.copy_in(f"docs/{name}")
                self.put(self.repo / "docs" / name, "text\n")
                self.assert_refused(engine, "nothing to build")

    def test_one_in_an_imported_module_is_left_out(self):
        for engine in self.each_engine():
            contents = MODULES["example.org/deep", "v0.2.0"] | {name: "text\n" for name in self.FILES}
            for name in self.FILES:
                self.put(self.cache / "example.org/deep@v0.2.0" / name, "text\n")
            whole = build.h1([(f"example.org/deep@v0.2.0/{name}", text.encode()) for name, text in contents.items()])
            sums = re.sub(r"(?m)^(example\.org/deep v0\.2\.0) h1:.*$", rf"\g<1> {whole}",
                          (self.repo / "go.sum").read_text())
            self.put(self.repo / "go.sum", sums)
            # A package at the root of that module is imported.
            self.put(self.repo / "internal/y/w.go", 'package y\n\nimport _ "example.org/deep"\n')
            status, _, err = self.build(engine)
            self.assertEqual(status, 0, err)
            self.assertEqual([path for path in self.builds()[-1]["modules"]
                              if path.rpartition("/")[2] in self.FILES], [])


class Repository(unittest.TestCase):
    """What the real files say, read only."""

    def test_the_hash_is_the_one_of_go_sum(self):
        # golang.org/x/xerrors v0.0.0-20200804184101-5ec99f83aff1/go.mod in go.sum.
        self.assertEqual(build.h1([("go.mod", b"module golang.org/x/xerrors\n\ngo 1.11\n")]),
                         "h1:I/5z698sn9Ka8TeJc9MKroUUfqBBauWjQqLJ2OPfmY0=")

    def test_the_shared_containerfile_can_be_used(self):
        text = (REPO / build.CONTAINERFILE).read_text()
        self.assertEqual(build.final_targets(text), NINE)
        self.assertEqual(build.copied_paths(without_root_files(text)), [
            "go.mod", "go.sum", "cmd", "integration", "internal", "deploy/podman/demotool", "clapet"])
        # Beyond those it copies the license and the notices, both or neither.
        self.assertIn(set(build.copied_paths(text)) & set(build.ROOT_FILES), [set(), set(build.ROOT_FILES)])
        for engine in build.ENGINES:
            changed = build.definition(text, engine)
            step = "RUN " + (build.MOUNT if engine == "docker" else "") + "mkdir /out"
            self.assertEqual(changed, text.replace("RUN go mod verify \\\n    && mkdir /out", step))

    def test_only_the_one_line_in_each_build_stage_is_set_aside(self):
        bare = without_root_files((REPO / build.CONTAINERFILE).read_text())
        sources = build.copied_paths(bare)
        first, second = "COPY go.mod go.sum ./\n", "COPY clapet .\n"

        def with_lines(one, two, rest=""):
            self.assertEqual((bare.count(first), bare.count(second)), (1, 1))
            return bare.replace(first, one + first).replace(second, two + second) + rest

        self.assertEqual(build.copied_paths(without_root_files(with_lines(NOTICES_LINE, NOTICES_LINE))), sources)
        line, final = NOTICES_LINE, "FROM scratch AS extra\n"
        apart = ["COPY LICENSE /notices/\n", "COPY THIRD-PARTY-NOTICES.md /notices/\n"]
        refused = {
            "another destination": with_lines(line.replace("/notices/", "/src/"), line.replace("/notices/", "/src/")),
            "over other files": with_lines("COPY LICENSE go.mod\n", "COPY THIRD-PARTY-NOTICES.md internal/x.go\n"),
            "files in different stages": with_lines(*apart),
            "one build stage only": with_lines(line, ""),
            "doubled": with_lines(line + line, line + line),
            "twice in one stage": with_lines(line + line, ""),
            "a final stage too": with_lines(line, line, final + line),
            "a final stage instead": with_lines(line, "", final + line),
            "a final stage from the context": with_lines("", "", final + "COPY LICENSE /\n"),
        }
        for name, text in refused.items():
            with self.subTest(name):
                try:
                    found = build.copied_paths(without_root_files(text))
                except (AssertionError, build.Refused):
                    continue
                self.assertNotEqual(found, sources)

    def test_every_required_module_has_a_hash(self):
        modules = build.required_modules((REPO / "go.mod").read_text())
        hashes = build.recorded_hashes((REPO / "go.sum").read_text())
        self.assertTrue(modules)
        self.assertLessEqual(set(modules), set(hashes))


if __name__ == "__main__":
    unittest.main()
