"""Tests that the images ship the license and the third-party notices. They
start no container and call no podman: the files are read, and each way to get
them wrong is made on a copy of what was read."""
import fnmatch
import pathlib
import posixpath
import re
import unittest

HERE = pathlib.Path(__file__).resolve().parent
PODMAN = HERE.parent
REPO = HERE.parents[2]
FILES = ("LICENSE", "THIRD-PARTY-NOTICES.md")
# All that a build stage may say of /notices, in this order. The mode is set
# there because it would otherwise be that of the checkout.
NOTICES_STEPS = ["COPY LICENSE THIRD-PARTY-NOTICES.md /notices/",
                 "RUN chmod 0644 /notices/LICENSE /notices/THIRD-PARTY-NOTICES.md"]
LINKED = (r"## C library: glibc \S+", r"## Compiler runtime: GCC \S+")
FENCE = "~~~~~~"


def stages(containerfile):
    """[base, name, the words of each COPY line] of every stage."""
    found = []
    for line in containerfile.splitlines():
        words = line.split()
        if words[:1] == ["FROM"]:
            found.append([words[1], words[-1], []])
        elif words[:1] == ["COPY"] and found:
            found[-1][2].append(words[1:])
    return found


def supplied(copies):
    """Where a stage gets files of the build context: {path in the stage: name
    in the context}."""
    found = {}
    for words in copies:
        if words[0].startswith("--") or not words[-1].startswith("/"):
            continue
        sources, destination = words[:-1], words[-1]
        for source in sources:
            path = destination
            if destination.endswith("/"):
                path = posixpath.join(destination, posixpath.basename(source))
            found[path] = source
    return found


def ignored(ignore, name):
    """Whether the ignore file keeps a file of the context's root out; the last
    pattern that matches it says so."""
    out = False
    for line in ignore.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        keep = line.startswith("!")
        pattern = line.removeprefix("!").removeprefix("/").removeprefix("**/")
        if fnmatch.fnmatchcase(name, pattern):
            out = not keep
    return out


def final_stage_problems(containerfile):
    parsed = stages(containerfile)
    given = {name: supplied(copies) for _, name, copies in parsed}
    final = [(name, copies) for base, name, copies in parsed if base == "scratch"]
    if not final:
        return ["the Containerfile has no final stage"]
    problems = []
    for name, copies in final:
        if len(copies) != 1 or not copies[0][0].startswith("--from=") or copies[0][-1] != "/":
            problems.append(f"{name}: not the one COPY from a build stage to /")
            continue
        origin, sources = copies[0][0].removeprefix("--from="), copies[0][1:-1]
        for file in FILES:
            paths = [source for source in sources if posixpath.basename(source) == file]
            if not paths:
                problems.append(f"{name}: its COPY line lacks {file}")
            elif any(given.get(origin, {}).get(path) != file for path in paths):
                problems.append(f"{name}: build stage {origin} does not supply {file}")
    return problems


def context_problems(ignore):
    return [f"the build context does not supply {file}" for file in FILES if ignored(ignore, file)]


def version_problems(containerfile, gomod, notices):
    """What go.mod and the Containerfile name that no heading of the notices does."""
    lines = set(notices.splitlines())
    modules = re.findall(r"^(?:require\s+|\s+)([^\s()]+)\s+(v[^\s/]+)", gomod, re.MULTILINE)
    toolchains = sorted({re.sub(r"^.*golang:([0-9.]+).*$", r"\1", base)
                         for base, _, _ in stages(containerfile) if base != "scratch"})
    if not modules or not toolchains:
        return ["no module or no toolchain version found"]
    problems = [f"not in the notices: {module} {version}" for module, version in modules
                if f"## Go module {module} {version}" not in lines]
    problems += [f"not in the notices: go{version}" for version in toolchains
                 if f"## Go standard library and runtime go{version}" not in lines]
    return problems


def instructions(containerfile):
    """Each instruction on one line, with the name of its stage."""
    stage, pending = "", ""
    for line in containerfile.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if line.endswith("\\"):
            pending += line[:-1]
            continue
        words = (pending + line).split()
        pending = ""
        if words[0].upper() == "FROM":
            stage = words[-1]
        yield stage, " ".join(words)


def notices_step_problems(containerfile):
    """A build stage that a final stage copies from says of /notices what
    NOTICES_STEPS say and no more. A write that does not name it is not seen."""
    origins = sorted(set(re.findall(r"^COPY --from=(\S+)", containerfile, re.MULTILINE)))
    if not origins:
        return ["no final stage copies from a build stage"]
    problems = []
    for origin in origins:
        said = [text for stage, text in instructions(containerfile) if stage == origin and "notices" in text]
        if said != NOTICES_STEPS:
            problems.append(f"{origin}: of /notices it says {said}")
    return problems


def sections(notices):
    """[heading, level, the texts below it] of every heading outside a text."""
    found, open_, text = [], [], None
    for line in notices.splitlines():
        if text is not None:
            if line == FENCE:
                for section in open_:
                    section[2].append("\n".join(text))
                text = None
            else:
                text.append(line)
        elif line.startswith(FENCE):
            text = []
        elif re.match(r"#+ ", line):
            level = len(line) - len(line.lstrip("#"))
            open_ = [section for section in open_ if section[1] < level]
            found.append([line, level, []])
            open_.append(found[-1])
    return found


def section_problems(containerfile, notices):
    """The C library and the compiler runtime have their sections, each made
    for the base image that clapet-sim is linked in, and no text is empty."""
    found = sections(notices)
    problems = [f"a section without a text: {heading}" for heading, _, texts in found
                if not texts or not all(body.strip() for body in texts)]
    lines = notices.splitlines()
    pinned = re.findall(r"^FROM \S+@(sha256:[0-9a-f]{64}) AS build-clapet$", containerfile, re.MULTILINE)
    if len(pinned) != 1:
        return [*problems, "the base image of build-clapet is not pinned by digest"]
    for pattern in LINKED:
        headings = [at for at, line in enumerate(lines) if re.fullmatch(pattern, line)]
        if len(headings) != 1:
            problems.append(f"not one section {pattern}")
            continue
        body = lines[headings[0] + 1:]
        body = body[:next((at for at, line in enumerate(body) if line.startswith(("## ", FENCE))), len(body))]
        if f"Pinned base image of the build stage: `{pinned[0]}`" not in body:
            problems.append(f"not made for the base image of build-clapet: {lines[headings[0]]}")
    return problems


def read(path):
    return path.read_text(encoding="utf-8")


class NoticesTests(unittest.TestCase):
    def setUp(self):
        self.containerfile = read(PODMAN / "Containerfile")
        self.ignore = read(PODMAN / "Containerfile.containerignore")
        self.gomod = read(REPO / "go.mod")
        self.notices = read(REPO / "THIRD-PARTY-NOTICES.md")

    def changed(self, text, old, new, count=1):
        self.assertIn(old, text)
        return text.replace(old, new, count)

    def test_the_files_are_as_they_must_be(self):
        for file in FILES:
            self.assertTrue((REPO / file).is_file(), file)
        self.assertEqual(final_stage_problems(self.containerfile), [])
        self.assertEqual(context_problems(self.ignore), [])
        self.assertEqual(version_problems(self.containerfile, self.gomod, self.notices), [])
        self.assertEqual(notices_step_problems(self.containerfile), [])
        self.assertEqual(section_problems(self.containerfile, self.notices), [])

    def test_a_final_stage_without_a_file(self):
        lines = re.findall(r"^COPY --from=.*$", self.containerfile, re.MULTILINE)
        names = [name for base, name, _ in stages(self.containerfile) if base == "scratch"]
        self.assertEqual(len(lines), len(names))
        for name, line in zip(names, lines):
            for file in FILES:
                with self.subTest(stage=name, file=file):
                    text = self.changed(self.containerfile, line, line.replace(f" /notices/{file}", ""))
                    self.assertEqual(final_stage_problems(text), [f"{name}: its COPY line lacks {file}"])

    def test_a_build_stage_that_does_not_supply_them(self):
        line = "COPY LICENSE THIRD-PARTY-NOTICES.md /notices/\n"
        for stage, position in (("build", 0), ("build-clapet", 1)):
            for file in FILES:
                with self.subTest(stage=stage, file=file):
                    parts = self.containerfile.split(line)
                    self.assertEqual(len(parts), 3)
                    left = line.replace(f"{file} ", "")
                    lines = [left if at == position else line for at in range(2)]
                    text = parts[0] + lines[0] + parts[1] + lines[1] + parts[2]
                    problems = final_stage_problems(text)
                    self.assertTrue(problems)
                    for problem in problems:
                        self.assertIn(f"build stage {stage} does not supply {file}", problem)

    def test_another_file_under_the_name(self):
        text = self.changed(self.containerfile, "COPY LICENSE ", "COPY clapet/LICENSE ")
        self.assertIn("control: build stage build does not supply LICENSE", final_stage_problems(text))

    def test_a_context_without_a_file(self):
        for file in FILES:
            for text in (self.changed(self.ignore, f"!{file}\n", ""), self.ignore + f"{file}\n",
                         self.ignore + "**/*\n"):
                with self.subTest(file=file, text=text):
                    self.assertIn(f"the build context does not supply {file}", context_problems(text))

    def test_a_module_or_version_not_in_the_notices(self):
        modules = re.findall(r"^## Go module (\S+) (\S+)$", self.notices, re.MULTILINE)
        self.assertTrue(modules)
        for module, version in modules:
            with self.subTest(module=module):
                heading = f"## Go module {module} {version}\n"
                for notices in (self.changed(self.notices, heading, ""),
                                self.changed(self.notices, heading, f"## Go module {module} v0.0.0\n")):
                    self.assertEqual(version_problems(self.containerfile, self.gomod, notices),
                                     [f"not in the notices: {module} {version}"])
        gomod = self.gomod + "\nrequire example.org/new v1.0.0 // indirect\n"
        self.assertEqual(version_problems(self.containerfile, gomod, self.notices),
                         ["not in the notices: example.org/new v1.0.0"])

    def test_a_toolchain_version_not_in_the_notices(self):
        (version,) = set(re.findall(r"golang:([0-9.]+)", self.containerfile))
        text = self.changed(self.containerfile, f"golang:{version}", "golang:9.9.9", count=-1)
        self.assertEqual(version_problems(text, self.gomod, self.notices), ["not in the notices: go9.9.9"])
        notices = self.changed(self.notices, f"runtime go{version}\n", "runtime go0.0\n")
        self.assertEqual(version_problems(self.containerfile, self.gomod, notices),
                         [f"not in the notices: go{version}"])

    def test_something_else_in_a_build_stage_at_notices(self):
        copy, chmod = (step + "\n" for step in NOTICES_STEPS)
        self.assertEqual(self.containerfile.count(copy + chmod), 2)
        for stage, position in (("build", 0), ("build-clapet", 1)):
            for name, new in {
                "emptied": copy + chmod + "RUN : > /notices/LICENSE\n",
                "written over": copy + chmod + "COPY clapet/ /notices/\n",
                "written in a longer step": copy + chmod + "RUN true \\\n    && rm /notices/LICENSE\n",
                "entered": copy + chmod + "WORKDIR /notices\n",
                "no mode": copy,
                "another mode": copy + chmod.replace("0644", "0600"),
                "the mode first": chmod + copy,
            }.items():
                with self.subTest(stage=stage, name=name):
                    parts = self.containerfile.split(copy + chmod)
                    steps = [new if at == position else copy + chmod for at in range(2)]
                    text = parts[0] + steps[0] + parts[1] + steps[1] + parts[2]
                    (problem,) = notices_step_problems(text)
                    self.assertTrue(problem.startswith(f"{stage}: of /notices it says"), problem)

    def test_a_base_image_the_notices_were_not_made_for(self):
        (digest,) = set(re.findall(r"@(sha256:[0-9a-f]{64})", self.containerfile))
        other = "sha256:" + "0" * 64
        expected = [f"not made for the base image of build-clapet: {line}"
                    for pattern in LINKED for line in re.findall(f"(?m)^{pattern}$", self.notices)]
        self.assertEqual(len(expected), 2)
        text = self.changed(self.containerfile, digest, other, count=-1)
        self.assertEqual(section_problems(text, self.notices), expected)
        self.assertEqual(section_problems(self.containerfile,
                                          self.changed(self.notices, digest, other, count=-1)), expected)

    def test_a_linked_section_that_is_missing(self):
        for pattern in LINKED:
            with self.subTest(pattern=pattern):
                (heading,) = re.findall(f"(?m)^{pattern}$", self.notices)
                start = self.notices.index(heading + "\n")
                following = self.notices.find("\n## Compiler runtime", start + 1)
                end = following if following > 0 else len(self.notices)
                for notices in (self.notices[:start] + self.notices[end:],
                                self.changed(self.notices, heading, "## Something else")):
                    self.assertIn(f"not one section {pattern}", section_problems(self.containerfile, notices))

    def test_a_section_without_a_text(self):
        texts = list(re.finditer(rf"(?ms)^{FENCE}text\n(.*?)^{FENCE}$", self.notices))
        self.assertTrue(texts)
        for match in texts:
            with self.subTest(at=match.start()):
                notices = self.notices[:match.start(1)] + self.notices[match.end(1):]
                self.assertTrue(section_problems(self.containerfile, notices))
        for heading, _, _ in sections(self.notices)[1:]:
            with self.subTest(heading=heading):
                notices = self.changed(self.notices, heading + "\n", f"{heading}\n\n## Empty\n")
                self.assertTrue(section_problems(self.containerfile, notices))


if __name__ == "__main__":
    unittest.main()
