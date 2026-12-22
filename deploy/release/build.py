#!/usr/bin/env python3
"""Builds the service images on this machine, tagged with a version.

    build.py --engine docker|podman --version V [--dry-run]
             [--module-cache DIR] [--manifest FILE]

Every final stage of deploy/podman/Containerfile becomes
ghcr.io/bearyjd/secure-transfer-platform/<stage>:V in the engine's local image
store. This program has no command that logs in to a registry or pushes to one.

The engine is given three things, all made here from an allow list, so that no
key or certificate file is among them:

  context     the sources that the Containerfile copies, without tests
  modules     a Go module cache with the packages those sources import and no
              other, checked against go.sum, mounted read-only
  definition  deploy/release/generated/<engine>.Containerfile: the shared
              Containerfile without its `go mod verify`, and for Docker with the
              mount of the modules

`go mod verify` compares whole modules, and whole modules hold published test
keys. The same comparison is therefore made here, on the whole module, before
the files that are not needed are left out.

--dry-run prints the commands and does nothing else.

Exit status: 0 done, 2 refused or failed.
"""
import argparse
import base64
import dataclasses
import fcntl
import hashlib
import json
import os
import pathlib
import re
import shlex
import shutil
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
REPO = HERE.parents[1]
CONTAINERFILE = "deploy/podman/Containerfile"
REGISTRY = "ghcr.io/bearyjd/secure-transfer-platform"
ENGINES = ("docker", "podman")
# The name of the BuildKit context that holds the modules.
CONTEXT = "stp-modules"
VERIFY = re.compile(r"^RUN go mod verify \\\n[ \t]*&& ", re.MULTILINE)
MOUNT = f"--mount=type=bind,from={CONTEXT},source=/,target=/go/pkg/mod,readonly "

TAG = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}")
IMAGE_ID = re.compile(r"sha256:[0-9a-f]{64}")
# Paths go into arguments where ':' and ',' separate fields.
SAFE_PATH = re.compile(r"/[A-Za-z0-9_./@+-]*")

# What a build may be given. A file of any other kind is left out; if the build
# needs it, the build fails.
KEEP_SUFFIXES = (".go", ".s", ".S", ".h", ".c", ".py", ".toml")
KEEP_NAMES = ("Makefile", "go.mod", "go.sum")
# And these two files of the repository root, which images ship: whole paths,
# not names, and not looked for in the modules.
ROOT_FILES = ("LICENSE", "THIRD-PARTY-NOTICES.md")
SKIP_DIRECTORIES = ("testdata", ".git", "__pycache__")
SKIP_PATHS = ("clapet/build",)
# Key or certificate material inside a file that would be kept. The bare
# markers are in the code that parses them; what counts is a marker with data,
# also after PEM header lines or in the next of several joined string literals.
GAP = rb"(?:\s|\\[nrt]|[\"'`]\s*(?:\+\s*)?[\"'`])*"
HEADERS = rb"(?:[A-Za-z][A-Za-z0-9-]{0,40}:[^\n\\\"'`]{0,200}(?:\n|\\[nr])" + GAP + rb"){0,8}"
MATERIAL = re.compile(
    rb"-----BEGIN [A-Z0-9 ]*(?:PRIVATE KEY|CERTIFICATE)[A-Z0-9 ]*-----" + GAP + HEADERS + rb"[A-Za-z0-9+/=]{16}"
    rb"|AGE-SECRET-KEY-(?:PQ-)?1[0-9A-Z]{20}")


class Refused(Exception):
    """The build cannot go on."""


@dataclasses.dataclass(frozen=True)
class Layout:
    repo: pathlib.Path
    release: pathlib.Path
    work: pathlib.Path
    engine: str

    @property
    def context(self):
        return self.work / "context"

    @property
    def modules(self):
        return self.work / "modules"

    @property
    def result(self):
        return self.work / "result"

    @property
    def definition(self):
        return self.release / "generated" / f"{self.engine}.Containerfile"


# ------------------------------------------------------------- what to build


def check_version(version):
    if not TAG.fullmatch(version):
        raise Refused(f"{version!r} is not a valid image tag")
    if version.lower() == "latest":
        raise Refused("a release needs a version of its own, not 'latest'")
    return version


def read_text(path):
    try:
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise Refused(f"cannot read {path}: {exc}") from exc


def image_name(target, version):
    return f"{REGISTRY}/{target}:{version}"


def stages(text):
    return re.findall(r"^FROM (\S+) AS (\S+)$", text, re.MULTILINE)


def final_targets(text):
    """The stages that each make one image."""
    names = [name for base, name in stages(text) if base == "scratch"]
    if not names or len(set(names)) != len(names):
        raise Refused("the Containerfile has no final stage, or two of one name")
    return names


def base_images(text):
    bases = sorted({base for base, _ in stages(text) if base != "scratch"})
    if not bases or any("@sha256:" not in base for base in bases):
        raise Refused("the Containerfile has a base image that is not pinned by digest")
    return bases


def copied_paths(text):
    """What the build stages take from the context."""
    found = []
    for line in re.findall(r"^COPY (.+)$", text, re.MULTILINE):
        words = line.split()
        if words[0].startswith("--from="):
            continue
        if words[0].startswith("--") or len(words) < 2:
            raise Refused(f"cannot read this line of the Containerfile: COPY {line}")
        found += words[:-1]
    for name in found:
        path = pathlib.PurePosixPath(name)
        if path.is_absolute() or ".." in path.parts or name in (".", "./") or "*" in name:
            raise Refused(f"the Containerfile copies {name!r}, which is too wide")
    if not found:
        raise Refused("the Containerfile copies nothing")
    return found


def definition(text, engine):
    changed, count = VERIFY.subn("RUN " + (MOUNT if engine == "docker" else ""), text)
    if count != 1:
        raise Refused("the Containerfile does not have the one `go mod verify` step expected")
    return changed


def build_argv(layout, target, version):
    common = ["--network=none", "--target", target, "--file", str(layout.definition),
              "--tag", image_name(target, version)]
    if layout.engine == "podman":
        return ["podman", "build", "--pull=never", *common,
                "--volume", f"{layout.modules}:/go/pkg/mod:ro,z",
                "--iidfile", str(layout.result), str(layout.context)]
    # The default builder puts the image in the local store. Without
    # attestations the result is one image and not an index.
    return ["docker", "buildx", "build", "--builder=default", "--load", "--pull=false",
            "--provenance=false", "--sbom=false", *common,
            "--build-context", f"{CONTEXT}={layout.modules}",
            "--metadata-file", str(layout.result), str(layout.context)]


# --------------------------------------------------------- what it is given


def files_below(top):
    """Every file below top, as sorted paths relative to it."""
    found = []

    def fail(exc):
        raise Refused(f"cannot read {exc.filename}: {exc}")

    for directory, names, files in os.walk(top, onerror=fail):
        for name in names + files:
            path = pathlib.Path(directory, name)
            if path.is_symlink() or not (path.is_dir() or path.is_file()):
                raise Refused(f"{path} is neither a file nor a directory")
        found += [pathlib.Path(directory, name).relative_to(top).as_posix() for name in files]
    return sorted(found)


def wanted(name):
    path = pathlib.PurePosixPath(name)
    if any(part in SKIP_DIRECTORIES for part in path.parts[:-1]):
        return False
    if any(path.is_relative_to(skip) for skip in SKIP_PATHS):
        return False
    if path.name.endswith("_test.go"):
        return False
    return path.name in KEEP_NAMES or path.suffix in KEEP_SUFFIXES


def write(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


def keep(origin, data, destination):
    if MATERIAL.search(data):
        raise Refused(f"{origin} holds a key or a certificate")
    write(destination, data)


def read_bytes(path):
    try:
        return path.read_bytes()
    except OSError as exc:
        raise Refused(f"missing dependency: {exc}") from exc


def make_context(layout, text):
    for source in copied_paths(text):
        top = layout.repo / source
        if top.is_symlink() or not top.exists():
            raise Refused(f"missing input: {top}")
        names = [source] if top.is_file() else [f"{source}/{name}" for name in files_below(top)]
        kept = [name for name in names if name in ROOT_FILES or wanted(name)]
        if not kept:
            raise Refused(f"missing input: {top} has nothing to build")
        for name in kept:
            keep(layout.repo / name, read_bytes(layout.repo / name), layout.context / name)


def escape(name):
    """A module path or version as the module cache spells it."""
    return re.sub(r"[A-Z]", lambda letter: "!" + letter[0].lower(), name)


def h1(files):
    """The hash that go.sum records, of (name, content) pairs."""
    lines = "".join(f"{hashlib.sha256(data).hexdigest()}  {name}\n" for name, data in sorted(files))
    return "h1:" + base64.b64encode(hashlib.sha256(lines.encode()).digest()).decode()


def required_modules(text):
    if re.search(r"^\s*(replace|exclude)\b", text, re.MULTILINE):
        raise Refused("go.mod has a replace or exclude directive, which is not supported here")
    blocks = re.findall(r"^require \(\n(.*?)^\)", text, re.MULTILINE | re.DOTALL)
    lines = "\n".join(blocks).splitlines() + re.findall(r"^require ([^(\n]+)$", text, re.MULTILINE)
    modules = []
    for line in lines:
        words = line.split("//")[0].split()
        if not words:
            continue
        if len(words) != 2:
            raise Refused(f"cannot read this line of go.mod: {line.strip()}")
        modules.append(tuple(words))
    return modules


def recorded_hashes(text):
    hashes = {}
    for line in filter(None, text.splitlines()):
        words = line.split()
        if len(words) != 3 or not words[2].startswith("h1:"):
            raise Refused(f"cannot read this line of go.sum: {line}")
        for part in "/".join(words[:2]).split("/"):
            if part in ("", ".", ".."):
                raise Refused(f"go.sum names an unsafe path: {line}")
        hashes[words[0], words[1]] = words[2]
    return hashes


def make_modules(layout, cache):
    """Copies the packages that the context imports, directly or not, once each
    whole module they are in has the hash in go.sum. Zip files are left out."""
    if not cache.is_dir():
        raise Refused(f"missing dependency: there is no module cache {cache}; `make dev-deps` fills it")
    hashes = recorded_hashes(read_text(layout.repo / "go.sum"))
    # The module graph is read from the go.mod of every module in go.sum.
    for (module, version), recorded in hashes.items():
        if not version.endswith("/go.mod"):
            continue
        name = f"cache/download/{escape(module)}/@v/{escape(version.removesuffix('/go.mod'))}.mod"
        data = read_bytes(cache / name)
        if h1([("go.mod", data)]) != recorded:
            raise Refused(f"{cache / name} does not have the hash in go.sum")
        write(layout.modules / name, data)
    versions = dict(required_modules(read_text(layout.repo / "go.mod")))
    whole = {}
    seen = set()
    waiting = [found for name in files_below(layout.context) if name.endswith(".go")
               for found in imported(read_bytes(layout.context / name), versions)]
    while waiting:
        module, package = waiting.pop()
        if (module, package) in seen:
            continue
        seen.add((module, package))
        if module not in whole:
            whole[module] = checked_module(cache, module, versions[module], hashes)
            write(layout.modules / f"cache/download/{escape(module)}/@v/{escape(versions[module])}.ziphash",
                  hashes[module, versions[module]].encode())
        directory = f"{escape(module)}@{escape(versions[module])}"
        for name, data in whole[module].items():
            here = str(pathlib.PurePosixPath(name).parent) == (package or ".")
            if wanted(name) and (here or name == "go.mod"):
                keep(cache / directory / name, data, layout.modules / directory / name)
                if name.endswith(".go"):
                    waiting += imported(data, versions)


def checked_module(cache, module, version, hashes):
    """Every file of the module, which as a whole has the hash in go.sum."""
    recorded = hashes.get((module, version))
    if recorded is None:
        raise Refused(f"missing dependency: go.sum has no hash of {module} {version}")
    source = cache / f"{escape(module)}@{escape(version)}"
    if not source.is_dir():
        raise Refused(f"missing dependency: {source}; `make dev-deps` fetches it")
    files = {name: read_bytes(source / name) for name in files_below(source)}
    if h1([(f"{module}@{version}/{name}", data) for name, data in files.items()]) != recorded:
        raise Refused(f"{source} does not have the hash in go.sum")
    return files


def imported(source, modules):
    """The (module, package directory) pairs a Go file may import. Any string
    that reads like such a path counts: one too many adds a package, and one
    too few would fail the build."""
    found = []
    for text in re.findall(rb'"([A-Za-z0-9_./~-]+)"', source):
        path = text.decode()
        owners = [module for module in modules if path == module or path.startswith(module + "/")]
        if owners:
            owner = max(owners, key=len)
            found.append((owner, path[len(owner) + 1:]))
    return found


# ---------------------------------------------------------------- the engine


def run(argv, timeout=1800):
    try:
        done = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True,
                              timeout=timeout, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise Refused(f"{argv[0]}: {exc}") from exc
    if done.returncode != 0:
        output = (done.stdout + done.stderr).decode(errors="replace")[-6000:]
        raise Refused(f"failed (exit {done.returncode}): {shlex.join(argv)}\n{output}")
    return done.stdout.decode(errors="replace").strip()


def stored_id(engine, image):
    """The ID the engine's store gives the image, as sha256:<hex>."""
    found = run([engine, "image", "inspect", "--format", "{{.Id}}", image], timeout=120)
    if engine == "podman" and not found.startswith("sha256:"):
        found = f"sha256:{found}"
    if not IMAGE_ID.fullmatch(found):
        raise Refused(f"{engine} gives no image ID for {image}: {found!r}")
    return found


def built_id(layout, image):
    """The digest of the image's configuration, as the build reported it, once
    the tag is known to name the image of this build."""
    try:
        result = layout.result.read_text(encoding="utf-8").strip()
        if layout.engine == "docker":
            report = json.loads(result)
            config = report["containerimage.config.digest"]
            # Docker's containerd image store gives an image the digest of its
            # manifest as ID, its older store that of the configuration.
            names = {config, report.get("containerimage.digest")}
        else:
            config = result if result.startswith("sha256:") else f"sha256:{result}"
            names = {config}
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
        raise Refused(f"the build of {image} reported no image ID") from exc
    if not isinstance(config, str) or not IMAGE_ID.fullmatch(config):
        raise Refused(f"the build of {image} reported no image ID: {config!r}")
    if stored_id(layout.engine, image) not in names:
        raise Refused(f"{image} does not name the image that was just built")
    return config


def clean(layout):
    for directory in (layout.context, layout.modules):
        if directory.exists():
            shutil.rmtree(directory)
    layout.result.unlink(missing_ok=True)


def build(layout, version, cache, manifest):
    text = read_text(layout.repo / CONTAINERFILE)
    targets = final_targets(text)
    # A manifest of an earlier build must not pass for one of this build.
    manifest.unlink(missing_ok=True)
    layout.work.mkdir(mode=0o700, parents=True, exist_ok=True)
    with open(layout.work / "lock", "w", encoding="utf-8") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            raise Refused(f"another build is using {layout.work}") from exc
        try:
            clean(layout)
            make_context(layout, text)
            make_modules(layout, cache)
            write(layout.definition, definition(text, layout.engine).encode())
            for base in base_images(text):
                try:
                    stored_id(layout.engine, base)
                except Refused as exc:
                    raise Refused(f"missing dependency: base image {base} is not in "
                                  f"{layout.engine}'s local store\n{exc}") from exc
            images = []
            for target in targets:
                print(f"building {target}", file=sys.stderr, flush=True)
                layout.result.unlink(missing_ok=True)
                run(build_argv(layout, target, version))
                image = image_name(target, version)
                images.append({"target": target, "image": image.rpartition(":")[0], "tag": version,
                               "local_image_id": built_id(layout, image)})
        finally:
            clean(layout)
    record = {"engine": layout.engine, "version": version, "images": images}
    new = manifest.with_name(manifest.name + ".new")
    write(new, (json.dumps(record, indent=2) + "\n").encode())
    os.replace(new, manifest)
    return record


# ------------------------------------------------------------------ command


def cache_home():
    return pathlib.Path(os.environ.get("XDG_CACHE_HOME") or pathlib.Path.home() / ".cache")


def default_module_cache():
    # Where the Makefile keeps the modules (DEV_CACHE).
    return pathlib.Path(os.environ.get("DEV_CACHE") or cache_home() / "stp-dev") / "mod"


def safe(path):
    path = pathlib.Path(os.path.abspath(path))
    if not SAFE_PATH.fullmatch(str(path)):
        raise Refused(f"{path}: use a path of letters, digits and _ . / @ + - only")
    return path


def main(argv=None, repo=REPO, release=HERE):
    parser = argparse.ArgumentParser(description="Build the versioned service images on this machine.")
    parser.add_argument("--engine", required=True, choices=ENGINES)
    parser.add_argument("--version", required=True, help="the tag of every image; not 'latest'")
    parser.add_argument("--dry-run", action="store_true", help="print the build commands and stop")
    parser.add_argument("--module-cache", type=pathlib.Path, help="default: the one `make dev-deps` fills")
    parser.add_argument("--manifest", type=pathlib.Path, default=release / "release-manifest.json")
    args = parser.parse_args(argv)
    try:
        version = check_version(args.version)
        layout = Layout(repo, safe(release), safe(cache_home() / "stp-release" / args.engine), args.engine)
        if args.dry_run:
            for target in final_targets(read_text(repo / CONTAINERFILE)):
                print(shlex.join(build_argv(layout, target, version)))
            return 0
        build(layout, version, args.module_cache or default_module_cache(), args.manifest)
        print(f"wrote {args.manifest}", file=sys.stderr)
    except (Refused, OSError) as exc:
        print(f"build.py: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
