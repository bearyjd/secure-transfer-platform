#!/usr/bin/env python3
"""Canary: inject known bugs into scratch copies of main and require the
pipeline, main's own scripts/gate.sh, to reject each one.

    python3 -I scripts/canary.py run [--source URL] [--ref REF] [--catalog FILE]
                                     [--case NAME]... [--state DIR] [--timeout SECONDS]
    python3 -I scripts/canary.py schedule [--at HH:MM]

run:
  1. fetches REF (refs/heads/main) of SOURCE (the url of this checkout's
     origin) into a new bare repository in a temporary directory; this only
     reads SOURCE;
  2. reads the catalog, tools/canary/canaries.toml, from that commit (--catalog
     reads a file instead, for work on a canary that main does not hold);
  3. for each task the chosen canaries are judged as, runs the pipeline once on
     a copy with no change (the control), which must pass;
  4. for each canary, makes a new scratch repository with no remote, injects the
     bug, commits it there and runs `scripts/gate.sh TASK origin/main`.

A git call over GIT_TIMEOUT seconds and a pipeline run over --timeout are ended,
and give no verdict.

Each canary gets one verdict:
  detected  the pipeline exited non-zero and printed every line the canary expects
  missed    the pipeline exited 0: it accepted the bug
  error     no judgement: the control did not pass, the bug could not be
            injected, the pipeline did not finish, or it rejected the change
            without printing the expected lines

A run is "missed" if any canary was missed, else "error" if any has no verdict,
else "detected". The exit status is 0 for detected, 1 for missed and 2 for
anything else, a crash included. The last line says which.

Records are appended to results.jsonl in the state directory (--state, else
STP_CANARY_STATE_DIR, else $XDG_STATE_HOME/stp-canary, else
~/.local/state/stp-canary), one JSON object a line: a "start", a "result" for
each canary as soon as it is known, and an "end". A "start" with no "end" is a
run that was cut off. The "main" record says what was judged: the source,
without a user, password or query, the ref and commit, and the catalog (main's
blob id, or the SHA-256 of the --catalog file). "nightly", there and in "end",
is true only without --source, --ref, --catalog and --case: another run says
nothing of the origin's main. The pipeline's output is kept beside them in
logs/. The directory must be private to this user and outside the checkout.
Nothing is written to the checkout, and nothing is pushed anywhere.

schedule prints a systemd user service and timer that run this every night. It
installs nothing.

No third-party packages.
"""
import argparse
import dataclasses
import datetime
import hashlib
import json
import os
import pathlib
import re
import secrets
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import tomllib

ROOT = pathlib.Path(__file__).resolve().parent.parent
CATALOG = "tools/canary/canaries.toml"
MAIN_REF = "refs/remotes/origin/main"
DETECTED, MISSED, ERROR = "detected", "missed", "error"
EXIT = {DETECTED: 0, MISSED: 1, ERROR: 2}

MAX_CATALOG_BYTES = 64 << 10
MAX_CANARIES = 32
MAX_PATTERNS = 8
MAX_PATTERN_CHARS = 500
# The largest file a bug is injected into.
MAX_TARGET_BYTES = 1 << 20
# A line of the pipeline's output longer than this is not compared with the
# expected lines, and its log keeps at most MAX_LOG_BYTES.
MAX_LINE_BYTES = 64 << 10
MAX_LOG_BYTES = 32 << 20
# Seconds one pipeline run may take, and what a stopped one gets to end in.
TIMEOUT = 3 * 3600
GRACE = 30
# Seconds one git call may take, so that a fetch that stalls ends the run.
GIT_TIMEOUT = 600
# The bound of the printed service on a whole run: systemd sets none for a
# oneshot service by itself.
UNIT_TIMEOUT = "24h"
# The ref of the source that is judged unless the caller names one.
SOURCE_REF = "refs/heads/main"

NAME = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
TASK = re.compile(r"T-[0-9]{3}")
PATH = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]*(?:/[A-Za-z0-9_][A-Za-z0-9_.-]*)*")
REF = re.compile(r"refs/[A-Za-z0-9_][A-Za-z0-9_.-]*(?:/[A-Za-z0-9_][A-Za-z0-9_.-]*)*")
COMMIT_ID = re.compile(r"[0-9a-f]{40}(?:[0-9a-f]{24})?")
CLOCK_TIME = re.compile(r"([01][0-9]|2[0-3]):([0-5][0-9])")
# What a path in a systemd unit may hold without any quoting or expansion.
UNIT_PATH = re.compile(r"/[A-Za-z0-9._/+-]+")
# What judges a change. A bug is never injected there: the pipeline that is
# meant to reject it must be main's own.
JUDGE_TOPS = ("scripts", "tools", "deploy", "tasks", "acceptance", "clapet", "Makefile", "makefile",
              "GNUmakefile", "go.work")
# The only variables of the caller's environment the pipeline sees. Nothing
# that makes make or the gate do less (REPEAT, MAKEFLAGS, ...) gets through.
KEPT = ("PATH", "HOME", "USER", "LOGNAME", "LANG", "LC_ALL", "TMPDIR", "XDG_CACHE_HOME", "XDG_CONFIG_HOME",
        "XDG_DATA_HOME", "XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS")


class Refused(Exception):
    """No judgement can be made."""


class Stopped(BaseException):
    """The run was told to stop."""


@dataclasses.dataclass(frozen=True)
class Canary:
    name: str
    bug: str
    task: str
    file: str
    # Either old and new, one replacement in a file main holds, or create, the
    # content of a file main does not hold.
    old: str | None
    new: str | None
    create: str | None
    expect: tuple


@dataclasses.dataclass(frozen=True)
class Outcome:
    """How one pipeline run ended: its exit status, whether it was stopped for
    its time, the expected patterns some line matched, and its last line."""
    status: int
    timed_out: bool
    matched: frozenset
    last: str


def one_line(text, limit=500):
    return "".join(c if c.isprintable() else " " for c in text)[:limit]


# ------------------------------------------------------------------- catalog

def text_field(entry, key, where, one=False):
    value = entry.get(key)
    if not isinstance(value, str) or not value or "\0" in value or (one and not value.isprintable()):
        raise Refused(f"{where}: {key} must be {'one line of' if one else 'a string of'} text, not empty")
    return value


def parse_canary(entry, number):
    where = f"canary {number}"
    if not isinstance(entry, dict):
        raise Refused(f"{where}: not a table")
    keys = set(entry)
    common = {"name", "bug", "task", "file", "expect"}
    if keys not in (common | {"old", "new"}, common | {"create"}):
        raise Refused(f"{where}: must hold name, bug, task, file, expect and either old and new or create, "
                      f"and nothing else; it holds {', '.join(sorted(keys))[:200]}")
    name = text_field(entry, "name", where, one=True)
    if not NAME.fullmatch(name) or name.startswith("control-"):
        raise Refused(f"{where}: name {name[:80]!r} is not allowed")
    where = f"canary {name}"
    task = text_field(entry, "task", where, one=True)
    if not TASK.fullmatch(task):
        raise Refused(f"{where}: task must be a task id")
    file = text_field(entry, "file", where, one=True)
    if not PATH.fullmatch(file) or file.split("/")[0] in JUDGE_TOPS:
        raise Refused(f"{where}: file {file[:200]!r} must be a plain relative path, outside what judges the change")
    old = new = create = None
    if "create" in keys:
        create = text_field(entry, "create", where)
    else:
        old = text_field(entry, "old", where)
        new = entry.get("new")
        if not isinstance(new, str) or "\0" in new or new == old:
            raise Refused(f"{where}: new must be text that differs from old")
    expect = entry.get("expect")
    if not isinstance(expect, list) or not 0 < len(expect) <= MAX_PATTERNS:
        raise Refused(f"{where}: expect must list 1 to {MAX_PATTERNS} patterns")
    patterns = []
    for source in expect:
        if not isinstance(source, str) or not 0 < len(source) <= MAX_PATTERN_CHARS:
            raise Refused(f"{where}: an expected line must be a pattern of at most {MAX_PATTERN_CHARS} characters")
        try:
            pattern = re.compile(source)
            blank = any(pattern.fullmatch(line) for line in ("", " ", "\t"))
        except (re.error, ValueError, OverflowError, RecursionError) as e:
            raise Refused(f"{where}: not a regular expression: {one_line(str(e))}") from None
        if blank:
            raise Refused(f"{where}: an expected line must not match a blank line")
        patterns.append(pattern)
    return Canary(name, text_field(entry, "bug", where, one=True), task, file, old, new, create, tuple(patterns))


def load_catalog(data):
    """The canaries of a catalog, given as bytes. Raises Refused for anything
    but a well-formed catalog."""
    if len(data) > MAX_CATALOG_BYTES:
        raise Refused(f"the catalog is over {MAX_CATALOG_BYTES} bytes")
    try:
        doc = tomllib.loads(data.decode("utf-8"))
    except (ValueError, RecursionError) as e:
        raise Refused(f"the catalog is not UTF-8 TOML: {one_line(str(e))}") from None
    entries = doc.get("canary")
    if set(doc) != {"canary"} or not isinstance(entries, list) or not 0 < len(entries) <= MAX_CANARIES:
        raise Refused(f"the catalog must hold 1 to {MAX_CANARIES} [[canary]] tables and nothing else")
    canaries = tuple(parse_canary(entry, i + 1) for i, entry in enumerate(entries))
    names = [c.name for c in canaries]
    if len(set(names)) != len(names):
        raise Refused("two canaries have the same name")
    return canaries


# -------------------------------------------------------------- scratch copy

def git_environment(environ, isolated):
    """The environment of git: nothing in it points git at another repository.
    isolated also leaves out the user's and the system's git settings."""
    env = {k: v for k, v in environ.items() if not k.startswith("GIT_")}
    if isolated:
        env.update(GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1")
    env.update(GIT_TERMINAL_PROMPT="0", GIT_AUTHOR_NAME="canary", GIT_AUTHOR_EMAIL="canary@example.invalid",
               GIT_COMMITTER_NAME="canary", GIT_COMMITTER_EMAIL="canary@example.invalid")
    return env


def git(cwd, environ, *args, isolated=True, repeat=True):
    """What git printed. A call over GIT_TIMEOUT seconds is ended, with what it
    started. repeat=False keeps git's own words out of the refusal."""
    command = ["git", "--no-replace-objects", "-c", "core.hooksPath=/dev/null", "-c", "commit.gpgsign=false",
               "-c", "protocol.ext.allow=never", *args]
    # A group of its own, so that ssh or a remote helper can be ended with git.
    with subprocess.Popen(command, cwd=cwd, env=git_environment(environ, isolated), stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True) as process:
        try:
            out, err = process.communicate(timeout=GIT_TIMEOUT)
        except subprocess.TimeoutExpired:
            raise Refused(f"git {args[0]} did not finish in {GIT_TIMEOUT} seconds") from None
        finally:
            if process.returncode is None:
                stop_group(process, signal.SIGKILL)
                process.wait()
    if process.returncode != 0:
        said = one_line(err.decode("utf-8", errors="replace").strip())
        if not repeat:
            said = "what git said is left out, because the source may hold credentials"
        raise Refused(f"git {args[0]} failed with status {process.returncode}: {said}")
    return out


def default_source(root, environ):
    url = git(root, environ, "config", "--get", "remote.origin.url", isolated=False).decode("utf-8").strip()
    if not url:
        raise Refused("this checkout has no url for origin; give --source")
    # A relative path is relative to the checkout, not to the scratch copy.
    if "://" not in url and not re.match(r"[^/]+:", url):
        url = str((root / url).resolve())
    return url


def shown_source(source):
    """source as it is recorded and said: without a user, password, query or
    fragment, any of which may be a credential. A URL in which they cannot be
    told from the rest is withheld whole. A path is kept as it is."""
    scheme, url, rest = source.partition("://")
    if url:
        cut = re.search(r"[?#]", rest)
        if cut:
            if "@" in rest[cut.start():]:
                return f"{scheme}://(withheld)"
            rest = rest[:cut.start()]
        return f"{scheme}://{rest.rpartition('@')[2]}"
    # user@host:path
    if re.match(r"[^/]+:", source):
        return source.rpartition("@")[2]
    return source


def fetch_main(source, ref, mirror, environ):
    """Fetch ref of source into a new bare repository at mirror, which only
    reads source. Returns the commit id."""
    shown = shown_source(source)
    if not source or source.startswith("-") or not source.isprintable():
        raise Refused(f"the source {shown[:200]!r} is not allowed")
    if not REF.fullmatch(ref):
        raise Refused(f"the ref {ref[:200]!r} must be a full ref name")
    git(mirror.parent, environ, "init", "--quiet", "--bare", "--template=", str(mirror))
    # The user's settings, for the credentials a remote may need. A relative
    # source would be read from inside the mirror: default_source and main make
    # a path absolute.
    git(mirror, environ, "fetch", "--quiet", "--no-tags", "--no-recurse-submodules", "--", source,
        f"+{ref}:{MAIN_REF}", isolated=False, repeat=shown == source)
    sha = git(mirror, environ, "rev-parse", "--verify", f"{MAIN_REF}^{{commit}}").decode("ascii").strip()
    if not COMMIT_ID.fullmatch(sha):
        raise Refused("cannot read the commit that was fetched")
    return sha


def scratch_copy(mirror, sha, tree, environ):
    """A new repository at tree holding main at sha, with origin/main set to it
    and no remote, on a branch of its own."""
    git(tree.parent, environ, "init", "--quiet", "--template=", str(tree))
    git(tree, environ, "fetch", "--quiet", "--no-tags", "--", str(mirror), f"+{MAIN_REF}:{MAIN_REF}")
    git(tree, environ, "checkout", "--quiet", "-b", "canary", sha)
    if git(tree, environ, "remote").strip():
        raise Refused("the scratch copy has a remote")


def no_link(tree, file):
    """tree / file, if no part of it below tree is a symbolic link."""
    path = tree
    for part in file.split("/"):
        path = path / part
        if path.is_symlink():
            raise Refused(f"{file}: a symbolic link is on the way")
    return path


def inject(canary, tree):
    """Write the canary's bug into the working tree at tree. Raises Refused, and
    changes nothing, if main no longer holds what the canary changes."""
    path = no_link(tree, canary.file)
    if canary.create is not None:
        if os.path.lexists(path):
            raise Refused(f"stale canary: main already holds {canary.file}")
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, "xb") as f:
            f.write(canary.create.encode("utf-8"))
        return
    if not os.path.lexists(path) or not stat.S_ISREG(path.lstat().st_mode):
        raise Refused(f"stale canary: main holds no regular file {canary.file}")
    with open(path, "rb") as f:
        data = f.read(MAX_TARGET_BYTES + 1)
    if len(data) > MAX_TARGET_BYTES:
        raise Refused(f"{canary.file} is over {MAX_TARGET_BYTES} bytes")
    old = canary.old.encode("utf-8")
    # Overlapping places too: the bug must have one place it can go.
    first = data.find(old)
    if first < 0 or data.find(old, first + 1) >= 0:
        times = "not at all" if first < 0 else "more than once"
        raise Refused(f"stale canary: {canary.file} holds the text to replace {times}, not exactly once")
    path.write_bytes(data[:first] + canary.new.encode("utf-8") + data[first + len(old):])


def commit(tree, environ, subject, files):
    """Commit the injected change and require it to be exactly of files."""
    if files:
        git(tree, environ, "add", "--force", "--", *files)
    git(tree, environ, "commit", "--quiet", "--allow-empty", "--no-verify", "-m", subject)
    changed = git(tree, environ, "diff", "--name-only", "-z", "--no-renames", "--no-ext-diff",
                  MAIN_REF, "HEAD", "--").decode("utf-8", errors="replace").split("\0")
    changed = [f for f in changed if f]
    if changed != files:
        raise Refused(f"the scratch commit changes {changed!r}, not {files!r}")
    if git(tree, environ, "status", "--porcelain", "--untracked-files=all").strip():
        raise Refused("the scratch copy holds uncommitted changes")


# ------------------------------------------------------------------ pipeline

def stop_group(process, how):
    try:
        os.killpg(process.pid, how)
    except (ProcessLookupError, PermissionError):
        pass


def run_pipeline(tree, task, environ, log, patterns, timeout, grace=GRACE):
    """Run scripts/gate.sh for task in the scratch copy, keep its output in log
    and note which of patterns a whole line matched. A run over timeout seconds
    is stopped, with everything in its process group."""
    env = {k: environ[k] for k in KEPT if k in environ}
    expired = threading.Event()
    matched, last, kept = set(), "", 0
    with open(log, "xb") as record:
        process = subprocess.Popen(["scripts/gate.sh", task, "origin/main"], cwd=tree, env=env,
                                   stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                   start_new_session=True)

        def expire():
            expired.set()
            stop_group(process, signal.SIGTERM)

        timers = [threading.Timer(timeout, expire),
                  threading.Timer(timeout + grace, stop_group, (process, signal.SIGKILL))]
        finished = False
        try:
            for timer in timers:
                timer.daemon = True
                timer.start()
            whole = True
            while raw := process.stdout.readline(MAX_LINE_BYTES):
                if kept < MAX_LOG_BYTES:
                    record.write(raw[:MAX_LOG_BYTES - kept])
                    kept += len(raw)
                ends = raw.endswith(b"\n")
                # A piece of a longer line is not a line.
                if whole and (ends or len(raw) < MAX_LINE_BYTES):
                    line = raw.decode("utf-8", errors="replace").removesuffix("\n").removesuffix("\r")
                    matched.update(p for p in patterns if p.fullmatch(line))
                    if line:
                        last = line
                whole = ends
            status = process.wait()
            finished = True
        finally:
            for timer in timers:
                timer.cancel()
            if not finished or expired.is_set():
                stop_group(process, signal.SIGKILL)
                process.wait()
            process.stdout.close()
    return Outcome(status, expired.is_set(), frozenset(matched), one_line(last))


def judge_control(task, canaries, outcome):
    """Why the canaries judged as task cannot be judged, or None."""
    if outcome.timed_out:
        return f"the control for {task} did not finish in time"
    if outcome.status != 0 or outcome.last != f"gate: PASS {task}":
        return (f"the pipeline does not pass for {task} without a bug (status {outcome.status}): "
                f"{outcome.last}")
    printed = [c.name for c in canaries if c.task == task and outcome.matched.intersection(c.expect)]
    if printed:
        return f"the control for {task} prints a line expected only with the bug of: {', '.join(printed)}"
    return None


def judge(canary, outcome):
    """(verdict, reason) of the pipeline run on a copy that holds the bug."""
    if outcome.timed_out:
        return ERROR, "the pipeline did not finish in time"
    if outcome.status < 0:
        return ERROR, f"the pipeline was ended by signal {-outcome.status}"
    if outcome.status == 0:
        return MISSED, f"the pipeline accepted the bug (status 0): {outcome.last}"
    missing = [p.pattern for p in canary.expect if p not in outcome.matched]
    if missing:
        return ERROR, (f"the pipeline rejected the change (status {outcome.status}) but not shown to be for this "
                       f"bug: no line matches {' ; '.join(missing)}")
    return DETECTED, f"the pipeline rejected the bug (status {outcome.status})"


# ------------------------------------------------------------------- records

def state_directory(given, environ, root):
    """The private directory of the records, made if need be."""
    given = given or environ.get("STP_CANARY_STATE_DIR")
    if not given:
        base = environ.get("XDG_STATE_HOME") or os.path.join(environ.get("HOME") or os.path.expanduser("~"),
                                                             ".local", "state")
        given = os.path.join(base, "stp-canary")
    directory = pathlib.Path(given)
    if not directory.is_absolute():
        raise Refused(f"the state directory {given!r} is not an absolute path")
    # Checked before anything is made: nothing is made in the checkout.
    if directory.resolve().is_relative_to(root.resolve()):
        raise Refused(f"the state directory {given!r} is inside the checkout")
    for path in (directory, directory / "logs"):
        path.mkdir(mode=0o700, parents=True, exist_ok=True)
        info = path.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise Refused(f"{path} is not a private directory of this user")
    return directory


class Records:
    """results.jsonl of one run."""

    def __init__(self, directory, run, clock):
        self.file = directory / "results.jsonl"
        self.run = run
        self.clock = clock

    def write(self, event, **fields):
        line = json.dumps({"event": event, "run": self.run, "time": stamp(self.clock()), **fields}) + "\n"
        flags = os.O_RDWR | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK
        handle = os.open(self.file, flags, 0o600)
        try:
            info = os.fstat(handle)
            if not stat.S_ISREG(info.st_mode):
                raise Refused(f"{self.file} is not a regular file")
            data = line.encode("ascii")
            # A line a cut-off run left unfinished is ended first, so that this
            # record stays a line of its own.
            if info.st_size and os.pread(handle, 1, info.st_size - 1) != b"\n":
                data = b"\n" + data
            if os.write(handle, data) != len(data):
                raise Refused(f"{self.file} could not be written whole")
            os.fsync(handle)
        finally:
            os.close(handle)


def stamp(moment):
    return moment.astimezone(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# ----------------------------------------------------------------------- run

def is_nightly(options):
    """Whether the caller chose nothing of what is judged, as the printed timer
    and the playbook do not. Only such a run speaks of the origin's main and
    main's own catalog."""
    return not options.case and all(v is None for v in (options.source, options.ref, options.catalog))


def judged_run(options, environ, records, logs, work, results, say):
    """Fill results, {canary name: verdict}, for one run in the directory work."""
    source = options.source or default_source(options.root, environ)
    ref = SOURCE_REF if options.ref is None else options.ref
    mirror = work / "main.git"
    sha = fetch_main(source, ref, mirror, environ)
    if options.catalog:
        with open(options.catalog, "rb") as f:
            data = f.read(MAX_CATALOG_BYTES + 1)
        catalog = {"from": "file", "sha256": hashlib.sha256(data).hexdigest()}
    else:
        entry = git(mirror, environ, "ls-tree", "-l", sha, "--", CATALOG).split()
        if len(entry) < 4 or entry[0] not in (b"100644", b"100755") or int(entry[3]) > MAX_CATALOG_BYTES:
            raise Refused(f"{ref} at {sha[:12]} holds no catalog {CATALOG} of a size that is read")
        blob = entry[2].decode("ascii")
        data = git(mirror, environ, "cat-file", "blob", blob)
        catalog = {"from": "main", "blob": blob}
    canaries = load_catalog(data)
    known = {c.name for c in canaries}
    unknown = sorted(set(options.case) - known)
    if unknown:
        raise Refused(f"no canary named {', '.join(unknown)}")
    chosen = [c for c in canaries if not options.case or c.name in options.case]
    records.write("main", source=shown_source(source), commit=sha, ref=ref, catalog=catalog,
                  canaries=[c.name for c in chosen], partial=len(chosen) != len(canaries),
                  nightly=is_nightly(options))
    say(f"canary: main is {sha}; {len(chosen)} of {len(canaries)} canaries")

    controls = {}
    for task in sorted({c.task for c in chosen}):
        say(f"canary: control for {task}: the pipeline without a bug")
        name = f"control-{task.lower()}"
        try:
            tree = work / name
            scratch_copy(mirror, sha, tree, environ)
            commit(tree, environ, f"{task}: canary control, no change", [])
            patterns = [p for c in chosen if c.task == task for p in c.expect]
            outcome = run_pipeline(tree, task, environ, logs / f"{name}.log", patterns, options.timeout)
            controls[task] = judge_control(task, chosen, outcome)
        except (Refused, OSError, UnicodeError) as e:
            controls[task] = f"the control for {task} could not be run: {one_line(str(e))}"
        records.write("control", task=task, passed=controls[task] is None, reason=controls[task] or "passed")
        say(f"canary: control for {task}: {controls[task] or 'passed'}")

    for canary in chosen:
        status = None
        if controls[canary.task]:
            verdict, reason = ERROR, controls[canary.task]
        else:
            say(f"canary: {canary.name}: {canary.bug}")
            try:
                tree = work / f"bug-{canary.name}"
                scratch_copy(mirror, sha, tree, environ)
                inject(canary, tree)
                commit(tree, environ, f"{canary.task}: canary {canary.name}", [canary.file])
                outcome = run_pipeline(tree, canary.task, environ, logs / f"{canary.name}.log",
                                       canary.expect, options.timeout)
                status = outcome.status
                verdict, reason = judge(canary, outcome)
            except (Refused, OSError, UnicodeError) as e:
                verdict, reason = ERROR, one_line(str(e))
        # Known before it is written: a miss stays a miss if the write fails.
        results[canary.name] = verdict
        records.write("result", canary=canary.name, task=canary.task, commit=sha, verdict=verdict,
                      status=status, reason=reason)
        say(f"canary: {canary.name}: {verdict}: {reason}")


def overall(results, failure):
    if MISSED in results.values():
        return MISSED
    if failure or not results or set(results.values()) != {DETECTED}:
        return ERROR
    return DETECTED


def last_line(verdict, results, failure):
    def named(which):
        return ", ".join(n for n, v in results.items() if v == which)

    if verdict == DETECTED:
        return f"canary: DETECTED: {len(results)} of {len(results)} injected bug(s) rejected by the pipeline"
    if verdict == MISSED:
        also = f"; no verdict for: {named(ERROR)}" if named(ERROR) else ""
        return f"canary: MISSED: the pipeline accepted: {named(MISSED)}{also}"
    said = failure or f"no verdict for: {named(ERROR)}"
    return f"canary: NO VERDICT: {one_line(said)}"


def run(options, environ, clock, token, say):
    run_id = f"{clock().astimezone(datetime.timezone.utc):%Y%m%dT%H%M%SZ}-{token()}"
    results, failure = {}, None
    try:
        directory = state_directory(options.state, environ, options.root)
        records = Records(directory, run_id, clock)
        records.write("start")
        logs = directory / "logs" / run_id
        logs.mkdir(mode=0o700)
        say(f"canary: run {run_id}; records and logs in {directory}")
        try:
            with tempfile.TemporaryDirectory(prefix="stp-canary-") as made:
                work = pathlib.Path(made).resolve()
                if work.is_relative_to(options.root.resolve()):
                    raise Refused("the temporary directory is inside the checkout")
                judged_run(options, environ, records, logs, work, results, say)
        except Stopped:
            failure = "the run was told to stop"
        except Exception as e:  # Anything at all: a crash is never a verdict.
            failure = one_line(f"{type(e).__name__}: {e}", 1000)
        verdict = overall(results, failure)
        records.write("end", verdict=verdict, results=results, reason=failure or "", nightly=is_nightly(options))
    except Exception as e:  # The records cannot be kept: nothing is claimed.
        verdict = overall(results, "no record")
        failure = one_line(f"the run could not be recorded: {type(e).__name__}: {e}", 1000)
    say(last_line(verdict, results, failure))
    return EXIT[verdict]


# ------------------------------------------------------------------ schedule

def schedule(root, python, at):
    """The text of a systemd user service and timer that run the canary every
    night at the time at, local time, from the checkout root."""
    found = CLOCK_TIME.fullmatch(at)
    if not found:
        raise Refused("--at must be a time of day, HH:MM")
    for path in (str(root), python):
        if not UNIT_PATH.fullmatch(path):
            raise Refused(f"the path {path!r} holds characters this does not write into a unit file")
    return f"""# Printed by scripts/canary.py schedule. Nothing was installed.
# The canary runs from this checkout; update it to keep the runner current. The
# bugs and the pipeline are read from a fresh fetch of main in each run.

# ~/.config/systemd/user/stp-canary.service
[Unit]
Description=Canary: inject known bugs into a scratch copy of main

[Service]
Type=oneshot
TimeoutStartSec={UNIT_TIMEOUT}
WorkingDirectory={root}
ExecStart={python} -I {root}/scripts/canary.py run

# ~/.config/systemd/user/stp-canary.timer
[Unit]
Description=Run the canary every night

[Timer]
OnCalendar=*-*-* {at}:00
Persistent=true

[Install]
WantedBy=timers.target

# Then: systemctl --user daemon-reload
#       systemctl --user enable --now stp-canary.timer
# A user timer runs without a login only with: loginctl enable-linger
"""


# ------------------------------------------------------------------- command

def seconds(text):
    value = int(text)
    if not 0 < value <= 24 * 3600:
        raise argparse.ArgumentTypeError("must be from 1 to 86400 seconds")
    return value


def parser():
    top = argparse.ArgumentParser(prog="canary.py", description=__doc__.split("\n\n")[0])
    commands = top.add_subparsers(dest="command", required=True)
    one = commands.add_parser("run", help="inject the bugs and record the verdicts")
    one.add_argument("--source", help="repository to read main from; default: this checkout's origin")
    one.add_argument("--ref", help=f"full ref name read from the source; default: {SOURCE_REF}")
    one.add_argument("--catalog", help="catalog file in place of the one main holds")
    one.add_argument("--case", action="append", default=[], help="run only this canary (repeatable)")
    one.add_argument("--state", help="directory of the records")
    one.add_argument("--timeout", type=seconds, default=TIMEOUT, help="seconds for one pipeline run")
    two = commands.add_parser("schedule", help="print a systemd timer that runs the canary nightly")
    two.add_argument("--at", default="03:17", help="local time of day, HH:MM")
    return top


def utc_now():
    return datetime.datetime.now(datetime.timezone.utc)


def main(argv, environ=os.environ, root=ROOT, clock=utc_now, token=lambda: secrets.token_hex(4),
         say=lambda line: print(line, flush=True)):
    options = parser().parse_args(argv)
    if options.command == "schedule":
        try:
            say(schedule(root, sys.executable, options.at))
        except Refused as e:
            say(f"canary: {e}")
            return 2
        return 0
    options.root = root
    # A path given by the caller is relative to where the caller is.
    if options.source and os.path.exists(options.source):
        options.source = os.path.abspath(options.source)
    return run(options, environ, clock, token, say)


def stop(signum, frame):
    # Once: a second signal must not cut off the record of the first.
    for number in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        signal.signal(number, signal.SIG_IGN)
    raise Stopped()


if __name__ == "__main__":
    for number in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        signal.signal(number, stop)
    try:
        sys.exit(main(sys.argv[1:]))
    except SystemExit:
        raise
    except BaseException as e:  # Status 1 means missed: a crash must not.
        print(one_line(f"canary: NO VERDICT: {type(e).__name__}: {e}", 2000), flush=True)
        sys.exit(EXIT[ERROR])
