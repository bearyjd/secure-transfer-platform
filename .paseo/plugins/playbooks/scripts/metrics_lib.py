"""T-241: what each run of the task and escape_fix playbooks saw. A module, not
a step; the scripts that judge hand it their lib (units_lib).

In a private directory outside the checkout (STP_METRICS_STATE_DIR, else
$XDG_STATE_HOME/stp-metrics, else ~/.local/state/stp-metrics), one JSON object
a line:

  runs/<run>.jsonl  what the script steps of one run saw, as they saw it
  escapes.jsonl     every escape escape_fix was started for, and how far its
                    lower-level test got
  records.jsonl     one record for each run that ended, written by the metrics
                    after-task from the two files above

A script that cannot write what it saw gives no judgement: a count with entries
missing would read as a good one.

The counts are for a weekly look at the process (docs/PROCESS.md section 13),
not evidence. Much of what is counted is read from the output of processes that
ran the change's own code, and whoever runs as the same user can change the
files. Nothing decides a verdict by them.
"""
import datetime
import fcntl
import json
import os
import re
import stat

STATE_VARIABLE = "STP_METRICS_STATE_DIR"
STATE_NAME = "stp-metrics"
MAX_ENTRY_BYTES = 64 * 1024
MAX_LEDGER_BYTES = 16 * 1024 * 1024
# What one step keeps of the names of tests, and the length of each.
MAX_NAMES = 50
NAME_ROOM = 200
WORKFLOWS = ("task", "escape_fix")
# How far the lower-level test of an escape got, in order.
TEST_STATES = ("none", "red", "proven")


def _directory(lib, root):
    return lib.state_directory(root, STATE_VARIABLE, STATE_NAME)


def _run_file(lib, directory):
    run = lib.env("PLAYBOOK_RUN_ID", lib.NAME)
    runs = directory / "runs"
    runs.mkdir(mode=0o700, exist_ok=True)
    lib.private(runs, str(runs))
    return runs / f"{run}.jsonl"


def append(lib, path, entry):
    """Add one entry to a ledger, in one write, under a lock."""
    line = (json.dumps(entry, sort_keys=True) + "\n").encode("ascii")
    if len(line) > MAX_ENTRY_BYTES:
        raise lib.Refused(f"an entry for {path.name} is longer than {MAX_ENTRY_BYTES} bytes")
    flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK
    handle = os.open(path, flags, 0o600)
    try:
        info = os.fstat(handle)
        if not stat.S_ISREG(info.st_mode):
            raise lib.Refused(f"{path} is not a regular file")
        fcntl.flock(handle, fcntl.LOCK_EX)
        if os.fstat(handle).st_size + len(line) > MAX_LEDGER_BYTES:
            raise lib.Refused(f"{path} is full: move it away, it holds at most {MAX_LEDGER_BYTES} bytes")
        if os.write(handle, line) != len(line):
            raise lib.Refused(f"{path}: an entry was written only in part")
    finally:
        os.close(handle)


def read(lib, path):
    """The entries of a ledger, none if it is not there. Anything that is not
    whole lines of JSON objects is refused, never skipped."""
    try:
        handle = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return []
    with os.fdopen(handle, "rb") as f:
        if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
            raise lib.Refused(f"{path} is not a regular file")
        fcntl.flock(f.fileno(), fcntl.LOCK_SH)
        data = f.read(MAX_LEDGER_BYTES + 1)
    if len(data) > MAX_LEDGER_BYTES:
        raise lib.Refused(f"{path} is longer than {MAX_LEDGER_BYTES} bytes")
    if data and not data.endswith(b"\n"):
        raise lib.Refused(f"{path} ends in the middle of an entry")
    entries = []
    for number, line in enumerate(data.split(b"\n")[:-1], 1):
        try:
            entry = json.loads(line.decode("utf-8"))
        except (ValueError, RecursionError):
            entry = None
        if not isinstance(entry, dict):
            raise lib.Refused(f"{path}: line {number} is not a JSON object")
        entries.append(entry)
    return entries


def event(lib, root, kind, **seen):
    """Record what the running step saw."""
    step = lib.env("PLAYBOOK_STEP_ID", lib.NAME)
    attempt = int(lib.env("PLAYBOOK_ATTEMPT", re.compile(r"[1-9][0-9]{0,5}")))
    path = _run_file(lib, _directory(lib, root))
    append(lib, path, {**seen, "kind": kind, "step": step, "attempt": attempt})


def escape(lib, root, task, escape_id, found_level, lower_level_test):
    """Record an escape, or how far its lower-level test got: in the ledger of
    escapes and among the run's events."""
    entry = {"task": task, "escape": escape_id, "found_level": found_level,
             "lower_level_test": lower_level_test}
    run = lib.env("PLAYBOOK_RUN_ID", lib.NAME)
    append(lib, _directory(lib, root) / "escapes.jsonl", {**entry, "run": run})
    event(lib, root, "escape", **entry)


def named(source, package, test):
    """A test seen to pass and to fail, as it is recorded."""
    return {"source": source, "package": package[:NAME_ROOM], "test": test[:NAME_ROOM]}


class GateOutput:
    """What scripts/gate.sh prints, line by line: whether it reached a step that
    runs tests many times, and which tests failed there. Both steps follow a
    single pass of the same tests, so a test that fails there passed once: it
    passes only sometimes, or it fails only when repeated or with the race
    detector, which docs/PROCESS.md section 6 counts the same.

    The lines may hold anything the change's code printed. A failure that names
    no test (a package that exits or times out) is not counted.
    """

    # scripts/gate.sh and the Makefile print these.
    REPEAT = "== repeat changed tests to catch flakes"
    ACCEPTANCE = "verify-acceptance: repeating "
    FAILED = re.compile(r"--- FAIL: (\S+)")
    PACKAGE = re.compile(r"FAIL[ \t]+(\S+)")

    def __init__(self):
        self.repeated = False
        self.section = None
        self.pending = []
        self.found = {}

    def add(self, package, test):
        if len(self.found) < MAX_NAMES:
            self.found[(package[:NAME_ROOM], test[:NAME_ROOM])] = None

    def settle(self, package):
        for test in self.pending:
            self.add(package, test)
        self.pending = []

    def line(self, line):
        if line.startswith("== "):
            self.settle("")
            self.section = "repeat" if line == self.REPEAT else None
            self.repeated = self.repeated or line == self.REPEAT
        elif line.startswith(self.ACCEPTANCE):
            self.section = "acceptance"
            self.repeated = True
        elif self.section == "repeat":
            failed, package = self.FAILED.match(line), self.PACKAGE.match(line)
            if failed and len(self.pending) < MAX_NAMES:
                self.pending.append(failed[1])
            elif package:
                self.settle(package[1])
        elif self.section == "acceptance" and line.startswith("{"):
            try:
                got = json.loads(line)
            except (ValueError, RecursionError):
                return
            if (isinstance(got, dict) and got.get("Action") == "fail" and isinstance(got.get("Test"), str)
                    and "/" not in got["Test"]):
                self.add(str(got.get("Package", "")), got["Test"])

    def flaky(self):
        self.settle("")
        return [named("gate", package, test) for package, test in self.found]


class MutationOutput:
    """The mutation score in what make verify-mutation prints (tools/mutation).
    What a test prints is shown there behind a mark, so it matches neither."""

    SCORE = re.compile(r"verify-mutation: ([0-9]{1,9}) of ([0-9]{1,9}) mutant\(s\) are killed \(.*")
    NONE = "verify-mutation: no mutant to judge"

    def __init__(self):
        self.score = None

    def line(self, line):
        got = self.SCORE.fullmatch(line)
        if got and int(got[1]) <= int(got[2]):
            self.score = {"killed": int(got[1]), "total": int(got[2])}
        elif line == self.NONE:
            self.score = {"killed": 0, "total": 0}


# tools/unitloop's refusal of a package with a test that did not do the same in
# every run.
UNIT_FLAKE = re.compile(r"(\S+): ([^\s:,]+(?:, [^\s:,]+)*) passed in one run and failed or was skipped in another;")


def unit_flakes(text):
    """The tests make next-unit says passed in one run and not in another. It
    says so also of a test whose result depends on which test files are
    built."""
    found = {}
    for line in text.splitlines():
        got = UNIT_FLAKE.search(line)
        if got:
            for test in got[2].split(", "):
                if len(found) < MAX_NAMES:
                    found[(got[1], test)] = None
    return [named("unit-loop", package, test) for package, test in found]


class RedOutput:
    """What make verify-red prints (tools/verifyred) of its two sides. What a
    test prints is shown there behind a mark, so it matches no line here."""

    # A test that ran on base and failed there. One that did not build there has
    # more behind "fails" and is not among these.
    FAILS = re.compile(r"verify-red: base: (\S+): (\S+) fails")
    PASSES = re.compile(r"verify-red: branch: (\S+): (\S+) passes")
    EACH_FAILS = re.compile(r"verify-red: base: ([0-9]{1,9}) added test\(s\), each fails")
    REFUSED = re.compile(r"verify-red: base: ([0-9]{1,9} finding\(s\)|no Go tests added by the change; "
                         r"nothing to check)")
    BRANCH = re.compile(r"verify-red: branch: ([0-9]{1,9} finding\(s\)|[0-9]{1,9} added test\(s\), each passes|"
                        r"no Go tests added by the change; nothing to check)")

    def __init__(self):
        self.failed_on_base = {}
        self.passed_on_branch = {}
        # The number of added tests that each fail on base, if base said so.
        self.each_fails = None
        self.base_refused = None
        # Whether the branch side gave a verdict of its own.
        self.branch_judged = False

    def line(self, line):
        for pattern, found in ((self.FAILS, self.failed_on_base), (self.PASSES, self.passed_on_branch)):
            got = pattern.fullmatch(line)
            if got:
                found[(got[1], got[2])] = None
                return
        got = self.EACH_FAILS.fullmatch(line)
        if got:
            self.each_fails = int(got[1])
        elif self.REFUSED.fullmatch(line):
            self.base_refused = line
        elif self.BRANCH.fullmatch(line):
            self.branch_judged = True


def _latest(events):
    """One event for each step, attempt, kind and escape: a script run again
    after a restart of the daemon counts once."""
    kept = {}
    for e in events:
        kept[tuple(str(e.get(k)) for k in ("step", "attempt", "kind", "escape"))] = e
    return list(kept.values())


def _percent(killed, total):
    # Rounded down to one decimal, as tools/mutation prints it.
    return None if total == 0 else killed * 1000 // total / 10


def _best(states):
    return max(states, key=TEST_STATES.index)


def summarise(lib, run, task, workflow, run_status, pull_request, events, escapes):
    """The record of one run, from its events and the ledger of escapes."""
    try:
        events = _latest(events)

        def of(kind):
            return [e for e in events if e["kind"] == kind]

        units = {}
        for e in of("unit"):
            units[e["unit"]] = max(units.get(e["unit"], 0), e["number"])
        flaky = {}
        for e in events:
            for f in e.get("flaky", []):
                flaky[(f["source"], f["package"], f["test"])] = f
        repeated = sum(1 for e in of("gate") if e["repeated"])
        mutation = None
        for e in of("quality"):
            score = e["mutation"]
            if score is not None:
                mutation = {"commit": e["commit"], "killed": score["killed"], "total": score["total"],
                            "percent": _percent(score["killed"], score["total"])}
        here = {}
        for e in of("escape"):
            old = here.get(e["escape"], {}).get("lower_level_test", "none")
            here[e["escape"]] = {"id": e["escape"], "found_level": e["found_level"],
                                 "lower_level_test": _best([old, e["lower_level_test"]])}
        on_record = {e["escape"] for e in escapes if e["task"] == task}
        return {
            "version": 1,
            "run": run,
            "task": task,
            "workflow": workflow,
            "run_status": run_status,
            "pull_request": pull_request,
            "attempts": {
                "spec_checks": len(of("spec_check")),
                "units": units,
                "unit_attempts": sum(units.values()),
                "rework": len(of("rework")),
                "red_checks": len(of("red")),
                # Passes of escape_fix's fix step, one that ended blocked too.
                # In task the unit loop builds first, and counts that.
                "fix_runs": len(of("pass")) if workflow == "escape_fix" else 0,
                "proof_runs": len(of("proof")),
                "quality_runs": len(of("quality")),
                "gate_runs": len(of("gate")),
                "review_runs": len(of("review")),
            },
            # count is null when nothing in the run could have seen a flake. It
            # is never more than a lower bound.
            "flakes": {
                "count": len(flaky) if flaky or repeated else None,
                "gate_runs_that_repeated": repeated,
                "tests": list(flaky.values())[:MAX_NAMES],
            },
            # null: no quality run of this run reached a mutation score.
            "mutation": mutation,
            "escapes": {"this_run": list(here.values()), "on_record_for_task": len(on_record)},
        }
    except (KeyError, TypeError, ValueError, AttributeError) as e:
        raise lib.Refused(f"an entry of the run's events or of the escapes is not one of this version: {e!r}") from e


def record(lib, root, task, workflow, run_status, pull_request):
    """Write the record of the running run and return it."""
    run = lib.env("PLAYBOOK_RUN_ID", lib.NAME)
    directory = _directory(lib, root)
    events = read(lib, _run_file(lib, directory))
    escapes = read(lib, directory / "escapes.jsonl")
    made = summarise(lib, run, task, workflow, run_status, pull_request, events, escapes)
    made["recorded_at"] = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    append(lib, directory / "records.jsonl", made)
    return made
