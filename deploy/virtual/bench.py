#!/usr/bin/env python3
"""Local bench: the real clapet-sim and stand-in appliance containers on one host.

    python3 deploy/virtual/bench.py                      build, run the checks, clean up
    python3 deploy/virtual/bench.py --negative-control   show the checks fail when wired wrong
    python3 deploy/virtual/bench.py --fault NAME         one deliberately wrong run

Needs Linux, rootless podman and Python 3.11 or newer. Building the images may
use the network. Every container the bench starts is given no network, and the
two network faults attach one container to an internal network (no route out).

The bench waits for events by reading clapet's audit stream with a deadline.

Exit status: 0 passed, 1 a check failed, 2 the bench could not run or could
not clean up, 130 interrupted.
"""
import argparse
import contextlib
import dataclasses
import json
import os
import pathlib
import re
import secrets
import selectors
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import tomllib
import uuid

HERE = pathlib.Path(__file__).resolve().parent
REPO = HERE.parents[1]
LABEL = "stp.bench.run"
SPOOLS = ("source", "high", "low")
# clapet's log word for releasing a verified file into an egress spool. It says
# nothing about arrival anywhere else, so the bench never prints it.
CLAPET_RELEASE = "delivered"
# Which spools each stand-in appliance mounts, and so may see.
ROLE_SPOOLS = {
    "control": (),
    "source": ("source",),
    "high-gateway": ("high",),
    "low-gateway": ("low",),
}
STRAY_MOUNT = "/mnt/stray"
SIGNALS = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)
# Exit statuses of appliance.py.
UNAVAILABLE = 3
ABSENT = 4


@dataclasses.dataclass(frozen=True)
class Fault:
    """One deliberate wiring mistake and exactly the checks it must fail."""
    description: str
    expected: frozenset
    stray_mounts: tuple = ()   # (role, spool) mounted where it does not belong
    networked: tuple = ()      # containers attached to a network
    swap_egress: bool = False


def _stray(role, spool):
    return Fault(f"{role} also mounts the {spool} spool",
                 frozenset({f"visibility.{role}"}), stray_mounts=((role, spool),))


def _networked(name):
    return Fault(f"{name} is attached to a network",
                 frozenset({f"network.{name}"}), networked=(name,))


FAULTS = {
    "source-mounts-high": _stray("source", "high"),
    "source-mounts-low": _stray("source", "low"),
    "high-gateway-mounts-low": _stray("high-gateway", "low"),
    "high-gateway-mounts-source": _stray("high-gateway", "source"),
    "low-gateway-mounts-high": _stray("low-gateway", "high"),
    "low-gateway-mounts-source": _stray("low-gateway", "source"),
    "egress-mounts-swapped": Fault(
        "clapet has the HIGH and LOW egress spools the wrong way round",
        frozenset({
            "mounts.clapet",
            "route.high-to-high-spool", "route.high-not-on-low",
            "route.low-to-low-spool", "route.low-not-on-high",
            "reject.nothing-released", "failclosed.nothing-on-low",
        }),
        swap_egress=True),
    "source-has-network": _networked("source"),
    "clapet-has-network": _networked("clapet"),
}


class BenchError(Exception):
    """The bench could not do its job (as opposed to a check failing)."""


class NotSeen(Exception):
    """An audit record did not appear before the deadline."""


class Interrupted(BaseException):
    pass


def shown(text):
    """clapet output as this bench prints it."""
    return text.replace(CLAPET_RELEASE, "released-to-egress-spool").replace("delivery", "release")


class Engine:
    def __init__(self, exe):
        self.exe = exe

    def run(self, *args, data=None, timeout=120, check=True):
        # A new session, so a terminal interrupt reaches this program only and
        # it can clean up in order.
        with subprocess.Popen(
                [self.exe, *args], start_new_session=True,
                stdin=subprocess.DEVNULL if data is None else subprocess.PIPE,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE) as proc:
            try:
                out, err = proc.communicate(data, timeout=timeout)
            except BaseException as exc:
                # Ask first, so podman can tidy what it is able to.
                proc.terminate()
                try:
                    proc.communicate(timeout=60)
                except subprocess.TimeoutExpired:
                    proc.kill()
                if isinstance(exc, subprocess.TimeoutExpired):
                    raise BenchError(
                        f"podman {args[0]} did not finish within {timeout} s") from exc
                raise
        done = subprocess.CompletedProcess(proc.args, proc.returncode, out, err)
        if check and done.returncode != 0:
            output = (done.stdout + done.stderr).decode(errors="replace")[-6000:]
            raise BenchError(f"podman {args[0]} failed (exit {done.returncode}):\n{shown(output)}")
        return done


@dataclasses.dataclass
class Record:
    component: str
    event: str
    fields: dict
    line: str


class Audit:
    """clapet's audit stream: one `<time> <component> <key=value ...>` per line."""

    LINE = re.compile(r"^[0-9]+\.[0-9]{3} (\S+) (.*)$")

    def __init__(self, stream):
        self.fd = stream.fileno()
        os.set_blocking(self.fd, False)
        self.selector = selectors.DefaultSelector()
        self.selector.register(self.fd, selectors.EVENT_READ)
        self.pending = b""
        self.records = []
        self.ended = False

    def _read(self, timeout):
        """Take whatever arrives within timeout. True if something did."""
        if self.ended or not self.selector.select(timeout):
            return False
        chunk = os.read(self.fd, 65536)
        if not chunk:
            self.ended = True
            return False
        *lines, self.pending = (self.pending + chunk).split(b"\n")
        for raw in lines:
            line = raw.decode(errors="replace")
            match = self.LINE.match(line)
            component, rest = match.groups() if match else ("", line)
            words = rest.split()
            event = words[0] if words and "=" not in words[0] else ""
            fields = dict(w.split("=", 1) for w in words if "=" in w)
            self.records.append(Record(component, event, fields, line))
        return True

    def drain(self):
        while self._read(0):
            pass

    def wait_for(self, component, event, within, **fields):
        """The first record, past or future, that matches. Raises NotSeen."""
        deadline = time.monotonic() + within
        seen = 0
        while True:
            for record in self.records[seen:]:
                if (record.component == component and record.event == event
                        and all(record.fields.get(k) == v for k, v in fields.items())):
                    return record
            seen = len(self.records)
            wanted = " ".join([component, shown(event), *(f"{k}={v}" for k, v in fields.items())])
            if self.ended:
                raise NotSeen(f"audit stream ended before: {wanted}")
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise NotSeen(f"not seen within {within} s: {wanted}")
            self._read(remaining)

    def tail(self, count=30):
        return "\n".join(shown(r.line) for r in self.records[-count:])


class Report:
    def __init__(self, quiet=False):
        self.quiet = quiet
        self.results = {}

    def check(self, check_id, ok, description, detail=""):
        if check_id in self.results:
            raise BenchError(f"check id used twice: {check_id}")
        self.results[check_id] = (bool(ok), description, detail)
        if not self.quiet:
            print(f"  {'ok  ' if ok else 'FAIL'}  {check_id:28s} {description}")
            if not ok and detail:
                print(f"        {detail}")

    @property
    def failed(self):
        return frozenset(i for i, (ok, _, _) in self.results.items() if not ok)


class Bench:
    """The containers, volumes and network of one run, all labelled with its id."""

    def __init__(self, engine, images, deadline, fault=None):
        self.engine = engine
        self.images = images
        self.deadline = deadline
        self.fault = fault or Fault("none", frozenset())
        self.run_id = f"stp-bench-{secrets.token_hex(6)}"
        self.clapet = None
        self.audit = None
        self.policy = None

    def name(self, what):
        return f"{self.run_id}-{what}"

    def _flags(self, network="none"):
        return ["--label", f"{LABEL}={self.run_id}", f"--network={network}",
                "--user=65532:65532", "--read-only", "--cap-drop=ALL",
                "--security-opt=no-new-privileges", "--pull=never", "--http-proxy=false"]

    def _network(self, container):
        return self.name("net") if container in self.fault.networked else "none"

    def start(self):
        for spool in SPOOLS:
            self.engine.run("volume", "create", "--label", f"{LABEL}={self.run_id}",
                            self.name(spool))
        if self.fault.networked:
            self.engine.run("network", "create", "--internal",
                            "--label", f"{LABEL}={self.run_id}", self.name("net"))
        self.policy = self.engine.run(
            "run", "--rm", "--name", self.name("policy"), *self._flags(),
            self.images["clapet"], "--policy").stdout.decode().splitlines()[0]
        # Give the new volumes to the unprivileged user and put one marker in
        # each, so any container can be asked which spools it can see.
        mounts = [a for s in SPOOLS for a in ("-v", f"{self.name(s)}:/spool/{s}:U")]
        self.engine.run("run", "--rm", "--name", self.name("setup"), *self._flags(), *mounts,
                        self.images["appliance"], "mark", *(f"/spool/{s}" for s in SPOOLS))

        egress = {"high": "high", "low": "low"}
        if self.fault.swap_egress:
            egress = {"high": "low", "low": "high"}
        mounts = ["-v", f"{self.name('source')}:/spool/source"]
        for at, spool in egress.items():
            mounts += ["-v", f"{self.name(spool)}:/spool/{at}"]
        # Created first, so the container exists before anything can go wrong
        # while waiting for it; then started with its output attached.
        self.engine.run("create", "--name", self.name("clapet"),
                        *self._flags(self._network("clapet")), *mounts, self.images["clapet"])
        self.clapet = subprocess.Popen(
            [self.engine.exe, "start", "--attach", self.name("clapet")],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            start_new_session=True)
        self.audit = Audit(self.clapet.stdout)
        try:
            for component in ("ingress:source", "guard", "egress:high", "egress:low"):
                self.audit.wait_for(component, "ready", self.deadline)
        except NotSeen as exc:
            raise BenchError(f"clapet-sim did not become ready: {exc}\n{self.audit.tail()}") from exc

        for role, spools in ROLE_SPOOLS.items():
            mounts = [a for s in spools for a in ("-v", f"{self.name(s)}:/spool/{s}")]
            for stray_role, spool in self.fault.stray_mounts:
                if stray_role == role:
                    mounts += ["-v", f"{self.name(spool)}:{STRAY_MOUNT}"]
            self.engine.run("run", "--detach", "--name", self.name(role),
                            *self._flags(self._network(role)), *mounts,
                            self.images["appliance"], "idle")

    # -- what the stand-ins do -------------------------------------------

    def appliance(self, role, *args, data=None, ok=(0,)):
        stdin = ["-i"] if data is not None else []
        done = self.engine.run(
            "exec", *stdin, self.name(role), "python3", "-I", "-B",
            "/opt/bench/appliance.py", *args, data=data, check=False)
        if done.returncode not in ok:
            raise BenchError(f"{role}: {args[0]} failed (exit {done.returncode}): "
                             f"{done.stderr.decode(errors='replace')[-2000:]}")
        return done

    def ask(self, role, *args):
        return json.loads(self.appliance(role, *args).stdout)

    def interfaces(self, container):
        if container != "clapet":
            return self.ask(container, "interfaces")
        # The clapet image holds only its binary, so a second container joins
        # its network namespace and looks from there.
        done = self.engine.run(
            "run", "--rm", "--name", self.name("netprobe"),
            *self._flags(f"container:{self.name('clapet')}"),
            self.images["appliance"], "interfaces")
        return json.loads(done.stdout)

    def mounts(self, container):
        done = self.engine.run("inspect", "--format", "{{json .Mounts}}", self.name(container))
        return {(m["Type"], m.get("Name") or m.get("Source"), m["Destination"])
                for m in json.loads(done.stdout) or [] if m["Type"] != "tmpfs"}

    def expected_mounts(self, spools):
        return {("volume", self.name(s), f"/spool/{s}") for s in spools}

    def submit(self, flow, filename, data):
        self.appliance("source", "submit", "/spool/source", flow, filename, data=data)

    def sent(self, tid):
        """Wait until clapet's ingress has written every pass of a transfer."""
        try:
            self.audit.wait_for("ingress:source", "submitted", self.deadline, id=tid)
            return True
        except NotSeen:
            return False

    def released(self, side, tid):
        """Wait for clapet to release a transfer to an egress spool. (ok, why)."""
        try:
            self.audit.wait_for(f"egress:{side}", CLAPET_RELEASE, self.deadline, id=tid)
            return True, ""
        except NotSeen as exc:
            return False, str(exc)

    def pkgs(self, side):
        return set(self.ask(f"{side}-gateway", "list", f"/spool/{side}"))

    def content(self, side, tid):
        done = self.appliance(f"{side}-gateway", "read", f"/spool/{side}/{tid}.pkg",
                              ok=(0, ABSENT))
        return done.stdout if done.returncode == 0 else None

    # -- removal ----------------------------------------------------------

    def close(self):
        """Remove what carries this run's label, and nothing else.

        Returns the names of anything that could not be removed.
        """
        selector = ["--filter", f"label={LABEL}={self.run_id}"]
        if self.clapet and self.clapet.poll() is None:
            # Let a start that is still in flight finish or give up first.
            self.clapet.terminate()
            try:
                self.clapet.wait(timeout=30)
            except subprocess.TimeoutExpired:
                self.clapet.kill()
                self.clapet.wait()
        kinds = (
            (["ps", "--all", "--quiet"], ["rm", "--force", "--time=0"]),
            (["volume", "ls", "--quiet"], ["volume", "rm"]),
            (["network", "ls", "--format", "{{.Name}}"], ["network", "rm"]),
        )
        leftovers = []
        for list_command, remove_command in kinds:
            try:
                found = self.engine.run(*list_command, *selector).stdout.decode().split()
                if found:
                    # Judged by listing again: podman can report an error from
                    # network teardown after the object is already gone.
                    self.engine.run(*remove_command, *found, check=False)
                    left = self.engine.run(*list_command, *selector).stdout.decode().split()
                    leftovers += left
            except BenchError as exc:
                leftovers.append(f"unknown ({exc})")
        if self.clapet:
            self.clapet.stdout.close()
        return leftovers


def run_checks(bench, report):
    new_id = lambda: str(uuid.uuid4())  # noqa: E731
    audit = bench.audit
    intended = {}   # transfer id -> the side it was submitted for

    def submit(side, data):
        tid = new_id()
        intended[tid] = side
        bench.submit(f"route-{side}", f"{tid}.pkg", data)
        return tid

    # -- network and mounts ---------------------------------------------
    for container in ("source", "clapet"):
        found = bench.interfaces(container)
        report.check(f"network.{container}", found == ["lo"],
                     f"{container} has only the loopback interface", f"interfaces: {found}")
    for role, spools in ROLE_SPOOLS.items():
        seen = bench.ask(role, "markers")
        mounted = bench.mounts(role)
        expected = ", ".join(spools) or "no"
        report.check(f"visibility.{role}",
                     seen == sorted(spools) and mounted == bench.expected_mounts(spools),
                     f"{role} sees and mounts {expected} spool only" if spools
                     else f"{role} sees and mounts no spool",
                     f"spools visible: {seen}; mounted at: {sorted(m[2] for m in mounted)}")
    mounted = bench.mounts("clapet")
    report.check("mounts.clapet", mounted == bench.expected_mounts(SPOOLS),
                 "clapet mounts each of the three spools at its own path",
                 f"mounted: {sorted((m[1], m[2]) for m in mounted)}")

    # -- routing ----------------------------------------------------------
    high_data, low_data = os.urandom(1_500_000), os.urandom(700_001)
    # Each file is fully written to clapet before the next is submitted, so a
    # later release on a side shows that side has handled everything earlier.
    high = submit("high", high_data)
    high_sent = bench.sent(high)
    low = submit("low", low_data)
    low_sent = bench.sent(low)
    high_after = submit("high", os.urandom(4096))
    high_ok, high_why = bench.released("high", high)
    low_ok, low_why = bench.released("low", low)
    after_ok, after_why = bench.released("high", high_after)
    report.check("route.high-to-high-spool",
                 high_ok and bench.content("high", high) == high_data,
                 "route-high file released to the HIGH egress spool, byte-identical", high_why)
    report.check("route.high-not-on-low",
                 high_sent and low_ok and f"{high}.pkg" not in bench.pkgs("low"),
                 "route-high file absent from the LOW egress spool", low_why)
    report.check("route.low-to-low-spool", low_ok and bench.content("low", low) == low_data,
                 "route-low file released to the LOW egress spool, byte-identical", low_why)
    report.check("route.low-not-on-high",
                 low_sent and after_ok and f"{low}.pkg" not in bench.pkgs("high"),
                 "route-low file absent from the HIGH egress spool", after_why)

    # -- rejection --------------------------------------------------------
    policy = tomllib.loads((REPO / "clapet/policy/example.toml").read_text())
    limit = next(f["max_size"] for f in policy["flow"] if f["name"] == "route-high")
    before = {side: bench.pkgs(side) for side in ("high", "low")}
    oversized = new_id()
    cases = {
        # check id: (file name, content or size, clapet's reason, description)
        "reject.empty": (f"{new_id()}.pkg", b"", "size", "empty file"),
        "reject.oversized": (f"{oversized}.pkg", limit + 1, "size",
                             f"file of {limit + 1} bytes, one over the flow limit,"),
        "reject.bad-name": ("not-a-transfer-id.pkg", b"data", "bad_name",
                            "name that is not a transfer id"),
        "reject.uppercase-name": (f"{new_id().upper()}.pkg", b"data", "bad_name",
                                  "upper-case transfer id"),
        "reject.wrong-extension": (f"{new_id()}.bin", b"data", "bad_name",
                                   "name without .pkg"),
    }
    for filename, content, _, _ in cases.values():
        if isinstance(content, int):
            bench.appliance("source", "submit-sparse", "/spool/source", "route-high",
                            filename, str(content))
        else:
            bench.submit("route-high", filename, content)
    logged = {}
    for check_id, (filename, _, reason, _) in cases.items():
        key = {"id": filename[:-4]} if reason == "size" else {"name": filename}
        try:
            audit.wait_for("ingress:source", "rejected", bench.deadline,
                           flow="route-high", reason=reason, **key)
            logged[check_id] = ""
        except NotSeen as exc:
            logged[check_id] = str(exc)
    # Submitted after the rejections were logged: once these are released,
    # ingress has finished moving the rejected files.
    good = {side: submit(side, os.urandom(4096)) for side in ("high", "low")}
    results = {side: bench.released(side, tid) for side, tid in good.items()}
    for check_id, (filename, _, reason, what) in cases.items():
        moved = bench.ask("source", "find", "/spool/source/route-high/rejected", filename)
        was_sent = any(r.event == "submitted" and r.fields.get("id") == filename[:-4]
                       for r in audit.records)
        report.check(check_id, not logged[check_id] and len(moved) == 1 and not was_sent,
                     f"{what} rejected ({reason}) and moved to rejected/",
                     logged[check_id] or f"in rejected/: {moved}; submitted: {was_sent}")
    now = {side: bench.pkgs(side) for side in ("high", "low")}
    report.check("reject.nothing-released",
                 all(ok for ok, _ in results.values())
                 and all(now[s] == before[s] | {f"{good[s]}.pkg"} for s in now),
                 "no rejected input reached either egress spool",
                 "; ".join(why for _, why in results.values() if why)
                 or f"new files: { {s: sorted(now[s] - before[s]) for s in now} }")

    # -- HIGH flow directory unusable ------------------------------------
    flow_dir = "/spool/source/route-high"
    low_before = bench.pkgs("low")
    attempts = {}

    def attempt(label):
        tid = new_id()
        done = bench.appliance("source", "submit", "/spool/source", "route-high",
                               f"{tid}.pkg", data=os.urandom(4096), ok=(0, UNAVAILABLE))
        attempts[label] = (tid, done.returncode, done.stderr.decode(errors="replace").strip())

    bench.appliance("source", "rename", flow_dir, flow_dir + ".away")
    attempt("missing")
    bench.appliance("source", "rename", flow_dir + ".away", flow_dir)
    bench.appliance("source", "chmod", "500", flow_dir)
    attempt("unwritable")
    bench.appliance("source", "chmod", "750", flow_dir)
    for label, expected, what in (
            ("missing", "No such file or directory", "is unavailable"),
            ("unwritable", "Permission denied", "is not writable")):
        _, status, message = attempts[label]
        report.check(f"failclosed.high-{label}",
                     status == UNAVAILABLE and expected in message,
                     f"submission fails when the HIGH flow directory {what}",
                     f"exit {status}: {message}")
    good = {side: submit(side, os.urandom(4096)) for side in ("low", "high")}
    results = {side: bench.released(side, tid) for side, tid in good.items()}
    audit.drain()
    traces = []
    for tid, _, _ in attempts.values():
        traces += bench.ask("source", "find", "/spool/source", tid)
        traces += [shown(r.line) for r in audit.records if tid in r.line]
    new_on_low = bench.pkgs("low") - low_before
    report.check("failclosed.nothing-on-low",
                 all(ok for ok, _ in results.values())
                 and new_on_low == {f"{good['low']}.pkg"} and not traces,
                 "the failed HIGH submissions left nothing on LOW or anywhere else",
                 "; ".join(why for _, why in results.values() if why)
                 or f"new on LOW: {sorted(new_on_low)}; traces: {traces}")

    # -- whole run, from the audit stream ---------------------------------
    audit.drain()
    releases = [(r.component, r.fields.get("id")) for r in audit.records
                if r.event == CLAPET_RELEASE]
    wrong = [(c, t) for c, t in releases if c != f"egress:{intended.get(t)}"]
    report.check("audit.no-cross-route",
                 not wrong and {c for c, _ in releases} == {"egress:high", "egress:low"},
                 "clapet released every file on the side of the flow it was submitted to",
                 f"wrong side or unknown: {wrong}")
    lost = [r.line for r in audit.records
            if "lost" in r.fields or "log_records_lost" in r.fields]
    report.check("audit.no-loss", not lost, "clapet reported no lost records", f"{lost}")


@contextlib.contextmanager
def interrupt_after_step():
    """Hold the first interrupt until an image build is over.

    podman leaves a working container behind when a build is cut short, and
    nothing marks it as this run's, so it cannot be removed safely afterwards.
    A second signal stops at once.
    """
    caught = []

    def hold(number, _frame):
        if caught:
            raise Interrupted(number)
        caught.append(number)
        with contextlib.suppress(OSError):
            print("bench: interrupted; finishing this image build so it leaves nothing "
                  "behind. Signal again to stop now, then look at "
                  "`podman ps --all --external`.", file=sys.stderr, flush=True)

    previous = {s: signal.signal(s, hold) for s in SIGNALS}
    try:
        yield
    finally:
        for number, handler in previous.items():
            signal.signal(number, handler)
    if caught:
        raise Interrupted(caught[0])


def build_images(engine, scratch):
    images = {}
    for name, containerfile, context, note in (
            ("clapet", REPO / "clapet/Containerfile", REPO / "clapet",
             "the clapet-sim image from clapet/ (its own tests run during the build)"),
            ("appliance", HERE / "Containerfile", HERE, "the stand-in appliance image")):
        print(f"bench: building {note}", flush=True)
        iidfile = scratch / f"{name}.iid"
        with interrupt_after_step():
            engine.run("build", "--iidfile", str(iidfile),
                       "--tag", f"localhost/stp-bench/{name}",
                       "--file", str(containerfile), str(context), timeout=1800)
        images[name] = iidfile.read_text().strip()
    print(f"bench: clapet-sim image {images['clapet'][:19]}", flush=True)
    return images


def one_run(engine, images, deadline, fault=None, quiet=False):
    bench = Bench(engine, images, deadline, fault)
    report = Report(quiet)
    if not quiet:
        print(f"bench: run {bench.run_id}", flush=True)
    leftovers = []
    try:
        bench.start()
        if not quiet:
            print(f"bench: clapet policy {bench.policy}", flush=True)
        run_checks(bench, report)
        if report.failed and not quiet:
            print("---- clapet audit stream, last records ----")
            print(bench.audit.tail())
    finally:
        # Nothing may stop the removal half way.
        previous = {s: signal.signal(s, signal.SIG_IGN) for s in SIGNALS}
        leftovers = bench.close()
        for number, handler in previous.items():
            signal.signal(number, handler)
        if leftovers:
            print(f"bench: COULD NOT REMOVE: {leftovers}; look for label "
                  f"{LABEL}={bench.run_id}", file=sys.stderr)
    if leftovers:
        raise BenchError("run resources were left behind")
    return report


def negative_control(engine, images, deadline):
    print("negative control: first a correctly wired run, which must pass", flush=True)
    baseline = one_run(engine, images, deadline, quiet=True)
    if baseline.failed:
        print(f"negative control: FAIL, the correctly wired run failed {sorted(baseline.failed)}")
        return 1
    print(f"  all {len(baseline.results)} checks passed")
    wrong = []
    for name, fault in FAULTS.items():
        print(f"negative control: {name} ({fault.description})", flush=True)
        report = one_run(engine, images, deadline, fault=fault, quiet=True)
        print(f"  must fail: {' '.join(sorted(fault.expected))}")
        print(f"  failed:    {' '.join(sorted(report.failed)) or '(nothing)'}")
        if report.failed != fault.expected or set(report.results) != set(baseline.results):
            wrong.append(name)
            print("  WRONG")
    if wrong:
        print(f"negative control: FAIL: {' '.join(wrong)}")
        return 1
    print(f"negative control: PASS ({len(FAULTS)} wrong wirings, each failed exactly "
          "the checks it should)")
    return 0


def preflight():
    if sys.platform != "linux":
        raise BenchError("the bench needs a Linux host")
    exe = shutil.which("podman")
    if not exe:
        raise BenchError("podman is not installed")
    engine = Engine(exe)
    rootless = engine.run("info", "--format", "{{.Host.Security.Rootless}}").stdout.strip()
    if rootless != b"true":
        raise BenchError("the bench runs only under rootless podman")
    return engine


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--negative-control", action="store_true",
                       help="require each wrong wiring to fail exactly its checks")
    group.add_argument("--fault", choices=sorted(FAULTS), help="run once, wired wrong")
    parser.add_argument("--deadline", type=float, default=60.0, metavar="SECONDS",
                        help="longest wait for any one audit record (default %(default)s)")
    args = parser.parse_args(argv)
    if not args.deadline > 0:
        parser.error("--deadline must be positive")

    def interrupt(number, _frame):
        # Once is enough; a second signal must not land in the middle of removal.
        for other in SIGNALS:
            signal.signal(other, signal.SIG_IGN)
        raise Interrupted(number)

    for number in SIGNALS:
        signal.signal(number, interrupt)
    try:
        engine = preflight()
        with tempfile.TemporaryDirectory(prefix="stp-bench-") as scratch:
            images = build_images(engine, pathlib.Path(scratch))
            if args.negative_control:
                return negative_control(engine, images, args.deadline)
            report = one_run(engine, images, args.deadline,
                             fault=FAULTS.get(args.fault))
        total, failed = len(report.results), len(report.failed)
        verdict = f"FAIL ({failed} of {total} checks failed)" if failed else f"PASS ({total} checks)"
        print(f"bench: {verdict}; run containers, volumes and networks removed")
        return 1 if failed else 0
    except BenchError as exc:
        print(f"bench: ERROR: {exc}", file=sys.stderr)
        return 2
    except Interrupted:
        print("bench: interrupted", file=sys.stderr)
        return 130


if __name__ == "__main__":
    sys.exit(main())
