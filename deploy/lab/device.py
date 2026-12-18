#!/usr/bin/env python3
"""The part of a lab run that happens on the device, from the shipped checkout:
a fixed, seeded synthetic workload through the container appliance, timed from
outside, written to one result file. runner.py starts it.

A transfer counts as delivered only if CONTROL shows it RECONCILED, which it
does only for a valid signed HIGH receipt. Synthetic keys and data only. Times
include starting a container for each command.
"""
import argparse
import contextlib
import dataclasses
import fcntl
import json
import os
import pathlib
import random
import secrets
import signal
import subprocess
import sys
import tempfile
import time

HERE = pathlib.Path(__file__).resolve().parent


class Interrupted(BaseException):
    pass


def modules():
    """The appliance and the demonstration of this checkout."""
    sys.path[:0] = [str(HERE.parent / "podman"), str(HERE)]
    import appliance
    import demo
    import probe
    return appliance, demo, probe


def gate_busy(lock):
    """Whether someone holds the lock of the machine's gate, or null if the
    inventory names none."""
    if lock is None:
        return None
    path = pathlib.Path(lock).expanduser()
    if not path.exists():
        return False
    with open(path) as f:
        try:
            fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            return True
    return False


@contextlib.contextmanager
def timed(into, stage, clock=time.monotonic, after=lambda: None):
    start = clock()
    try:
        yield
    finally:
        into[stage] = round(clock() - start, 4)
        after()


def transfer_class(demo):
    @dataclasses.dataclass
    class Sized(demo.Transfer):
        size: int = 0
        seed: str = ""

        @property
        def content(self):
            return random.Random(self.seed).randbytes(self.size)

    return Sized


def workload(bench, definition, demo, args, record, sample):
    stage = lambda into, name: timed(into, name, after=sample)  # noqa: E731
    sized = transfer_class(demo)
    bench.start("clapet")
    for side in definition.SIDES:
        demo.first_line(bench.start(f"drop-{side}"), f"drop-{side}")
    for route in demo.ROUTES:
        bench.path(f"control-exchange/{route.lower()}.provenance.json").write_text(json.dumps(demo.five_ws(route)))
    for _ in range(5):  # what one container command costs with almost no work
        one = {}
        with stage(one, "status"):
            bench.control_status({"transfers": []})
        record["overhead"].append(one["status"])

    n = 0
    for size in args.sizes:
        for _ in range(args.per_size):
            for route in demo.ROUTES:
                n += 1
                stages = {}
                entry = {"route": route, "size": size, "stages": stages, "delivered": False}
                record["transfers"].append(entry)
                with stage(stages, "control_issue"):
                    line = bench.issue(route, f"t{n}")
                t = sized(route, f"t{n}", line["transfer_id"], line["authorization_digest"],
                          size=size, seed=f"{args.seed}:{n}")
                entry["id"] = t.id
                with stage(stages, "label"):
                    bench.label(t)
                bench.associate(t)
                with stage(stages, "source_package"):
                    # Not Demo.pack: it reads the spool file, which the running link may have moved.
                    line = bench.send(f"{t.name}.scanned", t.item)
                    demo.require(line.get("status") == "PENDING" and line.get("route") == route
                                 and line.get("transfer_id") == t.id, f"SOURCE answered {line}")
                with stage(stages, "cds_release_after_send"):
                    demo.wait_for_file(bench.path(f"{route.lower()}-side/spool/{t.package}"))

    batch = record["batch"]
    for side in definition.SIDES:
        with stage(batch, f"gateway_{side}"):
            line = bench.service(f"gateway-{side}")
        record["answers"][f"gateway_{side}"] = counts(line)
    with stage(batch, "promotion"):
        line = bench.service("promotion")
    record["answers"]["promotion"] = counts(line)
    with stage(batch, "control_sync"):
        bench.service("control-sync")
    with stage(batch, "control_import"):
        bench.operator("control", "import")
    status = bench.operator("control", "status")
    done = {t["transfer_id"] for t in status["transfers"] if t["state"] == "RECONCILED"}
    for entry in record["transfers"]:
        entry["delivered"] = entry["id"] in done


def counts(line):
    return {key: len(value) for key, value in line.items()}


def one_run(args, definition, demo, probe):
    name = f"stp-lab-{secrets.token_hex(4)}"
    record = {"run_id": args.run_id, "commit": args.commit,
              "workload": {"sizes": args.sizes, "per_size": args.per_size, "seed": args.seed, "limit": args.limit},
              "gate_running": gate_busy(args.gate_lock), "temp_c_max": probe.temperature(),
              "overhead": [], "transfers": [], "batch": {}, "answers": {}, "error": None,
              "build_seconds": None, "workload_seconds": None, "not_cleaned": []}

    def sample():
        now = probe.temperature()
        if now is not None:
            record["temp_c_max"] = max(now, record["temp_c_max"] or now)

    root = bench = None
    try:
        root = pathlib.Path(tempfile.mkdtemp(prefix=f"{name}-")).resolve()
        with timed(record, "build_seconds", after=sample):
            definition.build(root, definition.default_module_cache(), demo=True)
        bench = demo.Demo(definition.init(root, name, limit=args.limit), say=lambda _: None)
        with timed(record, "workload_seconds", after=sample):
            workload(bench, definition, demo, args, record, sample)
    except (demo.Failed, definition.Refused, OSError, KeyError) as exc:
        record["error"] = repr(exc)[:2000]
    except Interrupted as exc:
        record["error"] = f"interrupted: {exc}"
    finally:
        if root is not None:
            record["not_cleaned"] = demo.clean_up(name, root)
        for process in (bench.running.values() if bench else ()):
            try:
                process.wait(timeout=60)
            except subprocess.TimeoutExpired:
                process.kill()
    if args.gate_lock is not None:
        record["gate_running"] = record["gate_running"] or gate_busy(args.gate_lock)
    return record


def interrupt_on(signals):
    """The first of these signals ends the run, and the cleanup is not itself
    interrupted by a second."""
    def stop(signum, _frame):
        for one in signals:
            signal.signal(one, signal.SIG_IGN)
        raise Interrupted(signal.Signals(signum).name)

    for one in signals:
        signal.signal(one, stop)


def parser():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter,
                                allow_abbrev=False)
    p.add_argument("--result", required=True)
    p.add_argument("--run-id", required=True)
    p.add_argument("--commit", required=True)
    p.add_argument("--sizes", required=True, type=lambda s: [int(x) for x in s.split(",")])
    p.add_argument("--per-size", required=True, type=int)
    p.add_argument("--seed", required=True, type=int)
    p.add_argument("--limit", type=int, help="the appliance's package limit; if not given, the most clapet's policy takes")
    p.add_argument("--deadline", required=True, type=int, help="seconds after which this run ends itself")
    p.add_argument("--gate-lock")
    return p


def main(argv=None):
    args = parser().parse_args(argv)
    interrupt_on((signal.SIGINT, signal.SIGTERM, signal.SIGHUP, signal.SIGALRM))
    signal.alarm(args.deadline)
    definition, demo, probe = modules()
    if args.limit is None:
        # The workload goes past the appliance's own default.
        args.limit = definition.CLAPET_LIMIT
    record = one_run(args, definition, demo, probe)
    signal.alarm(0)
    new = pathlib.Path(f"{args.result}.new")
    new.write_text(json.dumps(record) + "\n")
    os.replace(new, args.result)
    return 0


if __name__ == "__main__":
    sys.exit(main())
