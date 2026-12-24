#!/usr/bin/env python3
"""Runs the lab workload on a device of the inventory and keeps its history.

    python3 -I -B deploy/lab/runner.py --inventory <devices.toml> --device <name> --history <directory>

The checkout this file is in (or --source) is shipped as `git archive` of its
HEAD commit; a checkout with changes or unknown files is refused. device.py of
that commit runs the workload on the device. Every run appends one JSON line to
<history>/<device>/<yyyymm>.jsonl, whatever became of it: passed, failed,
refused (nothing was started) or lost-contact.

Exit status: 0 every run passed, 1 one did not, 2 nothing could be started.
"""
import argparse
import datetime
import fcntl
import hashlib
import json
import math
import os
import pathlib
import secrets
import signal
import subprocess
import sys
import tempfile
import time

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import hostlib  # noqa: E402
import inventory  # noqa: E402

RUNNER_VERSION = 1
STEP_TIMEOUT = 600
DEV_DEPS_TIMEOUT = 3600
ROUTES = ("HIGH", "LOW")
# What the history takes from the device's facts, and the type of each.
FACTS = {"arch": str, "model": str, "mem_mb": int, "kernel": str, "os": str, "podman": str, "page_size": int,
         "cpus": int}


class Refused(Exception):
    """The run was not started."""


class Failed(Exception):
    """The run did not give a result that can be believed."""


def clean(text, limit=2000):
    """Text that may come from the device, made safe to print: ASCII without
    control characters, of limited length."""
    return "".join(c if 32 <= ord(c) < 127 else "?" for c in str(text))[:limit]


def git(source, *args):
    try:
        done = subprocess.run(["git", "-C", str(source), *args], stdin=subprocess.DEVNULL,
                              capture_output=True, timeout=STEP_TIMEOUT, check=True)
    except (OSError, subprocess.SubprocessError) as exc:
        detail = getattr(exc, "stderr", b"") or b""
        raise Refused(f"git {args[0]}: {exc} {hostlib.tail(detail)}") from exc
    return done.stdout.decode()


def pin(source, archive):
    """Writes the HEAD commit of a clean checkout to archive and returns the
    commit and the archive's SHA-256."""
    commit = git(source, "rev-parse", "--verify", "HEAD").strip()
    if git(source, "status", "--porcelain", "--untracked-files=all").strip():
        raise Refused(f"{source} has changes or unknown files; commit or remove them")
    git(source, "archive", "--format=tar", f"--output={pathlib.Path(archive).resolve()}", commit)
    with open(archive, "rb") as f:
        return commit, hashlib.file_digest(f, "sha256").hexdigest()


def strict_json(data):
    def pairs(items):
        value = dict(items)
        if len(value) != len(items):
            raise ValueError("a member twice")
        return value

    def constant(name):
        raise ValueError(f"not a number of JSON: {name}")

    return json.loads(data, object_pairs_hook=pairs, parse_constant=constant)


def number(value):
    return type(value) in (int, float) and math.isfinite(value)


def numbers(value):
    return isinstance(value, dict) and all(map(number, value.values()))


def check_result(data, run_id, commit, args):
    """Returns the members of the device's result that the history takes. The
    device is not trusted to name itself, its commit or its own status."""
    try:
        r = strict_json(data)
        asked = r["workload"]
        ok = (
            r["run_id"] == run_id and r["commit"] == commit
            and [asked["sizes"], asked["per_size"], asked["seed"]] == [args.sizes, args.per_size, args.seed]
            and type(asked["limit"]) is int and asked["limit"] > 0
            # With --limit the device must say it used that one. Without it the
            # device chose (clapet's own most), which this side does not know.
            and (args.limit is None or asked["limit"] == args.limit)
            and isinstance(r["overhead"], list) and all(map(number, r["overhead"]))
            and numbers(r["batch"])
            and isinstance(r["answers"], dict) and all(map(numbers, r["answers"].values()))
            and (r["error"] is None or isinstance(r["error"], str))
            and isinstance(r["not_cleaned"], list) and all(isinstance(x, str) for x in r["not_cleaned"])
            and r["gate_running"] in (None, True, False)
            and all(r[key] is None or number(r[key]) for key in ("temp_c_max", "build_seconds", "workload_seconds"))
            and isinstance(r["transfers"], list)
            and all(t["route"] in ROUTES and type(t["size"]) is int and numbers(t["stages"])
                    and type(t["delivered"]) is bool and isinstance(t.get("id", ""), str)
                    for t in r["transfers"])
        )
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError) as exc:
        raise Failed(f"the result file is not a result: {exc!r}") from exc
    if not ok:
        raise Failed("the result file is not the result of this run")
    # Only the members this side knows: a device's extra members are not history.
    result = {key: r[key] for key in (
        "gate_running", "temp_c_max", "overhead", "transfers", "batch", "answers", "error",
        "build_seconds", "workload_seconds", "not_cleaned")}
    result["workload"] = {"sizes": args.sizes, "per_size": args.per_size, "seed": args.seed, "limit": asked["limit"]}
    result["transfers"] = [{key: t[key] for key in ("route", "size", "stages", "delivered", "id") if key in t}
                           for t in r["transfers"]]
    return result


def passed(result, args):
    """Every transfer asked for is there once and was delivered, without an
    error and with nothing left behind."""
    want = sorted((route, size) for size in args.sizes for _ in range(args.per_size) for route in ROUTES)
    transfers = result["transfers"]
    return (result["error"] is None and not result["not_cleaned"]
            and sorted((t["route"], t["size"]) for t in transfers) == want
            and len({t.get("id") for t in transfers}) == len(transfers)
            and all(t["delivered"] and t.get("id") for t in transfers))


def fact(facts, key, kind):
    value = facts.get(key)
    return value if type(value) is kind and (kind is not str or len(value) <= 500) else None


def step(host, argv, what, timeout=STEP_TIMEOUT, **kwargs):
    status, _, errors = host.run(argv, timeout=timeout, **kwargs)
    if status != 0:
        raise Failed(f"{what}: exit status {status}: {hostlib.tail(errors)}")


def one_run(host, device, commit, digest, archive, args, index, *, clock=time.time, token=secrets.token_hex):
    """One run, and its record. Whatever happens on the way, a record comes back."""
    at = int(clock())
    run_id = f"{at}-{token(6)}"
    workdir = device["workdir"]
    remote = f"{workdir}/run-{run_id}"
    record = {"at": at, "commit": commit, "device": device["name"], "run": index, "status": "failed",
              "host": None, **dict.fromkeys(FACTS), "load_before": None, "gate_running": None, "overhead": [],
              "transfers": [], "batch": {}, "answers": {}, "error": None, "build_seconds": None,
              "workload_seconds": None, "not_cleaned": [], "throttled_before": None, "throttled_after": None,
              "temp_c_max": None, "sd_sectors_written_delta": None,
              "workload": {"sizes": args.sizes, "per_size": args.per_size, "seed": args.seed, "limit": args.limit},
              "ambient_note": device.get("ambient_note"), "link": device.get("link"),
              "runner_version": RUNNER_VERSION, "remote_dir": None}
    try:
        facts = host.facts(workdir)
        record.update({key: fact(facts, key, kind) for key, kind in FACTS.items()})
        record["host"] = fact(facts, "hostname", str)
        record["throttled_before"] = fact(facts, "throttled", str)
        if facts.get("foreign_containers") != []:
            raise Refused(f"podman does not answer, or runs containers that are not the appliance's: "
                          f"{facts.get('foreign_containers')!r}")
        before = host.counters(workdir)
        record["load_before"] = before.get("load") if number(before.get("load")) else None
        record["remote_dir"] = remote
        host.put(archive, f"{remote}/src.tar", timeout=STEP_TIMEOUT)
        step(host, ["python3", "-I", "-B", "-", "unpack", f"{remote}/src.tar", digest, f"{remote}/src"],
             "unpack", input=(HERE / "probe.py").read_bytes())
        if args.dev_deps:
            step(host, ["make", "-C", f"{remote}/src", "dev-deps"], "make dev-deps", timeout=DEV_DEPS_TIMEOUT)
        argv = ["python3", "-I", "-B", f"{remote}/src/deploy/lab/device.py",
                "--result", f"{remote}/result.json", "--run-id", run_id, "--commit", commit,
                "--sizes", ",".join(map(str, args.sizes)), "--per-size", str(args.per_size),
                "--seed", str(args.seed),
                # The device ends itself first, so that it cleans up.
                "--deadline", str(args.timeout - min(args.timeout // 4, 300))]
        if args.limit is not None:
            argv += ["--limit", str(args.limit)]
        if "gate_lock" in device:
            argv += ["--gate-lock", device["gate_lock"]]
        step(host, argv, "device.py", timeout=args.timeout)
        with tempfile.TemporaryDirectory() as scratch:
            fetched = pathlib.Path(scratch) / "result.json"
            host.get(f"{remote}/result.json", fetched, timeout=STEP_TIMEOUT)
            result = check_result(fetched.read_bytes(), run_id, commit, args)
        record.update(result)
        after, facts = host.counters(workdir), host.facts(workdir)
        record["throttled_after"] = fact(facts, "throttled", str)
        written = [fact(x, "sectors_written", int) for x in (before, after)]
        if None not in written and written[1] >= written[0]:
            record["sd_sectors_written_delta"] = written[1] - written[0]
        if passed(result, args):
            # A run that did not pass keeps its directory for a person to read.
            step(host, ["rm", "-rf", "--", remote], "remove the run's directory")
            record["remote_dir"] = None
            record["status"] = "passed"
    except hostlib.LostContact as exc:
        record["status"], record["error"] = "lost-contact", str(exc)[:2000]
    except Refused as exc:
        record["status"], record["error"] = "refused", str(exc)[:2000]
    except (Failed, hostlib.HostError, OSError) as exc:
        record["error"] = str(exc)[:2000]
    except KeyboardInterrupt as exc:
        record["error"] = "the runner was interrupted"
        exc.record = record
        raise
    return record


def append(history, record):
    """Adds the record as one line to <history>/<device>/<yyyymm>.jsonl."""
    month = datetime.datetime.fromtimestamp(record["at"], datetime.timezone.utc).strftime("%Y%m")
    folder = pathlib.Path(history) / record["device"]
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / f"{month}.jsonl"
    line = (json.dumps(record, allow_nan=False) + "\n").encode()
    with open(path, "ab", buffering=0) as f:
        fcntl.flock(f, fcntl.LOCK_EX)
        if f.write(line) != len(line):
            raise OSError(f"{path}: the record was not written whole")
    return path


def positive(text):
    value = int(text)
    if value < 1:
        raise argparse.ArgumentTypeError("at least 1")
    return value


def parser():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter,
                                allow_abbrev=False)
    p.add_argument("--inventory", required=True)
    p.add_argument("--device", required=True)
    p.add_argument("--history", required=True, help="the directory that holds <device>/<yyyymm>.jsonl")
    p.add_argument("--source", default=str(HERE.parent.parent), help="the checkout to ship")
    p.add_argument("--runs", type=positive, default=3)
    p.add_argument("--sizes", type=lambda s: [positive(x) for x in s.split(",")], default=[4096, 1 << 20, 16 << 20])
    p.add_argument("--per-size", type=positive, default=2)
    p.add_argument("--seed", type=int, default=1)
    p.add_argument("--limit", type=positive, help="the package limit; if not given, the most clapet's policy takes (64 MiB)")
    p.add_argument("--timeout", type=positive, default=3600, help="seconds for one run on the device")
    p.add_argument("--dev-deps", action="store_true",
                   help="run `make dev-deps` on the device first; it uses the device's network")
    return p


def main(argv=None, *, make_host=inventory.host, say=print):
    args = parser().parse_args(argv)

    def interrupted(signum, _frame):
        raise KeyboardInterrupt(signum)

    for one in (signal.SIGTERM, signal.SIGHUP):
        signal.signal(one, interrupted)
    try:
        devices = inventory.load(args.inventory)
        if args.device not in devices:
            raise Refused(f"no device {args.device} in {args.inventory}")
        device = devices[args.device]
        host = make_host(device)
        history = pathlib.Path(args.history).resolve()
        if history.is_relative_to(pathlib.Path(args.source).resolve()):
            raise Refused("the history is kept outside the checkout that is shipped")
        with tempfile.TemporaryDirectory() as scratch:
            archive = pathlib.Path(scratch) / "src.tar"
            commit, digest = pin(args.source, archive)
            results = []
            for index in range(args.runs):
                try:
                    record = one_run(host, device, commit, digest, archive, args, index)
                except KeyboardInterrupt as exc:
                    if hasattr(exc, "record"):
                        append(history, exc.record)
                    raise
                path = append(history, record)
                results.append(record["status"])
                delivered = sum(t["delivered"] for t in record["transfers"])
                say(f"run {index + 1}: {record['status']}, delivered {delivered}/{len(record['transfers'])}, "
                    f"workload seconds {record['workload_seconds']}, "
                    f"error {None if record['error'] is None else clean(record['error'])}; {path}")
    except (Refused, inventory.Refused, hostlib.HostError, OSError) as exc:
        print(f"lab runner: {clean(exc)}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130
    return 0 if all(status == "passed" for status in results) else 1


if __name__ == "__main__":
    sys.exit(main())
