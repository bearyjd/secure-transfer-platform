#!/usr/bin/env python3
"""End-to-end test of clapet-sim through its spool contract.

Usage: e2e.py PATH/TO/clapet-sim

Starts the real binary on temporary directories and checks delivery,
routing, rejection, idempotency, conflict handling and restart recovery.
Assumes the binary was built from policy/example.toml.
"""
import hashlib
import os
import pathlib
import signal
import subprocess
import sys
import tempfile
import time
import uuid

BIN = sys.argv[1]
failures = []


def check(cond, what):
    print(("  ok    " if cond else "  FAIL  ") + what)
    if not cond:
        failures.append(what)


def wait_for(pred, timeout=30.0):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if pred():
            return True
        time.sleep(0.05)
    return pred()


class Sim:
    def __init__(self, root):
        self.root = root
        self.log_path = root / "audit.log"
        self.proc = None

    def start(self):
        self.log = open(self.log_path, "ab")
        self.proc = subprocess.Popen(
            [BIN, "--in", f"source={self.root}/source", "--out", f"high={self.root}/high",
             "--out", f"low={self.root}/low", "--partial-timeout", "3"],
            stdout=self.log, stderr=subprocess.STDOUT, start_new_session=True)
        assert wait_for(lambda: self.logged("egress:low ready") and self.logged("ingress:source ready")), \
            "simulation did not start"

    def stop(self, sig=signal.SIGTERM):
        os.killpg(self.proc.pid, sig)
        self.proc.wait(timeout=10)
        self.log.close()

    def logged(self, text):
        return text in self.log_path.read_text(errors="replace")

    def submit(self, route, data, tid=None, name=None):
        tid = tid or str(uuid.uuid4())
        d = self.root / "source" / route
        tmp = d / f".{tid}.tmp"
        tmp.write_bytes(data)
        os.rename(tmp, d / (name or f"{tid}.pkg"))   # atomic hand-off
        return tid

    def delivered(self, side, tid):
        return (self.root / side / f"{tid}.pkg")

    def listing(self, side):
        return sorted(p.name for p in (self.root / side).glob("*.pkg"))


def sha(b):
    return hashlib.sha256(b).hexdigest()


def main():
    with tempfile.TemporaryDirectory(prefix="clapet-e2e-") as tmp:
        root = pathlib.Path(tmp)
        sim = Sim(root)
        sim.start()
        try:
            print("delivery and routing")
            a = os.urandom(1_500_000)
            b = os.urandom(700_001)
            ta = sim.submit("route-high", a)
            tb = sim.submit("route-low", b)
            check(wait_for(lambda: sim.delivered("high", ta).exists()), "HIGH transfer delivered to high")
            check(wait_for(lambda: sim.delivered("low", tb).exists()), "LOW transfer delivered to low")
            check(sim.delivered("high", ta).read_bytes() == a, "HIGH content is byte-identical")
            check(sim.delivered("low", tb).read_bytes() == b, "LOW content is byte-identical")
            check(not sim.delivered("low", ta).exists(), "HIGH transfer absent from low")
            check(not sim.delivered("high", tb).exists(), "LOW transfer absent from high")
            check(wait_for(lambda: (root / "source/route-high/sent" / f"{ta}.pkg").exists()),
                  "submitted file moved to sent/")
            check(wait_for(lambda: sim.logged(f"delivered id={ta}") and sim.logged(sha(a))), "delivery logged with hash")

            tiny = sim.submit("route-high", b"x")
            exact = sim.submit("route-high", os.urandom(1944 * 3))
            check(wait_for(lambda: sim.delivered("high", tiny).exists()), "1-byte transfer delivered")
            check(wait_for(lambda: sim.delivered("high", exact).exists()), "exact chunk-multiple transfer delivered")

            print("rejection")
            before = (sim.listing("high"), sim.listing("low"))
            empty = sim.submit("route-high", b"")
            big = str(uuid.uuid4())
            with open(root / "source/route-high" / f".{big}.tmp", "wb") as fh:
                fh.truncate(64 * 1024 * 1024 + 1)      # sparse, one byte over max_size
            os.rename(root / "source/route-high" / f".{big}.tmp", root / "source/route-high" / f"{big}.pkg")
            sim.submit("route-high", b"data", name="not-a-uuid.pkg")
            sim.submit("route-high", b"data", name="UPPER000-0000-0000-0000-000000000000.pkg")
            link = str(uuid.uuid4())
            os.symlink("/etc/hostname", root / "source/route-high" / f"{link}.pkg")
            (root / "source/route-high/still-writing.tmp").write_bytes(b"partial")
            rej = root / "source/route-high/rejected"
            check(wait_for(lambda: len(list(rej.iterdir())) == 5), "five bad submissions moved to rejected/")
            check((rej / f"{empty}.pkg").exists(), "empty file rejected")
            check((rej / f"{big}.pkg").exists(), "oversized file rejected")
            check((rej / f"{link}.pkg").is_symlink(), "symlink rejected without being followed")
            check((root / "source/route-high/still-writing.tmp").exists(), "temporary file left alone")
            time.sleep(1.0)
            check((sim.listing("high"), sim.listing("low")) == before, "nothing new delivered by rejected input")

            print("idempotency and conflict")
            sim.submit("route-high", a, tid=ta)
            check(wait_for(lambda: (root / "source/route-high/sent" / f"{ta}.pkg").exists()), "resubmission accepted by ingress")
            time.sleep(1.5)
            check(sim.listing("high").count(f"{ta}.pkg") == 1 and sim.delivered("high", ta).read_bytes() == a,
                  "same id and content again: no change")
            sim.submit("route-high", os.urandom(5000), tid=ta)
            check(wait_for(lambda: sim.logged(f"conflict id={ta}")), "same id, different content: conflict logged")
            check(sim.delivered("high", ta).read_bytes() == a, "original delivery not overwritten")

            print("a second file takes the name of the one being sent")
            tr = sim.submit("route-high", os.urandom(24_000_000))  # several seconds, for a loaded machine
            check(wait_for(lambda: (root / "high/.partial" / f"{tr}.part").exists()), "first file in progress")
            sim.submit("route-high", os.urandom(5001), tid=tr)
            check(wait_for(lambda: sim.logged(f"submitted flow=route-high id={tr} bytes=24000000"), 60), "first file sent")
            check(wait_for(lambda: sim.logged(f"submitted flow=route-high id={tr} bytes=5001")), "second file sent after it")
            check(wait_for(lambda: (root / "source/route-high/sent" / f"{tr}.pkg").exists()
                           and not (root / "source/route-high" / f"{tr}.pkg").exists()), "second file moved to sent/")

            print("a file that is already in sent/ or rejected/ is linked back into the spool")
            spool = root / "source/route-high"
            th = sim.submit("route-high", b"linked")
            check(wait_for(lambda: (spool / "sent" / f"{th}.pkg").exists()), "file moved to sent/")
            os.link(spool / "sent" / f"{th}.pkg", spool / f"{th}.pkg")
            check(wait_for(lambda: not (spool / f"{th}.pkg").exists()), "link to a sent file leaves the spool")
            check((spool / "sent" / f"{th}.pkg").read_bytes() == b"linked", "the file is still in sent/")
            check(wait_for(lambda: sim.log_path.read_text(errors="replace").count(
                f"submitted flow=route-high id={th}") == 2), "it was sent once more")
            os.link(rej / "not-a-uuid.pkg", spool / "not-a-uuid.pkg")
            check(wait_for(lambda: not (spool / "not-a-uuid.pkg").exists()), "link to a rejected file leaves the spool")
            check((rej / "not-a-uuid.pkg").read_bytes() == b"data", "the file is still in rejected/")

            print("a file is cut short while it is being sent")
            tc = sim.submit("route-high", os.urandom(24_000_000))
            check(wait_for(lambda: (root / "high/.partial" / f"{tc}.part").exists()), "file in progress")
            os.truncate(spool / f"{tc}.pkg", 0)
            # In sent/ only if this machine was so slow that a whole pass was over.
            check(wait_for(lambda: any((spool / d / f"{tc}.pkg").exists() for d in ("rejected", "sent"))),
                  "it leaves the spool")
            after = [(side, sim.submit(f"route-{side}", b"after")) for side in ("high", "low")]
            check(wait_for(lambda: all(sim.delivered(*a).exists() for a in after)), "both flows go on")
            check(sim.proc.poll() is None, "clapet-sim is still running")

            print("two flows at once")
            low_sent = root / "source/route-low/sent"
            backlog = [sim.submit("route-low", os.urandom(6_000_000)) for _ in range(3)]
            check(wait_for(lambda: list((root / "low/.partial").iterdir())), "LOW backlog in progress")
            urgent = sim.submit("route-high", os.urandom(1000))
            large = os.urandom(3_000_000)
            tl = sim.submit("route-high", large)
            check(wait_for(lambda: sim.delivered("high", urgent).exists()), "small HIGH transfer delivered")
            check(wait_for(lambda: sim.delivered("high", tl).exists()), "large HIGH transfer delivered")
            check(not all((low_sent / f"{t}.pkg").exists() for t in backlog),
                  "both HIGH transfers delivered before the LOW backlog was sent")
            check(sim.delivered("high", tl).read_bytes() == large, "HIGH content sent in turns is byte-identical")
            check(wait_for(lambda: all(sim.delivered("low", t).exists() for t in backlog)), "LOW backlog delivered")
            check(wait_for(lambda: all((low_sent / f"{t}.pkg").exists() for t in backlog)), "LOW backlog in sent/")
            time.sleep(1.5)                               # the guard reports once a second
            check(all(line.endswith("drop_rate=0") for line in sim.log_path.read_text().splitlines()
                      if " guard flow=" in line), "guard dropped nothing for its rate")

            print("restart recovery")
            c = os.urandom(12_000_000)
            tc = sim.submit("route-low", c)
            check(wait_for(lambda: (root / "low/.partial" / f"{tc}.part").exists()), "large transfer in progress")
            sim.stop(signal.SIGKILL)                      # power cut mid-transfer
            check(not sim.delivered("low", tc).exists(), "interrupted transfer was not released")
            check((root / "source/route-low" / f"{tc}.pkg").exists(), "unsent file still in the spool")
            sim.start()
            check(wait_for(lambda: sim.delivered("low", tc).exists(), 60), "transfer completed after restart")
            check(sim.delivered("low", tc).read_bytes() == c, "content after restart is byte-identical")
            check(not list((root / "low/.partial").iterdir()), "no partial files left behind")

            conflicts = sim.log_path.read_text(errors="replace").count(f"conflict id={ta}")
            sim.submit("route-high", a, tid=ta)
            sim.submit("route-high", os.urandom(4000), tid=ta)
            check(wait_for(lambda: sim.log_path.read_text(errors="replace").count(f"conflict id={ta}") > conflicts),
                  "after restart, conflicting content is still refused")
            check(sim.delivered("high", ta).read_bytes() == a, "after restart, original still intact")
            check(sim.listing("high").count(f"{ta}.pkg") == 1, "after restart, no second copy")
            check(not sim.logged("lost="), "no cells lost anywhere in the run")
        finally:
            if sim.proc and sim.proc.poll() is None:
                sim.stop()
            if failures:
                print("---- audit log ----")
                print(sim.log_path.read_text(errors="replace")[-4000:])

    print("a flow directory that is a link")
    ended = []
    for _ in range(8):  # the components start in a different order each time
        with tempfile.TemporaryDirectory(prefix="clapet-e2e-") as tmp:
            root = pathlib.Path(tmp)
            (root / "source/route-high").mkdir(parents=True)
            os.symlink("route-high", root / "source/route-low")
            with open(root / "log", "w+b") as log:
                proc = subprocess.Popen([BIN, "--in", f"source={root}/source", "--out", f"high={root}/high",
                                         "--out", f"low={root}/low"], stdout=log, stderr=log, start_new_session=True)
                try:
                    code = proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    code = "still running"
                    os.killpg(proc.pid, signal.SIGKILL)
                    proc.wait()
            ended.append((code, b"not started: no directory for flow route-low" in (root / "log").read_bytes()))
    check(ended == [(1, True)] * 8, f"does not start, ends and says why: {ended}")

    print(f"e2e: {'FAILED ' + str(len(failures)) if failures else 'ok'}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
