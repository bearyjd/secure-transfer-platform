#!/usr/bin/env python3
"""Boot the seL4 image in QEMU and check what the kernel allows.

Usage: sel4_check.py MICROKIT_SDK

Builds twice. The normal build must route each transfer to the right sink
and drop the bad ones. The probe build makes each sink try to write to its
read-only ring; the kernel must stop it with a permission fault.
"""
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
SDK = sys.argv[1]
failures = []


def check(cond, what):
    print(("  ok    " if cond else "  FAIL  ") + what)
    if not cond:
        failures.append(what)


def boot(probe):
    build = ROOT / "build" / ("sel4-probe" if probe else "sel4")
    cmd = ["make", "-C", str(ROOT / "target/microkit"), f"BUILD_DIR={build}",
           f"POLICY={ROOT / 'policy/example.toml'}", f"MICROKIT_SDK={SDK}"]
    if probe:
        cmd.append("PROBE=1")
    subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL)
    log = build / "serial.log"
    log.unlink(missing_ok=True)
    try:
        subprocess.run(
            ["qemu-system-aarch64", "-machine", "virt,virtualization=on", "-cpu", "cortex-a53",
             "-m", "size=2G", "-display", "none", "-net", "none", "-monitor", "none",
             "-serial", f"file:{log}",
             "-device", f"loader,file={build / 'loader.img'},addr=0x70000000,cpu-num=0"],
            timeout=25, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except subprocess.TimeoutExpired:
        pass
    return log.read_text(errors="replace")


print("seL4: routing")
out = boot(False)
check("guard: flow 1 pass -> high" in out, "flow 1 passed to high")
check("guard: flow 2 pass -> low" in out, "flow 2 passed to low")
check('sink high: received flow 1 "route-high"' in out, "high sink received flow 1")
check('sink low: received flow 2 "route-low"' in out, "low sink received flow 2")
check("sink high: received flow 2" not in out and "sink low: received flow 1" not in out,
      "no transfer reached the wrong sink")
check("guard: flow 9999 drop_no_flow" in out, "unknown flow dropped")
check("guard: flow 1 drop_frame" in out, "malformed frame dropped")
check("faulting PD" not in out, "no faults in normal running")

print("seL4: a receiver tries to write its ring")
out = boot(True)
check("PROBE writing to the read-only ring" in out, "probe ran")
check("faulting PD: sink_high" in out and "faulting PD: sink_low" in out, "kernel stopped both sinks")
check("permission fault" in out and "write not read" in out, "fault is a write permission fault")
check("PROBE FAILED" not in out, "the write never succeeded")

print(f"sel4_check: {'FAILED ' + str(len(failures)) if failures else 'ok'}")
sys.exit(1 if failures else 0)
