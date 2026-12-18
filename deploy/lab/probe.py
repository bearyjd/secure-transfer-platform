"""What the runner asks of a device. Host.facts() and Host.counters() send this
file to the device's python3, so it imports the standard library only.

    python3 -I -B - facts|counters <workdir>
    python3 -I -B - unpack <archive> <sha256> <directory>

A value the device does not give is null; nothing is guessed.
"""
import hashlib
import json
import os
import pathlib
import platform
import subprocess
import sys


def text(path):
    try:
        return pathlib.Path(path).read_bytes().decode(errors="replace").strip("\0 \n")
    except OSError:
        return None


def command(*argv):
    try:
        done = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, timeout=60, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return done.stdout.decode(errors="replace").strip() if done.returncode == 0 else None


def temperature(zones="/sys/class/thermal"):
    """The highest temperature of the thermal zones, in degrees Celsius."""
    found = []
    for path in pathlib.Path(zones).glob("thermal_zone*/temp"):
        value = text(path)
        if value and value.lstrip("-").isdigit():
            found.append(int(value) / 1000)
    return max(found, default=None)


def throttled():
    answer = command("vcgencmd", "get_throttled")
    return answer.partition("=")[2] or None if answer else None


def foreign_containers():
    """The running containers that do not carry the appliance's label, or null
    if podman does not say."""
    answer = command("podman", "ps", "--format", "json")
    try:
        found = json.loads(answer)
        return sorted(str(one["Id"])[:12] for one in found or []
                      if "stp.appliance" not in (one.get("Labels") or {}))
    except (TypeError, ValueError, KeyError, AttributeError):
        return None


def device_of(workdir):
    """The /sys directory of the block device that holds workdir, or of the
    nearest directory above it that is there."""
    path = pathlib.Path(workdir).resolve()
    while not path.exists():
        path = path.parent
    number = path.stat().st_dev
    found = pathlib.Path(f"/sys/dev/block/{os.major(number)}:{os.minor(number)}")
    return (found.resolve() if found.exists() else None), path


def facts(workdir):
    memory = next((line.split()[1] for line in (text("/proc/meminfo") or "").splitlines()
                   if line.startswith("MemTotal:")), None)
    try:
        system = platform.freedesktop_os_release().get("PRETTY_NAME")
    except OSError:
        system = None
    block, _ = device_of(workdir)
    return {
        "hostname": platform.node(), "arch": platform.machine(), "kernel": platform.release(), "os": system,
        "model": text("/proc/device-tree/model") or text("/sys/class/dmi/id/product_name"),
        "mem_mb": int(memory) // 1024 if memory else None, "cpus": os.cpu_count(),
        "page_size": os.sysconf("SC_PAGE_SIZE"), "podman": command("podman", "version", "--format",
                                                                  "{{.Client.Version}}"),
        "throttled": throttled(), "temp_c": temperature(), "root_device": block.name if block else None,
        "foreign_containers": foreign_containers(),
    }


def counters(workdir):
    block, path = device_of(workdir)
    fields = (text(block / "stat") or "").split() if block else []
    space = os.statvfs(path)
    return {
        # The seventh field: sectors written since the machine started, by everything.
        "sectors_written": int(fields[6]) if len(fields) > 6 else None,
        "load": os.getloadavg()[0], "disk_free_bytes": space.f_bavail * space.f_frsize,
    }


def unpack(archive, digest, directory):
    """Extracts the archive, which must be the one that was sent, into a new
    directory."""
    with open(archive, "rb") as f:
        found = hashlib.file_digest(f, "sha256").hexdigest()
    if found != digest:
        raise SystemExit(f"{archive}: SHA-256 {found}, sent {digest}")
    os.mkdir(directory, 0o700)
    subprocess.run(["tar", "-x", "-f", archive, "-C", directory], check=True, stdin=subprocess.DEVNULL)
    os.unlink(archive)


def main(argv):
    if argv[0] == "unpack":
        unpack(*argv[1:])
    else:
        print(json.dumps({"facts": facts, "counters": counters}[argv[0]](argv[1])))


if __name__ == "__main__":
    main(sys.argv[1:])
