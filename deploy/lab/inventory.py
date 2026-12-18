"""The device inventory: a TOML file of the lab's own, outside the repository.
examples/devices.toml shows its form. Unknown keys and tables are refused, and
there is no default for a missing member that names a machine."""
import pathlib
import re
import tomllib

import hostlib

NAME = re.compile(r"[a-z][a-z0-9-]{0,30}")
COMMON = {"name", "transport", "workdir"}
SSH = {"address", "user", "port", "key", "known_hosts"}
NOTES = {"role", "console_note", "link", "ambient_note"}
OPTIONAL = NOTES | {"gate_lock", "port"}


class Refused(Exception):
    pass


def load(path):
    """Returns the devices of the file by name."""
    path = pathlib.Path(path)
    try:
        with open(path, "rb") as f:
            data = f.read(65537)
        if len(data) > 65536:
            raise Refused(f"{path}: larger than 65536 bytes")
        document = tomllib.loads(data.decode())
    except (OSError, ValueError, RecursionError) as exc:
        raise Refused(f"{path}: {exc}") from exc
    if set(document) != {"device"} or not isinstance(document["device"], list):
        raise Refused(f"{path}: it holds [[device]] tables and nothing else")
    devices = {}
    for one in document["device"]:
        device = check(one, path.resolve().parent)
        if device["name"] in devices:
            raise Refused(f"two devices named {device['name']}")
        devices[device["name"]] = device
    if not devices:
        raise Refused(f"{path}: no device")
    return devices


def check(one, base):
    if not isinstance(one, dict) or not isinstance(one.get("name"), str) or not NAME.fullmatch(one["name"]):
        raise Refused(f"a device has a name of small letters, digits and hyphens: {one!r}")
    name, transport = one["name"], one.get("transport")
    if transport not in ("local", "ssh"):
        raise Refused(f"{name}: transport is \"local\" or \"ssh\"")
    allowed = COMMON | OPTIONAL | (SSH if transport == "ssh" else set())
    if transport == "local":
        allowed -= {"port"}
    needed = COMMON | (SSH - OPTIONAL if transport == "ssh" else set())
    if set(one) - allowed or needed - set(one):
        raise Refused(f"{name}: unknown {sorted(set(one) - allowed)}, missing {sorted(needed - set(one))}")
    for key, value in one.items():
        if key == "port":
            continue
        if not isinstance(value, str) or not value or len(value) > 500 or not value.isprintable():
            raise Refused(f"{name}: {key} is a line of text")
    device = dict(one)
    try:
        hostlib.safe_path(device["workdir"])
        for key in ("key", "known_hosts"):
            if key in device:
                # Relative to the inventory, so the file can move with its keys.
                device[key] = str(base / pathlib.Path(device[key]).expanduser())
        host(device)
    except (hostlib.HostError, RuntimeError) as exc:
        raise Refused(f"{name}: {exc}") from exc
    return device


def host(device):
    if device["transport"] == "local":
        return hostlib.LocalHost()
    return hostlib.SshHost(device["user"], device["address"], device["key"], device["known_hosts"],
                           port=device.get("port", 22))
