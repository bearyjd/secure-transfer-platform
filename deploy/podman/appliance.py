#!/usr/bin/env python3
"""The appliance: every service and clapet as a rootless container, on one host
or, with a topology file, the roles of one of several hosts.

    appliance.py build  --root DIR [--module-cache DIR] [--demo]
    appliance.py init   --root DIR --name NAME [--max-package-size BYTES]
    appliance.py init   --root DIR --topology FILE --host NAME [--bundle DIR]
    appliance.py provision --root DIR --topology FILE --bundles DIR [--max-package-size BYTES]
    appliance.py run    --root DIR SERVICE
    appliance.py control --root DIR issue|label|status|import|retire [flags]
    appliance.py source  --root DIR send|retry|status [flags]
    appliance.py export --root DIR high|low TRANSFER-ID
    appliance.py open   --root DIR high|low NAME
    appliance.py networks --root DIR create|remove
    appliance.py render-systemd --root DIR --out DIR

This file is the one definition of what each container is given: its image,
network, directories and arguments. The systemd units and demo.py start
containers through it.

Without --topology everything is as on one host. A topology file that gives the
drops' addresses (docs/MULTIHOST.md, PROVISIONAL) places the roles: provision
adds each host's records and signing seeds to the bundles that
deploy/hosts/certs made, and init takes one host's bundle. That host then starts
the containers of its own roles and no other.

It makes a development appliance with synthetic keys, for synthetic data only.
Needs Linux, rootless podman 5 or newer and Python 3.11 or newer.

Exit status: that of the program run, for run, control, source, export and
open. Otherwise 0 done and 2 refused or failed.
"""
import argparse
import dataclasses
import hashlib
import importlib.util
import ipaddress
import json
import os
import pathlib
import re
import shutil
import stat
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
REPO = HERE.parents[1]
UNITS = HERE.parent / "systemd"
# The one loader of topology files (docs/MULTIHOST.md), read only where a
# topology is given.
LOADER = HERE.parent / "hosts" / "topology.py"

PODMAN = "podman"
# What transferctl exits with when it is run without a command.
USAGE = 2
LABEL = "stp.appliance"
# What every container is started with, the one that makes the certificates too.
RESTRICTIONS = ("--read-only", "--read-only-tmpfs=false", "--cap-drop=all",
                "--security-opt=no-new-privileges", "--pids-limit=256", "--http-proxy=false")
UID = 65532
PORT = 8443
SIDES = ("high", "low")
# The host part of a drop's address in its network.
DROP_HOST = 10
CERTIFICATE_DAYS = 30
DEFAULT_LIMIT = 1048576
# clapet's flow policy (clapet/policy/example.toml) takes no more than this.
CLAPET_LIMIT = 67108864

# The memory of `control import` and `control retire` (provisional,
# docs/requests/T-120.md).
IMPORT_MEMORY = "1g"

# The role of a topology that each service is of (docs/MULTIHOST.md section 1),
# and the side of the drop it serves or connects to.
ROLE_OF = {
    "clapet": "CDS", "drop-high": "HIGH-DROP", "drop-low": "LOW-DROP",
    "gateway-high": "HIGH-GATEWAY", "gateway-low": "LOW-GATEWAY",
    "promotion": "LOW-DROP", "control-sync": "CONTROL",
}
SIDE_OF = {
    "drop-high": "high", "drop-low": "low", "gateway-high": "high", "gateway-low": "low",
    "promotion": "high", "control-sync": "high",
}
OPERATOR_ROLES = {"control": "CONTROL", "source": "SOURCE"}
# The certificate files that a program compares byte for byte, which pins.json
# lists (docs/MULTIHOST.md section 6).
PIN_FILES = ("ca.pem", "drop.pem", "gateway.pem", "management.pem", "promotion.pem")

IMAGES = ("control", "source", "gateway", "receiver", "promotion", "transferctl", "clapet")
# Only demo.py needs these. The opener's image is the one place a recipient key
# is given to a container, and only for the one run of `open`.
DEMO_IMAGES = ("demotool", "opener")

# The names docs/ACCEPTANCE.md section 5.1 gives the drops' synthetic
# certificates.
DROP_NAMES = {"high": "high-drop.synthetic.invalid", "low": "low-drop.synthetic.invalid"}

LONG_RUNNING = ("clapet", "drop-high", "drop-low")
RUN_ONCE = ("gateway-high", "gateway-low", "promotion", "control-sync")
SERVICES = LONG_RUNNING + RUN_ONCE

# The directories of the appliance's data, each made by init.
DATA = (
    "cds-ingress", "cds-ingress/route-high", "cds-ingress/route-low",
    "high-side", "high-side/spool", "high-side/state",
    "low-side", "low-side/spool", "low-side/state",
    "drop-high", "drop-high/state",
    "drop-low", "drop-low/state", "drop-low/outbox",
    "promotion", "promotion/state",
    # The state that status shows and issue writes: only issue and import write
    # it. Its two directories are made here because the inbox is mounted over
    # the second inside a read-only mount of the first, and podman cannot make a
    # directory there.
    "control-state", "control-state/issued", "control-state/receipts",
    # Where sync writes the receipts it fetches, which import takes into the
    # state after verifying them (docs/requests/F1.md).
    "control-inbox",
    # Where a person's `control retire` moves the entries of the inbox that
    # import took (docs/ACCEPTANCE.md section 9.6). No service is given it.
    "control-archive",
    "control-exchange",
    "source-state", "source-inbox", "ingest",
    # `export` writes one directory here for each export, and `open` reads one.
    # No service is given either directory.
    "export",
    # `open` writes the content of one package here for each run. This is
    # plaintext: no service is given it.
    "opened",
)

# The empty files that let `control retire` remove from the inbox and write to
# the archive (docs/ACCEPTANCE.md section 9.6). Made with the directories, and
# for these two alone: CONTROL's state is never marked.
RETIRE_MARKS = ("control-inbox/.retire-inbox", "control-archive/.retire-archive")

# Where `init` keeps the recipient private keys, when the opener's image is
# recorded (docs/ACCEPTANCE.md section 13.5, provisional, D-19 open). It is under
# the appliance's root and under neither `config` nor `data`: the one container
# given a key is `open`, and no role's directory holds one.
RECIPIENTS = "recipients"
IDENTITIES = {side: f"{RECIPIENTS}/{side}-recipient-01.identity" for side in SIDES}

# What each configuration directory holds: its name there, and the file of the
# provisioning directory it is copied from. A role holds what its one program or
# command reads and nothing more, and its container is given its own directory
# and no other. CONTROL and SOURCE have a role for each set of files their
# commands read, so that signing seeds and TLS keys go only where they are used.
CONFIG = {
    # label, status, import and retire.
    "control": {
        "appliance": "deployment/control-01.appliance",
    },
    "control-issue": {
        "appliance": "deployment/control-01.appliance",
        "signing.seed": "deployment/control-01.authorization-signing.seed",
    },
    # sync is on a network: it signs nothing and is not given the seed.
    "control-sync": {
        "appliance": "deployment/control-01.appliance",
        "ca.pem": "tls/ca.pem", "drop.pem": "tls/drop-high.pem",
        "client.pem": "tls/management-high.pem", "client.key": "tls/management-high.key",
    },
    # status.
    "source": {
        "appliance": "deployment/source-01.appliance",
    },
    "source-send": {
        "appliance": "deployment/source-01.appliance",
        "signing.seed": "deployment/source-01.manifest-signing.seed",
        "source-policy.json": "deployment/source-policy.json",
    },
    "source-retry": {
        "appliance": "deployment/source-01.appliance",
        "source-policy.json": "deployment/source-policy.json",
    },
    "gateway-high": {
        "appliance": "deployment/high-gateway-01.appliance",
        "ca.pem": "tls/ca.pem", "drop.pem": "tls/drop-high.pem",
        "client.pem": "tls/gateway-high.pem", "client.key": "tls/gateway-high.key",
    },
    "gateway-low": {
        "appliance": "deployment/low-gateway-01.appliance",
        "ca.pem": "tls/ca.pem", "drop.pem": "tls/drop-low.pem",
        "client.pem": "tls/gateway-low.pem", "client.key": "tls/gateway-low.key",
    },
    "drop-high": {
        "appliance": "deployment/high-drop-01.appliance",
        "signing.seed": "deployment/high-drop-01.receipt-signing-high.seed",
        "ca.pem": "tls/ca.pem", "tls.pem": "tls/drop-high.pem", "tls.key": "tls/drop-high.key",
        "gateway.pem": "tls/gateway-high.pem", "management.pem": "tls/management-high.pem",
        "promotion.pem": "tls/promotion.pem",
    },
    "drop-low": {
        "appliance": "deployment/low-drop-01.appliance",
        "signing.seed": "deployment/low-drop-01.receipt-signing-low.seed",
        "ca.pem": "tls/ca.pem", "tls.pem": "tls/drop-low.pem", "tls.key": "tls/drop-low.key",
        "gateway.pem": "tls/gateway-low.pem", "management.pem": "tls/management-low.pem",
    },
    "promotion": {
        "appliance": "deployment/low-drop-01.appliance",
        "signing.seed": "deployment/low-drop-01.promotion-signing.seed",
        "ca.pem": "tls/ca.pem", "drop.pem": "tls/drop-high.pem",
        "client.pem": "tls/promotion.pem", "client.key": "tls/promotion.key",
    },
    # No service uses it: LOW-DROP wants a management identity, and this is the
    # one it is given.
    "management-low": {
        "ca.pem": "tls/ca.pem", "drop.pem": "tls/drop-low.pem",
        "client.pem": "tls/management-low.pem", "client.key": "tls/management-low.key",
    },
}

CLIENTS = ("gateway-high", "gateway-low", "promotion", "management-high", "management-low")

# The files of a role that transferctl's config check reads, and the flag each
# is given as.
CHECKED = {"appliance": "--appliance", "signing.seed": "--signing-key", "source-policy.json": "--policy"}

NAME = re.compile(r"[a-z][a-z0-9-]{0,30}")
# The name of one export, and a transfer id (a UUID in its 36 character form).
EXPORT_NAME = re.compile(r"[a-z0-9][a-z0-9-]{0,99}")
TRANSFER_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
IMAGE_ID = re.compile(r"sha256:[0-9a-f]{64}")
# A path goes into a volume argument, where ':' and ',' separate, and into a
# systemd unit, where '%', '$', quotes and white space mean something.
SAFE_PATH = re.compile(r"/[A-Za-z0-9._/+-]*")


class Refused(Exception):
    """Something is not as it must be, and nothing more is done."""


@dataclasses.dataclass(frozen=True)
class Network:
    name: str
    subnet: str
    drop: str


@dataclasses.dataclass(frozen=True)
class Placement:
    """What a topology says of this host. Both are the loader's values."""
    topology: object
    host: object


@dataclasses.dataclass(frozen=True)
class Appliance:
    root: pathlib.Path
    name: str
    networks: dict
    images: dict
    # None for an appliance that is one host with every role.
    placement: Placement | None = None


@dataclasses.dataclass(frozen=True)
class Mount:
    source: str          # relative to the appliance's root
    target: str
    read_only: bool = False


@dataclasses.dataclass(frozen=True)
class Spec:
    """One container: all that it is given."""
    image: str
    args: tuple
    mounts: tuple
    network: str = ""    # "" is no network; otherwise a side
    serves: bool = False  # it takes the drop's address of its network
    memory: str = ""      # "" is no limit; otherwise a limit with no swap
    publish: str = ""     # "" publishes no port; otherwise host address, host port, port


def safe_path(path):
    path = pathlib.Path(path).resolve()
    if not SAFE_PATH.fullmatch(str(path)) or path == pathlib.Path("/"):
        raise Refused(f"{path} holds a character that a volume or a unit cannot take")
    return path


def config_mount(role, target="/config"):
    return Mount(f"config/{role}", target, read_only=True)


def config_files(role, *names):
    """Single files of a role's directory, for a container that is not to have
    the rest of it."""
    return tuple(Mount(f"config/{role}/{name}", f"/config/{name}", read_only=True) for name in names)


def tls_client(ca="/config/ca.pem"):
    return ("--server-ca", ca, "--server-cert", "/config/drop.pem",
            "--client-cert", "/config/client.pem", "--client-key", "/config/client.key")


def drop_url(appliance, side):
    if appliance.placement is None:
        return f"https://{appliance.networks[side].drop}:{PORT}"
    peer = appliance.placement.topology.drops[f"{side.upper()}-DROP"].peer
    return f"https://{peer.host}:{peer.port}"


def published(appliance, side):
    """The port a drop's host accepts connections on, and where it leads."""
    if appliance.placement is None:
        return ""
    listen = appliance.placement.topology.drops[f"{side.upper()}-DROP"].listen
    return f"{listen.host}:{listen.port}:{PORT}"


def service(appliance, name):
    """The container of a service."""
    if name == "clapet":
        return Spec(
            "clapet",
            ("--in", "source=/spool/source", "--out", "high=/spool/high", "--out", "low=/spool/low"),
            (Mount("data/cds-ingress", "/spool/source"), Mount("data/high-side/spool", "/spool/high"),
             Mount("data/low-side/spool", "/spool/low")))
    if name in ("gateway-high", "gateway-low"):
        side = name.rpartition("-")[2]
        # The spool and the state are under one mount: the gateway moves an
        # entry from the one to the other by renaming it.
        return Spec(
            "gateway",
            ("run-once", "--appliance", "/config/appliance", "--spool", "/data/spool",
             "--state", "/data/state", "--receiver", drop_url(appliance, side), *tls_client()),
            (config_mount(name), Mount(f"data/{side}-side", "/data")),
            network=side)
    if name in ("drop-high", "drop-low"):
        side = name.rpartition("-")[2]
        args = ("serve", "--appliance", "/config/appliance", "--signing-key", "/config/signing.seed",
                "--state", "/data/state", "--listen", f"{appliance.networks[side].drop}:{PORT}",
                "--tls-cert", "/config/tls.pem", "--tls-key", "/config/tls.key",
                "--client-ca", "/config/ca.pem", "--gateway-cert", "/config/gateway.pem",
                "--management-cert", "/config/management.pem")
        if side == "high":
            args += ("--promotion-cert", "/config/promotion.pem")
        else:
            args += ("--promotion-outbox", "/data/outbox")
        return Spec("receiver", args, (config_mount(name), Mount(f"data/{name}", "/data")),
                    network=side, serves=True, publish=published(appliance, side))
    if name == "promotion":
        return Spec(
            "promotion",
            ("run-once", "--appliance", "/config/appliance", "--signing-key", "/config/signing.seed",
             "--outbox", "/outbox", "--state", "/data/state", "--destination", "high-drop-01",
             "--mode", "AUTOMATIC", "--high-drop", drop_url(appliance, "high"), *tls_client()),
            (config_mount(name), Mount("data/drop-low/outbox", "/outbox", read_only=True),
             Mount("data/promotion", "/data")),
            network="high")
    if name == "control-sync":
        return Spec(
            "control",
            ("sync", "--appliance", "/config/appliance", "--state", "/state",
             "--high-drop", drop_url(appliance, "high"), *tls_client()),
            # The state is read-only and the inbox is its receipts directory:
            # sync fetches receipts, and what it writes is not CONTROL's until
            # import has verified it. The inbox is mounted after the state.
            (config_mount("control-sync"), Mount("data/control-state", "/state", read_only=True),
             Mount("data/control-inbox", "/state/receipts")),
            network="high")
    raise Refused(f"no service is called {name!r}")


def operator(program, arguments):
    """The container of one command a person gives CONTROL or SOURCE. Neither
    has a network. The flags that name the appliance's own files and state are
    given here; the programs refuse a flag that is given twice."""
    if not arguments:
        raise Refused(f"{program} needs a command")
    command, rest = arguments[0], tuple(arguments[1:])
    own = ("--appliance", "/config/appliance", "--state")
    if program == "control":
        if command not in ("issue", "label", "status", "import", "retire"):
            raise Refused("control takes issue, label, status, import or retire; sync is `run control-sync`")
        fixed = (*own, "/state")
        role = "control"
        # Only issue and import write the state. label, status and retire read
        # it.
        mounts = [Mount("data/control-state", "/state", read_only=command not in ("issue", "import"))]
        if command == "issue":
            role = "control-issue"
            fixed += ("--signing-key", "/config/signing.seed")
        if command in ("issue", "label"):
            mounts.append(Mount("data/control-exchange", "/exchange"))
        if command == "import":
            # What sync wrote, which import reads and never changes.
            fixed += ("--inbox", "/inbox")
            mounts.append(Mount("data/control-inbox", "/inbox", read_only=True))
        if command == "retire":
            # retire moves out of the inbox what import took, into the archive,
            # which no other container is given. It has no network, like every
            # command here, and no service runs it.
            fixed += ("--inbox", "/inbox", "--archive", "/archive")
            mounts += [Mount("data/control-inbox", "/inbox"), Mount("data/control-archive", "/archive")]
        # What import and retire read is written by the networked container, so
        # each has a last bound on its memory, whatever the program does with a
        # file.
        memory = IMPORT_MEMORY if command in ("import", "retire") else ""
        return Spec("control", (command, *fixed, *rest), (config_mount(role), *mounts), memory=memory)
    if program == "source":
        if command not in ("send", "retry", "status"):
            raise Refused("source takes send, retry or status")
        fixed = (*own, "/state", "--spool", "/spool")
        role = "source"
        mounts = [Mount("data/source-state", "/state"), Mount("data/cds-ingress", "/spool")]
        if command != "status":
            role = f"source-{command}"
            fixed += ("--policy", "/config/source-policy.json")
            # The authorization is read there.
            mounts.append(Mount("data/source-inbox", "/inbox", read_only=True))
        if command == "send":
            fixed += ("--signing-key", "/config/signing.seed", "--ingest", "/ingest")
            mounts.append(Mount("data/ingest", "/ingest", read_only=True))
        return Spec("source", (command, *fixed, *rest), (config_mount(role), *mounts))
    raise Refused(f"no operator command is called {program!r}")


def export_name(side, transfer):
    """The directory of data/export that `export` makes for one transfer at one
    drop."""
    if side not in SIDES or not TRANSFER_ID.fullmatch(str(transfer)):
        raise Refused("export takes high or low and a transfer id in its 36 character lowercase form")
    return f"{side}-{transfer}"


def export(side, transfer):
    """The container that takes one collected package and its receipt out of a
    drop's state, offline (`receiver export`, docs/ACCEPTANCE.md section 12). It
    is given the drop's appliance file alone, not its signing seed, and its state
    to read. It decrypts nothing and is given no recipient key."""
    name = export_name(side, transfer)
    return Spec(
        "receiver",
        ("export", "--appliance", "/config/appliance", "--state", "/state", "--transfer", transfer,
         "--out", f"/export/{name}"),
        (*config_files(f"drop-{side}", "appliance"), Mount(f"data/drop-{side}/state", "/state", read_only=True),
         Mount("data/export", "/export")))


def opener(side, name):
    """The container that opens one export (`opener run-once`, section 13). It has
    no network. It is the one container given a recipient private key, and the
    key of the drop's own side alone. The export is read-only, and what it writes
    is data/opened/NAME and nothing else."""
    if side not in SIDES or not EXPORT_NAME.fullmatch(str(name)):
        raise Refused("open takes high or low and the name of an export")
    return Spec(
        "opener",
        ("run-once", "--drop-appliance", "/config/drop.appliance", "--control-appliance",
         "/config/control.appliance", "--identity", "/identity", "--export", "/export", "--out", f"/opened/{name}"),
        (Mount(f"config/drop-{side}/appliance", "/config/drop.appliance", read_only=True),
         Mount("config/control/appliance", "/config/control.appliance", read_only=True),
         Mount(IDENTITIES[side], "/identity", read_only=True),
         Mount(f"data/export/{name}", "/export", read_only=True),
         Mount("data/opened", "/opened")))


def container_name(appliance, name):
    return f"{appliance.name}-{name}"


def podman_argv(appliance, spec, name, replace=False):
    """The command that runs the container. It stays in the foreground, and its
    exit status is the program's; podman's own failures are 125 to 127."""
    if spec.image not in appliance.images:
        raise Refused(f"no {spec.image} image is recorded; run build")
    argv = [
        PODMAN, "run", "--rm", "--pull=never",
        "--name", container_name(appliance, name),
        "--label", f"{LABEL}={appliance.name}",
        *RESTRICTIONS,
        f"--userns=keep-id:uid={UID},gid={UID}", f"--user={UID}:{UID}",
    ]
    if replace:
        argv.append("--replace")
    if spec.memory:
        argv += [f"--memory={spec.memory}", f"--memory-swap={spec.memory}"]
    if not spec.network:
        argv.append("--network=none")
    else:
        network = appliance.networks[spec.network]
        address = f":ip={network.drop}" if spec.serves else ""
        argv.append(f"--network={network.name}{address}")
    if spec.publish:
        argv.append(f"--publish={spec.publish}")
    for mount in spec.mounts:
        options = "ro,z" if mount.read_only else "z"
        argv += ["--volume", f"{appliance.root / mount.source}:{mount.target}:{options}"]
    return [*argv, appliance.images[spec.image], *spec.args]


def clear_name(appliance, name):
    """Removes the container that an earlier run of this name left, which a
    power cut does: podman refuses the name until then. Without --force podman
    removes no container that is running, so a run under way is not disturbed.
    One that another command has made and not yet started may be removed: that
    command then fails before its program has run."""
    container = container_name(appliance, name)
    done = podman("rm", "--ignore", container, check=False)
    if done.returncode != 0:
        raise Refused(f"the container {container} of another run cannot be removed. If it is running, wait until "
                      "it ends; if it does not end, remove it with podman rm --force:\n" + (done.stdout + done.stderr).decode(errors="replace")[-2000:])


def check_layout(appliance):
    """Refuses, before a container starts, a data directory that is not there, is
    a link, or is the same directory as another. Two names for one spool would
    let a package of one route be taken as the other's
    (docs/requests/T-030.md). It judges the moment of the look only."""
    names = ["data", *(f"data/{d}" for d in DATA)]
    # clapet makes these when it first starts.
    made = [f"data/cds-ingress/route-{side}/{sub}" for side in SIDES for sub in ("sent", "rejected")]
    seen = {}
    for name in names + made:
        try:
            found = os.lstat(appliance.root / name)
        except FileNotFoundError:
            if name in made:
                continue
            raise Refused(f"{name} is not there") from None
        if not stat.S_ISDIR(found.st_mode):
            raise Refused(f"{name} is not a directory of its own")
        first = seen.setdefault((found.st_dev, found.st_ino), name)
        if first != name:
            raise Refused(f"{name} and {first} are one directory")


def read_json(path):
    def once(pairs):
        keys = [key for key, _ in pairs]
        if len(keys) != len(set(keys)):
            raise Refused(f"{path} names a member twice")
        return dict(pairs)

    try:
        with open(path, "rb") as file:
            data = file.read(65536)
        return json.loads(data.decode(), object_pairs_hook=once)
    except (OSError, ValueError, RecursionError) as exc:
        raise Refused(f"cannot read {path}: {exc}") from exc


def write_new(path, data, mode=0o600):
    """Writes a file that is not there yet."""
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    with os.fdopen(descriptor, "wb") as file:
        file.write(data)
        file.flush()
        os.fsync(file.fileno())


def parse_images(value):
    if (not isinstance(value, dict) or not set(IMAGES) <= set(value) <= set(IMAGES + DEMO_IMAGES)
            or not all(isinstance(v, str) and IMAGE_ID.fullmatch(v) for v in value.values())):
        raise Refused("the image record is not one image ID for each service")
    return dict(value)


def parse_network(name, side, value):
    if not isinstance(value, dict) or set(value) != {"subnet"} or not isinstance(value["subnet"], str):
        raise Refused(f"the {side} network is not recorded as a subnet")
    try:
        subnet = ipaddress.IPv4Network(value["subnet"])
    except ValueError as exc:
        raise Refused(f"the {side} network's subnet: {exc}") from exc
    if not subnet.is_private or subnet.prefixlen > 27:
        raise Refused(f"the {side} network's subnet is not a private one of 32 addresses or more")
    return Network(f"{name}-{side}", str(subnet), str(subnet.network_address + DROP_HOST))


def parse_name(name):
    if not isinstance(name, str) or not NAME.fullmatch(name):
        raise Refused("a name is a letter followed by at most 30 letters, digits and hyphens, all small")
    return name


def load(root):
    """The appliance init made under root: a version 1 record is one host with
    every role, a version 2 record one host of a topology."""
    root = safe_path(root)
    record = read_json(root / "appliance.json")
    version = record.get("version") if isinstance(record, dict) else None
    members = {1: {"version", "name", "networks"},
               2: {"version", "name", "host", "topology_sha256", "pins_sha256", "networks"}}
    if version not in (1, 2) or set(record) != members[version]:
        raise Refused("appliance.json is not a version 1 or 2 record")
    name = parse_name(record["name"])
    placement, sides, prefix = None, SIDES, name
    if version == 2:
        placement = place(load_topology(root / "topology.json"), record["host"])
        if (placement.topology.sha256, placement.topology.name) != (record["topology_sha256"], name):
            raise Refused("topology.json is not the file this appliance was made from")
        if not placement.topology.drops:
            raise Refused("topology.json gives no drops, so it places no host")
        sides = host_sides(placement.host)
        prefix = f"{name}-{placement.host.name}"
    networks = record["networks"]
    if not isinstance(networks, dict) or set(networks) != set(sides):
        raise Refused("appliance.json does not record the networks of this host")
    parsed = {side: parse_network(prefix, side, networks[side]) for side in sides}
    subnets = [ipaddress.IPv4Network(network.subnet) for network in parsed.values()]
    if len(subnets) == 2 and subnets[0].overlaps(subnets[1]):
        raise Refused("the two networks overlap")
    return Appliance(root, name, parsed, parse_images(read_json(root / "images.json")), placement)


# ---------------------------------------------------------------- topology


def topology_module():
    """deploy/hosts/topology.py, the one loader."""
    module = sys.modules.get("stp_topology")
    if module is None:
        spec = importlib.util.spec_from_file_location("stp_topology", LOADER)
        module = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = module
        try:
            spec.loader.exec_module(module)
        except BaseException:
            del sys.modules[spec.name]
            raise
    return module


def load_topology(path):
    loader = topology_module()
    try:
        return loader.load(path)
    except loader.Refused as exc:
        raise Refused(f"{path}: {exc}") from exc


def place(topology, host):
    """The host of that name in the topology."""
    for one in topology.hosts:
        if one.name == host:
            return Placement(topology, one)
    raise Refused(f"the topology has no host {host!r}")


def host_sides(host):
    """The sides a host needs a network for: those of the drops it serves or
    connects to."""
    found = {SIDE_OF[service] for service in SIDE_OF if ROLE_OF[service] in host.roles}
    return tuple(side for side in SIDES if side in found)


def routed_sides(host):
    """The sides whose network must reach another machine: those that a client
    of a drop is on (a gateway, promotion, CONTROL's sync). A drop only accepts
    connections, through its published port, which an internal network lets
    through, so a network that holds nothing else stays internal."""
    return tuple(side for side in SIDES
                 if any(SIDE_OF[service] == side and ROLE_OF[service] in host.roles for service in RUN_ONCE))


def side_internal(placement, side):
    """Whether the network of a side is an internal one."""
    return placement is None or side not in routed_sides(placement.host)


def check_drop_isolation(placement):
    """Refuses a host on which a drop would be on a routed network: it would
    have a way out, and a way from HIGH to LOW where it is HIGH-DROP. The loader
    lets one host hold every role and give `drops` (docs/MULTIHOST.md section
    2); this appliance does not make that one (PROVISIONAL)."""
    for side in routed_sides(placement.host):
        role = f"{side.upper()}-DROP"
        if role in placement.host.roles:
            raise Refused(f"the host {placement.host.name!r} holds {role} and a client of it: the drop would be "
                          "on a routed network. Leave `drops` out, or give each drop a host of its own")


def read_file(path):
    """A certificate, key, record or topology file: regular and small."""
    try:
        found = os.lstat(path)
        if not stat.S_ISREG(found.st_mode) or found.st_size > 65536:
            raise Refused(f"{path} is not a file of at most 65536 bytes")
        with open(path, "rb") as file:
            return file.read(65536)
    except OSError as exc:
        raise Refused(f"cannot read {path}: {exc}") from exc


def check_pins(base, placement, directories):
    """Refuses unless base/pins.json is this host's under this topology, lists
    every pin of the directories, and each file it lists has the digest listed
    (docs/MULTIHOST.md section 6). It shows that the files are whole; that the
    list is the one the provisioning machine made is for a person to compare."""
    host = placement.host
    record = read_json(base / "pins.json")
    if (not isinstance(record, dict) or set(record) != {"version", "host", "topology_sha256", "pins"}
            or record["version"] != 1 or not isinstance(record["pins"], list)):
        raise Refused("pins.json is not a version 1 list")
    if record["host"] != host.name:
        raise Refused("pins.json is of another host")
    if record["topology_sha256"] != placement.topology.sha256:
        raise Refused("pins.json is of another topology file")
    listed = {}
    for entry in record["pins"]:
        if (not isinstance(entry, dict) or set(entry) != {"directory", "file", "sha256"}
                or not all(isinstance(value, str) for value in entry.values())):
            raise Refused("pins.json holds an entry that is not a pin")
        key = entry["directory"], entry["file"]
        if (key[0] not in host.directories or key[1] not in PIN_FILES or key[1] not in CONFIG[key[0]]
                or key in listed):
            raise Refused(f"pins.json lists {key[0]}/{key[1]}, which is no pin of this host, or lists it twice")
        listed[key] = entry["sha256"]
    for directory in directories:
        for name in CONFIG[directory]:
            if name in PIN_FILES and (directory, name) not in listed:
                raise Refused(f"pins.json does not list {directory}/{name}")
    for (directory, name), digest in listed.items():
        if hashlib.sha256(read_file(base / "config" / directory / name)).hexdigest() != digest:
            raise Refused(f"{directory}/{name} is not the pinned file")


def allow(appliance, role):
    """Refuses, before a container starts, a role that is not this host's, and a
    host whose pins are not those it was given."""
    placement = appliance.placement
    if placement is None:
        return
    if role not in placement.host.roles:
        raise Refused(f"{role} is not a role of the host {placement.host.name}; it is not started here")
    recorded = read_json(appliance.root / "appliance.json")["pins_sha256"]
    if hashlib.sha256(read_file(appliance.root / "pins.json")).hexdigest() != recorded:
        raise Refused("pins.json is not the list that init took")
    check_pins(appliance.root, placement, topology_module().DIRECTORIES[role])


# ------------------------------------------------------------------ podman


def podman(*args, timeout=600, check=True):
    try:
        done = subprocess.run([PODMAN, *args], stdin=subprocess.DEVNULL, capture_output=True,
                              timeout=timeout, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise Refused(f"podman {args[0]}: {exc}") from exc
    if check and done.returncode != 0:
        output = (done.stdout + done.stderr).decode(errors="replace")[-6000:]
        raise Refused(f"podman {args[0]} failed (exit {done.returncode}):\n{output}")
    return done


def default_module_cache():
    # Where the Makefile keeps the modules (DEV_CACHE).
    base = os.environ.get("XDG_CACHE_HOME") or os.path.join(os.path.expanduser("~"), ".cache")
    return os.path.join(os.environ.get("DEV_CACHE") or os.path.join(base, "stp-dev"), "mod")


def build_argv(target, modules, iidfile):
    return [
        "build", "--network=none", "--pull=missing", "--target", target,
        "--file", str(HERE / "Containerfile"),
        "--ignorefile", str(HERE / "Containerfile.containerignore"),
        "--volume", f"{modules}:/go/pkg/mod:ro,z",
        "--tag", f"localhost/stp/{target}:dev", "--iidfile", str(iidfile), str(REPO),
    ]


def build(root, modules, demo=False):
    """Builds the images and records the ID of each. The appliance runs them by
    ID, so a tag that is moved afterwards changes nothing."""
    root = safe_path(root)
    modules = safe_path(modules)
    if not modules.is_dir():
        raise Refused(f"{modules} is not there; `make dev-deps` fills it")
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    images = {}
    scratch = root / ".iid"
    for target in IMAGES + (DEMO_IMAGES if demo else ()):
        print(f"building {target}", file=sys.stderr, flush=True)
        scratch.unlink(missing_ok=True)
        podman(*build_argv(target, modules, scratch), timeout=1800)
        image = scratch.read_text().strip()
        images[target] = image if image.startswith("sha256:") else f"sha256:{image}"
        scratch.unlink()
    parse_images(images)
    new = root / ".images.json.new"
    new.unlink(missing_ok=True)
    write_new(new, (json.dumps(images, indent=2, sort_keys=True) + "\n").encode())
    os.replace(new, root / "images.json")
    return images


def network_argv(appliance_name, network, subnet=None, internal=True):
    """An internal network reaches nothing outside this host. Where a topology
    puts a client of a drop on the network, it must, and is not internal."""
    argv = ["network", "create", *(["--internal"] if internal else []), "--disable-dns",
            "--label", f"{LABEL}={appliance_name}"]
    if subnet:
        argv += ["--subnet", subnet]
    return [*argv, network]


def inspect_network(appliance_name, name, internal=True):
    """The subnet of the network, which must be this appliance's and internal or
    not as asked."""
    found = json.loads(podman("network", "inspect", name).stdout)
    try:
        (one,) = found
        (subnet,) = one["subnets"]
        owned = one.get("labels", {}).get(LABEL) == appliance_name
        as_asked = one["internal"] is internal
        value = subnet["subnet"]
    except (KeyError, TypeError, ValueError) as exc:
        raise Refused(f"network {name} cannot be judged") from exc
    if not owned or not as_asked:
        kind = "an internal" if internal else "a routed"
        raise Refused(f"network {name} is not {kind} network of this appliance")
    return value


def network_exists(name):
    done = podman("network", "exists", name, check=False)
    if done.returncode not in (0, 1):
        raise Refused(f"cannot ask whether network {name} exists")
    return done.returncode == 0


def create_networks(appliance):
    """Makes a network that is missing, and refuses one that is not as recorded."""
    if appliance.placement is not None:
        check_drop_isolation(appliance.placement)
    for side, network in appliance.networks.items():
        internal = side_internal(appliance.placement, side)
        if not network_exists(network.name):
            podman(*network_argv(appliance.name, network.name, network.subnet, internal))
        if inspect_network(appliance.name, network.name, internal) != network.subnet:
            raise Refused(f"network {network.name} does not have the recorded subnet")


def check_routed_networks(appliance):
    """Has podman start one container on each routed network. It asks more of
    the host than an internal one does: where podman's network program sets its
    rules with nftables and the host has no `nft`, the network is made and every
    container on it then fails to start. The container is given no file, and its
    program, run without a command, only says how it is used: any other exit
    status does not show that it ran."""
    for side in appliance.networks:
        if side_internal(appliance.placement, side):
            continue
        spec = Spec("transferctl", (), (), network=side)
        try:
            done = podman(*podman_argv(appliance, spec, "network-check")[1:], timeout=120, check=False)
        except Refused:
            # podman was stopped and its container may be left, which would keep
            # the network from being removed.
            podman("rm", "--force", "--ignore", container_name(appliance, "network-check"), check=False)
            raise
        if done.returncode != USAGE:
            raise Refused(
                f"podman cannot start a container on the routed network {appliance.networks[side].name} "
                f"(exit {done.returncode}). If it says that it cannot run nft, install the nftables package:\n"
                + (done.stdout + done.stderr).decode(errors="replace")[-2000:])


def remove_networks(appliance):
    for side, network in appliance.networks.items():
        if network_exists(network.name):
            inspect_network(appliance.name, network.name, side_internal(appliance.placement, side))
            podman("network", "rm", network.name)


# -------------------------------------------------------------------- init


def certificate_script(drops):
    """The shell script that makes the synthetic certificates (PROVISIONAL, a
    cryptographic choice: docs/requests/T-120.md). It runs in a container with
    no network. The CA's private key stays in that container's memory file
    system and is gone when it exits, so nothing more can be issued."""
    new = "openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -sha256"
    lines = [
        "set -eu", "umask 077", "cd /out",
        f'{new} -days {CERTIFICATE_DAYS} -subj "/CN=synthetic development CA"'
        ' -addext "basicConstraints=critical,CA:TRUE,pathlen:0"'
        ' -addext "keyUsage=critical,keyCertSign"'
        " -keyout /tmp/ca.key -out ca.pem",
    ]

    def leaf(name, usage, names=""):
        extra = f' -addext "subjectAltName={names}"' if names else ""
        return (f'{new} -days {CERTIFICATE_DAYS} -subj "/CN={name}" -CA ca.pem -CAkey /tmp/ca.key'
                ' -addext "basicConstraints=critical,CA:FALSE"'
                ' -addext "keyUsage=critical,digitalSignature"'
                f' -addext "extendedKeyUsage={usage}"{extra} -keyout {name}.key -out {name}.pem')

    for side in SIDES:
        address = str(ipaddress.IPv4Address(drops[side]))
        lines.append(leaf(f"drop-{side}", "serverAuth", f"IP:{address},DNS:{DROP_NAMES[side]}"))
    for client in CLIENTS:
        side = "high" if client == "promotion" else client.rsplit("-", 1)[1]
        lines.append(leaf(client, "clientAuth", f"URI:urn:stp:synthetic:drop:{side}"))
    return "\n".join(lines) + "\n"


def base_image():
    """The pinned base of the build, which holds the openssl command."""
    for line in (HERE / "Containerfile").read_text().splitlines():
        if line.startswith("FROM docker.io/") and "@sha256:" in line:
            return line.split()[1]
    raise Refused("the Containerfile pins no base image")


def certificates(appliance_name, directory, drops):
    podman(
        "run", "--rm", "--pull=never", "--network=none", "--name", f"{appliance_name}-certificates",
        "--label", f"{LABEL}={appliance_name}", *RESTRICTIONS,
        f"--userns=keep-id:uid={UID},gid={UID}", f"--user={UID}:{UID}",
        "--tmpfs", "/tmp:rw,mode=1777", "--env", "HOME=/tmp",
        "--volume", f"{directory}:/out:z", base_image(), "sh", "-c", certificate_script(drops))


def transferctl(appliance, mounts, *args):
    """Runs transferctl once and requires it to accept."""
    spec = Spec("transferctl", args, tuple(mounts))
    argv = podman_argv(appliance, spec, "transferctl")
    done = podman(*argv[1:], check=False)
    if done.returncode != 0:
        raise Refused(f"transferctl {args[0]} {args[1]} exited {done.returncode}: "
                      + (done.stdout + done.stderr).decode(errors="replace")[-2000:])
    return done.stdout


def distribute(provision, config):
    """Gives each role its own copy of what it needs, and nothing else."""
    config.mkdir(mode=0o700)
    for role, files in CONFIG.items():
        (config / role).mkdir(mode=0o700)
        for name, origin in files.items():
            write_new(config / role / name, (provision / origin).read_bytes())


def make_data(root):
    """The data directories of a new appliance, empty but for the two marks."""
    (root / "data").mkdir(mode=0o700)
    for directory in DATA:
        (root / "data" / directory).mkdir(mode=0o700)
    for mark in RETIRE_MARKS:
        write_new(root / "data" / mark, b"")


def init(root, name, limit=DEFAULT_LIMIT):
    """Makes the networks, a synthetic configuration with new keys and
    certificates, and the data directories. It overwrites nothing: SOURCE's
    state is its only memory of the transfer ids it has used."""
    root = safe_path(root)
    name = parse_name(name)
    if not 1 <= limit <= CLAPET_LIMIT:
        raise Refused(f"the size limit is from 1 to {CLAPET_LIMIT}, clapet's policy")
    images = parse_images(read_json(root / "images.json"))
    keep = "opener" in images
    made = [root / part for part in ("appliance.json", "config", "data", ".provision", RECIPIENTS)]
    if any(os.path.lexists(path) for path in made):
        raise Refused(f"{root} already holds an appliance, or part of one; nothing is overwritten")
    names = [f"{name}-{side}" for side in SIDES]
    if any(network_exists(network) for network in names):
        raise Refused(f"a network of the name {name} is there already")
    created = []
    try:
        networks = {}
        for side, network in zip(SIDES, names):
            podman(*network_argv(name, network))
            created.append(network)
            networks[side] = parse_network(name, side, {"subnet": inspect_network(name, network)})
        appliance = Appliance(root, name, networks, images)
        provision = root / ".provision"
        provision.mkdir(mode=0o700)
        (provision / "tls").mkdir(mode=0o700)
        transferctl(appliance, [Mount(".provision", "/provision")],
                    "dev", "init", "--out", "/provision/deployment", "--max-package-size", str(limit))
        certificates(name, provision / "tls", {side: networks[side].drop for side in SIDES})
        distribute(provision, root / "config")
        make_data(root)
        if keep:
            # The recipient keys leave the provisioning directory for a place
            # of their own, which only `open` is given.
            os.rename(provision / "deployment" / RECIPIENTS, root / RECIPIENTS)
        # The one place that holds every key goes before the appliance is
        # called made.
        shutil.rmtree(provision)
        check_configuration(appliance)
        record = {"version": 1, "name": name,
                  "networks": {side: {"subnet": networks[side].subnet} for side in SIDES}}
        write_new(root / "appliance.json", (json.dumps(record, indent=2) + "\n").encode())
    except BaseException:
        for path in made[1:]:
            shutil.rmtree(path, ignore_errors=True)
        for network in created:
            podman("network", "rm", network, check=False)
        raise
    return load(root)


def provision(root, topology_path, bundles, limit=DEFAULT_LIMIT):
    """On the provisioning machine: adds to each host's bundle, which
    deploy/hosts/certs made, the appliance records, signing seeds and release
    policy of that host's directories. One set of new signing keys is made for
    the deployment; the directory that holds all of them is removed (removed, not
    wiped), and the recipient keys go with it."""
    root = safe_path(root)
    bundles = safe_path(bundles)
    if not 1 <= limit <= CLAPET_LIMIT:
        raise Refused(f"the size limit is from 1 to {CLAPET_LIMIT}, clapet's policy")
    topology = load_topology(topology_path)
    if not topology.drops:
        raise Refused("the topology gives no drops: init alone makes that appliance")
    for host in topology.hosts:
        check_drop_isolation(Placement(topology, host))
    images = parse_images(read_json(root / "images.json"))
    wanted = []  # (file to write, its file of the provisioning directory)
    for host in topology.hosts:
        bundle = bundles / host.name
        if hashlib.sha256(read_file(bundle / "topology.json")).hexdigest() != topology.sha256:
            raise Refused(f"the bundle of {host.name} was made from another topology file")
        for directory in host.directories:
            for name, origin in CONFIG[directory].items():
                if not origin.startswith("deployment/"):
                    continue
                target = bundle / "config" / directory / name
                if os.path.lexists(target):
                    raise Refused(f"{target} is there already; nothing is overwritten")
                wanted.append((target, origin))
    work = root / ".provision"
    if os.path.lexists(work):
        raise Refused(f"{work} is there already; it may hold keys")
    work.mkdir(mode=0o700)
    written = []
    try:
        transferctl(Appliance(root, topology.name, {}, images), [Mount(".provision", "/provision")],
                    "dev", "init", "--out", "/provision/deployment", "--max-package-size", str(limit))
        for target, origin in wanted:
            data = read_file(work / origin)
            target.parent.mkdir(mode=0o700, exist_ok=True)
            write_new(target, data)
            written.append(target)
    except BaseException:
        for target in written:
            target.unlink(missing_ok=True)
        raise
    finally:
        shutil.rmtree(work)


def take_bundle(bundle, config, host):
    """Copies the directories of this host out of a bundle, which must hold those
    and, in each, the files CONFIG lists and no other: a key of another host's
    role is refused and not passed over."""
    def names(directory):
        try:
            return sorted(os.listdir(directory))
        except OSError as exc:
            raise Refused(f"cannot read {directory}: {exc}") from exc

    if names(bundle / "config") != sorted(host.directories):
        raise Refused("the bundle does not hold the directories of this host and no other")
    config.mkdir(mode=0o700)
    for directory in host.directories:
        source = bundle / "config" / directory
        if not stat.S_ISDIR(os.lstat(source).st_mode) or names(source) != sorted(CONFIG[directory]):
            raise Refused(f"{directory} of the bundle does not hold its files and no other")
        (config / directory).mkdir(mode=0o700)
        for name in CONFIG[directory]:
            write_new(config / directory / name, read_file(source / name))


def join(root, topology_path, host_name, bundle):
    """Makes the appliance of one host of a topology from the bundle a person
    carried to it. It makes no key and no certificate, and overwrites nothing."""
    root = safe_path(root)
    bundle = safe_path(bundle)
    topology = load_topology(topology_path)
    placement = place(topology, host_name)
    if not topology.drops:
        raise Refused("the topology gives no drops: init takes no bundle")
    check_drop_isolation(placement)
    data = read_file(topology_path)
    carried = read_file(bundle / "topology.json")
    if hashlib.sha256(data).hexdigest() != topology.sha256 or carried != data:
        raise Refused("the bundle was made from another topology file")
    images = parse_images(read_json(root / "images.json"))
    made = [root / part for part in ("appliance.json", "config", "data", "topology.json", "pins.json")]
    if any(os.path.lexists(path) for path in (*made, root / ".provision", root / RECIPIENTS)):
        raise Refused(f"{root} already holds an appliance, or part of one; nothing is overwritten")
    prefix = f"{topology.name}-{placement.host.name}"
    sides = host_sides(placement.host)
    if any(network_exists(f"{prefix}-{side}") for side in sides):
        raise Refused(f"a network of the name {prefix} is there already")
    created = []
    try:
        take_bundle(bundle, root / "config", placement.host)
        write_new(root / "topology.json", data)
        pins = read_file(bundle / "pins.json")
        write_new(root / "pins.json", pins)
        check_pins(root, placement, placement.host.directories)
        networks = {}
        for side in sides:
            network = f"{prefix}-{side}"
            internal = side_internal(placement, side)
            podman(*network_argv(topology.name, network, internal=internal))
            created.append(network)
            subnet = inspect_network(topology.name, network, internal=internal)
            networks[side] = parse_network(prefix, side, {"subnet": subnet})
        appliance = Appliance(root, topology.name, networks, images, placement)
        make_data(root)
        check_configuration(appliance)
        check_routed_networks(appliance)
        record = {"version": 2, "name": topology.name, "host": placement.host.name,
                  "topology_sha256": topology.sha256, "pins_sha256": hashlib.sha256(pins).hexdigest(),
                  "networks": {side: {"subnet": networks[side].subnet} for side in sides}}
        write_new(root / "appliance.json", (json.dumps(record, indent=2) + "\n").encode())
    except BaseException:
        for path in made[1:]:
            if path.is_dir():
                shutil.rmtree(path, ignore_errors=True)
            else:
                path.unlink(missing_ok=True)
        for network in created:
            podman("network", "rm", network, check=False)
        raise
    return load(root)


def check_configuration(appliance):
    """Has transferctl read each role's appliance file, signing seed and release
    policy as its program will. It is given those files of the role and no
    certificate or TLS key."""
    for role, files in CONFIG.items():
        if "appliance" not in files:
            continue
        if appliance.placement is not None and role not in appliance.placement.host.directories:
            continue
        read = [name for name in CHECKED if name in files]
        args = ["config", "check"]
        for name in read:
            args += [CHECKED[name], f"/config/{name}"]
        transferctl(appliance, config_files(role, *read), *args)


# ----------------------------------------------------------------- systemd


def render_units(root, templates=UNITS):
    """The unit files with this checkout's and this appliance's paths in them."""
    root = safe_path(root)
    program = safe_path(HERE / "appliance.py")
    appliance = load(root)
    if appliance.placement is not None:
        raise Refused("these units start every service of one host; this appliance is one host of a topology")
    units = {}
    for template in sorted(templates.iterdir()):
        if template.suffix not in (".service", ".path", ".timer", ".target"):
            continue
        text = template.read_text().replace("@APPLIANCE@", str(program)).replace("@ROOT@", str(root))
        text = text.replace("@NAME@", appliance.name)
        if re.search(r"@[A-Z]+@", text):
            raise Refused(f"{template.name} holds a placeholder that is not known")
        units[template.name] = text
    return units


def parser():
    top = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter,
                                  allow_abbrev=False)
    commands = top.add_subparsers(dest="command", required=True)

    def command(name):
        one = commands.add_parser(name, allow_abbrev=False)
        one.add_argument("--root", required=True)
        return one

    one = command("build")
    one.add_argument("--module-cache", default=default_module_cache())
    one.add_argument("--demo", action="store_true", help="also the image demo.py needs")
    one = command("init")
    one.add_argument("--name", help="not with --topology, whose file names the appliance")
    one.add_argument("--max-package-size", type=int)
    one.add_argument("--topology", help="a topology file (docs/MULTIHOST.md)")
    one.add_argument("--host", help="this machine's name in the topology")
    one.add_argument("--bundle", help="this host's bundle, where the topology gives the drops")
    one = command("provision")
    one.add_argument("--topology", required=True)
    one.add_argument("--bundles", required=True, help="what deploy/hosts/certs made")
    one.add_argument("--max-package-size", type=int, default=DEFAULT_LIMIT)
    command("run").add_argument("service", choices=SERVICES)
    for program in ("control", "source"):
        command(program).add_argument("arguments", nargs=argparse.REMAINDER)
    one = command("export")
    one.add_argument("side", choices=SIDES)
    one.add_argument("transfer")
    one = command("open")
    one.add_argument("side", choices=SIDES)
    one.add_argument("name")
    command("networks").add_argument("action", choices=("create", "remove"))
    command("render-systemd").add_argument("--out", required=True)
    return top


def start_init(args):
    """init as the flags ask: one host with every role, or one host of a
    topology from its bundle."""
    limit = DEFAULT_LIMIT if args.max_package_size is None else args.max_package_size
    if args.topology is None:
        if args.host is not None or args.bundle is not None or args.name is None:
            raise Refused("init takes --name, or --topology with --host")
        init(args.root, args.name, limit)
    else:
        if args.host is None or args.name is not None:
            raise Refused("with --topology, give --host and no --name: the file names the appliance")
        topology = load_topology(args.topology)
        place(topology, args.host)
        if topology.drops:
            if args.bundle is None or args.max_package_size is not None:
                raise Refused("this topology gives the drops: give --bundle, and the size limit to provision")
            join(args.root, args.topology, args.host, args.bundle)
            digest = hashlib.sha256(read_file(safe_path(args.root) / "pins.json")).hexdigest()
            print(f"pins.json sha256 {digest}\nCompare it, over another path than the bundle took, with what "
                  "the provisioning machine printed, and remove the carried copy.", file=sys.stderr)
        else:
            # The file says one host with every role: what init makes.
            if args.bundle is not None:
                raise Refused("this topology gives no drops: init takes no bundle")
            init(args.root, topology.name, limit)
    print("made a development appliance with synthetic keys, for synthetic data only", file=sys.stderr)


def main(argv=None):
    args = parser().parse_args(argv)
    try:
        if args.command == "build":
            build(args.root, args.module_cache, args.demo)
        elif args.command == "init":
            start_init(args)
        elif args.command == "provision":
            provision(args.root, args.topology, args.bundles, args.max_package_size)
        elif args.command in ("run", "control", "source", "export", "open"):
            appliance = load(args.root)
            if args.command == "run":
                if appliance.placement is not None:
                    check_drop_isolation(appliance.placement)
                allow(appliance, ROLE_OF[args.service])
                spec, name = service(appliance, args.service), args.service
            elif args.command == "export":
                allow(appliance, f"{args.side.upper()}-DROP")
                spec, name = export(args.side, args.transfer), f"export-{args.side}"
            elif args.command == "open":
                if appliance.placement is not None:
                    raise Refused("a host of a topology keeps no recipient key: nothing is opened here")
                spec, name = opener(args.side, args.name), "open"
            else:
                allow(appliance, OPERATOR_ROLES[args.command])
                spec, name = operator(args.command, args.arguments), args.command
            check_layout(appliance)
            command = podman_argv(appliance, spec, name, replace=name in LONG_RUNNING)
            if name not in LONG_RUNNING:
                clear_name(appliance, name)
            # podman takes this process's place, so signals and the exit status
            # are its own.
            os.execvp(command[0], command)
        elif args.command == "networks":
            appliance = load(args.root)
            (create_networks if args.action == "create" else remove_networks)(appliance)
        else:
            units = render_units(args.root)
            out = pathlib.Path(args.out)
            out.mkdir(parents=True, exist_ok=True)
            if any(os.path.lexists(out / unit) for unit in units):
                raise Refused(f"{out} already holds a unit of this name; nothing is overwritten")
            for unit, text in units.items():
                write_new(out / unit, text.encode(), 0o644)
    except (Refused, OSError) as exc:
        print(f"appliance: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
