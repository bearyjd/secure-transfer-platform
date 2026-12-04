#!/usr/bin/env python3
"""One host's part of an L4 run. It runs on that host, as its unprivileged
user, from the copied tree.

    node.py init --root DIR --high ADDRESS --low ADDRESS      on the bench
    node.py export --root DIR --host HOST                     on the bench, to stdout
    node.py import --root DIR --host HOST                     on a drop host, from stdin
    node.py forget --root DIR                                 on the bench
    node.py images --host HOST --root DIR
    node.py check-images --root DIR
    node.py start --root DIR clapet|drop-high|drop-low
    node.py run --root DIR gateway-high|gateway-low|promotion|control-sync
    node.py control|source --root DIR COMMAND [flags]
    node.py put --root DIR PATH                               from stdin
    node.py carry --root DIR high|low
    node.py wait --root DIR sent|spool high|low TRANSFER_ID

What a container is given is deploy/podman/appliance.py's definition. Two things
differ here, because the drops are other machines: a container that has a
network uses its host's, and a drop listens on port 443.

For synthetic data only, with keys made by `init`.

Exit status: that of the program run, for run, control and source. Otherwise 0
done and 2 refused or failed.
"""
import argparse
import dataclasses
import io
import ipaddress
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tarfile

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1] / "podman"))
import appliance as definition  # noqa: E402
import demo  # noqa: E402

Refused = definition.Refused
NAME = "stp-l4"
PORT = 443
# appliance.py builds every drop address and URL from this.
definition.PORT = PORT

# The configuration directories each host keeps. No directory is on two hosts.
ROLES = {
    "bench": ("control", "control-issue", "control-sync", "source", "source-send", "source-retry",
              "gateway-high", "gateway-low", "management-low"),
    "high-drop": ("drop-high",),
    "low-drop": ("drop-low", "promotion"),
}
# The services each host runs.
SERVICES = {
    "bench": ("clapet", "gateway-high", "gateway-low", "control-sync"),
    "high-drop": ("drop-high",),
    "low-drop": ("drop-low", "promotion"),
}
IMAGES = {"high-drop": ("receiver",), "low-drop": ("receiver", "promotion")}
STARTED = ("clapet", "drop-high", "drop-low")
RUN_ONCE = ("gateway-high", "gateway-low", "promotion", "control-sync")
FILE_LIMIT = 65536
PUT = re.compile(r"control-exchange/(high|low)\.provenance\.json|ingest/(high|low)\.bin")
UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def address(text):
    """The IPv4 address of a drop's host."""
    try:
        value = ipaddress.IPv4Address(text)
    except ValueError as exc:
        raise Refused("a drop's address is not an IPv4 address") from exc
    if value.is_unspecified or value.is_loopback or value.is_multicast or value.is_link_local:
        raise Refused(f"{value} cannot be a drop's address")
    return str(value)


def cloud(root, images, drops):
    """The appliance as the definition wants it, with the hosts' own network."""
    networks = {side: definition.Network("host", "", drops[side]) for side in definition.SIDES}
    return definition.Appliance(root, NAME, networks, images)


def service(appliance, name):
    # With the host's network a container takes no address of its own.
    return dataclasses.replace(definition.service(appliance, name), serves=False)


def encode_record(host, drops):
    return (json.dumps({"version": 1, "host": host, "drops": drops}, sort_keys=True) + "\n").encode()


def parse_record(value):
    if (not isinstance(value, dict) or set(value) != {"version", "host", "drops"} or value["version"] != 1
            or value["host"] not in tuple(ROLES) or not isinstance(value["drops"], dict)
            or set(value["drops"]) != set(definition.SIDES)
            or not all(isinstance(v, str) for v in value["drops"].values())):
        raise Refused("cloud.json is not a version 1 record")
    drops = {side: address(value["drops"][side]) for side in definition.SIDES}
    if drops["high"] == drops["low"]:
        raise Refused("the two drops have one address")
    return value["host"], drops


def load(root):
    root = definition.safe_path(root)
    host, drops = parse_record(definition.read_json(root / "cloud.json"))
    images = definition.parse_images(definition.read_json(root / "images.json"))
    return host, cloud(root, images, drops)


def check_roles(root, host):
    """Refuses unless the host holds exactly its own roles' files: no key of
    another host's role, and none left over from provisioning."""
    if os.path.lexists(root / ".provision"):
        raise Refused("the provisioning directory, which holds every key, is still there")
    config = root / "config"
    if config.is_symlink() or sorted(os.listdir(config)) != sorted(ROLES[host]):
        raise Refused(f"{host} must hold the configuration of {', '.join(ROLES[host])} and no other")
    for role in ROLES[host]:
        directory = config / role
        if directory.is_symlink() or sorted(os.listdir(directory)) != sorted(definition.CONFIG[role]):
            raise Refused(f"config/{role} does not hold exactly its files")


def make_data(root):
    (root / "data").mkdir(mode=0o700)
    for directory in definition.DATA:
        (root / "data" / directory).mkdir(mode=0o700)


def refuse_existing(root):
    for part in ("cloud.json", "config", "data", ".provision"):
        if os.path.lexists(root / part):
            raise Refused(f"{root} already holds {part}; nothing is overwritten")


def init(root, high, low):
    """New synthetic keys and certificates naming the drops' public addresses.
    All of them are made on this host; `export` and `forget` move the drops'."""
    root = definition.safe_path(root)
    drops = {"high": address(high), "low": address(low)}
    parse_record({"version": 1, "host": "bench", "drops": drops})
    images = definition.parse_images(definition.read_json(root / "images.json"))
    refuse_existing(root)
    appliance = cloud(root, images, drops)
    provision = root / ".provision"
    try:
        provision.mkdir(mode=0o700)
        (provision / "tls").mkdir(mode=0o700)
        definition.transferctl(
            appliance, [definition.Mount(".provision", "/provision")], "dev", "init", "--out",
            "/provision/deployment", "--max-package-size", str(definition.DEFAULT_LIMIT))
        definition.certificates(NAME, provision / "tls", drops)
        definition.distribute(provision, root / "config")
        make_data(root)
        shutil.rmtree(provision)
        definition.check_configuration(appliance)
        definition.write_new(root / "cloud.json", encode_record("bench", drops))
    except BaseException:
        for part in (provision, root / "config", root / "data"):
            shutil.rmtree(part, ignore_errors=True)
        raise


def host_files(host):
    return ["cloud.json", "images.json",
            *(f"config/{role}/{name}" for role in ROLES[host] for name in definition.CONFIG[role])]


def export(root, host, out):
    """Writes a drop host's own files as a tar stream. It holds private keys:
    pipe it to that host and nowhere else."""
    here, appliance = load(root)
    if here != "bench" or host not in IMAGES:
        raise Refused("only the bench exports, and only for a drop host")
    drops = {side: appliance.networks[side].drop for side in definition.SIDES}
    contents = []
    for name in host_files(host):
        data = encode_record(host, drops) if name == "cloud.json" else (appliance.root / name).read_bytes()
        contents.append((name, data))
    with tarfile.open(fileobj=out, mode="w|") as archive:
        for name, data in contents:
            member = tarfile.TarInfo(name)
            member.size, member.mode = len(data), 0o600
            archive.addfile(member, io.BytesIO(data))


def read_export(host, stream):
    """The files of an export: exactly the expected names, each a small regular
    file, each once. Nothing is written until all of them have been judged."""
    wanted = set(host_files(host))
    found = {}
    try:
        with tarfile.open(fileobj=stream, mode="r|") as archive:
            for member in archive:
                if member.name not in wanted or member.name in found:
                    raise Refused("the export holds a file that is not expected, or one twice")
                if not member.isreg() or not 0 <= member.size <= FILE_LIMIT:
                    raise Refused(f"{member.name} in the export is not a small regular file")
                data = archive.extractfile(member).read(FILE_LIMIT + 1)
                if len(data) != member.size:
                    raise Refused(f"{member.name} in the export is cut short")
                found[member.name] = data
    except (tarfile.TarError, OSError, EOFError) as exc:
        raise Refused(f"the export cannot be read: {exc}") from exc
    if set(found) != wanted:
        raise Refused("the export lacks a file")
    return found


def import_(root, host, stream):
    root = definition.safe_path(root)
    if host not in IMAGES:
        raise Refused("only a drop host imports")
    refuse_existing(root)
    if os.path.lexists(root / "images.json"):
        raise Refused(f"{root} already holds images.json; nothing is overwritten")
    found = read_export(host, stream)
    try:
        record = json.loads(found["cloud.json"].decode())
        images = json.loads(found["images.json"].decode())
    except (ValueError, RecursionError) as exc:
        raise Refused(f"the export's records cannot be read: {exc}") from exc
    if parse_record(record)[0] != host:
        raise Refused("the export is for another host")
    definition.parse_images(images)
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    (root / "config").mkdir(mode=0o700)
    for role in ROLES[host]:
        (root / "config" / role).mkdir(mode=0o700)
    for name, data in found.items():
        definition.write_new(root / name, data)
    make_data(root)
    check_roles(root, host)


def forget(root):
    """Removes from the bench the files of the drop hosts' roles."""
    host, appliance = load(root)
    if host != "bench":
        raise Refused("only the bench forgets the other hosts' files")
    for other, roles in ROLES.items():
        if other != host:
            for role in roles:
                shutil.rmtree(appliance.root / "config" / role)
    check_roles(appliance.root, host)


def need(appliance, host, name):
    if name not in SERVICES[host]:
        raise Refused(f"{host} does not run {name}")
    check_roles(appliance.root, host)
    definition.check_layout(appliance)


def start_argv(appliance, name):
    argv = definition.podman_argv(appliance, service(appliance, name), name)
    # Left behind if it ends, so that its output can be read.
    argv.remove("--rm")
    # A log that `podman logs` can read whatever the host's default is.
    argv[2:2] = ["--detach", "--log-driver=k8s-file"]
    return argv


def start(root, name):
    """Starts a long-running service. A drop must say it is listening."""
    host, appliance = load(root)
    need(appliance, host, name)
    argv = start_argv(appliance, name)
    definition.podman(*argv[1:])
    container = definition.container_name(appliance, name)
    if name == "clapet":
        state = definition.podman("container", "inspect", "--format", "{{.State.Running}}", container)
        if state.stdout.strip() != b"true":
            raise Refused("clapet is not running")
        return {"started": name}
    follow = subprocess.Popen([definition.PODMAN, "logs", "--follow", container], stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    try:
        line = demo.first_line(follow, name)
    except demo.Failed as exc:
        raise Refused(str(exc)) from exc
    finally:
        follow.kill()
        follow.wait()
        follow.stdout.close()
    side = name.rpartition("-")[2]
    want = {"ready": True, "address": f"{appliance.networks[side].drop}:{PORT}"}
    if line != want:
        raise Refused(f"{name} answered {line}, want {want}")
    return {"started": name}


def put(root, path, data):
    _, appliance = load(root)
    if not PUT.fullmatch(path):
        raise Refused("that file is not one the run puts")
    if len(data) > FILE_LIMIT:
        raise Refused("the file is too large")
    target = appliance.root / "data" / path
    temporary = target.with_name(target.name + ".tmp")
    definition.write_new(temporary, data)
    os.rename(temporary, target)


def carry(root, side):
    """A person's part: the signed authorization goes from CONTROL to SOURCE.
    Nothing is printed or scanned."""
    _, appliance = load(root)
    if side not in definition.SIDES:
        raise Refused("carry takes high or low")
    data = (appliance.root / f"data/control-exchange/{side}.auth").read_bytes()
    definition.write_new(appliance.root / f"data/source-inbox/{side}.auth", data)


def awaited(appliance, what, side, transfer_id):
    if side not in definition.SIDES or not UUID.fullmatch(transfer_id):
        raise Refused("wait takes high or low and a transfer id")
    places = {"sent": f"data/cds-ingress/route-{side}/sent", "spool": f"data/{side}-side/spool"}
    if what not in places:
        raise Refused("wait takes sent or spool")
    return appliance.root / places[what] / f"{transfer_id}.pkg"


def parser():
    top = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter,
                                  allow_abbrev=False)
    commands = top.add_subparsers(dest="command", required=True)

    def command(name):
        one = commands.add_parser(name, allow_abbrev=False)
        one.add_argument("--root", required=True)
        return one

    one = command("init")
    one.add_argument("--high", required=True)
    one.add_argument("--low", required=True)
    for name in ("export", "import", "images"):
        command(name).add_argument("--host", required=True, choices=tuple(IMAGES))
    command("forget")
    command("check-images")
    command("start").add_argument("service", choices=STARTED)
    command("run").add_argument("service", choices=RUN_ONCE)
    for program in ("control", "source"):
        command(program).add_argument("arguments", nargs=argparse.REMAINDER)
    command("put").add_argument("path")
    command("carry").add_argument("side")
    one = command("wait")
    for name in ("what", "side", "transfer_id"):
        one.add_argument(name)
    return top


def main(argv=None):
    args = parser().parse_args(argv)
    try:
        if args.command == "init":
            init(args.root, args.high, args.low)
        elif args.command == "export":
            export(args.root, args.host, sys.stdout.buffer)
        elif args.command == "import":
            import_(args.root, args.host, sys.stdin.buffer)
        elif args.command == "forget":
            forget(args.root)
        elif args.command == "images":
            _, appliance = load(args.root)
            for image in IMAGES[args.host]:
                print(appliance.images[image])
        elif args.command == "check-images":
            host, appliance = load(args.root)
            for image in IMAGES.get(host, ()):
                if definition.podman("image", "exists", appliance.images[image], check=False).returncode != 0:
                    raise Refused(f"the {image} image the bench built is not here under its ID")
        elif args.command == "start":
            print(json.dumps(start(args.root, args.service)))
        elif args.command in ("run", "control", "source"):
            host, appliance = load(args.root)
            if args.command == "run":
                need(appliance, host, args.service)
                spec, name = service(appliance, args.service), args.service
            else:
                if host != "bench":
                    raise Refused("CONTROL and SOURCE are on the bench")
                check_roles(appliance.root, host)
                definition.check_layout(appliance)
                spec, name = definition.operator(args.command, args.arguments), args.command
            command = definition.podman_argv(appliance, spec, name)
            os.execvp(command[0], command)
        elif args.command == "put":
            put(args.root, args.path, sys.stdin.buffer.read(FILE_LIMIT + 1))
        elif args.command == "carry":
            carry(args.root, args.side)
        else:
            _, appliance = load(args.root)
            demo.wait_for_file(awaited(appliance, args.what, args.side, args.transfer_id))
    except (Refused, demo.Failed, OSError) as exc:
        print(f"node: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
