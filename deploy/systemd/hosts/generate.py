#!/usr/bin/env python3
"""Writes the systemd user units of one host of a topology (PROVISIONAL).

    generate.py --topology FILE --host NAME --root DIR --out DIR

It writes into --out the units of the services whose roles the topology places
on that host, and one target, stp.target, that wants those that start by
themselves. It overwrites nothing. It starts nothing and calls neither podman
nor systemctl.

The units are those of ../ (the single host's), with this checkout's appliance.py,
--root and the topology's name in them, and without what names a unit of another
host. Which services a host has is appliance.py's table. No address is written:
appliance.py reads them from the appliance that `init` made under --root.

Exit status: 0, or 2 for anything refused or failed.
"""
import argparse
import os
import pathlib
import re
import sys

HERE = pathlib.Path(__file__).resolve().parent
TEMPLATES = HERE.parent
sys.path.insert(0, str(HERE.parents[1] / "podman"))
import appliance  # noqa: E402

# The units that start a service by themselves, where they are not the service's
# own unit. control-sync is in neither: a person starts it.
STARTED_BY = {
    "gateway-high": ("path", "timer"), "gateway-low": ("path", "timer"), "promotion": ("path", "timer"),
}
BY_A_PERSON = ("control-sync",)
NETWORKS = "stp-networks.service"
# The lines of a unit that name other units.
RELATIONS = re.compile(r"(After|Before|Requires|Wants)=(.*)")


def selection(host):
    """(the unit files of this host but the target, the units the target wants)"""
    files, wanted = [], []
    if appliance.host_sides(host):
        files.append(NETWORKS)
    for service in appliance.SERVICES:
        if appliance.ROLE_OF[service] not in host.roles:
            continue
        files.append(f"stp-{service}.service")
        starters = [f"stp-{service}.{kind}" for kind in STARTED_BY.get(service, ())]
        files += starters
        if service not in BY_A_PERSON:
            wanted += starters or [f"stp-{service}.service"]
    return files, wanted


def without_absent(text, present):
    """The unit's text with no name of a unit of this repository that is not
    among those written."""
    lines = []
    for line in text.splitlines():
        found = RELATIONS.fullmatch(line)
        if found:
            names = [n for n in found[2].split() if not n.startswith("stp-") or n in present]
            if not names:
                continue
            line = f"{found[1]}={' '.join(names)}"
        lines.append(line)
    return "\n".join(lines) + "\n"


def target(topology, host, wanted):
    lines = [
        "# The roles of one host of a topology (deploy/systemd/hosts/README.md). CONTROL's",
        "# and SOURCE's commands, and control-sync, are a person's to start.",
        "[Unit]",
        f"Description=Secure transfer platform: {topology.name}, host {host.name}",
        *(f"Wants={unit}" for unit in wanted),
        "",
        "[Install]",
        "WantedBy=default.target",
    ]
    return "\n".join(lines) + "\n"


def units(topology_path, host_name, root):
    """The files to write, by name."""
    topology = appliance.load_topology(topology_path)
    host = appliance.place(topology, host_name).host
    root = appliance.safe_path(root)
    program = appliance.safe_path(appliance.HERE / "appliance.py")
    files, wanted = selection(host)
    made = {}
    for name in files:
        text = (TEMPLATES / name).read_text()
        text = text.replace("@APPLIANCE@", str(program)).replace("@ROOT@", str(root))
        text = text.replace("@NAME@", topology.name)
        # A host of a topology has the networks of its own drop sides only.
        text = text.replace("the appliance's two networks", "the appliance's networks")
        text = without_absent(text, files)
        if re.search(r"@[A-Z]+@", text):
            raise appliance.Refused(f"{name} holds a placeholder that is not known")
        made[name] = text
    made["stp.target"] = target(topology, host, wanted)
    return made


def write(made, out):
    out = pathlib.Path(out)
    out.mkdir(parents=True, exist_ok=True)
    if any(os.path.lexists(out / name) for name in made):
        raise appliance.Refused(f"{out} already holds a unit of this name; nothing is overwritten")
    for name, text in made.items():
        appliance.write_new(out / name, text.encode(), 0o644)


def main(argv=None):
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter, allow_abbrev=False)
    for flag in ("--topology", "--host", "--root", "--out"):
        parser.add_argument(flag, required=True)
    args = parser.parse_args(argv)
    try:
        write(units(args.topology, args.host, args.root), args.out)
    except (appliance.Refused, OSError) as exc:
        print(f"generate: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
