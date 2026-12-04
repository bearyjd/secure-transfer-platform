#!/usr/bin/env python3
"""The account as it is before a run and after it. Reads, and writes nothing to the account.

    inventory.py list --environment NAME
    inventory.py before --environment NAME --run ID --expires-at TIME --region SLUG
                        --expected-default-vpc ID [--expected-droplets N] --out FILE
    inventory.py after --before FILE --out FILE [--tolerate-run-tags]

list     prints the ids and names of the account's droplets, VPCs, firewalls, SSH
         keys and tags.
before   refuses (status 1, nothing written) unless the token sees exactly one
         default VPC in the region and it is the expected one, no more droplets
         are listed than expected, and nothing of any other run of this
         environment is listed. Otherwise it writes the inventory to FILE.
after    lists the account again, writes it to --out and compares it with the
         inventory of --before. A run that is destroyed leaves the account as it
         was, except for the shared tag stp-env:NAME, which stays by design, and,
         with --tolerate-run-tags, the run's own two tags, which only
         leftovers.py removes. Any other difference, in either direction, is
         reported as ACCOUNT CHANGED, with how to list the account and the exact
         command that compares again. Nothing is ever repaired here.

Reads the token from DIGITALOCEAN_TOKEN and from nowhere else.

Exit status: 0 yes, 1 refused, different or could not be established, 2 refused
to start.
"""
import argparse
import json
import os
import pathlib
import re
import shlex
import sys
import urllib.parse

# Run with python3 -I, which leaves the script's own directory off the path.
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import account  # noqa: E402
import reaper  # noqa: E402

API = f"https://{reaper.API_HOST}/v2"
EXPIRES = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")
REGION = re.compile(r"[a-z]{3}[0-9]")
RUN_ID = account.ARGUMENT["none-left"]
VPC_ID = account.ARGUMENT["same-account"]
VERSION = 1
# What is listed apart from tags and droplets: kind, path, name of the reply's member.
NAMED = (("vpc", "vpcs"), ("firewall", "firewalls"), ("ssh_key", "account/keys"))
KINDS = ("droplet", "vpc", "firewall", "ssh_key")
LIST_COMMAND = "python3 -I deploy/digitalocean/inventory.py list --environment {environment}"
AFTER_COMMAND = "python3 -I deploy/digitalocean/inventory.py after --before {before} --out {out}"


class Refused(Exception):
    pass


def _text(value):
    if not isinstance(value, str):
        raise TypeError("not text")
    return value


def _vpc(item):
    vpc_id, region, default = _text(item["id"]), _text(item["region"]), item["default"]
    if type(default) is not bool:
        raise TypeError("not a bool")
    return {"id": vpc_id, "name": _text(item["name"]), "region": region, "default": default}


def _firewall(item):
    return {"id": _text(item["id"]), "name": _text(item["name"])}


def _ssh_key(item):
    key = item["id"]
    if type(key) is not int:
        raise TypeError("not a number")
    return {"id": str(key), "name": _text(item["name"])}


def _tag(item):
    return _text(item["name"])


def snapshot(api):
    """Everything that is listed: {"droplets": [...], "vpcs": [...], ...}."""
    query = urllib.parse.urlencode({"per_page": reaper.PAGE_SIZE})

    def pages(path, what, parse):
        return api.pages(f"{API}/{path}?{query}", what, parse)

    droplets = pages("droplets", "droplet", reaper._droplet)
    found = {
        "droplets": sorted(({"id": str(d.id), "name": d.name, "tags": sorted(d.tags)}
                            for d in droplets), key=lambda d: int(d["id"])),
        "vpcs": pages("vpcs", "vpc", _vpc),
        "firewalls": pages("firewalls", "firewall", _firewall),
        "ssh_keys": pages("account/keys", "ssh_key", _ssh_key),
        "tags": sorted(set(pages("tags", "tag", _tag))),
    }
    for kind in ("vpcs", "firewalls", "ssh_keys"):
        found[kind].sort(key=lambda item: item["id"])
    return found


def of_environment_run(name, environment):
    """Whether a name is one that a run of this environment gives its resources."""
    return re.fullmatch(rf"{re.escape(environment)}-[0-9a-f]{{8}}(-.*)?", name) is not None


def other_runs(found, environment):
    """What the listing shows of runs of this environment: [description]."""
    shared = f"stp-env:{environment}"
    left = []
    for droplet in found["droplets"]:
        if of_environment_run(droplet["name"], environment) or shared in droplet["tags"] or any(
                t.startswith(("stp-run:", "stp-expires:")) for t in droplet["tags"]):
            left.append(f"droplet {droplet['id']} {droplet['name']}")
    for kind, member in (("vpc", "vpcs"), ("firewall", "firewalls"), ("ssh_key", "ssh_keys")):
        left += [f"{kind} {item['id']} {item['name']}" for item in found[member]
                 if of_environment_run(item["name"], environment)]
    for name in found["tags"]:
        node = name.startswith("stp-node:") and of_environment_run(name.partition(":")[2],
                                                                  environment)
        if node or name.startswith(("stp-run:", "stp-expires:")):
            left.append(f"tag {name}")
    return left


def _label(kind, item):
    return f"{kind} {item['id']} {item['name']}" if kind != "tag" else f"tag {item}"


def _entries(found):
    """Every listed thing as {description: (kind, key)}, in one flat set."""
    entries = {}
    for kind, member in (("droplet", "droplets"), ("vpc", "vpcs"), ("firewall", "firewalls"),
                         ("ssh_key", "ssh_keys")):
        for item in found[member]:
            entries[_label(kind, item)] = item["name"]
    for name in found["tags"]:
        entries[_label("tag", name)] = name
    return entries


def check_before(found, args):
    problems = []
    defaults = sorted(v["id"] for v in found["vpcs"] if v["default"] and v["region"] == args.region)
    if not defaults:
        problems.append(f"no default VPC in {args.region} is shown to this token")
    elif defaults != [args.expected_default_vpc]:
        problems.append(f"the default VPC of {args.region} shown to this token is "
                        f"{' '.join(defaults)}, not the expected {args.expected_default_vpc}")
    if len(found["droplets"]) > args.expected_droplets:
        listed = ", ".join(f"{d['id']} {d['name']}" for d in found["droplets"])
        problems.append(f"{len(found['droplets'])} droplet(s) are listed, expected "
                        f"{args.expected_droplets}: {listed}")
    left = other_runs(found, args.environment)
    if left:
        problems.append("resources of another run of this environment are listed: "
                        + "; ".join(left))
    return problems


def differences(before, after, environment, run_id, expires_at, tolerate):
    """[(is_of_this_run, text)] for everything that is not as it was."""
    allowed = {f"tag stp-env:{environment}"}
    if tolerate:
        allowed.add(f"tag stp-run:{run_id}")
        allowed.add("tag stp-expires:" + expires_at.replace("-", "").replace(":", ""))
    old, new = _entries(before), _entries(after)
    own = f"{environment}-{run_id}"
    out = []
    for label in sorted(set(old) - set(new)):
        out.append((False, f"MISSING {label}"))
    for label in sorted(set(new) - set(old)):
        if label in allowed:
            continue
        name = new[label]
        mine = (name == own or name.startswith(f"{own}-") or
                (label.startswith("tag ") and run_id in name))
        out.append((mine, f"ADDED {label}"))
    return out


def load_before(path):
    try:
        data = json.loads(pathlib.Path(path).read_text())
        if data["version"] != VERSION:
            raise ValueError("version")
        for kind in ("environment", "run_id", "expires_at", "region"):
            _text(data[kind])
        for member in ("droplets", "vpcs", "firewalls", "ssh_keys", "tags"):
            if not isinstance(data[member], list):
                raise TypeError(member)
        _entries(data)
        return data
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
        raise Refused(f"cannot read the record from before the run, {path}: "
                      f"{type(exc).__name__}") from None


def write_snapshot(path, data):
    # Mode 0600: it holds names and ids of an account.
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        handle.write(json.dumps(data, indent=2, sort_keys=True) + "\n")


def main(argv=None, environ=None, transport=reaper.https_transport, out=None):
    environ = os.environ if environ is None else environ
    out = sys.stdout if out is None else out
    token = environ.get("DIGITALOCEAN_TOKEN", "")

    def say(text):
        print(reaper.clean(text, token, limit=500), file=out)

    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0], allow_abbrev=False)
    modes = parser.add_subparsers(dest="mode", required=True)
    listing = modes.add_parser("list")
    listing.add_argument("--environment", default="stp-vtest")
    first = modes.add_parser("before")
    for name in ("--environment", "--run", "--expires-at", "--region", "--expected-default-vpc",
                 "--out"):
        first.add_argument(name, required=True)
    first.add_argument("--expected-droplets", type=int, default=0)
    last = modes.add_parser("after")
    for name in ("--before", "--out"):
        last.add_argument(name, required=True)
    last.add_argument("--tolerate-run-tags", action="store_true")
    try:
        args = parser.parse_args(argv)
    except SystemExit:
        say("inventory: refusing: see the usage in deploy/digitalocean/inventory.py")
        return 2
    forms = ((getattr(args, "environment", "stp-vtest"), reaper.ENVIRONMENT),
             (getattr(args, "run", "0a1b2c3d"), RUN_ID),
             (getattr(args, "expires_at", "2000-01-01T00:00:00Z"), EXPIRES),
             (getattr(args, "region", "nyc3"), REGION),
             (getattr(args, "expected_default_vpc", "x"), VPC_ID),
             (str(args.expected_droplets) if args.mode == "before" else "0", re.compile(r"[0-9]{1,4}")))
    if not all(pattern.fullmatch(value) for value, pattern in forms):
        say("inventory: refusing: an argument is not in its form")
        return 2
    if not token or not all(33 <= ord(c) < 127 for c in token):
        say("inventory: refusing: DIGITALOCEAN_TOKEN is not set to a usable value")
        return 2
    api = reaper.Api(transport, token)
    try:
        if args.mode == "list":
            found = snapshot(api)
            for label in _entries(found):
                say(label)
            return 0
        if args.mode == "before":
            found = snapshot(api)
            problems = check_before(found, args)
            if problems:
                say("inventory: REFUSED: nothing was created. The account is not what a run "
                    "expects:")
                for problem in problems:
                    say(f"inventory:   {problem}")
                say("inventory: see deploy/digitalocean/README.md, setup. List the account: "
                    + LIST_COMMAND.format(environment=args.environment))
                return 1
            found.update(version=VERSION, environment=args.environment, run_id=args.run,
                         expires_at=args.expires_at, region=args.region,
                         expected_default_vpc=args.expected_default_vpc,
                         expected_droplets=args.expected_droplets)
            write_snapshot(args.out, found)
            say(f"inventory: before the run: {len(found['droplets'])} droplets, "
                f"{len(found['vpcs'])} VPCs, {len(found['firewalls'])} firewalls, "
                f"{len(found['ssh_keys'])} SSH keys, {len(found['tags'])} tags; saved in {args.out}")
            return 0
        before = load_before(args.before)
        found = snapshot(api)
        found.update(version=VERSION, environment=before["environment"], run_id=before["run_id"],
                     expires_at=before["expires_at"], region=before["region"])
        write_snapshot(args.out, found)
        changes = differences(before, found, before["environment"], before["run_id"],
                              before["expires_at"], args.tolerate_run_tags)
        if not changes:
            say(f"inventory: the account is as it was before run {before['run_id']}; "
                f"saved in {args.out}")
            return 0
        say(f"inventory: ACCOUNT CHANGED: after run {before['run_id']} the account is not as "
            "before it:")
        for mine, text in changes:
            say(f"inventory:   {text}" + ("  (of this run)" if mine else ""))
        say("inventory: Nothing was changed by this check, and nothing will be fixed "
            "automatically. List the account: "
            + LIST_COMMAND.format(environment=before["environment"]))
        again = AFTER_COMMAND.format(before=shlex.quote(args.before), out=shlex.quote(args.out))
        if args.tolerate_run_tags:
            again += " --tolerate-run-tags"
        say(f"inventory: before: {args.before}; after: {args.out}. A listing can lag just "
            "after a destroy. To compare again, with the same token, run:")
        say(again)
        return 1
    except Refused as exc:
        say(f"inventory: ERROR: {exc}")
        return 1
    except (reaper.ReaperError, AttributeError, OSError) as exc:
        say(f"inventory: ERROR: {exc}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
