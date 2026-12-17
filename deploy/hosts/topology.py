#!/usr/bin/env python3
"""Loads and validates a topology file (docs/MULTIHOST.md, PROVISIONAL).

    topology.py [--default | FILE | -]

prints what the file says of each host as one JSON object, for the programs
that are not written in Python. "-" reads the file from standard input, and
--default is schemas/topology/single-host.json. Exit status: 0, or 2 for a file
that is refused.

A file is read once and judged as a whole: by the schema, then by the rules of
section 4 of docs/MULTIHOST.md. Nothing is filled in, and no member is skipped.
Needs Python 3.11 or newer and nothing outside its standard library.
"""
import dataclasses
import hashlib
import ipaddress
import json
import pathlib
import re
import sys

REPO = pathlib.Path(__file__).resolve().parents[2]
SCHEMA = REPO / "schemas" / "topology" / "topology.schema.json"
DEFAULT = REPO / "schemas" / "topology" / "single-host.json"

MAX_BYTES = 65536

DROP_ROLES = ("HIGH-DROP", "LOW-DROP")

# The configuration directories of appliance.py that each role is given
# (docs/MULTIHOST.md section 1).
DIRECTORIES = {
    "CONTROL": ("control", "control-issue", "control-sync"),
    "SOURCE": ("source", "source-send", "source-retry"),
    "CDS": (),
    "HIGH-GATEWAY": ("gateway-high",),
    "LOW-GATEWAY": ("gateway-low",),
    "HIGH-DROP": ("drop-high",),
    "LOW-DROP": ("drop-low", "promotion"),
}
# No role's: no service uses it. The host of a deployment of one host keeps it,
# for the demonstration (docs/MULTIHOST.md section 5).
UNUSED_DIRECTORY = "management-low"

# The names of the drops' certificates (docs/ACCEPTANCE.md section 5.1).
DROP_NAMES = {"HIGH-DROP": "high-drop.synthetic.invalid", "LOW-DROP": "low-drop.synthetic.invalid"}


class Refused(Exception):
    """The file is not a topology, and nothing of it is used."""


@dataclasses.dataclass(frozen=True)
class Endpoint:
    host: str
    port: int


@dataclasses.dataclass(frozen=True)
class Drop:
    listen: Endpoint  # where the drop's host accepts connections
    peer: Endpoint    # what a client's URL holds


@dataclasses.dataclass(frozen=True)
class Role:
    name: str
    host: str
    # None for a role that accepts no connection, and for a drop of a file with
    # no drops member, whose address is that of its own network.
    listen: Endpoint | None
    # For each drop that this role connects to, the address it connects to:
    # None where the file has no drops member.
    peers: tuple  # of (drop role, Endpoint | None)


@dataclasses.dataclass(frozen=True)
class Host:
    name: str
    roles: tuple
    clock_source: str
    directories: tuple


@dataclasses.dataclass(frozen=True)
class Topology:
    name: str
    hosts: tuple
    roles: dict   # role name to Role
    drops: dict   # drop role to Drop; empty where the file has none
    sha256: str   # of the file's bytes


# ------------------------------------------------------------------ JSON


def _no_constant(text):
    raise Refused(f"{text} is not JSON")


def _once(pairs):
    keys = [key for key, _ in pairs]
    if len(keys) != len(set(keys)):
        raise Refused("the file names a member twice")
    return dict(pairs)


def _parse(data):
    return json.loads(data.decode("utf-8"), object_pairs_hook=_once, parse_constant=_no_constant)


# ---------------------------------------------------------------- schema

# The keywords of JSON Schema that the check below applies, and those that say
# nothing to check. A schema with any other is refused, so that a rule added to
# the schema is never passed over.
_ANNOTATIONS = {"$schema", "$defs", "title", "description"}
_APPLIED = {
    "$ref", "type", "const", "enum", "pattern", "minLength", "maxLength", "minimum", "maximum",
    "required", "properties", "additionalProperties", "items", "minItems", "maxItems", "uniqueItems",
    "contains", "minContains", "maxContains", "allOf", "if", "then",
}
_TYPES = {"object": dict, "array": list, "string": str, "integer": int}


def _check_schema(schema):
    """Refuses a schema that holds what _matches does not apply."""
    if not isinstance(schema, dict):
        raise Refused("the schema holds a subschema that is not an object")
    unknown = set(schema) - _APPLIED - _ANNOTATIONS
    if unknown:
        raise Refused(f"the schema uses {sorted(unknown)}, which this loader does not apply")
    if "type" in schema and schema["type"] not in _TYPES:
        raise Refused("the schema names a type that this loader does not apply")
    if schema.get("additionalProperties", False) is not False:
        raise Refused("this loader applies additionalProperties only as false")
    for key in ("properties", "$defs"):
        for sub in schema.get(key, {}).values():
            _check_schema(sub)
    for sub in schema.get("allOf", []):
        _check_schema(sub)
    for key in ("items", "contains", "if", "then"):
        if key in schema:
            _check_schema(schema[key])


def _key(value):
    """One text for one JSON value: true is not 1, and member order is nothing."""
    return json.dumps(value, sort_keys=True)


def _matches(value, schema, root, where="the file"):
    """Raises Refused unless value is as schema says."""
    def refuse(why):
        raise Refused(f"{where} {why}")

    if "$ref" in schema:
        prefix = "#/$defs/"
        ref = schema["$ref"]
        if not ref.startswith(prefix) or ref[len(prefix):] not in root.get("$defs", {}):
            raise Refused(f"the schema refers to {ref}, which it does not define")
        _matches(value, root["$defs"][ref[len(prefix):]], root, where)
    # type(), not isinstance(): true is not an integer.
    if "type" in schema and type(value) is not _TYPES[schema["type"]]:
        refuse(f"is not of type {schema['type']}")
    if "const" in schema and _key(value) != _key(schema["const"]):
        refuse(f"is not {_key(schema['const'])}")
    if "enum" in schema and _key(value) not in [_key(item) for item in schema["enum"]]:
        refuse("is none of the values allowed there")
    if isinstance(value, str):
        # Against the whole string, as the schema says.
        if "pattern" in schema and not re.fullmatch(schema["pattern"], value):
            refuse("is not in the form asked there")
        if not schema.get("minLength", 0) <= len(value) <= schema.get("maxLength", len(value)):
            refuse("is too short or too long")
    if type(value) is int:
        if not schema.get("minimum", value) <= value <= schema.get("maximum", value):
            refuse("is out of range")
    if isinstance(value, dict):
        for name in schema.get("required", []):
            if name not in value:
                refuse(f"has no member {name}")
        properties = schema.get("properties", {})
        for name, member in value.items():
            if name in properties:
                _matches(member, properties[name], root, f"{where}.{name}")
            elif "additionalProperties" in schema:
                refuse(f"has an unknown member {name!r}")
    if isinstance(value, list):
        if not schema.get("minItems", 0) <= len(value) <= schema.get("maxItems", len(value)):
            refuse("has too few or too many entries")
        if schema.get("uniqueItems") and len({_key(item) for item in value}) != len(value):
            refuse("holds an entry twice")
        if "items" in schema:
            for index, item in enumerate(value):
                _matches(item, schema["items"], root, f"{where}[{index}]")
        if "contains" in schema:
            found = sum(_holds(item, schema["contains"], root) for item in value)
            if not schema.get("minContains", 1) <= found <= schema.get("maxContains", len(value)):
                refuse(f"does not hold what it must: {_key(schema['contains'])}, found {found} times")
    for sub in schema.get("allOf", []):
        _matches(value, sub, root, where)
    if "if" in schema and "then" in schema and _holds(value, schema["if"], root):
        _matches(value, schema["then"], root, where)


def _holds(value, schema, root):
    try:
        _matches(value, schema, root)
    except Refused:
        return False
    return True


# ----------------------------------------------------------------- rules


def _check_listen_address(address, where):
    ip = ipaddress.IPv4Address(address)
    # The broadcast address is one of the reserved ones.
    if ip.is_multicast or ip.is_reserved or ip.is_link_local or ip.is_unspecified:
        raise Refused(f"{where} is a multicast, broadcast, reserved or link-local address")


def _check_rules(value, schema):
    """Section 4 of docs/MULTIHOST.md: what the schema cannot say."""
    names = [host["name"] for host in value["hosts"]]
    if len(names) != len(set(names)):
        raise Refused("two hosts have one name")
    drops = value.get("drops")
    if drops is None:
        return
    host_of = {role: host["name"] for host in value["hosts"] for role in host["roles"]}
    for role, other in zip(DROP_ROLES, reversed(DROP_ROLES)):
        _check_listen_address(drops[role]["listen"]["address"], f"{role}'s listen address")
        peer = drops[role]["peer"]["host"]
        if re.fullmatch(r"[0-9.]+", peer):
            if not re.fullmatch(schema["$defs"]["ipv4"]["pattern"], peer):
                raise Refused(f"{role}'s peer host is numbers and dots and no IPv4 address")
            _check_listen_address(peer, f"{role}'s peer host")
        elif re.fullmatch(r"[0-9]+", peer.rpartition(".")[2]):
            # internal/crypto/mtls takes such a name for a mistyped address and
            # refuses the URL, so no client could ever use it.
            raise Refused(f"{role}'s peer host ends in a number and is no IPv4 address")
        if peer == DROP_NAMES[other]:
            raise Refused(f"{role}'s peer host is the name of {other}")
    if len(value["hosts"]) > 1:
        for host in value["hosts"]:
            if set(host["roles"]) & set(DROP_ROLES) and len(host["roles"]) > 1:
                raise Refused(f"host {host['name']} holds a drop and another role")
    high, low = (drops[role] for role in DROP_ROLES)
    if high["listen"]["address"] == low["listen"]["address"]:
        if high["listen"]["port"] == low["listen"]["port"]:
            raise Refused("the two drops have one listen address and port")
        if host_of["HIGH-DROP"] != host_of["LOW-DROP"]:
            raise Refused("the two drops are on two hosts and have one listen address")
    if high["peer"] == low["peer"]:
        raise Refused("the two drops have one peer host and port")
    for role, other in zip(DROP_ROLES, reversed(DROP_ROLES)):
        peer, mine, theirs = drops[role]["peer"], drops[role]["listen"], drops[other]["listen"]
        # Two drops may share an address and differ in port (one host): then
        # only the other's whole endpoint is the other's.
        if peer["host"] == theirs["address"] and (
                mine["address"] != theirs["address"] or peer["port"] == theirs["port"]):
            raise Refused(f"{role}'s peer host is the listen address of {other}: the drops are swapped")
    if len(value["hosts"]) > 1:
        for role in DROP_ROLES:
            peer = drops[role]["peer"]["host"]
            if peer == "localhost" or peer.endswith(".localhost") or re.fullmatch(r"127\.[0-9.]+", peer):
                raise Refused(f"{role}'s peer host is a loopback name or address, and the file has more than one host")


# ------------------------------------------------------------------ load


def _directories(roles, single):
    found = tuple(name for role in roles for name in DIRECTORIES[role])
    return (*found, UNUSED_DIRECTORY) if single else found


def _build(value, digest):
    drops = {
        role: Drop(Endpoint(drop["listen"]["address"], drop["listen"]["port"]),
                   Endpoint(drop["peer"]["host"], drop["peer"]["port"]))
        for role, drop in value.get("drops", {}).items()
    }
    single = len(value["hosts"]) == 1
    hosts, roles = [], {}
    for entry in value["hosts"]:
        names = tuple(name for name in DIRECTORIES if name in entry["roles"])
        hosts.append(Host(entry["name"], names, entry["clock_source"], _directories(names, single)))
        for name in names:
            peers = tuple(
                (one["drop"], drops[one["drop"]].peer if drops else None)
                for one in value["connections"] if one["client"] == name)
            listen = drops[name].listen if name in drops else None
            roles[name] = Role(name, entry["name"], listen, peers)
    return Topology(value["name"], tuple(hosts), roles, drops, digest)


def parse(data):
    """The topology that the bytes of a file say, or Refused."""
    if len(data) > MAX_BYTES:
        raise Refused(f"the file is larger than {MAX_BYTES} bytes")
    try:
        value = _parse(data)
        schema = _parse(SCHEMA.read_bytes())
        _check_schema(schema)
        _matches(value, schema, schema)
        _check_rules(value, schema)
    except (OSError, ValueError, RecursionError) as exc:
        raise Refused(f"cannot read a topology: {exc}") from exc
    return _build(value, hashlib.sha256(data).hexdigest())


def load(path=DEFAULT):
    """The topology of the file at path, which is read once, or Refused. With no
    path it is the single host of schemas/topology/single-host.json."""
    try:
        with open(path, "rb") as file:
            data = file.read(MAX_BYTES + 1)
    except OSError as exc:
        raise Refused(f"cannot read {path}: {exc}") from exc
    return parse(data)


def describe(topology):
    """What main prints: plain values only."""
    return {
        "name": topology.name,
        "topology_sha256": topology.sha256,
        "hosts": [{"name": host.name, "roles": list(host.roles), "directories": list(host.directories)}
                  for host in topology.hosts],
        "drops": {role: dataclasses.asdict(drop) for role, drop in topology.drops.items()},
    }


def main(arguments):
    if len(arguments) != 1:
        print(__doc__, file=sys.stderr)
        return 2
    try:
        if arguments[0] == "--default":
            topology = load()
        elif arguments[0] == "-":
            topology = parse(sys.stdin.buffer.read(MAX_BYTES + 1))
        else:
            topology = load(arguments[0])
    except Refused as exc:
        print(f"topology: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(describe(topology), sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
