"""Tests of the topology loader. They read files and start nothing."""
import contextlib
import copy
import hashlib
import io
import ipaddress
import json
import pathlib
import sys
import tempfile
import unittest
from unittest import mock

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
sys.path.insert(0, str(HERE.parent.parent / "podman"))
import appliance  # noqa: E402
import topology  # noqa: E402

EXAMPLES = HERE.parent / "examples"
# The ranges reserved for documentation (RFC 5737).
DOCUMENTATION = tuple(map(ipaddress.IPv4Network, ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")))


def example():
    return json.loads((EXAMPLES / "three-hosts.json").read_bytes())


def encode(value):
    return json.dumps(value).encode()


class DefaultTest(unittest.TestCase):
    """The default is the single host that appliance.py makes today."""

    def setUp(self):
        self.default = topology.load()

    def test_one_host_runs_every_role_and_holds_every_directory(self):
        (host,) = self.default.hosts
        self.assertEqual(set(host.roles), set(topology.DIRECTORIES))
        self.assertEqual(sorted(host.directories), sorted(appliance.CONFIG))
        self.assertEqual(self.default.drops, {})
        self.assertEqual(self.default.name, "stp")

    def test_no_address_is_named(self):
        for role in self.default.roles.values():
            self.assertIsNone(role.listen)
            self.assertTrue(all(address is None for _, address in role.peers))

    def test_the_connections_are_those_of_the_appliance(self):
        networks = {side: appliance.Network(f"x-{side}", "", f"drop-of-{side}") for side in appliance.SIDES}
        made = appliance.Appliance(pathlib.Path("/none"), "x", networks, {})
        side_of = {appliance.drop_url(made, side): f"{side.upper()}-DROP" for side in appliance.SIDES}
        role_of = {"gateway-high": "HIGH-GATEWAY", "gateway-low": "LOW-GATEWAY",
                   "control-sync": "CONTROL", "promotion": "LOW-DROP"}
        connected = set()
        for name in appliance.SERVICES:
            if name == "clapet":
                continue
            spec = appliance.service(made, name)
            connected |= {(role_of[name], side_of[arg]) for arg in spec.args if arg in side_of}
        loaded = {(role.name, drop) for role in self.default.roles.values() for drop, _ in role.peers}
        self.assertEqual(loaded, connected)

    def test_the_drop_names_and_directories_are_those_of_the_appliance(self):
        self.assertEqual(topology.DROP_NAMES,
                         {f"{side.upper()}-DROP": name for side, name in appliance.DROP_NAMES.items()})


class ExampleTest(unittest.TestCase):
    def test_every_example_loads(self):
        found = sorted(EXAMPLES.glob("*.json"))
        self.assertTrue(found)
        for path in found:
            topology.load(path)

    def test_the_three_hosts(self):
        loaded = topology.load(EXAMPLES / "three-hosts.json")
        self.assertEqual([host.name for host in loaded.hosts],
                         ["transfer-example", "high-drop-example", "low-drop-example"])
        high = topology.Endpoint("192.0.2.10", 8443)
        low = topology.Endpoint("low-host.synthetic.invalid", 8443)
        self.assertEqual(loaded.roles["HIGH-GATEWAY"].peers, (("HIGH-DROP", high),))
        self.assertEqual(loaded.roles["LOW-GATEWAY"].peers, (("LOW-DROP", low),))
        self.assertEqual(loaded.roles["CONTROL"].peers, (("HIGH-DROP", high),))
        self.assertEqual(loaded.roles["LOW-DROP"].peers, (("HIGH-DROP", high),))
        self.assertEqual(loaded.roles["HIGH-DROP"].peers, ())
        self.assertEqual(loaded.roles["HIGH-DROP"].listen, high)
        self.assertEqual(loaded.roles["LOW-DROP"].listen, topology.Endpoint("198.51.100.10", 8443))
        self.assertIsNone(loaded.roles["SOURCE"].listen)
        self.assertEqual(loaded.roles["SOURCE"].host, "transfer-example")
        directories = [name for host in loaded.hosts for name in host.directories]
        self.assertEqual(sorted(directories), sorted(set(appliance.CONFIG) - {"management-low"}))

    def test_only_documentation_addresses_and_synthetic_names(self):
        for path in EXAMPLES.glob("*.json"):
            loaded = topology.load(path)
            for drop in loaded.drops.values():
                for host in (drop.listen.host, drop.peer.host):
                    if host.endswith(".synthetic.invalid"):
                        continue
                    address = ipaddress.IPv4Address(host)
                    self.assertTrue(any(address in network for network in DOCUMENTATION), host)
            for host in loaded.hosts:
                self.assertTrue(host.name.endswith("-example"), host.name)

    def test_the_digest_is_of_the_bytes(self):
        data = (EXAMPLES / "three-hosts.json").read_bytes()
        self.assertEqual(topology.parse(data).sha256, hashlib.sha256(data).hexdigest())


class RefusedTest(unittest.TestCase):
    def refused(self, data, because):
        with self.assertRaisesRegex(topology.Refused, because):
            topology.parse(data)

    def changed(self, change, because):
        value = example()
        change(value)
        self.refused(encode(value), because)

    def test_bytes_that_are_no_single_json_object(self):
        good = encode(example())
        for data, because in (
                (b"", "cannot read"), (b"\xff", "cannot read"), (good + b"{}", "cannot read"),
                (b"[1]", "not of type object"), (b"null", "not of type object"),
                (b'{"version": NaN}', "not JSON"), (b"[" * 30000 + b"]" * 30000, "cannot read|not of type"),
                (good.replace(b'"version": 1', b'"version": 1, "version": 1'), "twice"),
                (good.replace(b'"port": 8443', b'"port": 8443, "port": 8443', 1), "twice"),
                (good + b" " * topology.MAX_BYTES, "larger")):
            with self.subTest(data=data[:40]):
                self.refused(data, because)

    def test_a_file_of_the_largest_size_is_read(self):
        good = encode(example())
        topology.parse(good + b" " * (topology.MAX_BYTES - len(good)))

    def test_unknown_members_and_versions(self):
        for change, because in (
                (lambda v: v.update(version=2), "version is not 1"),
                (lambda v: v.update(version=True), "version is not 1"),
                (lambda v: v.update(version=1.0), "version is not 1"),
                (lambda v: v.update(extra=1), "unknown member"),
                (lambda v: v["hosts"][0].update(interface="x"), "unknown member"),
                (lambda v: v["drops"]["HIGH-DROP"]["listen"].update(interface="x"), "unknown member"),
                (lambda v: v.pop("connections"), "no member connections"),
                (lambda v: v.update(name="Stp"), "form"),
                (lambda v: v.update(name="stp\n"), "form"),
                (lambda v: v["hosts"][0].update(clock_source=""), "form|short")):
            with self.subTest(because=because):
                self.changed(change, because)

    def test_roles(self):
        cases = {
            "a duplicate role on one host": (lambda v: v["hosts"][1]["roles"].append("HIGH-DROP"), "twice"),
            "a role on two hosts": (lambda v: v["hosts"][2]["roles"].append("HIGH-DROP"), "found 2 times"),
            "an unknown role": (lambda v: v["hosts"][0]["roles"].append("OPENER"), "none of the values"),
            "a role left out": (lambda v: v["hosts"][0]["roles"].remove("CONTROL"), "found 0 times"),
            "clapet apart from SOURCE": (lambda v: (v["hosts"][0]["roles"].remove("CDS"),
                                                    v["hosts"][1]["roles"].append("CDS")), "does not hold"),
            "a gateway apart from clapet": (lambda v: (v["hosts"][0]["roles"].remove("HIGH-GATEWAY"),
                                                       v["hosts"][1]["roles"].append("HIGH-GATEWAY")),
                                            "does not hold"),
            "two hosts of one name": (lambda v: v["hosts"][2].update(name="high-drop-example"), "one name"),
        }
        for name, (change, because) in cases.items():
            with self.subTest(name):
                self.changed(change, because)

    def test_connections(self):
        def point(client, drop):
            def change(value):
                for one in value["connections"]:
                    if one["client"] == client:
                        one["drop"] = drop
            return change

        for client, drop in (("HIGH-GATEWAY", "LOW-DROP"), ("LOW-GATEWAY", "HIGH-DROP"),
                             ("CONTROL", "LOW-DROP")):
            with self.subTest(client=client, drop=drop):
                self.changed(point(client, drop), "none of the values")
        self.changed(lambda v: v["connections"].pop(), "too few")
        self.changed(lambda v: v["connections"].__setitem__(1, dict(v["connections"][0])), "twice")

    def test_more_than_one_host_needs_drops(self):
        self.changed(lambda v: v.pop("drops"), "no member drops")
        self.changed(lambda v: v["drops"].pop("LOW-DROP"), "no member LOW-DROP")

    def test_addresses(self):
        def set_to(role, part, key, content):
            return lambda v: v["drops"][role][part].update({key: content})

        cases = [
            (set_to("HIGH-DROP", "listen", "address", address), "multicast|form")
            for address in ("224.0.0.1", "255.255.255.255", "240.0.0.1", "169.254.1.1", "0.0.0.0")
        ] + [
            (set_to("HIGH-DROP", "listen", "address", "drop.synthetic.invalid"), "form"),
            (set_to("HIGH-DROP", "listen", "port", 443), "out of range"),
            (set_to("HIGH-DROP", "peer", "port", 65536), "out of range"),
            (set_to("HIGH-DROP", "peer", "port", True), "not of type"),
            (set_to("HIGH-DROP", "peer", "host", "224.0.0.1"), "multicast"),
            (set_to("HIGH-DROP", "peer", "host", "192.0.2"), "no IPv4 address"),
            (set_to("HIGH-DROP", "peer", "host", "192.0.2.999"), "no IPv4 address"),
            (set_to("HIGH-DROP", "peer", "host", "host.5"), "ends in a number"),
            (set_to("HIGH-DROP", "peer", "host", "*.synthetic.invalid"), "form"),
            (set_to("HIGH-DROP", "peer", "host", "low-drop.synthetic.invalid"), "name of LOW-DROP"),
            (set_to("LOW-DROP", "peer", "host", "high-drop.synthetic.invalid"), "name of HIGH-DROP"),
            (set_to("LOW-DROP", "listen", "address", "192.0.2.10"), "one listen address"),
            (set_to("LOW-DROP", "peer", "host", "192.0.2.10"), "one peer host"),
        ]
        for index, (change, because) in enumerate(cases):
            with self.subTest(index=index, because=because):
                self.changed(change, because)

    def test_peers_swapped_between_the_drops_are_refused(self):
        # Each drop's peer is the other's listen address, on any port.
        value = example()
        value["drops"]["HIGH-DROP"]["peer"], value["drops"]["LOW-DROP"]["peer"] = (
            {"host": "198.51.100.10", "port": 8443}, {"host": "192.0.2.10", "port": 8443})
        self.refused(encode(value), "the drops are swapped")
        for role, other in (("LOW-DROP", "HIGH-DROP"), ("HIGH-DROP", "LOW-DROP")):
            with self.subTest(role=role):
                value = example()
                value["drops"][role]["peer"] = {"host": value["drops"][other]["listen"]["address"], "port": 9443}
                self.refused(encode(value), f"listen address of {other}")
        # One host, one address, two ports: a peer on the address is not swapped
        # unless it is the other's port.
        value = example()
        value["hosts"] = [{"name": "only", "roles": [r for h in value["hosts"] for r in h["roles"]],
                           "clock_source": value["hosts"][0]["clock_source"]}]
        value["drops"]["LOW-DROP"]["listen"] = {"address": "192.0.2.10", "port": 8444}
        value["drops"]["LOW-DROP"]["peer"] = {"host": "192.0.2.10", "port": 8444}
        value["drops"]["HIGH-DROP"]["peer"] = {"host": "192.0.2.10", "port": 8443}
        topology.parse(encode(value))
        value["drops"]["HIGH-DROP"]["peer"] = {"host": "192.0.2.10", "port": 8444}
        value["drops"]["LOW-DROP"]["peer"]["port"] = 8445
        self.refused(encode(value), "the drops are swapped")

    def test_a_loopback_peer_is_refused_when_there_is_more_than_one_host(self):
        for peer in ("localhost", "a.localhost", "127.0.0.1", "127.1.2.3"):
            for role in ("HIGH-DROP", "LOW-DROP"):
                with self.subTest(peer=peer, role=role):
                    value = example()
                    value["drops"][role]["peer"]["host"] = peer
                    self.refused(encode(value), "loopback")

    def test_a_loopback_peer_is_allowed_on_one_host(self):
        value = example()
        value["hosts"] = [{"name": "only", "roles": [r for h in value["hosts"] for r in h["roles"]],
                           "clock_source": value["hosts"][0]["clock_source"]}]
        value["drops"]["LOW-DROP"]["listen"] = {"address": "192.0.2.10", "port": 8444}
        value["drops"]["LOW-DROP"]["peer"]["host"] = "127.0.0.1"
        topology.parse(encode(value))

    def test_a_drop_shares_its_host_with_no_other_role(self):
        for drop, others in (("LOW-DROP", ("CONTROL", "HIGH-DROP")),
                             ("HIGH-DROP", ("CONTROL", "LOW-DROP"))):
            for other in others:
                with self.subTest(drop=drop, other=other):
                    value = example()
                    for host in value["hosts"]:
                        if other in host["roles"]:
                            host["roles"].remove(other)
                    host = next(h for h in value["hosts"] if drop in h["roles"])
                    host["roles"].append(other)
                    value["hosts"] = [h for h in value["hosts"] if h["roles"]]
                    self.refused(encode(value), "holds a drop and another role")

    def test_control_on_the_low_drop_host_is_refused(self):
        value = example()
        value["hosts"][0]["roles"].remove("CONTROL")
        value["hosts"][2]["roles"].append("CONTROL")
        self.refused(encode(value), "holds a drop and another role")

    def test_both_drops_on_one_host_are_refused(self):
        value = example()
        value["hosts"][1]["roles"] = ["HIGH-DROP", "LOW-DROP"]
        del value["hosts"][2]
        value["drops"]["LOW-DROP"]["listen"] = {"address": "192.0.2.10", "port": 8444}
        self.refused(encode(value), "holds a drop and another role")

    def test_one_host_with_drops_holds_every_role(self):
        value = example()
        value["hosts"] = [{"name": "only", "roles": [r for h in value["hosts"] for r in h["roles"]],
                           "clock_source": value["hosts"][0]["clock_source"]}]
        value["drops"]["LOW-DROP"]["listen"] = {"address": "192.0.2.10", "port": 8444}
        topology.parse(encode(value))


class SchemaTest(unittest.TestCase):
    """The loader applies the schema and passes over none of it."""

    def test_a_keyword_that_is_not_applied_is_refused(self):
        schema = json.loads(topology.SCHEMA.read_bytes())
        for change in (
                lambda s: s.update(not_applied=1),
                lambda s: s["$defs"]["port"].update(multipleOf=2),
                lambda s: s["$defs"]["drop"]["properties"]["peer"].update(anyOf=[]),
                lambda s: s["$defs"]["name"].update(type="number"),
                lambda s: s["$defs"]["drop"].update(additionalProperties=True),
                lambda s: s["properties"].update(version={"$ref": "#/$defs/none"}),
                lambda s: s["properties"].update(version=True)):
            changed = copy.deepcopy(schema)
            change(changed)
            with tempfile.TemporaryDirectory() as directory:
                path = pathlib.Path(directory) / "schema.json"
                path.write_bytes(encode(changed))
                with mock.patch.object(topology, "SCHEMA", path), self.assertRaises(topology.Refused):
                    topology.load(EXAMPLES / "three-hosts.json")


class MainTest(unittest.TestCase):
    def run_main(self, *arguments, data=b""):
        out, err = io.StringIO(), io.StringIO()
        stdin = mock.Mock(buffer=io.BytesIO(data))
        with mock.patch.object(sys, "stdin", stdin), contextlib.redirect_stdout(out), \
                contextlib.redirect_stderr(err):
            status = topology.main(list(arguments))
        return status, out.getvalue(), err.getvalue()

    def test_prints_what_the_file_says(self):
        path = EXAMPLES / "three-hosts.json"
        from_file = self.run_main(str(path))
        self.assertEqual(from_file, self.run_main("-", data=path.read_bytes()))
        status, out, _ = from_file
        self.assertEqual(status, 0)
        self.assertEqual(json.loads(out)["drops"]["LOW-DROP"]["peer"]["host"], "low-host.synthetic.invalid")
        self.assertEqual(self.run_main("--default")[0], 0)

    def test_refuses(self):
        for arguments in ((), ("-",), (str(EXAMPLES / "none.json"),)):
            status, out, err = self.run_main(*arguments)
            self.assertEqual((status, out), (2, ""))
            self.assertTrue(err)


if __name__ == "__main__":
    unittest.main()
