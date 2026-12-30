"""Tests of an appliance that is one host of a topology (docs/MULTIHOST.md,
PROVISIONAL). podman is mocked: they start no container and open no connection.
The addresses here are reserved documentation addresses."""
import contextlib
import hashlib
import io
import json
import os
import pathlib
import re
import shutil
import sys
import tempfile
import unittest
from unittest import mock

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import appliance as definition  # noqa: E402

IMAGE_IDS = {name: "sha256:" + format(i, "064x") for i, name in enumerate(definition.IMAGES)}
TRANSFER = "00000000-0000-7000-8000-000000000001"
IPV4 = re.compile(r"(?<![0-9.])(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?![0-9.])")
ROLES = ["CONTROL", "SOURCE", "CDS", "HIGH-GATEWAY", "LOW-GATEWAY", "HIGH-DROP", "LOW-DROP"]

# Which role each command is of, written out here and not taken from appliance.py.
COMMANDS = {
    "run clapet": "CDS", "run drop-high": "HIGH-DROP", "run drop-low": "LOW-DROP",
    "run gateway-high": "HIGH-GATEWAY", "run gateway-low": "LOW-GATEWAY", "run promotion": "LOW-DROP",
    "run control-sync": "CONTROL",
    "control issue": "CONTROL", "control label": "CONTROL", "control status": "CONTROL",
    "control import": "CONTROL", "control retire": "CONTROL",
    "source send": "SOURCE", "source retry": "SOURCE", "source status": "SOURCE",
    f"export high {TRANSFER}": "HIGH-DROP", f"export low {TRANSFER}": "LOW-DROP",
}
PINNED = ("ca.pem", "drop.pem", "gateway.pem", "management.pem", "promotion.pem")


def topology_value(name="stp-test"):
    """Three hosts, with ports and addresses that no constant of the appliance
    holds."""
    groups = {"transfer": ROLES[:5], "high-drop": ["HIGH-DROP"], "low-drop": ["LOW-DROP"]}
    return {
        "version": 1, "name": name,
        "hosts": [{"name": host, "roles": roles, "clock_source": "a note"} for host, roles in groups.items()],
        "drops": {
            "HIGH-DROP": {"listen": {"address": "192.0.2.21", "port": 9021},
                          "peer": {"host": "203.0.113.31", "port": 9031}},
            "LOW-DROP": {"listen": {"address": "198.51.100.22", "port": 9022},
                         "peer": {"host": "low.synthetic.invalid", "port": 9032}},
        },
        "connections": [{"client": client, "drop": drop} for client, drop in (
            ("HIGH-GATEWAY", "HIGH-DROP"), ("LOW-GATEWAY", "LOW-DROP"),
            ("CONTROL", "HIGH-DROP"), ("LOW-DROP", "HIGH-DROP"))],
    }


class FakePodman:
    """Keeps the networks that were asked for, and answers for them."""

    def __init__(self):
        self.calls, self.networks = [], {}
        self.run = (2, b"usage")  # what `podman run` exits with, and says
        self.removed = (0, b"")  # and `podman rm`

    def __call__(self, *args, check=True, **_):
        self.calls.append(args)
        out, err, code = b"", b"", 0
        if args[:2] == ("network", "exists"):
            code = 0 if args[2] in self.networks else 1
        elif args[:2] == ("network", "create"):
            subnet = (args[args.index("--subnet") + 1] if "--subnet" in args
                      else f"10.89.{len(self.networks) + 40}.0/24")
            self.networks[args[-1]] = {
                "labels": {definition.LABEL: args[args.index("--label") + 1].partition("=")[2]},
                "internal": "--internal" in args, "subnets": [{"subnet": subnet}]}
        elif args[:2] == ("network", "inspect"):
            out = json.dumps([self.networks[args[2]]]).encode()
        elif args[:2] == ("network", "rm"):
            del self.networks[args[2]]
        elif args[0] == "run":
            code, err = self.run
        elif args[0] == "rm":
            code, err = self.removed
        return mock.Mock(returncode=code, stdout=out, stderr=err)


class Deployment(unittest.TestCase):
    """A topology file, the bundle of each host and a place for its appliance."""

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.work = pathlib.Path(directory.name).resolve()
        self.value = topology_value()
        self.write_topology()
        self.podman = FakePodman()
        self.checked = []
        for name, value in (("podman", self.podman),
                            ("transferctl", lambda _, mounts, *args: self.checked.append(args))):
            patch = mock.patch.object(definition, name, value)
            patch.start()
            self.addCleanup(patch.stop)

    def write_topology(self):
        self.file = self.work / "topology.json"
        self.file.write_text(json.dumps(self.value))
        self.topology = definition.load_topology(self.file)
        self.hosts = {host.name: host for host in self.topology.hosts}

    def root(self, host):
        root = self.work / f"root-{host}"
        root.mkdir(exist_ok=True)
        (root / "images.json").write_text(json.dumps(IMAGE_IDS))
        return root

    def bundle(self, host):
        """As certs and provision leave it: every file holds its own name, and
        that of the certificate it stands for."""
        bundle = self.work / "bundles" / host
        pins = []
        for directory in self.hosts[host].directories:
            (bundle / "config" / directory).mkdir(parents=True)
            for name, origin in definition.CONFIG[directory].items():
                (bundle / "config" / directory / name).write_text(origin)
                if name in PINNED:
                    pins.append({"directory": directory, "file": name,
                                 "sha256": hashlib.sha256(origin.encode()).hexdigest()})
        bundle.mkdir(parents=True, exist_ok=True)
        (bundle / "topology.json").write_bytes(self.file.read_bytes())
        self.write_pins(bundle, host, pins)
        return bundle

    def write_pins(self, directory, host, pins, **changed):
        record = {"version": 1, "host": host, "topology_sha256": self.topology.sha256, "pins": pins, **changed}
        (directory / "pins.json").write_text(json.dumps(record))

    def join(self, host):
        return definition.join(self.root(host), self.file, host, self.bundle(host))

    def run_command(self, root, command):
        """(what would be executed or None, exit status)"""
        words = command.split()
        argv = [words[0], "--root", str(root), *words[1:]]
        started = []
        with mock.patch.object(os, "execvp", lambda _, args: started.append(args)), \
                contextlib.redirect_stderr(io.StringIO()) as err:
            status = definition.main(argv)
        self.stderr = err.getvalue()
        return (started[0] if started else None), status


class HostTests(Deployment):
    def test_each_host_is_made_with_the_two_empty_marks_of_retire_and_no_other_file(self):
        for host in ("transfer", "high-drop", "low-drop"):
            data = self.join(host).root / "data"
            with self.subTest(host):
                self.assertEqual(sorted((str(path.relative_to(data)), path.read_bytes())
                                        for path in data.rglob("*") if path.is_file()),
                                 [("control-archive/.retire-archive", b""), ("control-inbox/.retire-inbox", b"")])

    def test_a_host_starts_the_roles_placed_on_it_and_no_other(self):
        for host in ("transfer", "high-drop", "low-drop"):
            appliance = self.join(host)
            for command, role in COMMANDS.items():
                with self.subTest(host=host, command=command):
                    started, status = self.run_command(appliance.root, command)
                    if role in self.hosts[host].roles:
                        self.assertEqual(status, 0, self.stderr)
                        self.assertIsNotNone(started)
                    else:
                        self.assertEqual((started, status), (None, 2))
                        self.assertIn("is not a role of the host", self.stderr)

    def test_a_container_that_an_earlier_run_left_is_removed_first(self):
        for host in ("transfer", "high-drop", "low-drop"):
            appliance = self.join(host)
            for command, role in COMMANDS.items():
                if role not in self.hosts[host].roles:
                    continue
                with self.subTest(host=host, command=command):
                    self.podman.calls.clear()
                    started, status = self.run_command(appliance.root, command)
                    self.assertEqual(status, 0, self.stderr)
                    if "--replace" in started:
                        self.assertEqual(self.podman.calls, [])
                        continue
                    # Not forced: a run under way keeps its container.
                    name = started[started.index("--name") + 1]
                    self.assertEqual(self.podman.calls, [("rm", "--ignore", name)])

    def test_a_run_under_way_is_not_disturbed(self):
        appliance = self.join("transfer")
        self.podman.removed = (2, b"cannot remove container as it is running")
        for command in ("control status", "source status", "run gateway-high"):
            with self.subTest(command=command):
                self.assertEqual(self.run_command(appliance.root, command), (None, 2))
                self.assertIn("wait until it ends", self.stderr)
                self.assertIn("as it is running", self.stderr)

    def test_a_host_is_given_its_directories_and_networks_and_no_other(self):
        sides = {"transfer": {"high", "low"}, "high-drop": {"high"}, "low-drop": {"high", "low"}}
        for host, wanted in sides.items():
            appliance = self.join(host)
            with self.subTest(host):
                self.assertEqual(sorted(os.listdir(appliance.root / "config")),
                                 sorted(self.hosts[host].directories))
                self.assertEqual(set(appliance.networks), wanted)
                self.assertEqual({n.name for n in appliance.networks.values()},
                                 {f"stp-test-{host}-{side}" for side in wanted})
                self.assertFalse((appliance.root / definition.RECIPIENTS).exists())
        self.assertNotIn("management-low", os.listdir(self.work / "root-low-drop" / "config"))

    def test_every_address_is_the_topologys_or_of_a_recorded_network(self):
        given = {"192.0.2.21", "203.0.113.31", "198.51.100.22"}
        for host in ("transfer", "high-drop", "low-drop"):
            appliance = self.join(host)
            own = {network.drop for network in appliance.networks.values()}
            for command, role in COMMANDS.items():
                if role not in self.hosts[host].roles:
                    continue
                argv, _ = self.run_command(appliance.root, command)
                text = " ".join(argv)
                with self.subTest(host=host, command=command):
                    self.assertLessEqual(set(IPV4.findall(text)), given | own, text)

    def test_clients_connect_to_the_peer_and_drops_publish_the_listen_address(self):
        transfer, high, low = (self.join(host).root for host in ("transfer", "high-drop", "low-drop"))
        for root, command, flag, url in (
                (transfer, "run gateway-high", "--receiver", "https://203.0.113.31:9031"),
                (transfer, "run gateway-low", "--receiver", "https://low.synthetic.invalid:9032"),
                (transfer, "run control-sync", "--high-drop", "https://203.0.113.31:9031"),
                (low, "run promotion", "--high-drop", "https://203.0.113.31:9031")):
            argv, _ = self.run_command(root, command)
            with self.subTest(command):
                self.assertEqual(argv[argv.index(flag) + 1], url)
                self.assertEqual([w for w in argv if w.startswith("--publish")], [])
        for root, command, side, published in (
                (high, "run drop-high", "high", "192.0.2.21:9021:8443"),
                (low, "run drop-low", "low", "198.51.100.22:9022:8443")):
            argv, _ = self.run_command(root, command)
            drop = definition.load(root).networks[side].drop
            with self.subTest(command):
                self.assertEqual([w for w in argv if w.startswith("--publish")], [f"--publish={published}"])
                self.assertEqual(argv[argv.index("--listen") + 1], f"{drop}:8443")
                self.assertIn(f"--network=stp-test-{root.name.removeprefix('root-')}-{side}:ip={drop}", argv)

    def test_no_address_is_written_in_the_definition(self):
        source = (HERE.parent / "appliance.py").read_text()
        self.assertEqual(IPV4.findall(source), [])
        self.assertNotIn("synthetic.invalid:", source)

    def test_only_a_container_that_had_a_network_has_one(self):
        appliance = self.join("transfer")
        for command in COMMANDS:
            program, _, rest = command.partition(" ")
            if program not in ("control", "source") or COMMANDS[command] not in self.hosts["transfer"].roles:
                continue
            argv, _ = self.run_command(appliance.root, command)
            with self.subTest(command):
                self.assertIn("--network=none", argv)
        argv, _ = self.run_command(appliance.root, "run clapet")
        self.assertIn("--network=none", argv)

    def test_a_network_is_routed_only_where_a_client_of_a_drop_is_on_it(self):
        # Written out here, not taken from appliance.py: which sides of which host
        # hold a client (a gateway, promotion, CONTROL's sync), and which a drop alone.
        routed = {"transfer": {"high", "low"}, "high-drop": set(), "low-drop": {"high"}}
        for host, sides in routed.items():
            appliance = self.join(host)
            with self.subTest(host=host):
                self.assertEqual(set(appliance.networks), {"high", "low"} & {
                    side for service in definition.SERVICES
                    if service in definition.SIDE_OF and definition.ROLE_OF[service] in self.hosts[host].roles
                    for side in [definition.SIDE_OF[service]]})
                for side, network in appliance.networks.items():
                    self.assertEqual(not self.podman.networks[network.name]["internal"], side in sides, side)
                # A container of a client is never on an internal network, and
                # one that is on one takes no outbound connection: a drop.
                for service in definition.SERVICES:
                    if service not in definition.SIDE_OF or definition.ROLE_OF[service] not in self.hosts[host].roles:
                        continue
                    spec = definition.service(appliance, service)
                    internal = self.podman.networks[appliance.networks[spec.network].name]["internal"]
                    self.assertEqual(internal, spec.serves, service)
                    if internal:
                        self.assertTrue(spec.publish)

    def test_the_networks_of_a_placed_host_are_made_as_asked(self):
        appliance = self.join("low-drop")
        before = {name: network["internal"] for name, network in self.podman.networks.items()}
        self.assertEqual(sorted(before.values()), [False, True])
        self.podman.networks.clear()
        definition.create_networks(appliance)
        self.assertEqual({n: v["internal"] for n, v in self.podman.networks.items()}, before)
        # A network whose kind is not the one that its side needs is refused,
        # whichever way it is wrong.
        for name in before:
            self.podman.networks[name]["internal"] = not before[name]
            with self.subTest(name=name), self.assertRaisesRegex(definition.Refused, "internal|routed"):
                definition.create_networks(appliance)
            with self.subTest(name=name, remove=True), self.assertRaisesRegex(definition.Refused, "internal|routed"):
                definition.remove_networks(appliance)
            self.podman.networks[name]["internal"] = before[name]
        definition.remove_networks(appliance)
        self.assertEqual(self.podman.networks, {})

    def test_nothing_is_opened_and_no_single_host_unit_is_rendered(self):
        appliance = self.join("high-drop")
        started, status = self.run_command(appliance.root, "open high a-name")
        self.assertEqual((started, status), (None, 2))
        self.assertIn("keeps no recipient key", self.stderr)
        with self.assertRaisesRegex(definition.Refused, "one host of a topology"):
            definition.render_units(appliance.root)

    def test_the_configuration_check_reads_this_hosts_records_alone(self):
        self.join("high-drop")
        self.assertEqual(len(self.checked), 1)
        self.assertIn("/config/signing.seed", self.checked[0])


class PinTests(Deployment):
    def setUp(self):
        super().setUp()
        self.appliance = self.join("high-drop")
        self.pins = json.loads((self.appliance.root / "pins.json").read_text())["pins"]

    def refused(self, message):
        started, status = self.run_command(self.appliance.root, "run drop-high")
        self.assertEqual((started, status), (None, 2))
        self.assertIn(message, self.stderr)

    def taken(self, message, **changed):
        """check_pins alone, on a list that is not the one init took."""
        self.write_pins(self.appliance.root, changed.pop("host", "high-drop"),
                        changed.pop("pins", self.pins), **changed)
        with self.assertRaisesRegex(definition.Refused, message):
            definition.check_pins(self.appliance.root, self.appliance.placement, ("drop-high",))

    def test_a_changed_pinned_file_is_refused(self):
        (self.appliance.root / "config" / "drop-high" / "gateway.pem").write_text("another")
        self.refused("is not the pinned file")

    def test_a_pinned_file_that_is_a_link_or_not_there_is_refused(self):
        file = self.appliance.root / "config" / "drop-high" / "gateway.pem"
        os.rename(file, file.with_name("moved"))
        self.refused("cannot read")
        file.symlink_to("moved")
        self.refused("is not a file")

    def test_a_list_changed_after_init_is_refused(self):
        self.write_pins(self.appliance.root, "high-drop", list(reversed(self.pins)))
        self.refused("not the list that init took")

    def test_what_a_list_must_say(self):
        self.taken("another host", host="low-drop")
        self.taken("another topology", topology_sha256="0" * 64)
        self.taken("does not list", pins=self.pins[1:])
        self.taken("lists it twice", pins=self.pins + self.pins[:1])
        self.taken("no pin of this host", pins=self.pins + [{**self.pins[0], "directory": "gateway-high"}])
        self.taken("no pin of this host", pins=self.pins + [{**self.pins[0], "file": "tls.key"}])
        self.taken("not a pin", pins=[{**self.pins[0], "more": "x"}])
        self.taken("version 1", version=2)

    def test_a_changed_topology_file_is_refused(self):
        self.value["drops"]["HIGH-DROP"]["peer"]["port"] = 9999
        (self.appliance.root / "topology.json").write_text(json.dumps(self.value))
        self.refused("is not the file this appliance was made from")


class JoinTests(Deployment):
    def refused(self, message, host="high-drop", change=lambda bundle: None, name=None):
        root, bundle = self.root(host), self.bundle(host)
        change(bundle)
        with self.assertRaisesRegex(definition.Refused, message):
            definition.join(root, self.file, name or host, bundle)
        self.assertEqual(os.listdir(root), ["images.json"])
        self.assertEqual(self.podman.networks, {})

    def test_a_host_that_is_not_in_the_topology(self):
        self.refused("no host", name="elsewhere")

    def test_a_bundle_of_another_topology(self):
        self.refused("another topology", change=lambda b: (b / "topology.json").write_text("{}"))

    def test_a_bundle_with_another_hosts_directory(self):
        self.refused("and no other", change=lambda b: (b / "config" / "gateway-high").mkdir())

    def test_a_bundle_with_another_key_in_a_directory(self):
        self.refused("its files and no other",
                     change=lambda b: (b / "config" / "drop-high" / "client.key").write_text("x"))

    def test_a_bundle_whose_pin_was_changed_leaves_nothing(self):
        self.refused("not the pinned file",
                     change=lambda b: (b / "config" / "drop-high" / "ca.pem").write_text("x"))

    def test_a_host_that_cannot_run_a_container_on_a_routed_network(self):
        said = b"netavark: nftables error: unable to execute nft: No such file or directory"
        for host in ("transfer", "low-drop"):
            for status in (125, 126, 127, 137, 1, 0, -9):
                with self.subTest(host=host, status=status):
                    self.podman.run = (status, said)
                    self.refused(r"(?s)routed network .*install the nftables package.*unable to execute nft",
                                 host=host)
                    shutil.rmtree(self.work / "bundles" / host)

    def test_a_container_that_podman_left_goes_before_its_network(self):
        answer = self.podman.__call__

        def stopped(*args, **options):
            done = answer(*args, **options)
            if args[0] == "run":
                raise definition.Refused("podman run: timed out")
            return done

        with mock.patch.object(definition, "podman", stopped):
            self.refused("timed out", host="low-drop")
        (run,) = [call for call in self.podman.calls if call[0] == "run"]
        name = run[run.index("--name") + 1]
        calls = [call[:2] if call[0] == "network" else call for call in self.podman.calls]
        self.assertLess(calls.index(("rm", "--force", "--ignore", name)), calls.index(("network", "rm")))

    def test_each_routed_network_and_no_other_is_tried(self):
        for host, sides in (("transfer", {"high", "low"}), ("high-drop", set()), ("low-drop", {"high"})):
            with self.subTest(host=host):
                self.podman.calls.clear()
                self.join(host)
                runs = [call for call in self.podman.calls if call[0] == "run"]
                self.assertEqual(sorted(a for run in runs for a in run if a.startswith("--network=")),
                                 sorted(f"--network=stp-test-{host}-{side}" for side in sides))
                for run in runs:
                    # It is given no file of the host, and no command.
                    self.assertNotIn("--volume", run)
                    self.assertIn("--rm", run)
                    self.assertEqual(run[-1], IMAGE_IDS["transferctl"])

    def test_an_appliance_that_is_there_is_not_overwritten(self):
        self.join("high-drop")
        with self.assertRaisesRegex(definition.Refused, "already holds"):
            definition.join(self.root("high-drop"), self.file, "high-drop", self.work / "bundles" / "high-drop")


class ProvisionTests(Deployment):
    def setUp(self):
        super().setUp()
        self.machine = self.root("provisioning")
        self.bundles = self.work / "bundles"
        for host in self.hosts.values():
            bundle = self.bundles / host.name
            (bundle / "config").mkdir(parents=True)
            (bundle / "topology.json").write_bytes(self.file.read_bytes())

        def transferctl(appliance, mounts, *args):
            out = appliance.root / ".provision" / "deployment"
            out.mkdir()
            for files in definition.CONFIG.values():
                for origin in files.values():
                    if origin.startswith("deployment/"):
                        (appliance.root / ".provision" / origin).write_text(origin)

        patch = mock.patch.object(definition, "transferctl", transferctl)
        patch.start()
        self.addCleanup(patch.stop)

    def test_each_bundle_gets_its_own_records_and_seeds_and_no_other(self):
        definition.provision(self.machine, self.file, self.bundles)
        for host in self.hosts.values():
            found = {str(path.relative_to(self.bundles / host.name / "config"))
                     for path in (self.bundles / host.name / "config").rglob("*") if path.is_file()}
            wanted = {f"{directory}/{name}" for directory in host.directories
                      for name, origin in definition.CONFIG[directory].items() if origin.startswith("deployment/")}
            with self.subTest(host.name):
                self.assertEqual(found, wanted)
        self.assertEqual(os.listdir(self.machine), ["images.json"])

    def test_nothing_is_overwritten(self):
        definition.provision(self.machine, self.file, self.bundles)
        with self.assertRaisesRegex(definition.Refused, "nothing is overwritten"):
            definition.provision(self.machine, self.file, self.bundles)

    def test_a_failure_leaves_no_key(self):
        (self.bundles / "low-drop" / "config" / "promotion").write_text("not a directory")
        with self.assertRaises(OSError):
            definition.provision(self.machine, self.file, self.bundles)
        self.assertEqual(os.listdir(self.machine), ["images.json"])
        self.assertEqual([p for p in self.bundles.rglob("*.seed")], [])

    def test_a_bundle_of_another_file_is_refused(self):
        (self.bundles / "low-drop" / "topology.json").write_text("{}")
        with self.assertRaisesRegex(definition.Refused, "another topology"):
            definition.provision(self.machine, self.file, self.bundles)
        self.assertEqual(os.listdir(self.machine), ["images.json"])


class InitFlagTests(Deployment):
    def main(self, *args):
        with contextlib.redirect_stderr(io.StringIO()) as err:
            status = definition.main(["init", "--root", str(self.root("one")), *args])
        return status, err.getvalue()

    def test_a_topology_without_drops_is_the_single_host(self):
        made = []
        default = str(definition.REPO / "schemas" / "topology" / "single-host.json")
        with mock.patch.object(definition, "init", lambda *args: made.append(args)):
            status, err = self.main("--topology", default, "--host", "local")
        self.assertEqual(status, 0, err)
        self.assertEqual([args[1:] for args in made], [("stp", definition.DEFAULT_LIMIT)])

    def test_what_init_refuses(self):
        default = str(definition.REPO / "schemas" / "topology" / "single-host.json")
        for args in ((), ("--host", "local"), ("--name", "a", "--bundle", "b"),
                     ("--topology", default), ("--topology", default, "--host", "other"),
                     ("--topology", default, "--host", "local", "--name", "a"),
                     ("--topology", default, "--host", "local", "--bundle", "b"),
                     ("--topology", str(self.file), "--host", "transfer"),
                     ("--topology", str(self.file), "--host", "transfer", "--bundle", "b",
                      "--max-package-size", "10")):
            with self.subTest(args):
                with mock.patch.object(definition, "init", self.fail):
                    status, _ = self.main(*args)
                self.assertEqual(status, 2)
                self.assertEqual(self.podman.calls, [])

    def test_init_takes_a_bundle(self):
        status, err = self.main("--topology", str(self.file), "--host", "high-drop", "--bundle",
                                str(self.bundle("high-drop")))
        self.assertEqual(status, 0, err)
        pins = (self.work / "root-one" / "pins.json").read_bytes()
        self.assertIn(hashlib.sha256(pins).hexdigest(), err)


class OneHostWithDrops(Deployment):
    """One host with every role and `drops`: a drop would share a routed network
    with its clients, so it is not made."""

    def setUp(self):
        super().setUp()
        self.value["hosts"] = [{"name": "all", "roles": ROLES, "clock_source": "a note"}]
        self.write_topology()

    def test_it_is_not_joined(self):
        bundle = self.bundle("all")
        with self.assertRaisesRegex(definition.Refused, "routed network"):
            definition.join(self.root("all"), self.file, "all", bundle)
        self.assertEqual(self.podman.calls, [])
        self.assertEqual(os.listdir(self.root("all")), ["images.json"])

    def test_it_is_not_provisioned(self):
        self.bundle("all")
        machine = self.root("machine")
        with self.assertRaisesRegex(definition.Refused, "routed network"):
            definition.provision(machine, self.file, self.work / "bundles")
        self.assertEqual(os.listdir(machine), ["images.json"])
        self.assertEqual(self.checked, [])

    def test_one_made_before_gets_no_network_and_starts_nothing(self):
        placement = definition.place(self.topology, "all")
        networks = {side: definition.parse_network("stp-test-all", side, {"subnet": f"10.89.{n}.0/24"})
                    for n, side in enumerate(definition.SIDES)}
        appliance = definition.Appliance(self.root("all"), "stp-test", networks, IMAGE_IDS, placement)
        with self.assertRaisesRegex(definition.Refused, "routed network"):
            definition.create_networks(appliance)
        self.assertEqual(self.podman.calls, [])
        with mock.patch.object(definition, "load", lambda _: appliance):
            self.assertEqual(self.run_command(appliance.root, "run drop-high"), (None, 2))
        self.assertIn("routed network", self.stderr)


if __name__ == "__main__":
    unittest.main()
