"""Tests of the appliance definition. They start no container and call no
podman: what a container is given is judged from the command that would start it,
against tables written out here."""
import contextlib
import io
import json
import os
import pathlib
import re
import shlex
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest import mock

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import appliance as definition  # noqa: E402
import demo  # noqa: E402

IMAGE_IDS = {name: "sha256:" + format(i, "064x")
             for i, name in enumerate(definition.IMAGES + definition.DEMO_IMAGES)}

# service: (image, network side, {target: (directory, writable)})
GIVEN = {
    "clapet": ("clapet", "", {"/spool/source": ("data/cds-ingress", True),
                              "/spool/high": ("data/high-side/spool", True),
                              "/spool/low": ("data/low-side/spool", True)}),
    "drop-high": ("receiver", "high", {"/config": ("config/drop-high", False),
                                       "/data": ("data/drop-high", True)}),
    "drop-low": ("receiver", "low", {"/config": ("config/drop-low", False),
                                     "/data": ("data/drop-low", True)}),
    "gateway-high": ("gateway", "high", {"/config": ("config/gateway-high", False),
                                         "/data": ("data/high-side", True)}),
    "gateway-low": ("gateway", "low", {"/config": ("config/gateway-low", False),
                                       "/data": ("data/low-side", True)}),
    "promotion": ("promotion", "high", {"/config": ("config/promotion", False),
                                        "/outbox": ("data/drop-low/outbox", False),
                                        "/data": ("data/promotion", True)}),
    # The networked CONTROL container reads the state and writes only the inbox
    # (docs/requests/F1.md).
    "control-sync": ("control", "high", {"/config": ("config/control-sync", False),
                                         "/state": ("data/control-state", False),
                                         "/state/receipts": ("data/control-inbox", True)}),
}
CONTROL_STATE = {"/state": ("data/control-state", True)}
CONTROL_STATE_READ = {"/state": ("data/control-state", False)}
EXCHANGE = {"/exchange": ("data/control-exchange", True)}
SOURCE_DATA = {"/state": ("data/source-state", True), "/spool": ("data/cds-ingress", True)}
INBOX = {"/inbox": ("data/source-inbox", False)}
OPERATORS = {
    "control issue": ("control", "", {"/config": ("config/control-issue", False), **CONTROL_STATE, **EXCHANGE}),
    "control label": ("control", "", {"/config": ("config/control", False), **CONTROL_STATE_READ, **EXCHANGE}),
    "control status": ("control", "", {"/config": ("config/control", False), **CONTROL_STATE_READ}),
    "control import": ("control", "", {"/config": ("config/control", False), **CONTROL_STATE,
                                       "/inbox": ("data/control-inbox", False)}),
    # The command a person runs to move what import took out of the inbox
    # (docs/ACCEPTANCE.md section 9.6): it reads the state and writes the inbox
    # and the archive.
    "control retire": ("control", "", {"/config": ("config/control", False), **CONTROL_STATE_READ,
                                       "/inbox": ("data/control-inbox", True),
                                       "/archive": ("data/control-archive", True)}),
    "source send": ("source", "", {"/config": ("config/source-send", False), **SOURCE_DATA, **INBOX,
                                   "/ingest": ("data/ingest", False)}),
    "source retry": ("source", "", {"/config": ("config/source-retry", False), **SOURCE_DATA, **INBOX}),
    "source status": ("source", "", {"/config": ("config/source", False), **SOURCE_DATA}),
}
ADDRESS = {"high": "10.89.4.10", "low": "10.89.5.10"}


CONTROL_RECORD = "deployment/control-01.appliance"
CONTROL_SEED = "deployment/control-01.authorization-signing.seed"
SOURCE_RECORD = "deployment/source-01.appliance"
SOURCE_SEED = "deployment/source-01.manifest-signing.seed"
SOURCE_POLICY = "deployment/source-policy.json"


def client_of(side, who):
    """What a client of a drop reads for its connection."""
    return {"ca.pem": "tls/ca.pem", "drop.pem": f"tls/drop-{side}.pem",
            "client.pem": f"tls/{who}.pem", "client.key": f"tls/{who}.key"}


def server_of(side, *clients):
    """What a drop reads for its connections."""
    return {"ca.pem": "tls/ca.pem", "tls.pem": f"tls/drop-{side}.pem", "tls.key": f"tls/drop-{side}.key",
            **{f"{name}.pem": f"tls/{peer}.pem" for name, peer in clients}}


# Every file of the configuration each container can see: its name under
# /config, and the file of the provisioning directory behind it. Written out
# here and not taken from appliance.py.
SEEN = {
    "clapet": {},
    "gateway-high": {"appliance": "deployment/high-gateway-01.appliance", **client_of("high", "gateway-high")},
    "gateway-low": {"appliance": "deployment/low-gateway-01.appliance", **client_of("low", "gateway-low")},
    "drop-high": {"appliance": "deployment/high-drop-01.appliance",
                  "signing.seed": "deployment/high-drop-01.receipt-signing-high.seed",
                  **server_of("high", ("gateway", "gateway-high"), ("management", "management-high"),
                              ("promotion", "promotion"))},
    "drop-low": {"appliance": "deployment/low-drop-01.appliance",
                 "signing.seed": "deployment/low-drop-01.receipt-signing-low.seed",
                 **server_of("low", ("gateway", "gateway-low"), ("management", "management-low"))},
    "promotion": {"appliance": "deployment/low-drop-01.appliance",
                  "signing.seed": "deployment/low-drop-01.promotion-signing.seed",
                  **client_of("high", "promotion")},
    "control-sync": {"appliance": CONTROL_RECORD, **client_of("high", "management-high")},
    "control issue": {"appliance": CONTROL_RECORD, "signing.seed": CONTROL_SEED},
    "control label": {"appliance": CONTROL_RECORD},
    "control status": {"appliance": CONTROL_RECORD},
    "control import": {"appliance": CONTROL_RECORD},
    "control retire": {"appliance": CONTROL_RECORD},
    "source send": {"appliance": SOURCE_RECORD, "signing.seed": SOURCE_SEED, "source-policy.json": SOURCE_POLICY},
    "source retry": {"appliance": SOURCE_RECORD, "source-policy.json": SOURCE_POLICY},
    "source status": {"appliance": SOURCE_RECORD},
}


def seen(mounts):
    """The configuration files these mounts show a container: {path there: file
    of the provisioning directory}. A mount of one role's directory shows all of
    it; a mount of one of its files shows that file."""
    files = {}
    for mount in mounts:
        at_config = mount.target == "/config" or mount.target.startswith("/config/")
        parts = mount.source.split("/")
        if not at_config and parts[0] != "config":
            continue
        if not at_config or parts[0] != "config" or len(parts) not in (2, 3) or not mount.read_only:
            raise AssertionError(f"not a role's configuration, read-only under /config: {mount}")
        held = definition.CONFIG[parts[1]]
        if len(parts) == 2:
            files.update({f"{mount.target}/{name}": origin for name, origin in held.items()})
        else:
            files[mount.target] = held[parts[2]]
    return files


def under_config(files):
    return {f"/config/{name}": origin for name, origin in files.items()}


def an_appliance(root=pathlib.Path("/srv/stp")):
    networks = {side: definition.parse_network("stp-test", side, {"subnet": subnet})
                for side, subnet in (("high", "10.89.4.0/24"), ("low", "10.89.5.0/24"))}
    return definition.Appliance(root, "stp-test", networks, dict(IMAGE_IDS))


def flag(args, name):
    return args[args.index(name) + 1]


def volumes(argv):
    return [argv[i + 1] for i, word in enumerate(argv) if word == "--volume"]


def no_podman(*args, **_):
    raise AssertionError(f"podman must not be called: {args}")


class ContainerTests(unittest.TestCase):
    def setUp(self):
        self.appliance = an_appliance()

    def specs(self):
        for name in definition.SERVICES:
            yield name, definition.service(self.appliance, name), GIVEN[name]
        for name, given in OPERATORS.items():
            program, command = name.split()
            yield name, definition.operator(program, [command]), given

    def test_every_service_is_in_the_table(self):
        self.assertEqual(set(definition.SERVICES), set(GIVEN))

    def test_each_container_is_given_its_directories_and_no_other(self):
        for name, spec, (image, side, mounts) in self.specs():
            with self.subTest(name):
                argv = definition.podman_argv(self.appliance, spec, name)
                self.assertEqual(spec.image, image)
                want = [f"/srv/stp/{source}:{target}:{'z' if writable else 'ro,z'}"
                        for target, (source, writable) in mounts.items()]
                self.assertCountEqual(volumes(argv), want)
                self.assertEqual(argv[-len(spec.args) - 1:], [IMAGE_IDS[image], *spec.args])
                self.assertEqual(spec.network, side)

    def test_each_container_is_confined(self):
        for name, spec, _ in self.specs():
            with self.subTest(name):
                argv = definition.podman_argv(self.appliance, spec, name)
                options = argv[:argv.index(IMAGE_IDS[spec.image])]
                for required in ("--rm", "--pull=never", "--read-only", "--read-only-tmpfs=false",
                                 "--cap-drop=all", "--security-opt=no-new-privileges",
                                 "--pids-limit=256", "--http-proxy=false", "--user=65532:65532"):
                    self.assertIn(required, options)
                for word in options:
                    self.assertIsNone(re.match(
                        r"(-p$|--publish|-P$|--privileged|--cap-add|--device|--pid=|--ipc=|"
                        r"--network=(host|slirp|pasta|bridge)|--env|--secret|--mount)", word), word)
                networks = [word for word in options if word.startswith("--network")]
                self.assertEqual(len(networks), 1)

    def test_networks(self):
        expected = {
            "clapet": "--network=none", **{name: "--network=none" for name in OPERATORS},
            "drop-high": "--network=stp-test-high:ip=10.89.4.10",
            "drop-low": "--network=stp-test-low:ip=10.89.5.10",
            "gateway-high": "--network=stp-test-high", "gateway-low": "--network=stp-test-low",
            "promotion": "--network=stp-test-high", "control-sync": "--network=stp-test-high",
        }
        for name, spec, _ in self.specs():
            with self.subTest(name):
                self.assertIn(expected[name], definition.podman_argv(self.appliance, spec, name))

    def test_a_gateway_is_given_nothing_of_the_other_side(self):
        for side, wrong in (("high", "low"), ("low", "high")):
            spec = definition.service(self.appliance, f"gateway-{side}")
            argv = definition.podman_argv(self.appliance, spec, f"gateway-{side}")
            self.assertEqual(flag(argv, "--receiver"), f"https://{ADDRESS[side]}:8443")
            self.assertNotIn(ADDRESS[wrong], " ".join(argv))
            for volume in volumes(argv):
                self.assertNotIn(wrong, volume.split(":")[0])
            for name, origin in definition.CONFIG[f"gateway-{side}"].items():
                self.assertNotIn(wrong, origin, name)

    def test_clients_of_high_drop(self):
        for name in ("promotion", "control-sync"):
            args = definition.service(self.appliance, name).args
            self.assertEqual(flag(args, "--high-drop"), "https://10.89.4.10:8443")
        self.assertEqual(definition.CONFIG["promotion"]["drop.pem"], "tls/drop-high.pem")
        self.assertEqual(definition.CONFIG["control-sync"]["drop.pem"], "tls/drop-high.pem")

    def test_receivers(self):
        high = definition.service(self.appliance, "drop-high")
        low = definition.service(self.appliance, "drop-low")
        self.assertEqual(flag(high.args, "--listen"), "10.89.4.10:8443")
        self.assertEqual(flag(low.args, "--listen"), "10.89.5.10:8443")
        self.assertIn("--promotion-cert", high.args)
        self.assertNotIn("--promotion-outbox", high.args)
        self.assertEqual(flag(low.args, "--promotion-outbox"), "/data/outbox")
        self.assertNotIn("--promotion-cert", low.args)

    def test_every_configuration_file_a_program_is_pointed_at_is_given_to_its_role(self):
        for name, spec, (_, _, mounts) in self.specs():
            role = mounts.get("/config", ("config/",))[0].partition("/")[2]
            for word in spec.args:
                if word.startswith("/config/"):
                    self.assertIn(word.removeprefix("/config/"), definition.CONFIG[role], name)

    def test_no_service_has_the_test_flags(self):
        for name in definition.SERVICES:
            args = definition.service(self.appliance, name).args
            self.assertFalse({"--now", "--crash-at"} & set(args), name)

    def test_operator_commands(self):
        send = definition.operator("source", ["send", "--authorization", "/inbox/a", "--item", "b"]).args
        self.assertEqual(send[0], "send")
        for name in ("--appliance", "--state", "--spool", "--policy", "--signing-key", "--ingest"):
            self.assertEqual(send.count(name), 1, name)
        retry = definition.operator("source", ["retry"]).args
        self.assertNotIn("--signing-key", retry)
        self.assertNotIn("--ingest", retry)
        self.assertNotIn("--policy", definition.operator("source", ["status"]).args)
        self.assertIn("--signing-key", definition.operator("control", ["issue"]).args)
        self.assertNotIn("--signing-key", definition.operator("control", ["status"]).args)
        imported = definition.operator("control", ["import"]).args
        self.assertEqual(imported, ("import", "--appliance", "/config/appliance", "--state", "/state",
                                    "--inbox", "/inbox"))
        retired = definition.operator("control", ["retire"]).args
        self.assertEqual(retired, ("retire", "--appliance", "/config/appliance", "--state", "/state",
                                   "--inbox", "/inbox", "--archive", "/archive"))
        for program, arguments in (("control", []), ("control", ["sync"]), ("control", ["--state"]),
                                   ("source", ["serve"]), ("source", []), ("transferctl", ["dev"]),
                                   ("gateway", ["run-once"])):
            with self.assertRaises(definition.Refused):
                definition.operator(program, arguments)

    def test_refusals(self):
        with self.assertRaises(definition.Refused):
            definition.service(self.appliance, "gateway-both")
        spec = definition.service(self.appliance, "clapet")
        del self.appliance.images["clapet"]
        with self.assertRaises(definition.Refused):
            definition.podman_argv(self.appliance, spec, "clapet")


def writable(spec):
    """The directories of the appliance that a container can write, by the path
    it has them at."""
    return {m.target: m.source for m in spec.mounts if not m.read_only}


def in_state(source):
    return source == "data/control-state" or source.startswith("data/control-state/")


class SeparationTests(unittest.TestCase):
    """What the networked CONTROL container can change, and what only an offline
    command can (docs/requests/F1.md, provisional)."""

    def setUp(self):
        self.appliance = an_appliance()

    def containers(self):
        for name in definition.SERVICES:
            yield name, definition.service(self.appliance, name)
        for name in OPERATORS:
            program, command = name.split()
            yield name, definition.operator(program, [command])

    def test_sync_writes_only_its_inbox(self):
        spec = definition.service(self.appliance, "control-sync")
        self.assertEqual(writable(spec), {"/state/receipts": "data/control-inbox"})
        for command in ("issue", "label", "status"):
            for mount in definition.operator("control", [command]).mounts:
                self.assertFalse(mount.source.startswith("data/control-inbox"), command)

    def test_only_issue_and_import_write_the_state_that_status_reads(self):
        writers = {name for name, spec in self.containers()
                   if any(in_state(source) for source in writable(spec).values())}
        self.assertEqual(writers, {"control issue", "control import"})

    def test_nothing_with_a_network_writes_the_state_that_status_reads(self):
        for name, spec in self.containers():
            if spec.network:
                with self.subTest(name):
                    self.assertFalse([s for s in writable(spec).values() if in_state(s)])

    def test_only_sync_and_retire_write_the_inbox(self):
        """sync puts entries in. retire, which a person runs with no network,
        takes out those that import took (owner answer 36)."""
        for name, spec in self.containers():
            mounts = [m for m in spec.mounts if m.source == "data/control-inbox"]
            with self.subTest(name):
                self.assertEqual(
                    [m.read_only for m in mounts],
                    {"control-sync": [False], "control import": [True], "control retire": [False]}.get(name, []))

    def test_retire_is_given_no_signing_key_no_network_and_a_state_it_cannot_write(self):
        spec = definition.operator("control", ["retire"])
        self.assertEqual(spec.network, "")
        self.assertNotIn("--signing-key", spec.args)
        self.assertEqual({m.source: m.read_only for m in spec.mounts},
                         {"config/control": True, "data/control-state": True,
                          "data/control-inbox": False, "data/control-archive": False})

    def test_only_retire_is_given_the_archive(self):
        """The networked container never sees what was retired, and no service
        runs retire."""
        for name, spec in self.containers():
            with self.subTest(name):
                given = [m for m in spec.mounts if m.source.startswith("data/control-archive")]
                self.assertEqual(bool(given), name == "control retire")
        for name in definition.SERVICES:
            self.assertNotIn("retire", definition.service(self.appliance, name).args)

    def test_retire_is_given_the_memory_limit_of_import(self):
        """It reads the same entries, which the networked container wrote."""
        spec = definition.operator("control", ["retire"])
        argv = definition.podman_argv(self.appliance, spec, "control retire")
        self.assertIn("--memory=1g", argv)
        self.assertIn("--memory-swap=1g", argv)
        self.assertLess(argv.index("--memory=1g"), argv.index(IMAGE_IDS[spec.image]))

    def test_import_is_given_no_signing_key_and_no_network(self):
        spec = definition.operator("control", ["import"])
        self.assertEqual(spec.network, "")
        self.assertNotIn("--signing-key", spec.args)
        self.assertEqual({m.source for m in spec.mounts},
                         {"config/control", "data/control-state", "data/control-inbox"})
        self.assertNotIn("signing.seed", definition.CONFIG["control"])

    def test_import_is_given_a_memory_limit_without_swap(self):
        """What it reads is written by the networked container. The program
        bounds what an entry costs; this is the last bound if it is wrong
        (docs/requests/T-120.md, provisional)."""
        spec = definition.operator("control", ["import"])
        argv = definition.podman_argv(self.appliance, spec, "control import")
        self.assertIn("--memory=1g", argv)
        self.assertIn("--memory-swap=1g", argv)
        # The limit is in the options, not in the arguments of the program.
        self.assertLess(argv.index("--memory=1g"), argv.index(IMAGE_IDS[spec.image]))

    def test_a_container_with_no_memory_limit_is_given_none_by_accident(self):
        for name, spec in self.containers():
            if name in ("control import", "control retire"):
                continue
            with self.subTest(name):
                argv = definition.podman_argv(self.appliance, spec, name)
                self.assertEqual([w for w in argv if w.startswith("--memory")], [])

    def test_a_mount_inside_another_follows_it_and_has_a_place_to_be(self):
        """The inbox is the receipts directory of a read-only state. Podman can
        make no directory in a read-only mount, so the place is made by init."""
        for name, spec in self.containers():
            for i, inner in enumerate(spec.mounts):
                for j, outer in enumerate(spec.mounts):
                    inside = inner.target.startswith(outer.target.rstrip("/") + "/")
                    if i == j or not inside:
                        continue
                    with self.subTest(name, inner=inner.target):
                        self.assertLess(j, i)
                        place = outer.source + inner.target.removeprefix(outer.target.rstrip("/"))
                        self.assertIn(place.removeprefix("data/"), definition.DATA)

    def test_init_makes_the_directories_of_the_split(self):
        for name in ("control-inbox", "control-archive", "control-state/issued", "control-state/receipts"):
            self.assertIn(name, definition.DATA)
        # A directory comes after the one it is in.
        for name in definition.DATA:
            parent = str(pathlib.PurePosixPath(name).parent)
            if parent != ".":
                self.assertLess(definition.DATA.index(parent), definition.DATA.index(name), name)


class ConfigurationTests(unittest.TestCase):
    def test_each_secret_goes_to_one_role(self):
        holders = {}
        for role, files in definition.CONFIG.items():
            for origin in files.values():
                if origin.endswith((".seed", ".key")):
                    holders.setdefault(origin, []).append(role)
        # Five signing seeds, a key for each client and one for each drop.
        self.assertEqual(len(holders), 5 + len(definition.CLIENTS) + 2, sorted(holders))
        for origin, roles in holders.items():
            self.assertEqual(len(roles), 1, origin)

    def test_gateways_hold_no_signing_key(self):
        for role in ("gateway-high", "gateway-low"):
            self.assertNotIn("signing.seed", definition.CONFIG[role])

    def test_distribute(self):
        with tempfile.TemporaryDirectory() as directory:
            provision = pathlib.Path(directory) / "provision"
            for files in definition.CONFIG.values():
                for origin in files.values():
                    (provision / origin).parent.mkdir(parents=True, exist_ok=True)
                    (provision / origin).write_text(origin)
            config = pathlib.Path(directory) / "config"
            definition.distribute(provision, config)
            self.assertEqual(sorted(os.listdir(config)), sorted(definition.CONFIG))
            for role, files in definition.CONFIG.items():
                self.assertEqual(sorted(os.listdir(config / role)), sorted(files))
                self.assertEqual(stat.S_IMODE((config / role).stat().st_mode), 0o700)
                for name, origin in files.items():
                    self.assertEqual((config / role / name).read_text(), origin)
                    self.assertEqual(stat.S_IMODE((config / role / name).stat().st_mode), 0o600)
            with self.assertRaises(FileExistsError):
                definition.distribute(provision, config)

    def test_certificate_script(self):
        script = definition.certificate_script({"high": "10.0.0.10", "low": "10.0.1.10"})
        self.assertIn("subjectAltName=IP:10.0.0.10,DNS:high-drop.synthetic.invalid\"", script)
        self.assertIn("subjectAltName=IP:10.0.1.10,DNS:low-drop.synthetic.invalid\"", script)
        self.assertEqual(script.count("extendedKeyUsage=serverAuth"), 2)
        self.assertEqual(script.count("extendedKeyUsage=clientAuth"), len(definition.CLIENTS))
        self.assertEqual(script.count("ec_paramgen_curve:P-256"), 3 + len(definition.CLIENTS))
        # The CA's key is written outside the directory that is kept.
        self.assertEqual(set(re.findall(r"\S*ca\.key", script)), {"/tmp/ca.key"})
        with self.assertRaises(ValueError):
            definition.certificate_script({"high": "10.0.0.10\"; true", "low": "10.0.1.10"})


    def test_what_each_certificate_may_do(self):
        script = definition.certificate_script({"high": "10.0.0.10", "low": "10.0.1.10"})
        lines = script.splitlines()
        self.assertEqual(lines[:3], ["set -eu", "umask 077", "cd /out"])
        new = ["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
               "-nodes", "-sha256", "-days", "30", "-subj"]
        authority = [*new, "/CN=synthetic development CA",
                     "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
                     "-addext", "keyUsage=critical,keyCertSign",
                     "-keyout", "/tmp/ca.key", "-out", "ca.pem"]

        def leaf(name, usage, *names):
            return [*new, f"/CN={name}", "-CA", "ca.pem", "-CAkey", "/tmp/ca.key",
                    "-addext", "basicConstraints=critical,CA:FALSE",
                    "-addext", "keyUsage=critical,digitalSignature",
                    "-addext", f"extendedKeyUsage={usage}", *names,
                    "-keyout", f"{name}.key", "-out", f"{name}.pem"]

        want = [authority] + [
            leaf(f"drop-{side}", "serverAuth", "-addext",
                 f"subjectAltName=IP:{address},DNS:{side}-drop.synthetic.invalid")
            for side, address in (("high", "10.0.0.10"), ("low", "10.0.1.10"))
        ] + [
            leaf(client, "clientAuth", "-addext", f"subjectAltName=URI:urn:stp:synthetic:drop:{side}")
            for client, side in (("gateway-high", "high"), ("gateway-low", "low"), ("promotion", "high"),
                                 ("management-high", "high"), ("management-low", "low"))
        ]
        # Every command of the script and every argument of each: nothing more
        # is run, and no certificate is given anything more.
        self.assertEqual([shlex.split(line) for line in lines[3:]], want)

    def test_the_certificate_container(self):
        drops = {"high": "10.0.0.10", "low": "10.0.1.10"}
        calls = []
        with mock.patch.object(definition, "podman", lambda *args, **_: calls.append(args)):
            definition.certificates("stp-test", pathlib.Path("/srv/stp/.provision/tls"), drops)
        # No network, a read-only root, no capability, the CA's key in a memory
        # file system and one directory of the host, for what is kept.
        self.assertEqual([list(call) for call in calls], [[
            "run", "--rm", "--pull=never", "--network=none", "--name", "stp-test-certificates",
            "--label", "stp.appliance=stp-test", "--read-only", "--read-only-tmpfs=false",
            "--cap-drop=all", "--security-opt=no-new-privileges", "--pids-limit=256", "--http-proxy=false",
            "--userns=keep-id:uid=65532,gid=65532", "--user=65532:65532",
            "--tmpfs", "/tmp:rw,mode=1777", "--env", "HOME=/tmp",
            "--volume", "/srv/stp/.provision/tls:/out:z",
            definition.base_image(), "sh", "-c", definition.certificate_script(drops)]])


class FilesTests(unittest.TestCase):
    """No container is given a file it does not read."""

    def containers(self):
        appliance = an_appliance()
        for name in definition.SERVICES:
            yield name, definition.service(appliance, name)
        for name in SEEN:
            if " " in name:
                program, command = name.split()
                yield name, definition.operator(program, [command])

    def test_each_container_sees_its_files_and_no_other(self):
        containers = dict(self.containers())
        self.assertEqual(set(containers), set(SEEN))
        for name, spec in containers.items():
            with self.subTest(name):
                self.assertEqual(seen(spec.mounts), under_config(SEEN[name]))

    def test_each_file_a_container_sees_is_one_its_program_is_pointed_at(self):
        for name, spec in self.containers():
            with self.subTest(name):
                self.assertEqual(set(seen(spec.mounts)), {w for w in spec.args if w.startswith("/config/")})

    def test_who_sees_each_secret(self):
        holders = {}
        for name, spec in self.containers():
            for origin in seen(spec.mounts).values():
                if origin.endswith((".seed", ".key")):
                    holders.setdefault(origin, set()).add(name)
        # No container has management-low's key: no service uses that identity.
        self.assertEqual(holders, {
            CONTROL_SEED: {"control issue"},
            SOURCE_SEED: {"source send"},
            "deployment/high-drop-01.receipt-signing-high.seed": {"drop-high"},
            "deployment/low-drop-01.receipt-signing-low.seed": {"drop-low"},
            "deployment/low-drop-01.promotion-signing.seed": {"promotion"},
            "tls/management-high.key": {"control-sync"},
            "tls/gateway-high.key": {"gateway-high"},
            "tls/gateway-low.key": {"gateway-low"},
            "tls/promotion.key": {"promotion"},
            "tls/drop-high.key": {"drop-high"},
            "tls/drop-low.key": {"drop-low"},
        })

    def test_the_configuration_check_is_given_only_what_it_reads(self):
        calls = []
        with mock.patch.object(definition, "transferctl",
                               lambda _, mounts, *args: calls.append((tuple(mounts), args))):
            definition.check_configuration(an_appliance())
        flags = {"/config/appliance": "--appliance", "/config/signing.seed": "--signing-key",
                 "/config/source-policy.json": "--policy"}
        checked = set()
        for mounts, args in calls:
            with self.subTest(mounts[0].source):
                self.assertEqual(args[:2], ("config", "check"))
                given = seen(mounts)
                self.assertEqual(dict(zip(args[3::2], args[2::2])),
                                 {path: flags.get(path) for path in given})
                checked.update(given.values())
        # Every record, seed and policy is still read; no certificate or TLS key.
        self.assertEqual(checked, {origin for files in SEEN.values() for origin in files.values()
                                   if origin.startswith("deployment/")})


class DemonstrationFilesTests(unittest.TestCase):
    """The containers the demonstration adds are given what they read."""

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.appliance = an_appliance(pathlib.Path(directory.name).resolve())
        for name in definition.DATA:
            (self.appliance.root / "data" / name).mkdir(parents=True, exist_ok=True)
        self.demo = demo.Demo(self.appliance, say=lambda _: None)
        self.specs = []

    def data(self, relative):
        return self.appliance.root / "data" / relative

    def test_package_inspection(self):
        self.demo.container = lambda spec, *_, **__: self.specs.append(spec)
        for side in definition.SIDES:
            self.specs.clear()
            self.demo.transferctl(f"gateway-{side}", f"{side}-side/spool", "package", "inspect")
            with self.subTest(side):
                self.assertEqual(seen(self.specs[0].mounts), {
                    "/config/appliance": f"deployment/{side}-gateway-01.appliance"})

    def test_receipt_probes(self):
        def container(spec, *_, **__):
            self.specs.append(spec)
            return {"receipts": []}

        self.demo.container = container
        for route, side in (("HIGH", "high"), ("LOW", "low")):
            self.specs.clear()
            self.demo.served(route)
            with self.subTest(route):
                self.assertEqual(seen(self.specs[0].mounts),
                                 under_config(client_of(side, f"management-{side}")))

    def test_receipt_verification(self):
        t = demo.Transfer("HIGH", "high", "an-id", "a-digest", manifest="m", ciphertext="c")

        def container(spec, *_, **__):
            self.specs.append(spec)
            return {"transfer_id": "an-id", "original_route": "HIGH", "outcome": "COLLECTED",
                    "collection": "HIGH", "receiver": "r", "ingest": "DIRECT",
                    "authorization_digest": "a-digest", "manifest_digest": "m", "ciphertext_digest": "c"}

        self.demo.container = container
        self.demo.receipt(b"synthetic", t, "HIGH", "r", "DIRECT")
        self.assertEqual(seen(self.specs[0].mounts), {"/config/appliance": CONTROL_RECORD})

    def test_receipts_are_imported_after_sync_takes_them(self):
        """What sync leaves in its inbox is not CONTROL's until import has taken
        it: status shows nothing before that (docs/requests/F1.md)."""
        calls = []
        self.demo.service = lambda name, status=demo.ACCEPTED, want=None: calls.append(("service", name, want))
        self.demo.operator = lambda program, *args, status=demo.ACCEPTED, want=None: calls.append(
            (program, args, want))
        takes = [{"transfer_id": f"id-{i}", "collection": "HIGH", "outcome": "COLLECTED"} for i in range(2)]
        self.demo.control_takes_receipts([{"position": i, **t} for i, t in enumerate(takes)])
        self.assertEqual(calls, [
            ("service", "control-sync",
             {"accepted": [{"position": 0, **takes[0]}, {"position": 1, **takes[1]}], "refused": []}),
            ("control", ("import",),
             {"accepted": [{"position": 0, **takes[0]}, {"position": 0, **takes[1]}], "refused": [],
              "ignored": 0})])
        calls.clear()
        self.demo.control_takes_receipts([])
        self.assertEqual(calls, [
            ("service", "control-sync", {"accepted": [], "refused": []}),
            ("control", ("import",), {"accepted": [], "refused": [], "ignored": 0})])

    def test_authorization_verification_and_provenance(self):
        class Stop(Exception):
            pass

        ids = {route: f"00000000-0000-7000-8000-00000000000{i}" for i, route in enumerate(demo.ROUTES)}

        def container(spec, *_, **__):
            self.specs.append(spec)
            route = demo.LOW if "/input/low.auth" in spec.args else demo.HIGH
            return {"transfer_id": ids[route], "route": route, "authorization_digest": "a-digest",
                    "issuer": "control-01"}

        def stop(*_):
            raise Stop

        self.demo.container = container
        self.demo.control_status = self.demo.issue = lambda *_, **__: None
        self.demo.authorize = lambda route, name: demo.Transfer(route, name, ids[route], "a-digest")
        self.demo.label = stop
        with self.assertRaises(Stop):
            self.demo.run()
        records = {"transferctl": SOURCE_RECORD, "demotool": CONTROL_RECORD}
        self.assertEqual([spec.image for spec in self.specs], ["transferctl", "demotool"] * 2)
        for spec in self.specs:
            with self.subTest(spec.image):
                self.assertEqual(seen(spec.mounts), {"/config/appliance": records[spec.image]})

    def test_label_reading(self):
        def container(spec, *_, **__):
            self.specs.append(spec)
            return {"bytes": 9}

        for kind in ("auth", "scanned"):
            self.data(f"control-exchange/high.{kind}").write_bytes(b"synthetic")
        self.demo.container = container
        self.demo.operator = lambda *_, **__: None
        self.demo.label(demo.Transfer("HIGH", "high", "an-id"))
        self.assertEqual(seen(self.specs[0].mounts), {"/config/appliance": CONTROL_RECORD})

    def test_the_authorizations_made_to_be_refused(self):
        def container(spec, *_, **__):
            self.specs.append(spec)
            if spec.image == "control":
                self.data("stranger/out/stranger.auth").write_bytes(b"synthetic")
            if spec.args[:2] == ("authorization", "create"):
                self.data("control-exchange/expired.auth").write_bytes(b"synthetic")

        self.data("control-exchange/spare.auth").write_bytes(b"synthetic")
        self.demo.container = container
        self.demo.send = self.demo.source_status = lambda *_, **__: None
        self.demo.authorize = lambda route, name: demo.Transfer(route, name, "spare-id")
        sent = {route: demo.Transfer(route, route.lower(), f"{route}-id") for route in demo.ROUTES}
        self.demo.invalid_authorizations(sent)
        (stranger,) = [spec for spec in self.specs if spec.image == "control"]
        (expired,) = [spec for spec in self.specs if spec.args[:2] == ("authorization", "create")]
        # CONTROL of the stranger: its own record and seed, not the other keys
        # made with them.
        keys = ("control-01.appliance", "control-01.authorization-signing.seed")
        self.assertCountEqual(
            [(m.source, m.target, m.read_only) for m in stranger.mounts if m.target.startswith("/config")],
            [(f"data/stranger/keys/{name}", f"/config/{name}", True) for name in keys])
        self.assertEqual(seen(expired.mounts), under_config(SEEN["control issue"]))


class RecordTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = pathlib.Path(directory.name).resolve()
        self.record = {"version": 1, "name": "stp-test",
                       "networks": {"high": {"subnet": "10.89.4.0/24"}, "low": {"subnet": "10.89.5.0/24"}}}
        self.images = {name: IMAGE_IDS[name] for name in definition.IMAGES}

    def write(self, record=None, images=None):
        (self.root / "appliance.json").write_text(record or json.dumps(self.record))
        (self.root / "images.json").write_text(images or json.dumps(self.images))

    def refused(self):
        with self.assertRaises(definition.Refused):
            definition.load(self.root)

    def test_load(self):
        self.write()
        loaded = definition.load(self.root)
        self.assertEqual(loaded.networks["high"].drop, "10.89.4.10")
        self.assertEqual(loaded.networks["low"].name, "stp-test-low")

    def test_bad_records_are_refused(self):
        good = json.dumps(self.record)
        changes = [
            lambda r: r.update(version=2), lambda r: r.update(extra=1), lambda r: r.pop("networks"),
            lambda r: r.update(name="Bad Name"), lambda r: r.update(name="a" * 40),
            lambda r: r["networks"].pop("low"),
            lambda r: r["networks"]["high"].update(subnet="8.8.8.0/24"),
            lambda r: r["networks"]["high"].update(subnet="10.89.4.0/30"),
            lambda r: r["networks"]["high"].update(subnet="10.89.4.7/24"),
            lambda r: r["networks"]["high"].update(subnet="10.89.5.0/24"),
            lambda r: r["networks"]["high"].update(drop="10.89.4.99"),
        ]
        for change in changes:
            record = json.loads(good)
            change(record)
            self.write(json.dumps(record))
            with self.subTest(record):
                self.refused()
        for text in ("[]", "{", good[:-1] + ', "version": 1}'):
            self.write(text)
            self.refused()

    def test_bad_image_records_are_refused(self):
        for images in (
                {}, {**self.images, "gateway": "localhost/stp/gateway:dev"},
                {**self.images, "other": IMAGE_IDS["gateway"]},
                {k: v for k, v in self.images.items() if k != "clapet"},
                {**self.images, "clapet": IMAGE_IDS["clapet"] + "0"}):
            self.write(images=json.dumps(images))
            with self.subTest(images):
                self.refused()

    def test_unsafe_paths_are_refused(self):
        for path in ("/", "/tmp/a b", "/tmp/a:b", "/tmp/a,b", "/tmp/a%h", "/tmp/a$b", '/tmp/a"b'):
            with self.subTest(path), self.assertRaises(definition.Refused):
                definition.safe_path(path)

    def test_init_overwrites_nothing(self):
        (self.root / "images.json").write_text(json.dumps(self.images))
        for existing in ("appliance.json", "config", "data", ".provision"):
            path = self.root / existing
            path.write_text("kept")
            with self.subTest(existing), mock.patch.object(definition, "podman", no_podman), \
                    self.assertRaises(definition.Refused):
                definition.init(self.root, "stp-test")
            self.assertEqual(path.read_text(), "kept")
            path.unlink()
        with mock.patch.object(definition, "podman", no_podman):
            for name, limit in (("Bad", 4096), ("ok", 0), ("ok", definition.CLAPET_LIMIT + 1)):
                with self.assertRaises(definition.Refused):
                    definition.init(self.root, name, limit)

    def test_a_failed_init_leaves_no_keys_and_no_network(self):
        (self.root / "images.json").write_text(json.dumps(self.images))
        calls = []

        def podman(*args, check=True, **_):
            calls.append(args)
            if args[:2] == ("network", "exists"):
                return subprocess.CompletedProcess(args, 1, b"", b"")
            if args[:2] == ("network", "inspect"):
                third = 4 if args[2].endswith("high") else 5
                found = [{"labels": {definition.LABEL: "stp-test"}, "internal": True,
                          "subnets": [{"subnet": f"10.89.{third}.0/24"}]}]
                return subprocess.CompletedProcess(args, 0, json.dumps(found).encode(), b"")
            if args[0] == "run":
                # dev init has "written" a seed, and the certificates fail.
                if "openssl" in args[-1]:
                    raise definition.Refused("synthetic failure")
                (self.root / ".provision" / "seed").write_text("synthetic")
            return subprocess.CompletedProcess(args, 0, b"", b"")

        with mock.patch.object(definition, "podman", podman), self.assertRaises(definition.Refused):
            definition.init(self.root, "stp-test")
        self.assertEqual(sorted(os.listdir(self.root)), ["images.json"])
        self.assertEqual([c for c in calls if c[:2] == ("network", "rm")],
                         [("network", "rm", "stp-test-high"), ("network", "rm", "stp-test-low")])

    def test_a_made_appliance_keeps_no_provisioning_directory(self):
        (self.root / "images.json").write_text(json.dumps(self.images))
        provision = self.root / ".provision"
        modes, there_at_check = [], []

        def written(path):
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("synthetic")

        def podman(*args, check=True, **_):
            if args[:2] == ("network", "exists"):
                return subprocess.CompletedProcess(args, 1, b"", b"")
            if args[:2] == ("network", "inspect"):
                third = 4 if args[2].endswith("high") else 5
                found = [{"labels": {definition.LABEL: "stp-test"}, "internal": True,
                          "subnets": [{"subnet": f"10.89.{third}.0/24"}]}]
                return subprocess.CompletedProcess(args, 0, json.dumps(found).encode(), b"")
            if args[0] == "run":
                mounted = {v.split(":")[1]: pathlib.Path(v.split(":")[0]) for v in volumes(args)}
                origins = {origin for files in definition.CONFIG.values() for origin in files.values()}
                if "openssl" in args[-1]:
                    for origin in origins:
                        if origin.startswith("tls/"):
                            written(mounted["/out"] / origin.removeprefix("tls/"))
                elif "init" in args:
                    modes.append(stat.S_IMODE(provision.stat().st_mode))
                    for origin in origins | {"deployment/held-by-no-role.seed"}:
                        if origin.startswith("deployment/"):
                            written(mounted["/provision"] / origin)
                else:
                    self.assertIn("check", args)
                    there_at_check.append(os.path.lexists(provision))
            return subprocess.CompletedProcess(args, 0, b"", b"")

        with mock.patch.object(definition, "podman", podman):
            made = definition.init(self.root, "stp-test")
        self.assertEqual(made.name, "stp-test")
        self.assertEqual(modes, [0o700])
        self.assertEqual(sorted(os.listdir(self.root)),
                         ["appliance.json", "config", "data", "images.json"])
        self.assertTrue(there_at_check)
        self.assertNotIn(True, there_at_check)
        self.assertEqual(sorted((name, os.path.getsize(os.path.join(at, name)))
                                for at, _, files in os.walk(self.root / "data") for name in files),
                         [(".retire-archive", 0), (".retire-inbox", 0)])
        for directory, _, _ in os.walk(self.root / "data"):
            self.assertEqual(stat.S_IMODE(os.stat(directory).st_mode), 0o700, directory)

    def test_a_network_that_is_not_this_appliances_is_refused(self):
        good = {"labels": {definition.LABEL: "stp-test"}, "internal": True,
                "subnets": [{"subnet": "10.89.4.0/24"}]}
        for change in ({"internal": False}, {"labels": {}}, {"labels": {definition.LABEL: "other"}},
                       {"subnets": []}, {"subnets": good["subnets"] * 2}):
            found = json.dumps([{**good, **change}]).encode()
            with self.subTest(change), mock.patch.object(
                    definition, "podman", lambda *a, **k: subprocess.CompletedProcess(a, 0, found, b"")), \
                    self.assertRaises(definition.Refused):
                definition.inspect_network("stp-test", "stp-test-high")

    def test_a_changed_subnet_is_refused_and_not_remade(self):
        calls = []

        def podman(*args, **_):
            calls.append(args[:2])
            found = [{"labels": {definition.LABEL: "stp-test"}, "internal": True,
                      "subnets": [{"subnet": "10.89.99.0/24"}]}]
            return subprocess.CompletedProcess(args, 0, json.dumps(found).encode(), b"")

        with mock.patch.object(definition, "podman", podman), self.assertRaises(definition.Refused):
            definition.create_networks(an_appliance())
        self.assertNotIn(("network", "create"), calls)
        self.assertNotIn(("network", "rm"), calls)

    def test_main_reports_a_refusal(self):
        with contextlib.redirect_stderr(io.StringIO()) as errors:
            self.assertEqual(definition.main(["run", "--root", str(self.root), "clapet"]), 2)
        self.assertIn("appliance:", errors.getvalue())


class LayoutTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.appliance = an_appliance(pathlib.Path(directory.name).resolve())
        self.data = self.appliance.root / "data"
        for name in definition.DATA:
            (self.data / name).mkdir(parents=True, exist_ok=True)

    def refused(self):
        with self.assertRaises(definition.Refused):
            definition.check_layout(self.appliance)

    def test_every_mounted_directory_is_one_init_makes(self):
        for name in definition.SERVICES:
            for mount in definition.service(self.appliance, name).mounts:
                if mount.source.startswith("data/"):
                    self.assertIn(mount.source.removeprefix("data/"), definition.DATA)
        for name in OPERATORS:
            program, command = name.split()
            for mount in definition.operator(program, [command]).mounts:
                if mount.source.startswith("data/"):
                    self.assertIn(mount.source.removeprefix("data/"), definition.DATA)

    def test_the_layout_init_makes_is_accepted(self):
        definition.check_layout(self.appliance)
        (self.data / "cds-ingress/route-high/sent").mkdir()
        definition.check_layout(self.appliance)

    def test_a_missing_directory_is_refused(self):
        (self.data / "ingest").rmdir()
        self.refused()

    def test_a_link_between_the_routes_is_refused(self):
        for name, target in (("cds-ingress/route-low", "route-high"),
                             ("cds-ingress/route-low/sent", "../route-high"),
                             ("low-side/spool", "../high-side/spool")):
            path = self.data / name
            if path.is_dir():
                path.rmdir()
            path.symlink_to(target)
            with self.subTest(name):
                self.refused()
            path.unlink()
            if not name.endswith("sent"):
                path.mkdir()

    def test_one_directory_under_two_names_is_refused(self):
        # What a bind mount of one flow on the other looks like to lstat.
        real = os.lstat
        high = self.data / "cds-ingress/route-high"
        low = self.data / "cds-ingress/route-low"
        with mock.patch.object(definition.os, "lstat",
                               lambda path: real(high if pathlib.Path(path) == low else path)):
            self.refused()

    def test_run_judges_the_layout_before_it_starts_anything(self):
        root = self.appliance.root
        (root / "appliance.json").write_text(json.dumps({
            "version": 1, "name": "stp-test",
            "networks": {"high": {"subnet": "10.89.4.0/24"}, "low": {"subnet": "10.89.5.0/24"}}}))
        (root / "images.json").write_text(json.dumps({n: IMAGE_IDS[n] for n in definition.IMAGES}))
        commands = [["run", "--root", str(root), name] for name in definition.SERVICES]
        commands += [[program, "--root", str(root), command] for program, command in
                     (("source", "send"), ("source", "retry"), ("source", "status"),
                      ("control", "issue"), ("control", "label"), ("control", "status"))]
        low = self.data / "cds-ingress/route-low"
        missing = self.data / "low-side/spool"
        for argv in commands:
            with self.subTest(argv[0], command=argv[-1]):
                started = []
                with mock.patch.object(definition.os, "execvp", lambda *a: started.append(a)), \
                        mock.patch.object(definition, "podman", return_value=mock.Mock(returncode=0)):
                    self.assertEqual(definition.main(argv), 0)
                    self.assertEqual(len(started), 1)
                    missing.rmdir()
                    with contextlib.redirect_stderr(io.StringIO()):
                        self.assertEqual(definition.main(argv), 2)
                    missing.mkdir()
                    low.rmdir()
                    low.symlink_to("route-high")
                    with contextlib.redirect_stderr(io.StringIO()):
                        self.assertEqual(definition.main(argv), 2)
                    low.unlink()
                    low.mkdir()
                    self.assertEqual(len(started), 1)


class ImageTests(unittest.TestCase):
    def setUp(self):
        self.text = (HERE.parent / "Containerfile").read_text()

    def test_every_base_is_pinned_and_is_the_toolchain_images(self):
        dev = (HERE.parents[1] / "dev" / "Containerfile").read_text()
        (toolchain,) = re.findall(r"^FROM (\S+)$", dev, re.M)
        self.assertRegex(toolchain, r"@sha256:[0-9a-f]{64}$")
        bases = re.findall(r"^FROM (\S+)", self.text, re.M)
        self.assertEqual(set(bases), {toolchain, "scratch"})
        self.assertEqual(definition.base_image(), toolchain)

    def test_each_image_is_one_program_run_without_privilege(self):
        stages = re.split(r"^FROM scratch AS ", self.text, flags=re.M)[1:]
        names = [stage.split()[0] for stage in stages]
        self.assertCountEqual(names, definition.IMAGES + definition.DEMO_IMAGES)
        for stage in stages:
            lines = [line for line in stage.splitlines()[1:] if line and not line.startswith("#")]
            self.assertEqual([line.split()[0] for line in lines], ["COPY", "USER", "ENTRYPOINT"], stage)
            self.assertEqual(lines[1], "USER 65532:65532")

    def test_the_build_has_no_network(self):
        argv = definition.build_argv("gateway", pathlib.Path("/cache/mod"), pathlib.Path("/tmp/iid"))
        self.assertIn("--network=none", argv)
        self.assertIn("/cache/mod:/go/pkg/mod:ro,z", argv)
        self.assertNotRegex(self.text, r"(?m)^\s*(RUN|&&).*(apt-get|go mod download|curl|wget)")
        self.assertIn("GOPROXY=off", self.text)

    def test_build_needs_the_module_cache(self):
        with tempfile.TemporaryDirectory() as directory, mock.patch.object(definition, "podman", no_podman):
            with self.assertRaises(definition.Refused):
                definition.build(directory, os.path.join(directory, "absent"))


class UnitTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = pathlib.Path(directory.name).resolve()
        (self.root / "appliance.json").write_text(json.dumps({
            "version": 1, "name": "stp-test",
            "networks": {"high": {"subnet": "10.89.4.0/24"}, "low": {"subnet": "10.89.5.0/24"}}}))
        (self.root / "images.json").write_text(json.dumps({n: IMAGE_IDS[n] for n in definition.IMAGES}))
        self.units = definition.render_units(self.root)

    def test_no_placeholder_is_left(self):
        for name, text in self.units.items():
            self.assertNotRegex(text, r"@[A-Z]+@", name)

    def test_each_service_has_a_unit_that_runs_it(self):
        run = re.compile(r"^ExecStart=/usr/bin/python3 -I -B (\S+) run --root (\S+) (\S+)$", re.M)
        for service in definition.SERVICES:
            text = self.units[f"stp-{service}.service"]
            ((program, root, named),) = run.findall(text)
            self.assertEqual((program, root, named),
                             (str(HERE.parent / "appliance.py"), str(self.root), service))
            self.assertIn(f"ExecStopPost=-/usr/bin/podman rm --force --ignore stp-test-{service}", text)
            kind = "exec" if service in definition.LONG_RUNNING else "oneshot"
            self.assertIn(f"Type={kind}\n", text, service)
            if service != "clapet":
                self.assertIn("Requires=stp-networks.service", text, service)
                # Without the order it would not wait for the networks.
                self.assertRegex(text, r"(?m)^After=(.* )?stp-networks\.service( |$)", service)
        services = {f"stp-{s}.service" for s in definition.SERVICES} | {"stp-networks.service"}
        self.assertEqual({n for n in self.units if n.endswith(".service")}, services)

    def test_what_starts_by_itself(self):
        wanted = {n for n, text in self.units.items() if "WantedBy=stp.target" in text}
        self.assertEqual(wanted, {
            "stp-clapet.service", "stp-drop-high.service", "stp-drop-low.service",
            "stp-gateway-high.path", "stp-gateway-high.timer", "stp-gateway-low.path",
            "stp-gateway-low.timer", "stp-promotion.path", "stp-promotion.timer"})

    def test_paths_watch_what_the_run_reads(self):
        appliance = definition.load(self.root)
        for service, watched in (("gateway-high", "data/high-side/spool"),
                                 ("gateway-low", "data/low-side/spool"),
                                 ("promotion", "data/drop-low/outbox")):
            self.assertIn(f"PathChanged={self.root}/{watched}\n", self.units[f"stp-{service}.path"])
            for kind in ("path", "timer"):
                self.assertIn(f"Unit=stp-{service}.service\n", self.units[f"stp-{service}.{kind}"])
            mounts = [m.source for m in definition.service(appliance, service).mounts]
            self.assertTrue(any(watched == m or watched.startswith(m + "/") for m in mounts), service)

    def test_a_network_that_could_not_be_made_is_tried_again(self):
        # A host that starts with a full disk cannot run podman. The services
        # that require the networks have to wait for them and not be given up.
        unit, service = self.units["stp-networks.service"].split("[Service]\n")
        self.assertIn("StartLimitIntervalSec=0", unit.splitlines())
        for line in ("Type=oneshot", "RemainAfterExit=yes", "Restart=on-failure", "RestartMode=direct",
                     "RestartSec=5"):
            self.assertIn(line, service.partition("[")[0].splitlines())

    def test_a_burst_of_changes_does_not_stop_the_triggering(self):
        # With systemd's default start limit, a few changes in a row fail the
        # service's start and with it the path unit, which then stays failed.
        triggered = {re.search(r"^Unit=(\S+)$", text, re.M)[1]
                     for name, text in self.units.items() if name.endswith(".path")}
        self.assertEqual(triggered, {"stp-gateway-high.service", "stp-gateway-low.service",
                                     "stp-promotion.service"})
        for name in triggered:
            with self.subTest(name):
                unit = re.search(r"^\[Unit\]\n(.*?)(?=^\[|\Z)", self.units[name], re.M | re.S)[1]
                limits = re.findall(r"^(StartLimit\w*)=(.*)$", self.units[name], re.M)
                self.assertEqual(limits, [("StartLimitIntervalSec", "0")])
                self.assertIn("\nStartLimitIntervalSec=0\n", "\n" + unit)

    def test_render_refuses_to_overwrite(self):
        out = self.root / "units"
        argv = ["render-systemd", "--root", str(self.root), "--out", str(out)]
        self.assertEqual(definition.main(argv), 0)
        (out / "stp.target").write_text("kept")
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(definition.main(argv), 2)
        self.assertEqual((out / "stp.target").read_text(), "kept")

    def test_an_unknown_placeholder_is_refused(self):
        templates = self.root / "templates"
        templates.mkdir()
        (templates / "x.service").write_text("ExecStart=@OTHER@\n")
        with self.assertRaises(definition.Refused):
            definition.render_units(self.root, templates)


class DemonstrationTests(unittest.TestCase):
    """The demonstration's own judgements can fail."""

    def test_answers(self):
        self.assertEqual(demo.judge("x", 0, b'{"a":1}\n', b"", 0), {"a": 1})
        for status, output, errors in ((3, b"{}\n", b""), (125, b"{}\n", b""), (0, b"{}", b""),
                                       (0, b"{}\n{}\n", b""), (0, b"[]\n", b""), (0, b"x\n", b""),
                                       (0, b"{}\n", b"WARNING: DATA RACE")):
            with self.subTest(output=output, status=status), self.assertRaises(demo.Failed):
                demo.judge("x", status, output, errors, 0)

    def test_tree_sees_every_change(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            (root / "a").write_text("one")
            seen = [demo.tree(root)]
            for change in (lambda: (root / "a").write_text("two"), lambda: (root / "d").mkdir(),
                           lambda: (root / "d" / ".hidden").write_text(""),
                           lambda: os.symlink("a", root / "l"), lambda: (root / "a").unlink()):
                change()
                seen.append(demo.tree(root))
                self.assertNotEqual(seen[-1], seen[-2])
            with self.assertRaises(OSError):
                demo.tree(root / "absent")

    def test_wait_for_a_file_that_appears_with_its_directory(self):
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory) / "flow" / "sent" / "x.pkg"

            def make():
                path.parent.mkdir(parents=True)
                path.with_suffix(".tmp").write_text("x")
                os.rename(path.with_suffix(".tmp"), path)

            writer = threading.Thread(target=make)
            writer.start()
            try:
                demo.wait_for_file(path, deadline=30)
                self.assertTrue(path.exists())
            finally:
                writer.join()

    def test_wait_for_a_file_ends_at_its_deadline(self):
        with tempfile.TemporaryDirectory() as directory, self.assertRaises(demo.Failed):
            demo.wait_for_file(pathlib.Path(directory) / "absent", deadline=0)

    def inspected(self, name):
        appliance = an_appliance()
        side, mounts = demo.EXPECTED[name]
        return appliance, {
            "State": {"Running": True}, "Config": {"User": "65532:65532"}, "EffectiveCaps": None,
            "HostConfig": {"ReadonlyRootfs": True, "PortBindings": {}, "NetworkMode": "bridge" if side else "none",
                           "SecurityOpt": ["no-new-privileges"]},
            "NetworkSettings": {"Networks": {f"stp-test-{side}": {}} if side else {}},
            "Mounts": [{"Destination": target, "Source": f"/srv/stp/{source}", "RW": writable}
                       for target, (source, writable) in mounts.items()],
        }

    def test_what_the_demonstration_expects_is_what_the_definition_gives(self):
        for name, (side, mounts) in demo.EXPECTED.items():
            self.assertEqual((side or "", mounts), (GIVEN[name][1], GIVEN[name][2]))
        self.assertEqual(set(demo.EXPECTED), set(definition.LONG_RUNNING))

    def test_a_container_given_more_or_less_fails(self):
        changes = {
            "stopped": lambda f: f["State"].update(Running=False),
            "writable root": lambda f: f["HostConfig"].update(ReadonlyRootfs=False),
            "capability": lambda f: f.update(EffectiveCaps=["CAP_NET_RAW"]),
            "port": lambda f: f["HostConfig"].update(PortBindings={"8443/tcp": [{}]}),
            "privileges": lambda f: f["HostConfig"].update(SecurityOpt=[]),
            "root": lambda f: f["Config"].update(User="0"),
            "second network": lambda f: f["NetworkSettings"]["Networks"].update(other={}),
            "extra mount": lambda f: f["Mounts"].append(
                {"Destination": "/x", "Source": "/srv/stp/config/control", "RW": False}),
            "missing mount": lambda f: f["Mounts"].pop(),
            "other directory": lambda f: f["Mounts"][0].update(Source="/srv/stp/data"),
            "writable": lambda f: f["Mounts"][0].update(RW=not f["Mounts"][0]["RW"]),
        }
        for name in demo.EXPECTED:
            appliance, found = self.inspected(name)
            demo.check_container(name, found, appliance)
            for what, change in changes.items():
                appliance, found = self.inspected(name)
                change(found)
                with self.subTest(name=name, what=what), self.assertRaises(demo.Failed):
                    demo.check_container(name, found, appliance)

    def test_clean_up_touches_this_run_alone(self):
        calls = []

        def podman(*args, **_):
            calls.append(args)
            found = b"abc\n" if not any(c[0] == "rm" for c in calls) else b""
            output = found if args[0] == "ps" else json.dumps([{
                "labels": {definition.LABEL: "stp-demo-1"}, "internal": True,
                "subnets": [{"subnet": "10.89.4.0/24"}]}]).encode()
            return subprocess.CompletedProcess(args, 0, output, b"")

        root = tempfile.mkdtemp()
        with mock.patch.object(definition, "podman", podman):
            self.assertEqual(demo.clean_up("stp-demo-1", root), [])
        self.assertFalse(os.path.exists(root))
        self.assertIn(f"label={definition.LABEL}=stp-demo-1", calls[0])
        self.assertEqual([c for c in calls if "rm" in c[:2]],
                         [("rm", "--force", "--ignore", "--time", "10", "abc"),
                          ("network", "rm", "stp-demo-1-high"), ("network", "rm", "stp-demo-1-low")])

    def test_clean_up_reports_a_container_that_is_still_there(self):
        def podman(*args, **_):
            if args[0] == "ps":
                return subprocess.CompletedProcess(args, 0, b"abc\n", b"")
            return subprocess.CompletedProcess(args, 1 if args[:2] == ("network", "exists") else 125, b"", b"")

        with mock.patch.object(definition, "podman", podman):
            self.assertEqual(demo.clean_up("stp-demo-1", tempfile.mkdtemp()), ["container abc"])

    def test_a_service_is_stopped_as_its_unit_stops_it(self):
        process = mock.Mock()
        process.wait.return_value = 0
        run = demo.Demo(an_appliance())
        run.running["drop-low"] = process
        with mock.patch.object(definition, "podman", no_podman):
            self.assertEqual(run.stop("drop-low"), 0)
        process.send_signal.assert_called_once_with(signal.SIGTERM)
        self.assertEqual(run.running, {})
        process.wait.side_effect = subprocess.TimeoutExpired("podman", 60)
        run.running["clapet"] = process
        with self.assertRaises(demo.Failed):
            run.stop("clapet")
        self.assertIn("clapet", run.running)


class LaterActionsTests(unittest.TestCase):
    """What the demonstration runs after the milestone: a LOW transfer that is
    not promoted, a SOURCE retry and a CONTROL retire. No container is
    started."""

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.appliance = an_appliance(pathlib.Path(directory.name).resolve())
        for name in definition.DATA:
            (self.appliance.root / "data" / name).mkdir(parents=True, exist_ok=True)
        self.demo = demo.Demo(self.appliance, say=lambda _: None)

    def data(self, relative):
        return self.appliance.root / "data" / relative

    def test_the_actions_and_what_each_must_list(self):
        sent = {route: demo.Transfer(route, route.lower(), f"{route}-id") for route in demo.ROUTES}
        spare = demo.Transfer("HIGH", "spare", "spare-id")
        misplaced = [demo.Transfer("HIGH", "misplaced-high", "m-id")]
        waiting = demo.Transfer("LOW", "low-only", "w-id")
        reconciled = [sent["HIGH"], sent["LOW"]]
        issued = [*reconciled, spare, *misplaced]
        calls = []

        def low(*args):
            calls.append(("low", args))
            return waiting

        self.demo.low_without_promotion = low
        self.demo.retry_source = lambda *args: calls.append(("retry", args))
        self.demo.retire_inbox = lambda *args: calls.append(("retire", args))
        self.demo.operator_actions(sent, spare, misplaced)
        self.assertEqual(calls, [
            ("low", (issued, reconciled)),
            ("retry", (sent["HIGH"], [sent["LOW"], waiting], misplaced)),
            ("retire", ([*issued, waiting], reconciled))])

    def test_a_low_transfer_that_is_not_promoted_stays_awaiting_its_receipt(self):
        """LOW-DROP's receipt is verified, nothing is promoted, and CONTROL is
        required to show no reconciliation."""
        calls = []
        receipts = {"LOW": [b"promoted"], "HIGH": [b"one", b"two"]}

        def authorize(route, name):
            return demo.Transfer(route, name, "w-id", "a-digest")

        def pack(t, policy=None):
            t.package_digest = "p"
            calls.append(("pack", t.promotable, policy))

        def service(name, status=demo.ACCEPTED, want=None):
            calls.append((name, want))
            if name == "gateway-low":
                receipts["LOW"] = [b"promoted", b"new"]

        self.demo.authorize = authorize
        self.demo.label = self.demo.associate = lambda _: None
        self.demo.pack = pack
        self.demo.policy_without_promotion = lambda: "data/low-only/source-policy.json"
        self.demo.released = lambda *_: None
        self.demo.service = service
        self.demo.served = lambda route: list(receipts[route])
        self.demo.receipt = lambda envelope, t, collection, *_: calls.append(("verify", envelope, collection))
        self.demo.control_takes_receipts = lambda accepted: calls.append(("takes", accepted))
        self.demo.control_status = lambda want: calls.append(("status", want))
        done = demo.Transfer("HIGH", "high", "a-id")
        t = self.demo.low_without_promotion([done], [done])
        self.assertEqual((t.route, t.promotable), ("LOW", False))
        self.assertIn(("pack", False, "data/low-only/source-policy.json"), calls)
        self.assertIn(("promotion", {**demo.promotion_line(), "ineligible": [
            {"name": "w-id.promote", "code": "NOT_ELIGIBLE"}]}), calls)
        self.assertIn(("verify", b"new", "LOW"), calls)
        self.assertEqual(calls[-2:], [
            ("takes", []),
            ("status", {"transfers": [{"transfer_id": "a-id", "route": "HIGH", "state": "RECONCILED"},
                                      {"transfer_id": "w-id", "route": "LOW", "state": "AWAITING_RECEIPT"}]})])

    def test_the_policy_without_promotion_changes_nothing_else(self):
        original = {"policy_version": 1, "purpose": "synthetic-test", "routes": {
            "HIGH": {"issuers": ["control-01"]}, "LOW": {"issuers": ["control-01"], "promotable": True}}}
        installed = self.appliance.root / "config" / "source-send" / "source-policy.json"
        installed.parent.mkdir(parents=True, exist_ok=True)
        installed.write_text(json.dumps(original))
        source = self.demo.policy_without_promotion()
        made = json.loads((self.appliance.root / source).read_text())
        self.assertIs(made["routes"]["LOW"].pop("promotable"), False)
        self.assertIs(original["routes"]["LOW"].pop("promotable"), True)
        self.assertEqual(made, original)
        self.assertIs(json.loads(installed.read_text())["routes"]["LOW"]["promotable"], True)

    def test_another_policy_or_spool_is_all_that_a_source_container_is_given_instead(self):
        specs = []
        self.demo.container = lambda spec, *_, **__: specs.append(spec)
        arguments = ["send", "--authorization", "/inbox/x", "--item", "y"]
        usual = definition.operator("source", arguments).mounts
        self.demo.source_container(arguments, "/config/source-policy.json", "data/low-only/source-policy.json")
        self.demo.source_container(arguments, "/spool", "data/aside")
        self.assertEqual(specs[0].mounts, (*usual, definition.Mount(
            "data/low-only/source-policy.json", "/config/source-policy.json", read_only=True)))
        self.assertEqual([(m.target, m.source) for m in specs[1].mounts if m not in usual],
                         [("/spool", "data/aside")])
        with self.assertRaises(demo.Failed):
            self.demo.source_container(arguments, "/nowhere", "data/aside")

    def test_a_retry_counts_an_attempt_and_makes_no_receipt(self):
        t = demo.Transfer("HIGH", "high", "a-id", "a-digest", package_digest="p")
        line = {"status": "PENDING", "transfer_id": "a-id", "route": "HIGH", "flow": "route-high",
                "attempt": 2, "package_digest": "p", "authorization_digest": "a-digest"}
        listed = []
        self.demo.source = lambda *args, **_: line
        self.demo.source_status = listed.append
        self.demo.served = lambda _: [b"one"]
        self.data("cds-ingress/route-high").mkdir(parents=True, exist_ok=True)
        self.demo.retry_source(t, [], [demo.Transfer("LOW", "m", "b-id")])
        self.assertEqual(listed, [{"transfers": [
            {"transfer_id": "a-id", "route": "HIGH", "state": "CDS_SUBMITTED", "attempts": 2},
            {"transfer_id": "b-id", "route": "LOW", "state": "UNKNOWN", "attempts": 1}]}])
        with self.assertRaises(demo.Failed):
            # The same line again: the demonstration counts a third attempt.
            self.demo.retry_source(t, [], [])
        t.attempts = 1
        receipts = iter(([b"one"], [b"one", b"two"]))
        self.demo.served = lambda _: next(receipts)
        with self.assertRaises(demo.Failed):
            self.demo.retry_source(t, [], [])

    def retire(self, change=lambda: None):
        """Runs the retire step with `control retire` played, and returns what
        was run and which marks were there then."""
        (self.data("control-inbox") / "batch").write_bytes(b"synthetic batch")
        (self.data("control-state") / "record").write_bytes(b"synthetic record")
        marks = (self.data("control-inbox/.retire-inbox"), self.data("control-archive/.retire-archive"))
        calls = []

        def operator(program, *args, status=demo.ACCEPTED, want=None):
            calls.append((args, status, want, [mark.exists() for mark in marks]))
            if args == ("retire",) and status == demo.ACCEPTED:
                os.rename(self.data("control-inbox/batch"), self.data("control-archive/batch"))
                change()

        self.demo.operator = operator
        done = demo.Transfer("HIGH", "high", "a-id")
        self.demo.retire_inbox([done], [done])
        return calls

    def test_retire_is_refused_until_a_person_has_marked_both_directories(self):
        calls = self.retire()
        status = {"transfers": [{"transfer_id": "a-id", "route": "HIGH", "state": "RECONCILED"}]}
        self.assertEqual(calls, [
            (("retire",), demo.REFUSED, {"code": "STATE_UNAVAILABLE"}, [False, False]),
            (("retire",), demo.ACCEPTED, {"retired": 1, "kept": [], "ignored": 0}, [True, True]),
            (("status",), demo.ACCEPTED, status, [True, True])])

    def test_a_new_appliance_is_retired_with_the_marks_init_made_and_no_other_file(self):
        shutil.rmtree(self.data(""))
        definition.make_data(self.appliance.root)
        calls = []
        self.demo.operator = lambda *args, **want: calls.append((args, want))
        self.demo.retire_when_new()
        self.assertEqual(calls, [(("control", "retire"), {"want": {"retired": 0, "kept": [], "ignored": 0}})])
        mark = self.data("control-inbox/.retire-inbox")
        for change in (lambda: mark.write_bytes(b"x"), mark.unlink,
                       lambda: (mark.touch(), self.data("export/left.key").touch())):
            change()
            with self.subTest(), self.assertRaises(demo.Failed):
                self.demo.retire_when_new()
        self.assertEqual(len(calls), 1)

    def actions(self, during, retired=None):
        """Runs the actions after the milestone with the transfers played, and
        during in place of the SOURCE retry. Returns what retire was given."""
        retired = [] if retired is None else retired
        self.demo.low_without_promotion = lambda *_: demo.Transfer("LOW", "low-only", "w-id")
        self.demo.retry_source = lambda *_: during()
        self.demo.retire_inbox = lambda *args: retired.append(args)
        sent = {route: demo.Transfer(route, route.lower(), f"{route}-id") for route in demo.ROUTES}
        self.demo.operator_actions(sent, demo.Transfer("HIGH", "spare", "spare-id"), [])
        return retired

    def new_appliance(self):
        shutil.rmtree(self.data(""))
        definition.make_data(self.appliance.root)
        self.demo.operator = lambda *_, **__: None
        self.demo.retire_when_new()

    def test_the_marks_of_a_new_appliance_are_still_there_after_the_transfers(self):
        self.new_appliance()
        self.assertEqual(len(self.actions(lambda: None)), 1)

    def test_a_mark_that_the_transfers_lost_or_changed_fails_before_retire(self):
        def gone(mark):
            mark.unlink()

        def filled(mark):
            mark.write_bytes(b"x")

        def linked(mark):
            mark.unlink()
            empty = self.appliance.root / "empty"  # what a followed link would accept
            empty.touch()
            mark.symlink_to(empty)

        def a_directory(mark):
            mark.unlink()
            mark.mkdir()

        def a_fifo(mark):  # empty, as a mark is, and no regular file
            mark.unlink()
            os.mkfifo(mark)

        for name in definition.RETIRE_MARKS:
            for change in (gone, filled, linked, a_directory, a_fifo):
                self.new_appliance()
                retired = []
                with self.subTest(mark=name, change=change.__name__):
                    with self.assertRaisesRegex(demo.Failed, re.escape(f"data/{name} must still be")):
                        self.actions(lambda: change(self.data(name)), retired)
                    self.assertEqual(retired, [])

    def main(self, run):
        """demo.main with no image built and no container started, on a new
        appliance, and run in place of the steps. Returns the exit status, the
        operator commands and what was printed as an error."""
        commands = []

        def init(root, name):
            definition.make_data(root)
            return an_appliance(root)

        def clean_up(name, root):
            shutil.rmtree(root)
            return []

        patches = [mock.patch.object(definition, "build", lambda *_, **__: None),
                   mock.patch.object(definition, "init", init),
                   mock.patch.object(demo, "clean_up", clean_up),
                   mock.patch.object(signal, "signal", lambda *_: None),
                   mock.patch.object(demo.Demo, "operator", lambda _, *args, **__: commands.append(args)),
                   mock.patch.object(demo.Demo, "run", lambda one: run(one, commands))]
        for patch in patches:
            patch.start()
            self.addCleanup(patch.stop)
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()) as err:
            status = demo.main(["--module-cache", "unused"])
        return status, commands, err.getvalue()

    def test_the_demonstration_checks_the_marks_of_its_new_appliance_before_the_steps(self):
        seen = []
        status, _, err = self.main(lambda one, commands: seen.append((one.checked_new_marks, list(commands))))
        self.assertEqual((status, seen), (0, [(True, [("control", "retire")])]), err)

    def test_a_mark_lost_during_the_demonstration_is_a_failure(self):
        def run(one, _):
            one.low_without_promotion = lambda *_: demo.Transfer("LOW", "low-only", "w-id")
            one.retry_source = lambda *_: one.path(definition.RETIRE_MARKS[0]).unlink()
            sent = {route: demo.Transfer(route, route.lower(), f"{route}-id") for route in demo.ROUTES}
            one.operator_actions(sent, demo.Transfer("HIGH", "spare", "spare-id"), [])

        status, _, err = self.main(run)
        self.assertEqual(status, 1, err)
        self.assertIn("demonstration FAILED", err)
        self.assertIn(definition.RETIRE_MARKS[0], err)

    def test_a_retire_that_changes_the_state_or_loses_a_batch_fails(self):
        for change in (lambda: (self.data("control-state") / "record").write_bytes(b"changed"),
                       lambda: (self.data("control-archive") / "batch").unlink()):
            with self.subTest(), self.assertRaises(demo.Failed):
                self.retire(change)
            for name in ("control-inbox/.retire-inbox", "control-archive/.retire-archive"):
                self.data(name).unlink(missing_ok=True)
            (self.data("control-archive") / "batch").unlink(missing_ok=True)

    def test_wait_for_removal(self):
        path = self.data("cds-ingress") / "x.pkg"
        demo.wait_for_removal(path, deadline=0)
        path.write_bytes(b"synthetic")
        with self.assertRaises(demo.Failed):
            demo.wait_for_removal(path, deadline=0)
        mover = threading.Thread(target=os.rename, args=(path, path.with_name("gone")))
        mover.start()
        try:
            demo.wait_for_removal(path, deadline=30)
            self.assertFalse(path.exists())
        finally:
            mover.join()


class RetrievalTests(unittest.TestCase):
    """`export` and `open` (docs/ACCEPTANCE.md sections 12 and 13): the one
    container given a recipient key is the opener's, with no network."""

    ID = "01900000-0000-7000-8000-000000000001"

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.appliance = an_appliance(pathlib.Path(directory.name).resolve())

    def specs(self):
        appliance = self.appliance
        for name in definition.SERVICES:
            yield name, definition.service(appliance, name)
        for name in OPERATORS:
            program, command = name.split()
            yield name, definition.operator(program, [command])
        for side in definition.SIDES:
            yield f"export {side}", definition.export(side, self.ID)

    def test_only_the_opener_is_given_a_recipient_key(self):
        for name, spec in self.specs():
            with self.subTest(name):
                self.assertEqual([m for m in spec.mounts if m.source.startswith(definition.RECIPIENTS)], [])
                self.assertNotIn("/identity", spec.args)
        for side in definition.SIDES:
            with self.subTest(side):
                spec = definition.opener(side, f"{side}-{self.ID}")
                given = [m for m in spec.mounts if m.source.startswith(definition.RECIPIENTS)]
                self.assertEqual(given, [definition.Mount(definition.IDENTITIES[side], "/identity", True)])
                self.assertEqual(spec.network, "")
                self.assertIn("--network=none", definition.podman_argv(self.appliance, spec, "open"))

    def test_a_key_is_not_in_any_role_directory_or_data_directory(self):
        self.assertEqual(definition.IDENTITIES, {
            "high": "recipients/high-recipient-01.identity", "low": "recipients/low-recipient-01.identity"})
        for files in definition.CONFIG.values():
            for origin in files.values():
                self.assertNotIn("recipient", origin)
        for name in definition.DATA:
            self.assertFalse(name.startswith(definition.RECIPIENTS))

    def test_the_opener_is_given_its_own_drop_the_controls_record_and_one_export(self):
        for side in definition.SIDES:
            spec = definition.opener(side, "an-export")
            got = {m.target: (m.source, m.read_only) for m in spec.mounts}
            self.assertEqual(got, {
                "/config/drop.appliance": (f"config/drop-{side}/appliance", True),
                "/config/control.appliance": ("config/control/appliance", True),
                "/identity": (definition.IDENTITIES[side], True),
                "/export": ("data/export/an-export", True),
                "/opened": ("data/opened", False)})
            self.assertEqual(spec.image, "opener")
            self.assertEqual(spec.args[0], "run-once")
            self.assertEqual(flag(spec.args, "--out"), "/opened/an-export")

    def test_export_is_given_the_appliance_file_and_the_state_to_read_and_no_key(self):
        for side in definition.SIDES:
            spec = definition.export(side, self.ID)
            got = {m.target: (m.source, m.read_only) for m in spec.mounts}
            self.assertEqual(got, {
                "/config/appliance": (f"config/drop-{side}/appliance", True),
                "/state": (f"data/drop-{side}/state", True),
                "/export": ("data/export", False)})
            self.assertEqual((spec.image, spec.network, spec.args[0]), ("receiver", "", "export"))
            self.assertEqual(flag(spec.args, "--out"), f"/export/{side}-{self.ID}")
            self.assertEqual(flag(spec.args, "--transfer"), self.ID)

    def test_what_open_and_export_take_is_checked(self):
        for bad in ("", "A" * 36, self.ID[:-1] + "A", self.ID + "x", "../" + self.ID, "x:y"):
            with self.subTest(bad), self.assertRaises(definition.Refused):
                definition.export("high", bad)
        with self.assertRaises(definition.Refused):
            definition.export("both", self.ID)
        for bad in ("", "../x", "a:b", "a,b", "A", "-a", "a/b", "x" * 101):
            with self.subTest(bad), self.assertRaises(definition.Refused):
                definition.opener("high", bad)
        with self.assertRaises(definition.Refused):
            definition.opener("both", "x")

    def test_the_directories_are_made_and_the_commands_are_there(self):
        self.assertIn("export", definition.DATA)
        self.assertIn("opened", definition.DATA)
        args = definition.parser().parse_args(["export", "--root", "/r", "low", self.ID])
        self.assertEqual((args.side, args.transfer), ("low", self.ID))
        args = definition.parser().parse_args(["open", "--root", "/r", "high", "x"])
        self.assertEqual((args.side, args.name), ("high", "x"))
        self.assertNotIn("opener", definition.IMAGES)
        self.assertIn("opener", definition.DEMO_IMAGES)


class RecipientKeyInitTests(unittest.TestCase):
    """`init` keeps the recipient keys only where the opener's image is
    recorded, in recipients/ and not in the provisioning directory."""

    def run_init(self, images):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = pathlib.Path(directory.name).resolve()
        (root / "images.json").write_text(json.dumps(images))
        seen = {}

        def podman(*args, check=True, **_):
            if args[:2] == ("network", "exists"):
                return subprocess.CompletedProcess(args, 1, b"", b"")
            if args[:2] == ("network", "inspect"):
                third = 4 if args[2].endswith("high") else 5
                found = [{"labels": {definition.LABEL: "stp-test"}, "internal": True,
                          "subnets": [{"subnet": f"10.89.{third}.0/24"}]}]
                return subprocess.CompletedProcess(args, 0, json.dumps(found).encode(), b"")
            if args[0] == "run":
                mounted = {v.split(":")[1]: pathlib.Path(v.split(":")[0]) for v in volumes(args)}
                origins = {o for files in definition.CONFIG.values() for o in files.values()}
                if "openssl" in args[-1]:
                    for origin in origins:
                        if origin.startswith("tls/"):
                            path = mounted["/out"] / origin.removeprefix("tls/")
                            path.parent.mkdir(parents=True, exist_ok=True)
                            path.write_text("synthetic")
                elif "init" in args:
                    deployment = mounted["/provision"]
                    for origin in origins:
                        if origin.startswith("deployment/"):
                            path = deployment / origin
                            path.parent.mkdir(parents=True, exist_ok=True)
                            path.write_text("synthetic")
                    (deployment / "deployment" / "recipients").mkdir(mode=0o700)
                    for side in definition.SIDES:
                        path = deployment / "deployment" / "recipients" / f"{side}-recipient-01.identity"
                        path.write_text(f"AGE-SECRET-KEY-{side}")
                        path.chmod(0o600)
                else:
                    # A check is given no recipient key.
                    seen["check"] = [v for v in volumes(args) if "recipient" in v]
                    seen.setdefault("checks", 0)
                    seen["checks"] += 1
            return subprocess.CompletedProcess(args, 0, b"", b"")

        with mock.patch.object(definition, "podman", podman):
            definition.init(root, "stp-test")
        return root, seen

    def test_with_the_opener_the_keys_are_kept_apart(self):
        root, seen = self.run_init({name: IMAGE_IDS[name] for name in definition.IMAGES + ("opener",)})
        self.assertEqual(sorted(os.listdir(root)), ["appliance.json", "config", "data", "images.json", "recipients"])
        self.assertEqual(stat.S_IMODE(os.stat(root / "recipients").st_mode), 0o700)
        for side in definition.SIDES:
            path = root / definition.IDENTITIES[side]
            self.assertEqual(path.read_text(), f"AGE-SECRET-KEY-{side}")
            self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
        self.assertEqual(seen["check"], [])
        for base, _, files in os.walk(root / "config"):
            for name in files:
                self.assertNotIn("AGE-SECRET-KEY", pathlib.Path(base, name).read_text())

    def test_without_the_opener_no_key_is_kept(self):
        root, _ = self.run_init({name: IMAGE_IDS[name] for name in definition.IMAGES})
        self.assertEqual(sorted(os.listdir(root)), ["appliance.json", "config", "data", "images.json"])

    def test_init_does_not_overwrite_recipients(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = pathlib.Path(directory.name).resolve()
        (root / "images.json").write_text(json.dumps({n: IMAGE_IDS[n] for n in definition.IMAGES + ("opener",)}))
        (root / "recipients").write_text("kept")
        with mock.patch.object(definition, "podman", no_podman), self.assertRaises(definition.Refused):
            definition.init(root, "stp-test")
        self.assertEqual((root / "recipients").read_text(), "kept")


class RetrievalDemonstrationTests(unittest.TestCase):
    """The retrieval steps of the demonstration fail when they must."""

    ID = "01900000-0000-7000-8000-000000000001"

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = pathlib.Path(directory.name).resolve()
        self.appliance = an_appliance(self.root)
        for name in definition.DATA:
            (self.root / "data" / name).mkdir(parents=True, exist_ok=True)
        (self.root / "recipients").mkdir(mode=0o700)
        for side in definition.SIDES:
            path = self.root / definition.IDENTITIES[side]
            path.write_bytes(b"AGE-SECRET-KEY-1" + side.upper().encode().ljust(58, b"X"))
            path.chmod(0o600)
        self.run_ = demo.Demo(self.appliance, say=lambda _: None)
        self.run_.note = lambda _: None

    def test_the_keys_stay_put(self):
        self.run_.keys_stay_put()

    def test_a_key_in_another_file_is_found(self):
        for where in ("config/drop-high/x", "data/opened/y", "a.log"):
            path = self.root / where
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(b"before " + (self.root / definition.IDENTITIES["high"]).read_bytes())
            with self.subTest(where), self.assertRaises(demo.Failed):
                self.run_.keys_stay_put()
            path.unlink()

    def test_a_loose_key_file_or_directory_is_refused(self):
        key = self.root / definition.IDENTITIES["low"]
        key.chmod(0o640)
        with self.assertRaises(demo.Failed):
            self.run_.keys_stay_put()
        key.chmod(0o600)
        (self.root / "recipients").chmod(0o750)
        with self.assertRaises(demo.Failed):
            self.run_.keys_stay_put()

    def test_a_refused_open_that_wrote_something_fails(self):
        name = f"high-{self.ID}"
        export = self.root / "data/export" / name
        export.mkdir()
        (export / "package.pkg").write_bytes(b"0123456789")
        (export / "receipt.cose").write_bytes(b"abcdef")

        def writes(*_, **__):
            (self.root / "data/opened" / "x").write_text("plaintext")
            return {"code": "INCONSISTENT"}

        for member in ("package.pkg", "receipt.cose"):
            with self.subTest(member), mock.patch.object(self.run_, "command", writes), \
                    self.assertRaises(demo.Failed):
                self.run_.refused_open("high", name, member, "INCONSISTENT")
            (self.root / "data/opened/x").unlink()
            shutil.rmtree(self.root / "data/export" / f"{name}-{member.split('.')[0]}-changed")
        # The changed copy is the one the opener is given, and the original is as it was.
        seen = []

        def refuses(what, argv, status, want=None):
            seen.append(argv[-1])
            return want

        with mock.patch.object(self.run_, "command", refuses):
            self.run_.refused_open("high", name, "package.pkg", "INCONSISTENT")
        self.assertEqual(seen, [f"{name}-package-changed"])
        self.assertEqual((export / "package.pkg").read_bytes(), b"0123456789")
        changed = (self.root / "data/export" / f"{name}-package-changed" / "package.pkg").read_bytes()
        self.assertEqual([a ^ b for a, b in zip(changed, b"0123456789")].count(0), 9)

    def test_opened_bytes_that_are_not_the_given_ones_fail(self):
        t = demo.Transfer(demo.HIGH, "high", self.ID, "d", "p")
        name = definition.export_name("high", self.ID)
        (self.root / "data/control-exchange" / "high.auth").write_bytes(b"signed")
        out = self.root / "data/opened" / name
        out.mkdir()
        (out / "content").write_bytes(t.content)
        (out / "authorization.cose").write_bytes(b"signed")
        for path in (out / "content", out / "authorization.cose"):
            path.chmod(0o600)

        def answers(what, argv, status, want=None):
            return want

        with mock.patch.object(self.run_, "command", answers):
            self.run_.open_package("high", name, t)
            (out / "content").write_bytes(t.content[:-1])
            with self.assertRaises(demo.Failed):
                self.run_.open_package("high", name, t)
            (out / "content").write_bytes(t.content)
            (out / "authorization.cose").write_bytes(b"other")
            with self.assertRaises(demo.Failed):
                self.run_.open_package("high", name, t)
            (out / "authorization.cose").write_bytes(b"signed")
            (out / "authorization.cose").chmod(0o644)
            with self.assertRaises(demo.Failed):
                self.run_.open_package("high", name, t)

    def test_retrieval_numbers_are_checked(self):
        self.run_.retrieval(1, "x")
        with self.assertRaises(demo.Failed):
            self.run_.retrieval(3, "x")

    def test_the_demonstration_commands_are_the_definitions(self):
        argv = self.run_.appliance_argv("open", "high", "x")
        self.assertEqual(argv[-5:], ["open", "--root", str(self.root), "high", "x"])


class InboxDocumentationTests(unittest.TestCase):
    """`control import` reads at most 256 entries of CONTROL's inbox
    (docs/ACCEPTANCE.md section 9.4, INBOX_LIMIT). Past that, later receipts are
    refused and their transfers stay AWAITING_RECEIPT. `control retire` moves
    out what import took (section 9.6), and only when a person runs it, so the
    README and the request must say when and how, and what it leaves behind
    (docs/requests/T-120.md section 8)."""

    ROOT = HERE.parents[2]

    def texts(self):
        return {"deploy/podman/README.md": (HERE.parent / "README.md").read_text(),
                "docs/requests/T-120.md": (self.ROOT / "docs/requests/T-120.md").read_text()}

    def test_the_limit_and_the_emptying_are_written_down(self):
        for name, text in self.texts().items():
            with self.subTest(name):
                for what in ("INBOX_LIMIT", "256", "AWAITING_RECEIPT", "control import", "control-sync",
                             "control retire", "control-archive"):
                    self.assertIn(what, text)
                self.assertRegex(text, r"(?i)empt(y|ied|ying) the inbox")
                self.assertRegex(text, r"(?i)\b200\b")

    def test_the_readme_shows_the_steps_and_what_they_do_not_do(self):
        text = self.texts()["deploy/podman/README.md"]
        self.assertIn("$A control --root $ROOT retire", text)
        self.assertIn("never the directory", text)
        for what in ("NOT_IMPORTED", "ARCHIVE_CONFLICT", "mkdir -m 700 $ROOT/data/control-archive"):
            self.assertIn(what, text)
        # No unit runs it, what import refuses stays, and nothing prunes the archive.
        self.assertRegex(text, r"(?i)no unit\s+(runs|starts)\s+(it|`?control retire`?)")
        self.assertRegex(text, r"(?i)a person\s+(must\s+)?removes?")
        self.assertRegex(text, r"(?i)nothing\s+(here\s+)?(prunes|bounds)")
        # The steps by hand that the command replaces are gone.
        self.assertNotIn("mv $ROOT/data/control-inbox/*", text)

    def test_the_readme_has_a_person_mark_the_inbox_and_the_archive(self):
        """retire removes from and writes to marked directories alone
        (docs/ACCEPTANCE.md section 9.6). The ledger of the state is never
        marked."""
        text = self.texts()["deploy/podman/README.md"]
        for step in ("mkdir -m 700 $ROOT/data/control-archive",
                     "touch $ROOT/data/control-inbox/.retire-inbox",
                     "touch $ROOT/data/control-archive/.retire-archive"):
            self.assertIn(step, text)
        self.assertNotRegex(text, r"control-state\S*/\.retire")
        self.assertRegex(text, r"(?i)never\s+mark\s+anything\s+under\s+`data/control-state`")

    def test_the_request_records_the_command_and_what_is_left_to_a_person(self):
        text = self.texts()["docs/requests/T-120.md"]
        self.assertRegex(text, r"(?i)owner answer 36")
        self.assertRegex(text, r"(?i)a person must decide")


class ContainerEngineAndKeyNoteTests(unittest.TestCase):
    """What the README says of container engines, and the note on keys and
    configuration (KEYS-AND-CONFIG.md), which is held to CONFIG: a table that
    says who reads a key and differs from the definition is worse than none."""

    README = HERE.parent / "README.md"
    NOTE = HERE.parent / "KEYS-AND-CONFIG.md"
    ROW = re.compile(r"^\| `config/([a-z-]+)` \| ([^|]*) \| ([^|]*) \|", re.M)
    PRIVATE = (".key", ".seed")

    def rows(self):
        names = lambda cell: set(re.findall(r"`([^`]+)`", cell))  # noqa: E731
        return {role: (names(public), names(private))
                for role, public, private in self.ROW.findall(self.NOTE.read_text())}

    def test_the_readme_promises_podman_and_not_docker(self):
        text = " ".join(self.README.read_text().split())
        self.assertIn("Docker: probable, not guaranteed", text)
        self.assertRegex(text, r"(?i)docker[^.]*\bnot (been )?tested\b")
        self.assertIn("(KEYS-AND-CONFIG.md)", text)

    def test_the_note_lists_every_role_and_file_of_the_definition(self):
        rows = self.rows()
        self.assertEqual(set(rows), set(definition.CONFIG))
        for role, files in definition.CONFIG.items():
            with self.subTest(role):
                private = {name for name in files if name.endswith(self.PRIVATE)}
                self.assertEqual(rows[role][1], private)
                self.assertEqual(rows[role][0], set(files) - private)

    def test_a_private_key_is_one_the_definition_gives_to_one_role(self):
        # What the note's sentence on this rests on.
        holders = {}
        for role, files in definition.CONFIG.items():
            for name, source in files.items():
                if name.endswith(self.PRIVATE):
                    holders.setdefault(source, []).append(role)
        self.assertEqual({source: roles for source, roles in holders.items() if len(roles) != 1}, {})
        self.assertIn("each private key is in one directory", " ".join(self.NOTE.read_text().split()))

    def test_the_note_decides_nothing(self):
        text = " ".join(self.NOTE.read_text().split())
        self.assertIn("PROVISIONAL", text)
        self.assertRegex(text, r"D-19[^.]*\bopen\b")
        self.assertRegex(text, r"(?i)a person's (cryptographic )?review")
        self.assertIn(f"{definition.CERTIFICATE_DAYS} days", text)
        for what in ("rotation", "podman secret", "docs/requests/T-120.md"):
            self.assertIn(what, text)

    def test_neither_text_claims_what_the_architecture_does_not(self):
        for path in (self.README, self.NOTE):
            with self.subTest(path.name):
                self.assertNotRegex(path.read_text(), r"(?i)one-way|isolat|accredit")


if __name__ == "__main__":
    unittest.main()
