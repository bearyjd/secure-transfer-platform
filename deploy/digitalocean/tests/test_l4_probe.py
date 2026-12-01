"""The L4 probes against the real receiver on the loopback interface, as
HIGH-DROP, with a configuration made now: `transferctl dev init` for the keys
and the appliance definition's certificate script, run by the local openssl.

This is not an L4 result: one machine, no cloud, no firewall, and no package is
collected, so there is nothing to read. It shows that the receiver answers each
probe as the suite expects, and that the probe reports a leak and a server it
must not trust. Needs go and openssl.
"""
import json
import os
import pathlib
import socket
import subprocess
import sys
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve().parent
L4 = HERE.parent / "l4"
REPO = HERE.parents[2]
sys.path.insert(0, str(L4))
import node  # noqa: E402
import probe  # noqa: E402
import suite  # noqa: E402

definition = node.definition
IDS = {"high": "01890000-0000-7000-8000-00000000000a", "promoted": "01890000-0000-7000-8000-00000000000b"}
LOOPBACK = "127.0.0.1"


class Local:
    """All three hosts as this machine: a command runs under a home directory
    that holds the tree and the configuration."""

    def __init__(self, home):
        self.addresses = dict.fromkeys(suite.NODES, LOOPBACK)
        self.home = home

    def run(self, host, command, stdin=b""):
        done = subprocess.run(["bash", "-c", command], input=stdin, capture_output=True, timeout=120,
                              cwd=self.home, env={**os.environ, "HOME": str(self.home)})
        if done.returncode != 0:
            raise suite.Failed(done.stderr.decode(errors="replace"))
        return done.stdout


def run(*argv, **options):
    done = subprocess.run(argv, capture_output=True, timeout=600, **options)
    if done.returncode != 0:
        raise AssertionError(f"{argv[0]}: {done.stderr.decode(errors='replace')[-3000:]}")


class Receiver(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        scratch = tempfile.TemporaryDirectory(prefix="stp-l4-probe-")
        cls.addClassCleanup(scratch.cleanup)
        home = pathlib.Path(scratch.name).resolve()
        run("go", "build", "-o", f"{home}/", "./cmd/receiver", "./cmd/transferctl", cwd=REPO)
        provision = home / "provision"
        (provision / "tls").mkdir(parents=True)
        run(str(home / "transferctl"), "dev", "init", "--out", str(provision / "deployment"),
            "--max-package-size", str(definition.DEFAULT_LIMIT))
        script = definition.certificate_script({"high": LOOPBACK, "low": LOOPBACK})
        script = script.replace("cd /out", f"cd '{provision / 'tls'}'").replace("/tmp/ca.key", "ca.key")
        run("sh", "-c", script)
        root = home / suite.ROOT
        root.mkdir()
        definition.distribute(provision, root / "config")
        (home / suite.TREE).symlink_to(REPO)
        (home / "state").mkdir()
        config = root / "config/drop-high"
        cls.log = open(home / "receiver.log", "wb")
        cls.addClassCleanup(cls.log.close)
        process = subprocess.Popen(
            [str(home / "receiver"), "serve", "--appliance", str(config / "appliance"),
             "--signing-key", str(config / "signing.seed"), "--state", str(home / "state"),
             "--listen", f"{LOOPBACK}:0", "--tls-cert", str(config / "tls.pem"),
             "--tls-key", str(config / "tls.key"), "--client-ca", str(config / "ca.pem"),
             "--gateway-cert", str(config / "gateway.pem"),
             "--management-cert", str(config / "management.pem"),
             "--promotion-cert", str(config / "promotion.pem")],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=cls.log)
        cls.addClassCleanup(process.stdout.close)
        cls.addClassCleanup(process.wait)
        cls.addClassCleanup(process.kill)
        line = node.demo.first_line(process, "receiver")
        cls.port = int(line["address"].rpartition(":")[2])
        cls.home, cls.root = home, root

    def setUp(self):
        saved = suite.PORT
        suite.PORT = self.port
        self.addCleanup(setattr, suite, "PORT", saved)
        self.suite = suite.Suite(Local(self.home), REPO, lambda text: None)

    def test_every_probe_is_answered_as_expected(self):
        for item in suite.PROBES:
            with self.subTest(item.group, identity=item.identity):
                requests = suite.filled(item.requests, IDS)
                seen = self.suite.observe(item.identity, requests)
                self.assertEqual(suite.judge(item.expect, requests, seen), [])

    def test_the_management_identity_is_served_and_an_empty_endpoint_is_not_enough(self):
        requests = suite.filled(suite.CONTROL_READS, IDS)
        seen = self.suite.observe("management-high", requests)
        self.assertEqual([(o["status"], o["receipts"]) for o in seen], [(200, 0)] * 3)
        with self.assertRaises(suite.Unexpected):
            suite.positive_control(requests, seen)

    def test_a_credential_that_can_read_is_reported(self):
        # The management identity, probed as if it were a LOW one.
        leaking = suite.Identity("bench", "control", "control/client.pem", "control/client.key")
        suite.IDENTITIES["leak"] = leaking
        self.addCleanup(suite.IDENTITIES.pop, "leak")
        command = self.suite.probe_command("leak") + " --wait 2"
        requests = [["GET", "/v1/receipts"]]
        seen = json.loads(self.suite.hosts.run("bench", command, stdin=json.dumps(requests).encode()))
        self.assertEqual(seen["observations"][0]["status"], 200)
        for expect in ("refused", "forbidden"):
            self.assertTrue(suite.judge(expect, requests, seen["observations"]))

    def ask(self, server="control", drop_name=suite.HIGH_NAME, pinned="drop.pem", ca=None, port=None):
        config = self.root / "config" / server
        command = ["python3", "-I", "-B", str(L4 / "probe.py"), "http", "--address", LOOPBACK,
                   "--port", str(port or self.port), "--drop-name", drop_name,
                   "--server-ca", str(ca or config / "ca.pem"), "--server-cert", str(config / pinned),
                   "--client-cert", str(self.root / "config/control/client.pem"),
                   "--client-key", str(self.root / "config/control/client.key")]
        done = subprocess.run(command, input=b'[["GET", "/v1/receipts"]]', capture_output=True, timeout=120)
        self.assertEqual(done.returncode, 0, done.stderr)
        (seen,) = json.loads(done.stdout)["observations"]
        return seen

    def test_a_server_that_is_not_the_drop_asked_for_gets_no_request(self):
        self.assertEqual(self.ask()["status"], 200)
        other_name = self.ask(drop_name="low-drop.synthetic.invalid")
        other_pin = self.ask(server="management-low")
        other_ca = self.ask(ca=self.root / "config/control/client.pem")
        for seen in (other_name, other_pin, other_ca):
            self.assertEqual((seen["outcome"], seen["status"]), ("server-untrusted", None), seen)

    def test_a_port_with_nothing_is_an_error_not_a_refusal(self):
        with socket.socket() as free:
            free.bind((LOOPBACK, 0))
            port = free.getsockname()[1]
            # Bound and not listening: the connection is refused.
            self.assertEqual(self.ask(port=port)["outcome"], "error")
            self.assertEqual(probe.reach(LOOPBACK, port, 5)["outcome"], "refused")
        self.assertEqual(probe.reach(LOOPBACK, self.port, 5)["outcome"], "connected")


class Parsing(unittest.TestCase):
    def test_only_short_lists_of_plain_requests(self):
        self.assertEqual(probe.parse_requests(b'[["GET", "/a"]]'), [["GET", "/a"]])
        for bad in (b"", b"{}", b"[]", b"[1]", b'[["GET"]]', b'[["get", "/a"]]', b'[["GET", "/a b"]]',
                    b'[["GET", "/a\\r\\nX: y"]]', b'[["GET", ""]]', b'[["GET", 1]]',
                    json.dumps([["GET", "/a"]] * 101).encode(), b"[" * 60000):
            with self.subTest(bad[:40]), self.assertRaises(ValueError):
                probe.parse_requests(bad)

    def test_names(self):
        class Connection:
            def __init__(self, names):
                self.names = names

            def getpeercert(self, binary_form=False):
                return b"der" if binary_form else {"subjectAltName": [("DNS", n) for n in self.names]}

        high, low = probe.DROP_NAMES
        self.assertEqual(probe.untrusted(Connection([high, "other.invalid"]), b"der", high), "")
        for names in ([], [low], [high, low], [high, low.upper() + "."], [high.upper()], [high + "."]):
            self.assertTrue(probe.untrusted(Connection(names), b"der", high), names)
        self.assertTrue(probe.untrusted(Connection([high]), b"other", high))

    def test_only_certificate_alerts_count_as_a_refusal(self):
        import ssl
        for reason, outcome in (("SSLV3_ALERT_BAD_CERTIFICATE", "tls-refused"),
                                ("TLSV1_ALERT_INTERNAL_ERROR", "error"), ("WRONG_VERSION_NUMBER", "error")):
            error = ssl.SSLError()
            error.reason = reason
            self.assertEqual(probe.failure(error)[0], outcome)
        for error in (ConnectionResetError(), TimeoutError(), BrokenPipeError()):
            self.assertEqual(probe.failure(error)[0], "error")


if __name__ == "__main__":
    unittest.main()
