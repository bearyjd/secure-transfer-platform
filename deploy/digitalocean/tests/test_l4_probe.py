"""The L4 probes against the real receiver on the loopback interface, as
HIGH-DROP, with a configuration made now: `transferctl dev init` for the keys
and the appliance definition's certificate script, run by the local openssl.

This is not an L4 result: one machine, no cloud, no firewall, and no package is
collected, so there is nothing to read. It shows that the receiver answers each
probe as the suite expects, and that the probe reports a leak and a server it
must not trust. Needs go and openssl.
"""
import contextlib
import errno
import json
import os
import pathlib
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import types
import unittest
from unittest import mock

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


def certificates(directory, addresses):
    """The appliance's certificate script, with a new CA, naming the addresses."""
    directory.mkdir(parents=True, exist_ok=True)
    script = definition.certificate_script(addresses)
    script = script.replace("cd /out", f"cd '{directory}'").replace("/tmp/ca.key", "ca.key")
    run("sh", "-c", script)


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
        certificates(provision / "tls", {"high": LOOPBACK, "low": LOOPBACK})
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
        self.suite = suite.Suite(Local(self.home), REPO, lambda text: None,
                                  commit="0123456789abcdef0123456789abcdef01234567")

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
        leaking = suite.Identity("bench", "control-sync", "control-sync/client.pem", "control-sync/client.key")
        suite.IDENTITIES["leak"] = leaking
        self.addCleanup(suite.IDENTITIES.pop, "leak")
        command = self.suite.probe_command("leak") + " --wait 2"
        requests = [["GET", "/v1/receipts"]]
        seen = json.loads(self.suite.hosts.run("bench", command, stdin=json.dumps(requests).encode()))
        self.assertEqual(seen["observations"][0]["status"], 200)
        for expect in ("refused", "forbidden"):
            self.assertTrue(suite.judge(expect, requests, seen["observations"]))

    def ask(self, server="control-sync", drop_name=suite.HIGH_NAME, pinned="drop.pem", ca=None, port=None):
        config = self.root / "config" / server
        command = ["python3", "-I", "-B", str(L4 / "probe.py"), "http", "--address", LOOPBACK,
                   "--port", str(port or self.port), "--drop-name", drop_name,
                   "--server-ca", str(ca or config / "ca.pem"), "--server-cert", str(config / pinned),
                   "--client-cert", str(self.root / "config/control-sync/client.pem"),
                   "--client-key", str(self.root / "config/control-sync/client.key")]
        done = subprocess.run(command, input=b'[["GET", "/v1/receipts"]]', capture_output=True, timeout=120)
        self.assertEqual(done.returncode, 0, done.stderr)
        (seen,) = json.loads(done.stdout)["observations"]
        return seen

    def test_a_server_that_is_not_the_drop_asked_for_gets_no_request(self):
        self.assertEqual(self.ask()["status"], 200)
        other_name = self.ask(drop_name="low-drop.synthetic.invalid")
        other_pin = self.ask(server="management-low")
        other_ca = self.ask(ca=self.root / "config/control-sync/client.pem")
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


REQUESTS = b'[["GET", "/v1/receipts"]]'
# TLS alert numbers (RFC 8446 section 6) that name a refused certificate.
CERTIFICATE_ALERT_NUMBERS = {"access_denied": 49, "bad_certificate": 42, "unknown_ca": 48,
                             "certificate_required": 116}


def drain(connection):
    """What the other end sends until it closes."""
    received = b""
    with contextlib.suppress(OSError):
        while data := connection.recv(4096):
            received += data
    return received


def refuse_handshake(context, connection):
    """The server's side of a handshake that must fail. It then reads until the
    other end closes, so that no reset overtakes the alert it sent."""
    with connection.dup() as raw:
        try:
            context.wrap_socket(connection, server_side=True).close()
        except OSError:
            drain(raw)
            return
    raise AssertionError("the handshake passed")


class Misbehaving(unittest.TestCase):
    """A server on the loopback interface that does one wrong thing where
    HIGH-DROP should answer. Nothing it does may count as a refusal of the
    client's certificate."""

    @classmethod
    def setUpClass(cls):
        scratch = tempfile.TemporaryDirectory(prefix="stp-l4-misbehaving-")
        cls.addClassCleanup(scratch.cleanup)
        home = pathlib.Path(scratch.name).resolve()
        cls.here, cls.elsewhere = home / "here", home / "elsewhere"
        certificates(cls.here, {"high": LOOPBACK, "low": LOOPBACK})
        certificates(cls.elsewhere, {"high": "127.0.0.2", "low": "127.0.0.2"})

    def server_context(self, tls):
        made = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        made.load_cert_chain(tls / "drop-high.pem", tls / "drop-high.key")
        return made

    @contextlib.contextmanager
    def server(self, behave):
        """Serves one connection with behave(connection). Yields the port and a
        list that holds, afterwards, what behave returned."""
        returned, failed = [], []
        with socket.socket() as listener:
            listener.bind((LOOPBACK, 0))
            listener.listen(1)
            listener.settimeout(60)

            def serve():
                try:
                    connection, _ = listener.accept()
                    with connection:
                        connection.settimeout(60)
                        returned.append(behave(connection))
                except Exception as exc:  # reported by the test's own thread
                    failed.append(exc)

            thread = threading.Thread(target=serve)
            thread.start()
            try:
                yield listener.getsockname()[1], returned
            finally:
                thread.join(120)
        self.assertFalse(thread.is_alive())
        self.assertEqual(failed, [])

    def ask(self, port, tls=None, expect_refusal=True, client=False, wait=30):
        tls = tls or self.here
        made = probe.context(str(tls / "ca.pem"),
                             *((str(tls / "management-high.pem"), str(tls / "management-high.key")) if client else ()))
        pinned = ssl.PEM_cert_to_DER_cert((tls / "drop-high.pem").read_text().strip())
        args = types.SimpleNamespace(address=LOOPBACK, port=port, drop_name=suite.HIGH_NAME,
                                     expect_refusal=expect_refusal, wait=wait)
        return probe.ask(args, made, pinned, "GET", "/v1/receipts")

    def assert_not_a_refusal(self, seen, outcome="error"):
        self.assertEqual((seen["outcome"], seen["status"]), (outcome, None), seen)
        self.assertTrue(suite.judge("refused", [("GET", "/v1/receipts")], [seen]))

    def after_the_handshake(self, act):
        context = self.server_context(self.here)

        def behave(connection):
            with context.wrap_socket(connection, server_side=True) as tls:
                return act(tls)

        return behave

    def test_a_certificate_alert_after_the_server_is_checked_is_a_refusal(self):
        # The positive control of this harness: a server that wants a client
        # certificate and gets none says so after the client's handshake.
        context = self.server_context(self.here)
        context.verify_mode = ssl.CERT_REQUIRED
        context.load_verify_locations(cafile=self.here / "ca.pem")

        with self.server(lambda connection: refuse_handshake(context, connection)) as (port, _):
            seen = self.ask(port)
        self.assertEqual((seen["outcome"], seen["detail"]), ("tls-refused", "TLSV13_ALERT_CERTIFICATE_REQUIRED"))

    def test_an_alert_during_the_handshake_is_not_a_refusal(self):
        # A server that holds no key: it answers the ClientHello with one
        # plaintext fatal alert, before anything shows that it is the drop.
        for name, number in CERTIFICATE_ALERT_NUMBERS.items():
            for client, expect_refusal in ((False, True), (True, True), (True, False)):
                with self.subTest(name, client=client, expect_refusal=expect_refusal):
                    def behave(connection, number=number):
                        connection.recv(65536)
                        connection.sendall(bytes((21, 3, 3, 0, 2, 2, number)))
                        connection.shutdown(socket.SHUT_WR)
                        drain(connection)

                    with self.server(behave) as (port, _):
                        seen = self.ask(port, client=client, expect_refusal=expect_refusal)
                    self.assert_not_a_refusal(seen)
                    self.assertIn("handshake", seen["detail"])
                    self.assertIn(name.upper(), seen["detail"])

    def test_a_close_without_an_alert(self):
        def end_of_stream(tls):
            tls.shutdown(socket.SHUT_WR)
            drain(tls)

        def close_notify(tls):
            with contextlib.suppress(OSError):
                tls.unwrap().close()

        for act in (end_of_stream, close_notify):
            for expect_refusal in (True, False):
                with self.subTest(act.__name__, expect_refusal=expect_refusal):
                    with self.server(self.after_the_handshake(act)) as (port, _):
                        self.assert_not_a_refusal(self.ask(port, expect_refusal=expect_refusal))

    def test_a_reset(self):
        # How the reset shows depends on the Python release: as an error, or as
        # the end of the stream. Neither is a refusal.
        def reset(tls):
            tls.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))

        for expect_refusal in (True, False):
            with self.subTest(expect_refusal=expect_refusal):
                with self.server(self.after_the_handshake(reset)) as (port, _):
                    self.assert_not_a_refusal(self.ask(port, expect_refusal=expect_refusal))

    def test_silence(self):
        # Nothing is said in the wait, the request is sent, nothing answers it.
        waited = probe.await_refusal

        def then_read_briefly(connection, wait):
            # Only the answer's timeout is shortened, not the handshake's.
            with mock.patch.object(probe, "TIMEOUT", 0.5):
                return waited(connection, wait)

        with mock.patch.object(probe, "await_refusal", then_read_briefly):
            with self.server(self.after_the_handshake(drain)) as (port, received):
                seen = self.ask(port, wait=0.2)
        self.assert_not_a_refusal(seen)
        self.assertIn("TimeoutError", seen["detail"])
        self.assertTrue(received[0].startswith(b"GET /v1/receipts HTTP/1.1\r\n"), received)

    def test_tls_1_2_is_not_spoken(self):
        context = self.server_context(self.here)
        context.maximum_version = ssl.TLSVersion.TLSv1_2

        with self.server(lambda connection: refuse_handshake(context, connection)) as (port, _):
            self.assert_not_a_refusal(self.ask(port, expect_refusal=False))

    def test_a_certificate_for_another_address_gets_no_request(self):
        context = self.server_context(self.elsewhere)
        with self.server(lambda connection: refuse_handshake(context, connection)) as (port, _):
            seen = self.ask(port, tls=self.elsewhere, expect_refusal=False)
        self.assert_not_a_refusal(seen, "server-untrusted")
        self.assertIn("IP address mismatch", seen["detail"])

    def test_a_server_with_another_certificate_gets_no_request(self):
        # A certificate that the CA and the address pass, and the pin does not.
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(self.here / "drop-low.pem", self.here / "drop-low.key")

        def behave(connection):
            with context.wrap_socket(connection, server_side=True) as tls:
                return drain(tls)

        with self.server(behave) as (port, received):
            seen = self.ask(port)
        self.assert_not_a_refusal(seen, "server-untrusted")
        self.assertEqual(received, [b""])


class Connecting(unittest.TestCase):
    FAILURES = (TimeoutError(), OSError(errno.EHOSTUNREACH, "no route to host"),
                OSError(errno.ENETUNREACH, "network is unreachable"), ConnectionResetError(),
                ConnectionRefusedError())

    def test_a_connection_that_fails_is_never_a_refusal_of_a_certificate(self):
        args = types.SimpleNamespace(address=LOOPBACK, port=1)
        for failure in self.FAILURES:
            with self.subTest(failure), mock.patch.object(probe.socket, "create_connection",
                                                          side_effect=failure):
                seen = probe.ask(args, None, b"", "GET", "/v1/receipts")
                self.assertEqual(seen["outcome"], "error", seen)

    def test_only_silence_is_no_answer(self):
        for failure, outcome in zip(self.FAILURES, ("no-answer", "error", "error", "error", "refused")):
            with self.subTest(failure), mock.patch.object(probe.socket, "create_connection",
                                                          side_effect=failure) as connect:
                self.assertEqual(probe.reach("192.0.2.1", 443, 7)["outcome"], outcome)
                connect.assert_called_once_with(("192.0.2.1", 443), timeout=7)


class Waiting(unittest.TestCase):
    """await_refusal with a stand-in connection, for what a server on this
    machine cannot be made to send: an alert of another kind after the
    handshake."""

    class Connection:
        def __init__(self, result):
            self.result = result

        def setblocking(self, flag):
            pass

        def settimeout(self, value):
            pass

        def recv(self, size):
            if isinstance(self.result, BaseException):
                raise self.result
            return self.result

    def said(self, result):
        return probe.await_refusal(self.Connection(result), 5)

    def alert(self, reason, kind=ssl.SSLError):
        error = kind()
        error.reason = reason
        return error

    def test_only_a_certificate_alert_is_a_refusal(self):
        for reason in probe.CERTIFICATE_ALERTS:
            self.assertEqual(self.said(self.alert(reason)), ("tls-refused", reason))
        for result in (self.alert("TLSV1_ALERT_INTERNAL_ERROR"), self.alert("TLSV1_ALERT_DECRYPT_ERROR"),
                       self.alert("TLSV1_ALERT_PROTOCOL_VERSION"), self.alert("SSLV3_ALERT_HANDSHAKE_FAILURE"),
                       self.alert("UNEXPECTED_EOF_WHILE_READING", ssl.SSLEOFError), ConnectionResetError(), BrokenPipeError(), TimeoutError(),
                       OSError(errno.EHOSTUNREACH, "no route to host"), b"", b"H"):
            with self.subTest(result):
                self.assertEqual(self.said(result)[0], "error")

    def test_the_alerts_that_count(self):
        self.assertEqual(probe.CERTIFICATE_ALERTS, {
            "TLSV13_ALERT_CERTIFICATE_REQUIRED", "SSLV3_ALERT_BAD_CERTIFICATE",
            "SSLV3_ALERT_CERTIFICATE_UNKNOWN", "SSLV3_ALERT_UNSUPPORTED_CERTIFICATE",
            "TLSV1_ALERT_UNKNOWN_CA", "TLSV1_ALERT_ACCESS_DENIED"})

    def test_the_context(self):
        with mock.patch.object(ssl.SSLContext, "load_verify_locations") as load:
            made = probe.context("ca.pem")
        load.assert_called_once_with(cafile="ca.pem")
        self.assertEqual((made.minimum_version, made.maximum_version),
                         (ssl.TLSVersion.TLSv1_3, ssl.TLSVersion.TLSv1_3))
        self.assertEqual(made.verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(made.check_hostname)
        self.assertEqual(made.get_ca_certs(), [])  # no system roots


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
        for reason, outcome in (("SSLV3_ALERT_BAD_CERTIFICATE", "tls-refused"),
                                ("TLSV1_ALERT_INTERNAL_ERROR", "error"), ("WRONG_VERSION_NUMBER", "error")):
            error = ssl.SSLError()
            error.reason = reason
            self.assertEqual(probe.failure(error)[0], outcome)
        for error in (ConnectionResetError(), TimeoutError(), BrokenPipeError()):
            self.assertEqual(probe.failure(error)[0], "error")


if __name__ == "__main__":
    unittest.main()
