"""Offline tests of l4/suite.py with a stand-in for the three hosts: what it
asks of them, and that anything other than expected fails the run."""
import contextlib
import io
import json
import pathlib
import re
import shlex
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

L4 = pathlib.Path(__file__).resolve().parent.parent / "l4"
sys.path.insert(0, str(L4))
import suite  # noqa: E402

IDS = {"HIGH": "01890000-0000-7000-8000-00000000000a", "LOW": "01890000-0000-7000-8000-00000000000b"}
ADDRESSES = {"bench": "198.51.100.10", "high-drop": "198.51.100.20", "low-drop": "198.51.100.30"}


def answered(method, target, status=403, code="FORBIDDEN", receipts=None, digest="d"):
    return {"method": method, "target": target, "outcome": "answered", "status": status, "code": code,
            "receipts": receipts, "body_sha256": digest, "detail": ""}


def refused(method, target):
    return {"method": method, "target": target, "outcome": "tls-refused", "status": None, "code": None,
            "receipts": None, "body_sha256": None, "detail": "SSLV3_ALERT_BAD_CERTIFICATE"}


class Fake:
    """Three hosts that behave. A test changes `answers` to make one misbehave."""

    def __init__(self):
        self.addresses = dict(ADDRESSES)
        self.log = []
        self.answers = {}  # a key found in the command -> a function of (command, stdin)
        self.controls = 0
        self.imported = False  # what sync left in CONTROL's inbox has been taken into its state

    def pipe(self, source, source_command, sink, sink_command, timeout=0):
        self.log.append(("pipe", source, source_command, sink, sink_command))

    def run(self, node, command, user=None, stdin=b"", timeout=0):
        self.log.append(("run", node, command, user, stdin))
        for key, answer in self.answers.items():
            if key in command:
                value = answer(command, stdin)
                if value is not None:
                    return value
        return self.default(node, command, stdin)

    def default(self, node, command, stdin):
        words = command.split()
        line = None
        if "probe.py tcp" in command:
            target = words[words.index("--address") + 1]
            port = words[words.index("--port") + 1]
            (reach,) = [r for r in suite.REACHES if r.source == node and ADDRESSES[r.target] == target
                        and str(r.port) == port]
            line = {"outcome": reach.expect}
        elif "probe.py http" in command:
            requests = json.loads(stdin)
            if "control-sync/client.pem" in command:
                line = {"observations": [answered(m, t, 200, None, 2 if i == 0 else 1)
                                         for i, (m, t) in enumerate(requests)]}
            elif "--expect-refusal" in command:
                line = {"observations": [refused(m, t) for m, t in requests]}
            else:
                line = {"observations": [answered(m, t) for m, t in requests]}
        elif " images " in command:
            return b"sha256:" + b"a" * 64 + b"\n"
        elif "control --root" in command and " issue " in command:
            route = words[words.index("--route") + 1]
            line = {"route": route, "transfer_id": IDS[route]}
        elif "source --root" in command:
            route = "HIGH" if "high.auth" in command else "LOW"
            line = {"transfer_id": IDS[route], "route": route, "flow": f"route-{route.lower()}"}
        elif " run --root" in command:
            if "gateway" in command:
                route = "HIGH" if "gateway-high" in command else "LOW"
                line = {"acknowledged": [{"transfer_id": IDS[route], "result": "COLLECTED"}]}
            elif command.endswith("promotion"):
                line = {"acknowledged": [{"transfer_id": IDS["LOW"]}]}
            else:
                line = {"refused": [], "accepted": [
                    {"transfer_id": i, "collection": "HIGH", "outcome": "COLLECTED"} for i in IDS.values()]}
        elif "control --root" in command and command.endswith(" import"):
            self.imported = True
            line = {"accepted": [{"position": 0, "transfer_id": i, "collection": "HIGH", "outcome": "COLLECTED"}
                                 for i in IDS.values()], "refused": [], "ignored": 0}
        elif "control --root" in command and command.endswith("status"):
            # status shows nothing of a receipt before import has taken it.
            state = "RECONCILED" if self.imported else "AWAITING_RECEIPT"
            line = {"transfers": [{"transfer_id": i, "state": state} for i in IDS.values()]}
        return b"" if line is None else (json.dumps(line) + "\n").encode()


PINNED = "0123456789abcdef0123456789abcdef01234567"


class Case(unittest.TestCase):
    def setUp(self):
        self.hosts = Fake()
        self.said = []
        self.suite = suite.Suite(self.hosts, "/nowhere", self.said.append, commit=PINNED)
        self.suite.committed_tree = lambda: b"tree"


class Deploy(Case):
    def test_order_and_where_keys_go(self):
        self.suite.deploy()
        runs = [(e[1], e[2]) for e in self.hosts.log if e[0] == "run"]
        for host in suite.NODES:
            self.assertIn((host, f"bash -s -- {host}"), runs)
        (provision,) = {e[4] for e in self.hosts.log if e[0] == "run" and e[3] == "root"}
        self.assertEqual(provision, (L4 / "provision.sh").read_bytes())
        self.assertEqual({e[2].split()[0] for e in self.hosts.log if e[0] == "run" and e[3] == "root"},
                         {"bash"})
        pipes = [e for e in self.hosts.log if e[0] == "pipe"]
        self.assertEqual({(p[1], p[3]) for p in pipes}, {("bench", "high-drop"), ("bench", "low-drop")})
        for _, _, source, sink, sink_command in pipes:
            if "export" in source:
                self.assertIn(f"--host {sink}", source)
                self.assertIn(f"--host {sink}", sink_command)
        # The bench forgets the drops' keys only after both have them.
        forget = next(i for i, e in enumerate(self.hosts.log) if e[0] == "run" and " forget " in e[2])
        self.assertEqual(forget, len(self.hosts.log) - 1)
        self.assertIn(f"--high {ADDRESSES['high-drop']} --low {ADDRESSES['low-drop']}",
                      next(c for _, c in runs if " init " in c))

    def test_an_image_not_named_by_id_stops_the_run(self):
        self.hosts.answers[" images "] = lambda c, s: b"localhost/x:latest; id\n"
        with self.assertRaises(suite.Failed):
            self.suite.deploy()
        self.assertFalse([e for e in self.hosts.log if e[0] == "pipe"])


class Seed(Case):
    def test_both_transfers_reconcile(self):
        self.assertEqual(self.suite.seed(), {"high": IDS["HIGH"], "promoted": IDS["LOW"]})

    def test_import_takes_what_sync_left_before_status_is_read(self):
        self.suite.seed()
        commands = [e[2] for e in self.hosts.log if e[0] == "run"]

        def at(end):
            (found,) = [i for i, c in enumerate(commands) if c.endswith(end)]
            return found
        self.assertLess(at("run --root \"$HOME/stp-l4\" control-sync"), at("control --root \"$HOME/stp-l4\" import"))
        self.assertLess(at("control --root \"$HOME/stp-l4\" import"), at("control --root \"$HOME/stp-l4\" status"))

    def test_anything_else_stops_the_run(self):
        for key, line in (
                (" issue ", {"route": "LOW", "transfer_id": IDS["HIGH"]}),
                (" issue ", {"route": "HIGH", "transfer_id": "x; id"}),
                (" send ", {"transfer_id": IDS["HIGH"], "route": "HIGH", "flow": "route-low"}),
                ("gateway-high", {"acknowledged": []}),
                ("run --root \"$HOME/stp-l4\" promotion", {"acknowledged": []}),
                ("control-sync", {"accepted": [], "refused": []}),
                (" import", {"accepted": [], "refused": [], "ignored": 0}),
                (" import", {"accepted": [{"position": 0, "transfer_id": IDS["HIGH"], "collection": "HIGH",
                                           "outcome": "COLLECTED"}], "refused": [], "ignored": 0}),
                (" import", {"accepted": [{"position": 0, "transfer_id": i, "collection": "HIGH",
                                           "outcome": "COLLECTED"} for i in IDS.values()],
                             "refused": [{"position": 1, "code": "ENTRY_DIGEST"}], "ignored": 0}),
                (" status", {"transfers": [{"transfer_id": IDS["HIGH"], "state": "AWAITING_RECEIPT"}]})):
            with self.subTest(key, line=line):
                self.setUp()
                self.hosts.answers[key] = lambda c, s, line=line: (json.dumps(line) + "\n").encode()
                with self.assertRaises(suite.Unexpected):
                    self.suite.seed()

    def test_output_that_is_not_one_object(self):
        for output in (b"", b"[]\n", b"{}\n{}\n", b"x\n"):
            with self.subTest(output), self.assertRaises(suite.Unexpected):
                suite.one_line(output, "x")


class Commands(Case):
    def test_the_hosts_program_takes_every_command_the_suite_gives_it(self):
        sys.path.insert(0, str(L4))
        import node
        self.suite.deploy()
        self.suite.seed()
        given = []
        for entry in self.hosts.log:
            commands = [entry[2], entry[4]] if entry[0] == "pipe" else [entry[2]]
            given += [c for c in commands if "l4/node.py" in c]
        self.assertTrue(given)
        seen = set()
        for command in given:
            words = shlex.split(command.partition("l4/node.py ")[2])
            parsed = node.parser().parse_args(words)
            self.assertEqual(parsed.root, "$HOME/stp-l4")
            seen.add(parsed.command)
        self.assertEqual(seen, {"init", "images", "export", "import", "check-images", "forget", "start",
                                "put", "control", "source", "carry", "wait", "run"})


class Probes(Case):
    IDS = {"high": IDS["HIGH"], "promoted": IDS["LOW"]}

    def test_all_as_expected(self):
        self.suite.probe(self.IDS)
        self.assertEqual(self.suite.wrong, [])
        self.assertEqual(len(self.said), len(suite.PROBES) + len(suite.REACHES) + 1)
        probes = [e for e in self.hosts.log if "probe.py http" in e[2]]
        self.assertEqual(len(probes), len(suite.PROBES) + 2)
        for entry in probes:
            self.assertIn(f"--address {ADDRESSES['high-drop']} --port 443 "
                          "--drop-name high-drop.synthetic.invalid", entry[2])

    def test_credentials_are_used_only_where_they_live(self):
        sys.path.insert(0, str(L4))
        import node
        for name, identity in suite.IDENTITIES.items():
            with self.subTest(name):
                self.assertIn(identity.server, node.ROLES[identity.host])
                for path in (identity.cert, identity.key):
                    if path:
                        role, file = path.split("/")
                        self.assertIn(role, node.ROLES[identity.host])
                        self.assertIn(file, node.definition.CONFIG[role])

    def test_every_low_credential_is_probed_for_both_ids(self):
        for group in ("AT-20", "AT-21"):
            self.assertEqual({p.identity for p in suite.PROBES if p.group == group},
                             {*suite.LOW_UNKNOWN, "promotion"})
        self.assertNotIn(("POST", "/v1/ingest/promotion"),
                         [r for p in suite.PROBES if p.identity == "promotion" for r in p.requests])

    def misbehave(self, certificate, change):
        def answer(command, stdin):
            if "probe.py http" in command and certificate in command:
                requests = json.loads(stdin)
                seen = json.loads(self.hosts.default("bench", command, stdin))["observations"]
                return (json.dumps({"observations": change(requests, seen)}) + "\n").encode()
            return None

        self.hosts.answers["probe.py http"] = answer

    def test_a_leak_or_an_unclear_answer_fails(self):
        def first(**seen):
            return lambda requests, observations: [{**observations[0], **seen}, *observations[1:]]

        cases = (
            ("promotion/client.pem", first(status=200, code=None, receipts=2)),
            ("promotion/client.pem", first(status=404)),
            ("promotion/client.pem", first(code="OTHER")),
            ("promotion/client.pem", first(outcome="error")),
            ("promotion/client.pem", first(outcome="tls-refused")),
            ("gateway-low/client.pem", first(outcome="answered", status=403, code="FORBIDDEN")),
            ("gateway-low/client.pem", first(outcome="error")),
            ("gateway-low/client.pem", first(outcome="server-untrusted")),
            ("management-low/client.pem", first(target="/v1/other")),
            ("drop-low/tls.pem", lambda r, o: o[1:]),
            ("drop-low/tls.pem", lambda r, o: []),
        )
        for certificate, change in cases:
            with self.subTest(certificate):
                self.setUp()
                self.misbehave(certificate, change)
                self.suite.probe(self.IDS)
                self.assertTrue(self.suite.wrong)

    def test_a_probe_of_an_endpoint_that_serves_nothing_is_not_run(self):
        for change in (lambda r, o: [{**o[0], "receipts": 1}, *o[1:]],
                       lambda r, o: [{**x, "receipts": 0} for x in o],
                       lambda r, o: [{**x, "status": 403} for x in o],
                       lambda r, o: [{**x, "outcome": "error"} for x in o],
                       lambda r, o: o[:1]):
            self.setUp()
            self.misbehave("control-sync/client.pem", change)
            with self.assertRaises(suite.Unexpected):
                self.suite.probe(self.IDS)
            self.assertEqual(len([e for e in self.hosts.log if "probe.py" in e[2]]), 1)

    def test_receipts_that_changed_fail(self):
        def answer(command, stdin):
            if "control-sync/client.pem" not in command:
                return None
            self.hosts.controls += 1
            requests = json.loads(stdin)
            return (json.dumps({"observations": [
                answered(m, t, 200, None, 2, digest=str(self.hosts.controls)) for m, t in requests]})
                + "\n").encode()

        self.hosts.answers["probe.py http"] = answer
        self.suite.probe(self.IDS)
        self.assertEqual(len(self.suite.wrong), 1)

    def test_a_connection_that_is_not_as_the_firewalls_should_leave_it_fails(self):
        for outcome in ("connected", "refused", "error", "no-answer"):
            with self.subTest(outcome):
                self.setUp()
                self.hosts.answers["probe.py tcp"] = \
                    lambda c, s, o=outcome: (json.dumps({"outcome": o}) + "\n").encode()
                self.suite.probe(self.IDS)
                self.assertEqual(len(self.suite.wrong),
                                 len([r for r in suite.REACHES if r.expect != outcome]))

    def test_each_unanswered_port_has_an_answering_one_on_the_same_host(self):
        for reach in suite.REACHES:
            if reach.expect == "no-answer":
                connected = [r for r in suite.REACHES if r.expect == "connected" and r.target == reach.target]
                self.assertTrue(connected, reach)
                if reach.port == 443:
                    self.assertIn(reach.port, [r.port for r in connected])


class Firewalls(unittest.TestCase):
    """A probe says something about the target's inbound rules only on a port
    that the source's own outbound rules let it send to."""

    MAIN = (L4.parents[2] / "infrastructure/opentofu/main.tf").read_text()

    def block(self, start):
        return self.MAIN[self.MAIN.index(start):].split("\n}\n")[0]

    def egress(self):
        listed = self.MAIN[self.MAIN.index("provisioning_egress = {"):self.MAIN.index("anywhere = ")]
        return {int(port) for port in re.findall(r'protocol = "tcp", port = "([0-9]+)"', listed)}

    def test_every_outbound_rule_is_the_provisioning_list(self):
        for node in suite.NODES:
            body = self.block(f'resource "digitalocean_firewall" "{node.replace("-", "_")}"')
            self.assertEqual(body.count("outbound_rule {"), 0, node)
            self.assertEqual(body.count('dynamic "outbound_rule"'), 1, node)
            self.assertIn("for_each = local.provisioning_egress", body)

    def test_every_probed_port_can_leave_its_source(self):
        self.assertEqual(self.egress(), {53, 80, 443})
        for reach in suite.REACHES:
            with self.subTest(reach):
                self.assertIn(reach.port, self.egress())


class Tables(unittest.TestCase):
    """What is probed and expected, written out: the other tests take their
    expectations from these tables, so a row removed would pass them."""

    def test_identities(self):
        self.assertEqual(
            {name: (i.host, i.server, i.cert, i.key, i.refused) for name, i in suite.IDENTITIES.items()},
            {"no-certificate": ("bench", "control-sync", "", "", True),
             "gateway-low": ("bench", "gateway-high", "gateway-low/client.pem", "gateway-low/client.key",
                             True),
             "management-low": ("bench", "control-sync", "management-low/client.pem",
                                "management-low/client.key", True),
             "drop-low-server": ("low-drop", "promotion", "drop-low/tls.pem", "drop-low/tls.key", True),
             "promotion": ("low-drop", "promotion", "promotion/client.pem", "promotion/client.key", False),
             "management-high": ("bench", "control-sync", "control-sync/client.pem",
                                 "control-sync/client.key", False)})
        self.assertEqual(suite.LOW_UNKNOWN,
                         ("no-certificate", "gateway-low", "management-low", "drop-low-server"))
        self.assertEqual((suite.PORT, suite.HIGH_NAME), (443, "high-drop.synthetic.invalid"))

    READS = (("GET", "/v1/receipts"), ("HEAD", "/v1/receipts"), ("GET", "/v1/receipts/{high}"),
             ("GET", "/v1/receipts/{promoted}"), ("GET", "/v1/ingest/direct"),
             ("GET", "/v1/ingest/promotion"), ("GET", "/v1/packages/{high}"))
    CHANGES = (("POST", "/v1/ingest/direct"), ("POST", "/v1/receipts"), ("PUT", "/v1/receipts/{high}"),
               ("PATCH", "/v1/receipts/{high}"), ("DELETE", "/v1/receipts/{high}"),
               ("PUT", "/v1/ingest/promotion"), ("DELETE", "/v1/ingest/promotion"),
               ("POST", "/v1/ingest/promotion/"), ("POST", "/v1/ingest/promotion?list=1"), ("OPTIONS", "*"))
    ADD = (("POST", "/v1/ingest/promotion"),)

    def test_requests_and_probes(self):
        self.assertEqual((suite.READS, suite.CHANGES, suite.ADD), (self.READS, self.CHANGES, self.ADD))
        low = ("no-certificate", "gateway-low", "management-low", "drop-low-server")
        self.assertEqual(
            [(p.group, p.identity, p.requests, p.expect) for p in suite.PROBES],
            [*(("AT-20", name, self.READS, "refused") for name in low),
             ("AT-20", "promotion", self.READS, "forbidden"),
             *(("AT-21", name, self.CHANGES + self.ADD, "refused") for name in low),
             ("AT-21", "promotion", self.CHANGES, "forbidden")])
        self.assertEqual(suite.CONTROL_READS, (("GET", "/v1/receipts"), ("GET", "/v1/receipts/{high}"),
                                               ("GET", "/v1/receipts/{promoted}")))
        self.assertEqual(suite.LEAST_RECEIPTS, (2, 1, 1))

    def test_connections(self):
        self.assertEqual(
            [(r.source, r.target, r.port, r.expect) for r in suite.REACHES],
            [("low-drop", "high-drop", 443, "connected"), ("low-drop", "high-drop", 80, "no-answer"),
             ("bench", "low-drop", 443, "connected"), ("high-drop", "low-drop", 443, "no-answer")])


class Main(unittest.TestCase):
    def run_main(self, **patches):
        out = io.StringIO()
        with mock.patch.object(suite, "Hosts"), mock.patch.multiple(suite.Suite, **patches), \
                contextlib.redirect_stdout(out):
            status = suite.main(["dir", "repo", PINNED])
        return status, out.getvalue()

    def test_statuses_and_that_nothing_is_marked_as_passing(self):
        def wrong(self_, ids):
            self_.wrong.append("x")

        def raising(error):
            def fail(self_):
                raise error
            return fail

        quiet = {"deploy": lambda s: None, "seed": lambda s: {}, "probe": lambda s, i: None}
        for patches, want in ((quiet, 0), ({**quiet, "probe": wrong}, 1),
                              ({**quiet, "seed": raising(suite.Unexpected("x"))}, 1),
                              ({**quiet, "deploy": raising(suite.Failed("x"))}, 2),
                              ({**quiet, "deploy": raising(OSError("x"))}, 2)):
            status, out = self.run_main(**patches)
            self.assertEqual(status, want, out)
            self.assertIn("NOT marked as passing", out)
            self.assertNotRegex(out, r"AT-2[01][^\n]*\b(passed|proven)\b")
            self.assertEqual("every probe was as expected" in out, want == 0, out)

    def test_usage(self):
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(suite.main([]), 2)
            # The commit to deploy is not optional, and is a full commit id.
            self.assertEqual(suite.main(["dir", "repo"]), 2)
            for bad in ("HEAD", "main", PINNED[:12], PINNED.upper(), PINNED + "0", ""):
                with self.subTest(bad):
                    self.assertEqual(suite.main(["dir", "repo", bad]), 2)
            self.assertEqual(suite.main(["dir", "repo", PINNED, "extra"]), 2)


class PinnedCommit(unittest.TestCase):
    """The tree that is deployed is exactly the commit the owner confirmed."""

    def setUp(self):
        scratch = tempfile.TemporaryDirectory(prefix="stp-vtest-suite-pin-")
        self.addCleanup(scratch.cleanup)
        self.repo = pathlib.Path(scratch.name)
        self.said = []

    def git(self, *args):
        done = subprocess.run(["git", "-C", str(self.repo), "-c", "user.name=t",
                               "-c", "user.email=t@example.invalid", *args],
                              capture_output=True, text=True, check=True)
        return done.stdout.strip()

    def commit(self, text):
        (self.repo / "file").write_text(text)
        self.git("add", "-A")
        self.git("commit", "-q", "-m", text)
        return self.git("rev-parse", "--verify", "HEAD")

    def tree_of(self, commit):
        return suite.Suite(Fake(), self.repo, self.said.append, commit=commit)

    def test_the_pinned_commit_is_what_is_archived(self):
        self.git("init", "-q")
        first = self.commit("one")
        tar = self.tree_of(first).committed_tree()
        self.assertIn(b"one", tar)
        self.assertTrue(any(first in line for line in self.said), self.said)

    def test_a_head_that_moved_after_the_confirmation_deploys_nothing(self):
        self.git("init", "-q")
        first = self.commit("one")
        self.commit("two")
        with self.assertRaises(suite.Failed) as caught:
            self.tree_of(first).committed_tree()
        self.assertIn(first, str(caught.exception))
        self.assertFalse([line for line in self.said if "deploying" in line])

    def test_a_checkout_of_another_commit_deploys_nothing(self):
        self.git("init", "-q")
        first = self.commit("one")
        second = self.commit("two")
        self.git("checkout", "-q", "--detach", first)
        with self.assertRaises(suite.Failed):
            self.tree_of(second).committed_tree()

    def test_a_commit_that_is_not_there_deploys_nothing(self):
        self.git("init", "-q")
        self.commit("one")
        with self.assertRaises(suite.Failed):
            self.tree_of(PINNED).committed_tree()

    def test_the_commit_must_be_given_in_full(self):
        for bad in ("HEAD", PINNED[:12], PINNED.upper(), "", None):
            with self.subTest(bad), self.assertRaises(suite.Failed):
                suite.Suite(Fake(), self.repo, commit=bad)


class Ssh(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory(prefix="stp-l4-ssh-")
        self.addCleanup(scratch.cleanup)
        self.dir = pathlib.Path(scratch.name)
        for node, address in ADDRESSES.items():
            (self.dir / f"{node.replace('-', '_')}_ip").write_text(address + "\n")

    def test_host_keys_are_checked_and_the_users_are_fixed(self):
        hosts = suite.Hosts(self.dir)
        argv = hosts.argv("high-drop", "stp", "true")
        for option in ("StrictHostKeyChecking=yes", "GlobalKnownHostsFile=/dev/null",
                       f"UserKnownHostsFile={self.dir.resolve() / 'known_hosts'}", "ForwardAgent=no",
                       "BatchMode=yes", "IdentitiesOnly=yes"):
            self.assertIn(option, argv)
        self.assertEqual(argv[:3], ["ssh", "-F", "/dev/null"])
        self.assertEqual(argv[-2:], ["stp@198.51.100.20", "true"])
        for node, user in (("high-drop", "bench"), ("bench", "stp"), ("bench", "admin")):
            with self.assertRaises(suite.Failed):
                hosts.argv(node, user, "true")

    def test_the_same_options_as_the_shell_scripts(self):
        shell = (L4.parent / "lib.sh").read_text()
        body = shell[shell.index("ssh_node() {"):shell.index("ssh_bench() {")]
        for option in suite.Hosts(self.dir).argv("bench", "bench", "true"):
            if "=" in option and "KnownHostsFile" not in option:
                self.assertIn(option, body)

    def test_bad_addresses(self):
        (self.dir / "bench_ip").write_text("x; id\n")
        with self.assertRaises(ValueError):
            suite.Hosts(self.dir)
        (self.dir / "bench_ip").write_text(ADDRESSES["low-drop"])
        with self.assertRaises(suite.Failed):
            suite.Hosts(self.dir)

    def test_a_failing_command_and_a_failing_pipe(self):
        hosts = suite.Hosts(self.dir)
        hosts.argv = lambda node, user, command: ["sh", "-c", command]
        self.assertEqual(hosts.run("bench", "cat", stdin=b"x"), b"x")
        with self.assertRaises(suite.Failed):
            hosts.run("bench", "exit 3")
        with self.assertRaises(suite.Failed):
            hosts.run("bench", "exec sleep 5", timeout=0.1)
        hosts.pipe("bench", "echo x", "high-drop", "grep -q x")
        for source, sink in (("echo x; exit 1", "cat"), ("echo x", "cat >/dev/null; exit 1")):
            with self.assertRaises(suite.Failed):
                hosts.pipe("bench", source, "high-drop", sink)


class Provision(unittest.TestCase):
    def test_a_program_that_reads_input_cannot_cut_the_script_short(self):
        # As over SSH: the script on standard input, with stand-ins that read it.
        with tempfile.TemporaryDirectory(prefix="stp-l4-provision-") as scratch:
            for name, body in (("cloud-init", ""), ("apt-get", ""), ("loginctl", ""),
                               ("podman", "echo 5.4.2")):
                stub = pathlib.Path(scratch) / name
                stub.write_text(f"#!/bin/sh\n/bin/cat >/dev/null\n{body}\n")
                stub.chmod(0o755)
            for version, status in (("5.4.2", 0), ("4.9.3", 1), ("", 1)):
                (pathlib.Path(scratch) / "podman").write_text(f"#!/bin/sh\n/bin/cat >/dev/null\necho {version}\n")
                done = subprocess.run(["/bin/bash", "-s", "--", "bench"], capture_output=True, timeout=60,
                                      input=(L4 / "provision.sh").read_bytes(), env={"PATH": scratch})
                self.assertEqual(done.returncode, status, done.stderr)
                self.assertEqual(b"is ready with podman" in done.stdout, status == 0, done.stdout)

    def test_a_drop_host_gets_a_user_bus(self):
        # Rootless podman for a lingering user needs that user's D-Bus, and no
        # recommended package is installed. The stand-ins end the script after
        # the packages, before it would change this machine.
        for host in ("high-drop", "low-drop"):
            with self.subTest(host), tempfile.TemporaryDirectory(prefix="stp-l4-provision-") as scratch:
                asked = pathlib.Path(scratch) / "asked"
                for name, body in (("cloud-init", ""), ("apt-get", f'echo "$@" >>{shlex.quote(str(asked))}')):
                    stub = pathlib.Path(scratch) / name
                    stub.write_text(f"#!/bin/sh\n{body}\n")
                    stub.chmod(0o755)
                subprocess.run(["/bin/bash", "-s", "--", host], capture_output=True, timeout=60,
                               input=(L4 / "provision.sh").read_bytes(), env={"PATH": scratch})
                (install,) = [line.split() for line in asked.read_text().splitlines()
                              if line.startswith("install ")]
                self.assertIn("dbus-user-session", install)

    def test_refuses_an_unknown_host_before_doing_anything(self):
        for args in ([], ["other"], ["bench; id"]):
            done = subprocess.run(["/bin/bash", str(L4 / "provision.sh"), *args], capture_output=True,
                                  env={"PATH": "/nonexistent"}, timeout=60)
            self.assertEqual(done.returncode, 2, done.stderr)


if __name__ == "__main__":
    unittest.main()
