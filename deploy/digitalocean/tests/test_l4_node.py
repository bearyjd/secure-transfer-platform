"""Offline tests of l4/node.py: what each host holds and what its containers are
given. No container is started."""
import contextlib
import io
import json
import pathlib
import sys
import tarfile
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / "l4"))
import node  # noqa: E402

definition = node.definition
HIGH, LOW = "198.51.100.20", "198.51.100.30"
IMAGES = {name: "sha256:" + format(i, "064x") for i, name in enumerate(definition.IMAGES, 1)}


class Case(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory(prefix="stp-l4-node-")
        self.addCleanup(scratch.cleanup)
        self.scratch = pathlib.Path(scratch.name).resolve()
        self.bench = self.scratch / "bench"
        self.bench.mkdir()
        (self.bench / "images.json").write_text(json.dumps(IMAGES))

    def init(self, root=None):
        """init with stand-ins for the three steps that need podman. The files
        it distributes hold their own origin, not keys."""
        def made(appliance, mounts, *args):
            for files in definition.CONFIG.values():
                for origin in files.values():
                    target = appliance.root / ".provision" / origin
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_text(origin)
            return b""

        with mock.patch.object(definition, "transferctl", made), \
                mock.patch.object(definition, "certificates") as certificates, \
                mock.patch.object(definition, "check_configuration"):
            node.init(root or self.bench, HIGH, LOW)
        return certificates

    def exported(self, host):
        out = io.BytesIO()
        node.export(self.bench, host, out)
        return out.getvalue()


class Init(Case):
    def test_certificates_name_the_drops_addresses(self):
        certificates = self.init()
        self.assertEqual(certificates.call_args.args[2], {"high": HIGH, "low": LOW})
        self.assertFalse((self.bench / ".provision").exists())
        self.assertEqual(node.load(self.bench)[0], "bench")

    def test_nothing_is_overwritten(self):
        self.init()
        with self.assertRaises(node.Refused):
            self.init()

    def test_a_failure_leaves_no_key(self):
        def fail(*args):
            (self.bench / ".provision/secret").write_text("x")
            raise node.Refused("no")

        with mock.patch.object(definition, "transferctl", fail), self.assertRaises(node.Refused):
            node.init(self.bench, HIGH, LOW)
        self.assertEqual([p.name for p in self.bench.iterdir()], ["images.json"])

    def test_addresses(self):
        for bad in ("", "high-drop", "127.0.0.1", "0.0.0.0", "224.0.0.1", "169.254.169.254", "::1",
                    "198.51.100.20;id"):
            with self.subTest(bad), self.assertRaises(node.Refused):
                node.address(bad)
        with self.assertRaises(node.Refused):
            node.init(self.bench, HIGH, HIGH)


class Move(Case):
    def setUp(self):
        super().setUp()
        self.init()

    def test_each_host_ends_with_its_own_roles_and_no_other(self):
        held = {}
        for host in ("high-drop", "low-drop"):
            root = self.scratch / host
            node.import_(root, host, io.BytesIO(self.exported(host)))
            held[host] = sorted(p.name for p in (root / "config").iterdir())
            self.assertEqual(node.load(root)[0], host)
            for path in (root / "config").rglob("*"):
                self.assertEqual(path.stat().st_mode & 0o077, 0, path)
        node.forget(self.bench)
        held["bench"] = sorted(p.name for p in (self.bench / "config").iterdir())
        self.assertEqual(held, {"bench": sorted(node.ROLES["bench"]), "high-drop": ["drop-high"],
                                "low-drop": ["drop-low", "promotion"]})
        everything = [role for roles in held.values() for role in roles]
        self.assertEqual(sorted(everything), sorted(definition.CONFIG))
        # Nothing exports a drop's keys once the bench has forgotten them.
        with self.assertRaises(OSError):
            self.exported("high-drop")

    def test_no_drop_private_key_stays_on_the_bench(self):
        node.forget(self.bench)
        left = {p.read_text() for p in (self.bench / "config").rglob("*") if p.is_file()}
        for origin in ("tls/drop-high.key", "tls/drop-low.key", "tls/promotion.key",
                       "deployment/high-drop-01.receipt-signing-high.seed",
                       "deployment/low-drop-01.receipt-signing-low.seed",
                       "deployment/low-drop-01.promotion-signing.seed"):
            self.assertNotIn(origin, left)

    def test_check_roles_refuses_more_or_less(self):
        with self.assertRaises(node.Refused):
            node.check_roles(self.bench, "bench")  # the drops' files are still there
        node.forget(self.bench)
        (self.bench / "config/source/extra").write_text("x")
        with self.assertRaises(node.Refused):
            node.check_roles(self.bench, "bench")
        (self.bench / "config/source/extra").unlink()
        (self.bench / ".provision").mkdir()
        with self.assertRaises(node.Refused):
            node.check_roles(self.bench, "bench")

    def rebuilt(self, host, change):
        with tarfile.open(fileobj=io.BytesIO(self.exported(host)), mode="r|") as archive:
            members = [(m, archive.extractfile(m).read()) for m in archive]
        members = change(members)
        out = io.BytesIO()
        with tarfile.open(fileobj=out, mode="w|") as archive:
            for member, data in members:
                member.size = len(data) if member.isreg() else 0
                archive.addfile(member, io.BytesIO(data))
        return out.getvalue()

    def test_a_changed_export_is_refused_and_writes_nothing(self):
        def renamed(name):
            def change(members):
                members[-1][0].name = name
                return members
            return change

        def added(name, kind=tarfile.REGTYPE):
            def change(members):
                member = tarfile.TarInfo(name)
                member.type = kind
                member.linkname = "/etc/passwd" if kind != tarfile.REGTYPE else ""
                return [*members, (member, b"")]
            return change

        def linked(members):
            members[-1][0].type = tarfile.SYMTYPE
            members[-1][0].linkname = "/etc/passwd"
            return members

        def big(members):
            return [*members[:-1], (members[-1][0], b"x" * (node.FILE_LIMIT + 1))]

        def record(**change_):
            def change(members):
                value = {"version": 1, "host": "high-drop", "drops": {"high": HIGH, "low": LOW}, **change_}
                return [(m, json.dumps(value).encode() if m.name == "cloud.json" else d) for m, d in members]
            return change

        changes = {
            "path": renamed("../escape"), "absolute": renamed("/tmp/escape"),
            "other role": added("config/drop-low/tls.key"), "twice": added("cloud.json"),
            "directory": added("config/drop-high", tarfile.DIRTYPE),
            "link": linked, "big": big, "short": lambda m: m[:-1],
            "another host": record(host="low-drop"), "version": record(version=2),
            "bad address": record(drops={"high": "x", "low": LOW}),
            "images": lambda m: [(a, b"{}" if a.name == "images.json" else d) for a, d in m],
            "not json": lambda m: [(a, b"[" if a.name == "cloud.json" else d) for a, d in m],
        }
        for name, change in changes.items():
            with self.subTest(name):
                root = self.scratch / f"refused-{name.replace(' ', '-')}"
                with self.assertRaises(node.Refused):
                    node.import_(root, "high-drop", io.BytesIO(self.rebuilt("high-drop", change)))
                self.assertFalse(root.exists(), "something was written")
        for data in (b"", b"not a tar" * 100, self.exported("high-drop")[:700]):
            with self.assertRaises(node.Refused):
                node.import_(self.scratch / "junk", "high-drop", io.BytesIO(data))
        self.assertFalse((self.scratch / "escape").exists())

    def test_import_overwrites_nothing(self):
        data = self.exported("high-drop")
        root = self.scratch / "high-drop"
        node.import_(root, "high-drop", io.BytesIO(data))
        with self.assertRaises(node.Refused):
            node.import_(root, "high-drop", io.BytesIO(data))
        other = self.scratch / "has-images"
        other.mkdir()
        (other / "images.json").write_text("{}")
        with self.assertRaises(node.Refused):
            node.import_(other, "high-drop", io.BytesIO(data))
        self.assertEqual([p.name for p in other.iterdir()], ["images.json"])
        with self.assertRaises(node.Refused):
            node.export(root, "low-drop", io.BytesIO())
        with self.assertRaises(node.Refused):
            node.forget(root)


class Containers(Case):
    def setUp(self):
        super().setUp()
        self.init()
        self.appliance = node.load(self.bench)[1]

    def argv(self, name):
        return definition.podman_argv(self.appliance, node.service(self.appliance, name), name)

    def test_only_what_has_a_network_uses_the_hosts(self):
        for host, names in node.SERVICES.items():
            for name in names:
                argv = self.argv(name)
                want = "--network=none" if name == "clapet" else "--network=host"
                self.assertEqual([a for a in argv if a.startswith("--network")], [want], name)
                self.assertFalse([a for a in argv if a.startswith(("--publish", "-p", "--privileged"))])
                for kept in ("--read-only", "--cap-drop=all", "--security-opt=no-new-privileges"):
                    self.assertIn(kept, argv)
        for program, command in (("control", "issue"), ("source", "send")):
            spec = definition.operator(program, [command])
            self.assertIn("--network=none", definition.podman_argv(self.appliance, spec, program))

    def test_drops_listen_on_443_and_clients_call_their_own(self):
        def flag(name, which):
            argv = self.argv(name)
            return argv[argv.index(which) + 1]

        self.assertEqual(flag("drop-high", "--listen"), f"{HIGH}:443")
        self.assertEqual(flag("drop-low", "--listen"), f"{LOW}:443")
        self.assertEqual(flag("gateway-high", "--receiver"), f"https://{HIGH}:443")
        self.assertEqual(flag("gateway-low", "--receiver"), f"https://{LOW}:443")
        self.assertEqual(flag("promotion", "--high-drop"), f"https://{HIGH}:443")
        self.assertEqual(flag("control-sync", "--high-drop"), f"https://{HIGH}:443")

    def test_started_containers_are_detached_and_keep_their_output(self):
        argv = node.start_argv(self.appliance, "drop-high")
        self.assertEqual(argv[1:4], ["run", "--detach", "--log-driver=k8s-file"])
        self.assertNotIn("--rm", argv)

    def test_a_host_runs_only_its_services(self):
        node.forget(self.bench)
        for name in ("drop-high", "drop-low", "promotion"):
            with self.assertRaises(node.Refused):
                node.need(self.appliance, "bench", name)
        node.need(self.appliance, "bench", "clapet")


class Files(Case):
    def setUp(self):
        super().setUp()
        self.init()

    def test_put_only_the_runs_files(self):
        node.put(self.bench, "ingest/high.bin", b"synthetic")
        self.assertEqual((self.bench / "data/ingest/high.bin").read_bytes(), b"synthetic")
        for path in ("../x", "ingest/../../x", "config/source/signing.seed", "ingest/other",
                     "control-exchange/high.auth", "/etc/passwd"):
            with self.subTest(path), self.assertRaises(node.Refused):
                node.put(self.bench, path, b"x")
        with self.assertRaises(node.Refused):
            node.put(self.bench, "ingest/low.bin", b"x" * (node.FILE_LIMIT + 1))

    def test_carry_and_wait_arguments(self):
        (self.bench / "data/control-exchange/low.auth").write_bytes(b"signed")
        node.carry(self.bench, "low")
        self.assertEqual((self.bench / "data/source-inbox/low.auth").read_bytes(), b"signed")
        appliance = node.load(self.bench)[1]
        good = "01890000-0000-7000-8000-000000000000"
        self.assertEqual(node.awaited(appliance, "spool", "low", good),
                         self.bench / f"data/low-side/spool/{good}.pkg")
        self.assertEqual(node.awaited(appliance, "sent", "high", good),
                         self.bench / f"data/cds-ingress/route-high/sent/{good}.pkg")
        for what, side, transfer in (("x", "high", good), ("spool", "x", good), ("spool", "high", "../x")):
            with self.assertRaises(node.Refused):
                node.awaited(appliance, what, side, transfer)
        with self.assertRaises(node.Refused):
            node.carry(self.bench, "../x")

    def test_main_refuses_with_status_2(self):
        errors, stdin = io.StringIO(), mock.Mock(buffer=io.BytesIO(b"x"))
        with contextlib.redirect_stderr(errors), mock.patch.object(sys, "stdin", stdin):
            self.assertEqual(node.main(["put", "--root", str(self.bench), "nothing"]), 2)
        self.assertIn("node:", errors.getvalue())


if __name__ == "__main__":
    unittest.main()
