"""Tests of the units of one host of a topology, on the three-host example and
the single-host default. They read and write files only: no unit is loaded and
nothing is started."""
import contextlib
import io
import json
import os
import pathlib
import re
import sys
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import generate  # noqa: E402

REPO = HERE.parents[3]
EXAMPLE = REPO / "deploy" / "hosts" / "examples" / "three-hosts.json"
DEFAULT = REPO / "schemas" / "topology" / "single-host.json"
PROGRAM = REPO / "deploy" / "podman" / "appliance.py"
NAME = json.loads(EXAMPLE.read_text())["name"]

NETWORKS = "stp-networks.service"
GATEWAYS = {f"stp-gateway-{side}.{kind}" for side in ("high", "low") for kind in ("service", "path", "timer")}
PROMOTION = {f"stp-promotion.{kind}" for kind in ("service", "path", "timer")}
STARTERS = {f"stp-gateway-{side}.{kind}" for side in ("high", "low") for kind in ("path", "timer")}
# host: (unit files without the target, what the target wants)
HOSTS = {
    "transfer-example": ({NETWORKS, "stp-clapet.service", "stp-control-sync.service", *GATEWAYS},
                         {"stp-clapet.service", *STARTERS}),
    "high-drop-example": ({NETWORKS, "stp-drop-high.service"}, {"stp-drop-high.service"}),
    "low-drop-example": ({NETWORKS, "stp-drop-low.service", *PROMOTION},
                         {"stp-drop-low.service", "stp-promotion.path", "stp-promotion.timer"}),
}


def values(text, key):
    return [word for line in text.splitlines() if line.startswith(f"{key}=")
            for word in line.partition("=")[2].split()]


class GenerateTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.work = pathlib.Path(directory.name).resolve()
        self.root = self.work / "appliance"

    def units(self, host, topology=EXAMPLE):
        return generate.units(topology, host, self.root)

    def test_each_host_has_the_units_of_its_roles_and_no_other(self):
        for host, (files, wanted) in HOSTS.items():
            made = self.units(host)
            with self.subTest(host):
                self.assertEqual(set(made), files | {"stp.target"})
                self.assertEqual(set(values(made["stp.target"], "Wants")), wanted)
                self.assertEqual(values(made["stp.target"], "WantedBy"), ["default.target"])

    def test_each_service_runs_the_appliance_under_the_root(self):
        for host in HOSTS:
            for name, text in self.units(host).items():
                if not name.endswith(".service"):
                    continue
                service = name.removeprefix("stp-").removesuffix(".service")
                wanted = (f"/usr/bin/python3 -I -B {PROGRAM} networks --root {self.root} create"
                          if name == NETWORKS else
                          f"/usr/bin/python3 -I -B {PROGRAM} run --root {self.root} {service}")
                with self.subTest(host=host, unit=name):
                    self.assertIn(f"ExecStart={wanted}\n", text)
                    if name != NETWORKS:
                        self.assertIn(f"rm --force --ignore {NAME}-{service}\n", text)

    def test_no_unit_names_a_unit_of_another_host(self):
        for host in HOSTS:
            made = self.units(host)
            for name, text in made.items():
                named = [word for key in ("After", "Before", "Requires", "Wants", "Unit")
                         for word in values(text, key)]
                with self.subTest(host=host, unit=name):
                    self.assertLessEqual({word for word in named if word.startswith("stp-")}, set(made))
        transfer = self.units("transfer-example")
        self.assertEqual(values(transfer["stp-gateway-high.service"], "After"), [NETWORKS])

    def test_no_address_and_no_placeholder_is_written(self):
        for host in HOSTS:
            for name, text in self.units(host).items():
                with self.subTest(host=host, unit=name):
                    self.assertIsNone(re.search(r"(?<![0-9.])(?:[0-9]{1,3}\.){3}[0-9]{1,3}", text))
                    self.assertNotIn("synthetic.invalid", text)
                    self.assertIsNone(re.search(r"@[A-Z]+@", text))

    def test_the_single_host_default_has_every_unit_of_the_single_host(self):
        templates = {path.name for path in generate.TEMPLATES.iterdir()
                     if path.suffix in (".service", ".path", ".timer", ".target")}
        self.assertEqual(set(self.units("local", DEFAULT)), templates)

    def run_main(self, host, out):
        with contextlib.redirect_stderr(io.StringIO()) as err:
            status = generate.main(["--topology", str(EXAMPLE), "--host", host, "--root", str(self.root),
                                    "--out", str(out)])
        return status, err.getvalue()

    def test_one_command_writes_them_and_overwrites_nothing(self):
        out = self.work / "units"
        status, err = self.run_main("low-drop-example", out)
        self.assertEqual(status, 0, err)
        self.assertEqual(set(os.listdir(out)), HOSTS["low-drop-example"][0] | {"stp.target"})
        before = (out / "stp.target").read_text()
        status, err = self.run_main("low-drop-example", out)
        self.assertEqual(status, 2)
        self.assertIn("nothing is overwritten", err)
        self.assertEqual((out / "stp.target").read_text(), before)

    def test_what_is_refused_writes_nothing(self):
        for host, root in (("elsewhere", self.root), ("transfer-example", self.work / "a b")):
            self.root = root
            out = self.work / "none"
            status, _ = self.run_main(host, out)
            with self.subTest(host=host):
                self.assertEqual(status, 2)
                self.assertFalse(out.exists())


if __name__ == "__main__":
    unittest.main()
