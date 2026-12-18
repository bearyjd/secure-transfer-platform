"""Seeded mutation tests of the three parsers that read input the runner does
not control: the device's result file (runner.check_result, runner.strict_json),
the probe's output (hostlib.Host._probe) and the inventory file
(inventory.load). Each input is a valid one with bytes flipped, cut, repeated or
replaced, or a hostile shape (deep nesting, huge numbers, duplicate members).
The one rule: the parser returns, or raises the error it names; it never raises
anything else and never accepts what it must refuse. The seed is fixed, so a
failure repeats. Offline, no sleeps."""
import json
import pathlib
import random
import sys
import tempfile
import unittest

LAB = pathlib.Path(__file__).resolve().parent.parent
sys.path[:0] = [str(LAB), str(LAB.parent / "podman"), str(LAB / "tests")]
import hostlib  # noqa: E402
import inventory  # noqa: E402
import runner  # noqa: E402
from test_lab import COMMIT, arguments, result  # noqa: E402

ROUNDS = 1500
HOSTILE = [
    b"", b"null", b"[]", b"{}", b'"x"', b"1e999", b"NaN", b"-Infinity", b'{"a":1,"a":2}',
    b"[" * 100_000, b"{\"a\":" * 50_000, b"\xff\xfe", b'{"a":' + b"9" * 100_000 + b"}", b"\x00" * 64,
]


def mutate(rng, data):
    data = bytearray(data)
    for _ in range(rng.randint(1, 4)):
        kind = rng.randrange(5)
        at = rng.randrange(len(data) + 1)
        if kind == 0 and data:
            data[min(at, len(data) - 1)] ^= 1 << rng.randrange(8)
        elif kind == 1:
            del data[at:]
        elif kind == 2 and data:
            del data[at:at + rng.randint(1, 8)]
        elif kind == 3:
            data[at:at] = bytes(rng.randrange(256) for _ in range(rng.randint(1, 8)))
        else:
            data[at:at] = data[:rng.randint(1, 32)]
    return bytes(data)


def inputs(seed, valid):
    rng = random.Random(seed)
    yield from HOSTILE
    for _ in range(ROUNDS):
        yield mutate(rng, rng.choice(valid))


class Result(unittest.TestCase):
    run_id = "ab" * 8

    def valid(self):
        return json.dumps(result(self.run_id)).encode()

    def test_strict_json_raises_only_value_or_recursion_errors(self):
        for data in inputs(1, [self.valid()]):
            try:
                runner.strict_json(data)
            except (ValueError, RecursionError):
                pass

    def test_check_result_returns_or_raises_failed(self):
        args = arguments()
        for data in inputs(2, [self.valid()]):
            try:
                kept = runner.check_result(data, self.run_id, COMMIT, args)
            except runner.Failed:
                continue
            # What it takes is what it checked: the run and the commit are the asked ones.
            self.assertIn("transfers", kept)
            self.assertEqual(json.loads(data)["run_id"], self.run_id)
            self.assertEqual(json.loads(data)["commit"], COMMIT)

    def test_the_unmutated_result_is_accepted_and_a_duplicate_member_is_not(self):
        args = arguments()
        runner.check_result(self.valid(), self.run_id, COMMIT, args)
        twice = self.valid().replace(b'"error": null', b'"error": null, "error": "x"')
        self.assertNotEqual(twice, self.valid())
        with self.assertRaises(runner.Failed):
            runner.check_result(twice, self.run_id, COMMIT, args)


class Answering(hostlib.Host):
    def __init__(self, output, status=0):
        self.output, self.status = output, status

    def run(self, argv, *, timeout, env=None, input=None):
        return self.status, self.output, b""


class Probe(unittest.TestCase):
    VALID = [b'{"hostname": "h", "mem_mb": 8000, "foreign_containers": []}',
             b'{"sectors_written": 1, "load": 0.25, "disk_free_bytes": 2}']

    def test_probe_returns_an_object_or_raises_host_error(self):
        for data in inputs(3, self.VALID):
            for what in ("facts", "counters"):
                try:
                    value = getattr(Answering(data), what)("w")
                except hostlib.HostError:
                    continue
                self.assertIsInstance(value, dict)

    def test_probe_refuses_what_is_not_an_object(self):
        for data in (b"[]", b"1", b'"x"', b"null", b"", b"{"):
            with self.assertRaises(hostlib.HostError):
                Answering(data).facts("w")


class Inventory(unittest.TestCase):
    VALID = [
        b'[[device]]\nname = "a"\ntransport = "local"\nworkdir = "w"\n',
        b'[[device]]\nname = "b"\ntransport = "ssh"\nworkdir = "w"\naddress = "192.0.2.1"\n'
        b'user = "u"\nkey = "k"\nknown_hosts = "h"\nport = 2222\n',
    ]

    def load(self, data):
        with tempfile.TemporaryDirectory() as folder:
            path = pathlib.Path(folder) / "devices.toml"
            path.write_bytes(data)
            return inventory.load(path)

    def test_load_returns_devices_or_raises_refused(self):
        for data in inputs(4, self.VALID):
            try:
                devices = self.load(data)
            except inventory.Refused:
                continue
            self.assertTrue(devices)
            for name, one in devices.items():
                self.assertEqual(one["name"], name)
                self.assertIn(one["transport"], ("local", "ssh"))

    def test_a_file_over_the_limit_is_refused(self):
        with self.assertRaises(inventory.Refused):
            self.load(self.VALID[0] + b"#" * 70_000)


if __name__ == "__main__":
    unittest.main()
