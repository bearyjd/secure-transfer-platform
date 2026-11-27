"""Tests for the policy compiler: good policies compile, bad ones are refused."""
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import policyc  # noqa: E402

GOOD = (ROOT / "policy" / "example.toml").read_text()


def edit(old, new):
    assert old in GOOD, old
    return GOOD.replace(old, new, 1).encode()


class PolicyCompiler(unittest.TestCase):
    def test_example_compiles(self):
        p = policyc.load(GOOD.encode())
        self.assertEqual([f["name"] for f in p["flows"]], ["route-high", "route-low"])
        self.assertEqual([f["egress"] for f in p["flows"]], [0, 1])
        c = policyc.emit(p)
        self.assertIn('"route-high"', c)
        self.assertIn("const struct clapet_policy clapet_policy", c)

    def test_hash_covers_every_byte(self):
        a = policyc.load(GOOD.encode())["sha256"]
        b = policyc.load((GOOD + "\n# comment\n").encode())["sha256"]
        self.assertNotEqual(a, b)

    def refuse(self, raw):
        with self.assertRaises(policyc.PolicyError):
            policyc.load(raw)

    def test_refusals(self):
        cases = {
            "unknown egress": edit('egress = "high"', 'egress = "elsewhere"'),
            "egress used as ingress": edit('ingress = "source"\negress = "high"', 'ingress = "high"\negress = "high"'),
            "duplicate id": edit("id = 2", "id = 1"),
            "duplicate name": edit('name = "route-low"', 'name = "route-high"'),
            "zero rate": edit("rate = 4000            #", "rate = 0 #"),
            "rate too high": edit("rate = 4000            #", "rate = 60000 #"),
            "zero size": edit("max_size = 67108864    #", "max_size = 0 #"),
            "bool as int": edit("id = 1", "id = true"),
            "unknown key": edit("repeat = 2             #", 'deliver_to = "10.0.0.1:1"\nrepeat = 2 #'),
            "bad repeat": edit("repeat = 2             #", "repeat = 99 #"),
            "same name both sides": edit('egress = ["high", "low"]', 'egress = ["source", "low"]'),
            "no flows": GOOD.split("[[flow]]")[0].encode(),
            "not toml": b"\x00\x01 not toml",
            "bad name": edit('name = "route-high"', 'name = "Route High"'),
            "extra top-level": (GOOD + "\n[extra]\nx = 1\n").encode(),
        }
        for label, raw in cases.items():
            with self.subTest(label):
                self.refuse(raw)

    def test_total_rate_cap(self):
        raw = GOOD.replace("rate = 4000", "rate = 30000").encode()
        self.refuse(raw)


if __name__ == "__main__":
    unittest.main()
