"""Exercise the T-272 amendment in the roadmap suite's offline Git fixture."""
from pathlib import Path
import runpy
import unittest


fixture = runpy.run_path(str(Path(__file__).with_name("test_roadmap.py")))
# Use the double-quoted paths in the published plan.
BEFORE = fixture["BASE"] + fixture["APPEND"].replace("'", '"')
END = '"deploy/podman/tests/test_appliance.py"'
BUNDLE = '"deploy/hosts/certs/bundle.go"'
AFTER = BEFORE.replace(END, END + ", " + BUNDLE)


class BundleScope(unittest.TestCase):
    def setUp(self):
        self.case = fixture["Roadmap"]()
        self.addCleanup(self.case.doCleanups)
        self.case.setUp()
        self.write(BEFORE)
        self.case.git("tag", "-f", "base")

    def write(self, text):
        self.case.plan.write_text(text)
        self.case.commit()

    def test_only_the_reviewed_change(self):
        self.write(AFTER)
        self.case.scope(True)
        self.case.scope(False, "T-272")
        self.case.plan.write_text(BEFORE)
        self.case.scope(False)

    def test_no_mixed_files(self):
        (self.case.repo / "README.md").write_text("otherwise allowed")
        self.write(AFTER)
        self.case.scope(False)

    def test_no_other_plan_edits(self):
        for reason, text in {
            "whole directory": AFTER.replace(BUNDLE, '"deploy/hosts/certs/"'),
            "test file": AFTER.replace(BUNDLE, '"deploy/hosts/certs/certs_test.go"'),
            "extra path": AFTER.replace(BUNDLE, BUNDLE + ', "tools/"'),
            "role": AFTER.replace('role = "infra"', 'role = "lead"'),
            "protections": AFTER.replace('"tools/"', '"other/"'),
            "wording": AFTER.replace("Verified", "Changed"),
            "comment": AFTER + "# extra\n",
            "other task": BEFORE.replace('"Makefile"', '"Makefile", ' + BUNDLE),
        }.items():
            with self.subTest(reason=reason):
                self.write(text)
                self.case.scope(False)

    def test_no_replay(self):
        self.write(AFTER)
        self.case.git("tag", "-f", "base")
        self.write(AFTER.replace(BUNDLE, BUNDLE + ", " + BUNDLE))
        self.case.scope(False)


if __name__ == "__main__":
    unittest.main()
