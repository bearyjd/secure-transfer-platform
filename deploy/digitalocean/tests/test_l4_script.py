"""Offline tests of l4.sh: one command that creates, probes and destroys.

OpenTofu, ssh, the account check, the suite and the leftover check are replaced
by the programs in stubs/. This shows what the script asks for and in what order,
not what DigitalOcean or a real host does.
"""
import json
import os
import re
import select
import signal
import subprocess
import unittest

import test_scripts
from test_scripts import CREATE, HERE, SCRIPTS

FULL = ["init", "apply", "output", "destroy"]


class Script(test_scripts.Case):
    def setUp(self):
        super().setUp()
        self.env["STP_VTEST_L4_SUITE"] = str(HERE / "stubs/l4-suite")
        self.env["STP_VTEST_LEFTOVERS"] = str(HERE / "stubs/leftovers")

    def l4(self, *args, **env):
        return self.script("l4.sh", *(args or CREATE), **env)

    def programs(self):
        return [c["program"] for c in self.calls() if c["program"] in ("suite", "leftovers")]

    def test_one_command_creates_probes_destroys_and_looks_for_leftovers(self):
        done = self.l4(*CREATE, "--environment", "stp-other")
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertEqual(self.steps(), FULL)
        self.assertEqual(self.run_dirs(), [])
        self.assertEqual(self.programs(), ["suite", "leftovers"])
        (suite,) = self.calls("suite")
        run_id = os.path.basename(suite["argv"][0])
        self.assertRegex(run_id, r"^[0-9a-f]{8}$")
        self.assertEqual(suite["image"], "debian-13-x64")
        self.assertEqual(suite["addresses"], ["bench_ip", "high_drop_ip", "low_drop_ip"])
        (left,) = self.calls("leftovers")
        self.assertTrue(left["token_in_env"])
        given = dict(zip(left["argv"][:-1:2], left["argv"][1::2]))
        self.assertEqual(given["--environment"], "stp-other")
        self.assertEqual(given["--run"], run_id)
        self.assertEqual(given["--account-vpc"], "0f0e0d0c-default-vpc")
        self.assertRegex(given["--expires-at"], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")
        self.assertEqual(left["argv"][-1], "--apply")
        # The destroy comes before the look.
        order = [(c["program"], c["argv"][0]) for c in self.calls()
                 if c["program"] in ("account", "leftovers")]
        self.assertEqual([p for p, _ in order], ["account", "account", "account", "leftovers"])
        self.assertEqual(order[2], ("account", "none-left"))

    def test_it_waits_for_both_drop_hosts_as_root(self):
        self.assertEqual(self.l4().returncode, 0)
        waited = [c["argv"][-2] for c in self.calls("ssh") if c["argv"][-1] == "true"]
        self.assertEqual(waited, ["bench@198.51.100.10", "root@198.51.100.20", "root@198.51.100.30"])
        for call in self.calls("ssh"):
            self.assertIn("StrictHostKeyChecking=yes", call["argv"])

    def test_a_run_id_already_in_use_leaves_the_older_run_alone(self):
        run = self.up()
        # The next run draws the same id: od is where new_run_id gets it.
        programs = self.scratch / "bin"
        programs.mkdir()
        od = programs / "od"
        od.write_text("#!/bin/sh\necho ' " + " ".join(re.findall("..", run.name)) + "'\n")
        od.chmod(0o755)
        for name, args in (("l4.sh", CREATE), ("up.sh", CREATE),
                           ("test.sh", ["--one-shot", *CREATE])):
            with self.subTest(name):
                done = self.script(name, *args, PATH=f"{programs}:{self.env['PATH']}")
                self.assertNotEqual(done.returncode, 0, done.stdout + done.stderr)
                self.assertEqual(self.calls(), [], done.stdout + done.stderr)
                self.assertEqual(self.run_dirs(), [run])
                self.assertTrue((run / "tofu/terraform.tfstate").exists())

    def test_the_suite_is_not_given_the_token(self):
        self.assertEqual(self.l4().returncode, 0)
        (suite,) = self.calls("suite")
        self.assertFalse(suite["token_in_env"])

    def test_down_says_how_to_look_for_leftovers(self):
        failed = self.l4(STUB_FAIL="none-left")
        self.assertEqual(failed.returncode, 1, failed.stdout + failed.stderr)
        (run,) = self.run_dirs()
        expires = re.search(r"^expires_at=(.*)$", (run / "meta").read_text(), re.M)[1]
        done = self.script("down.sh", "--run", run.name)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        command = ("python3 -I deploy/digitalocean/leftovers.py --environment stp-vtest "
                   f"--run {run.name} --expires-at {expires} "
                   "--account-vpc 0f0e0d0c-default-vpc --apply")
        self.assertIn(command, done.stdout)
        # It is also in the run's log, which outlives the run directory.
        self.assertIn(command, self.run_log())

    def test_up_keeps_the_default_image(self):
        run = self.up()
        self.assertNotIn("image", json.loads((run / "tofu/run.auto.tfvars.json").read_text()))

    def test_refusals_create_nothing(self):
        for args, why in (([], "--ttl is required"),
                          (CREATE[:-1], "needs --confirm-create"),
                          ([*CREATE, "--one-shot"], "unknown argument --one-shot"),
                          ([*CREATE, "--run", "0a1b2c3d"], "unknown argument --run")):
            with self.subTest(args=args):
                done = self.script("l4.sh", *args)
                self.assertEqual(done.returncode, 2, done.stdout + done.stderr)
                self.assertIn(why, done.stderr)
                self.assertEqual(self.calls(), [])
                self.assertEqual(self.run_dirs(), [])
        done = self.script("l4.sh", *CREATE, drop=("DIGITALOCEAN_TOKEN",))
        self.assertEqual(done.returncode, 2)
        self.assertEqual(self.calls(), [])

    def test_help_needs_nothing(self):
        done = self.script("l4.sh", "--help", drop=("DIGITALOCEAN_TOKEN",))
        self.assertEqual(done.returncode, 0)
        self.assertIn("does not mark AT-20 or AT-21", done.stdout)
        self.assertEqual(self.calls(), [])

    def test_a_failing_suite_still_destroys_and_keeps_its_status(self):
        for status in ("1", "2"):
            with self.subTest(status):
                self.log.unlink(missing_ok=True)
                done = self.l4(STUB_SUITE_EXIT=status)
                self.assertEqual(done.returncode, int(status), done.stdout + done.stderr)
                self.assertIn("FAILED", done.stderr)
                self.assertEqual(self.steps(), FULL)
                self.assertEqual(self.programs(), ["suite", "leftovers"])
                self.assertEqual(self.run_dirs(), [])

    def test_a_failing_creation_is_destroyed_and_looked_over(self):
        done = self.l4(STUB_FAIL="apply")
        self.assertNotEqual(done.returncode, 0)
        self.assertEqual(self.steps(), ["init", "apply", "destroy"])
        self.assertEqual(self.programs(), ["leftovers"])

    def test_a_host_that_never_answers_is_destroyed(self):
        done = self.l4(STUB_FAIL="ssh-connect")
        self.assertNotEqual(done.returncode, 0)
        self.assertEqual(self.steps(), FULL)
        self.assertEqual(self.programs(), ["leftovers"])

    def test_nothing_applied_means_nothing_to_look_for(self):
        for fail in ("anchor", "init"):
            with self.subTest(fail):
                self.log.unlink(missing_ok=True)
                done = self.l4(STUB_FAIL=fail)
                self.assertNotEqual(done.returncode, 0)
                self.assertEqual(self.programs(), [])
                self.assertEqual(self.run_dirs(), [])

    def test_a_failed_destroy_fails_and_keeps_the_run(self):
        done = self.l4(STUB_FAIL="destroy")
        self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
        self.assertIn("TEARDOWN FAILED", done.stderr)
        self.assertEqual(self.programs(), ["suite"])
        self.assertEqual(len(self.run_dirs()), 1)

    def test_leftovers_fail_a_run_that_otherwise_passed(self):
        done = self.l4(STUB_LEFTOVERS_EXIT="1")
        self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
        self.assertIn("LEFTOVERS", done.stderr)
        self.assertIn("leftovers.py --environment", done.stderr)

    def test_leftovers_do_not_replace_the_status_of_a_failed_suite(self):
        done = self.l4(STUB_SUITE_EXIT="2", STUB_LEFTOVERS_EXIT="1")
        self.assertEqual(done.returncode, 2, done.stdout + done.stderr)
        self.assertIn("LEFTOVERS", done.stderr)

    def test_signals_during_the_suite_destroy(self):
        for number, expected in ((signal.SIGINT, 130), (signal.SIGTERM, 143)):
            with self.subTest(number):
                self.log.unlink(missing_ok=True)
                read_end, write_end = os.pipe()
                process = subprocess.Popen(
                    ["bash", str(SCRIPTS / "l4.sh"), *CREATE],
                    env={**self.env, "STUB_SUITE_READY_FD": str(write_end)}, pass_fds=(write_end,),
                    stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                    text=True, start_new_session=True)
                os.close(write_end)
                try:
                    ready, _, _ = select.select([read_end], [], [], 60)
                    self.assertTrue(ready and os.read(read_end, 100), "the suite never started")
                    os.killpg(process.pid, number)
                    # SIGTERM reaches the stand-in too, which takes its default.
                    out, err = process.communicate(timeout=60)
                finally:
                    os.close(read_end)
                    if process.poll() is None:
                        os.killpg(process.pid, signal.SIGKILL)
                        process.communicate()
                self.assertEqual(process.returncode, expected, out + err)
                self.assertEqual(self.steps(), FULL, out + err)
                self.assertEqual(self.programs(), ["suite", "leftovers"], out + err)
                self.assertEqual(self.run_dirs(), [])


class Text(unittest.TestCase):
    def test_host_key_checking_is_never_turned_off(self):
        for path in (SCRIPTS / "l4").iterdir():
            if path.is_file():
                self.assertIsNone(
                    re.search(r"StrictHostKeyChecking(=|\", \")(?!yes)|ssh-keyscan|accept-new",
                              path.read_text()), path.name)


if __name__ == "__main__":
    unittest.main()
