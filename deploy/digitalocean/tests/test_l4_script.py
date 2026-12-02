"""Offline tests of l4.sh: one command that creates, probes and destroys.

OpenTofu, ssh, the account check, the suite and the leftover check are replaced
by the programs in stubs/. This shows what the script asks for and in what order,
not what DigitalOcean or a real host does.
"""
import json
import os
import re
import select
import shutil
import signal
import subprocess
import unittest

import test_scripts
from test_scripts import CIDR, CREATE, HERE, SCRIPTS, TOKEN, VPC

FULL = ["init", "apply", "output", "destroy"]


class L4Case(test_scripts.Case):
    def setUp(self):
        super().setUp()
        self.env["STP_VTEST_L4_SUITE"] = str(HERE / "stubs/l4-suite")
        self.env["STP_VTEST_LEFTOVERS"] = str(HERE / "stubs/leftovers")

    def l4(self, *args, **env):
        return self.script("l4.sh", *(args or CREATE), **env)

    def programs(self):
        return [c["program"] for c in self.calls() if c["program"] in ("suite", "leftovers")]


class Script(L4Case):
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


REAL_TOKEN = "dop_v1_" + "ab" * 32
HOOKS = ("STP_VTEST_ACCOUNT_CHECK", "STP_VTEST_LEFTOVERS", "STP_VTEST_L4_SUITE",
         "STP_VTEST_INVENTORY", "STP_VTEST_RUNS", "STP_VTEST_BOOT_DEADLINE",
         "STP_VTEST_L4_DEADLINE", "STP_VTEST_SOMETHING_NEW")
REPO = SCRIPTS.parent.parent


class AccountGuard(L4Case):
    def inventory(self):
        return self.calls("inventory")

    def test_the_account_is_listed_before_anything_is_made_and_after_it_is_gone(self):
        done = self.l4(*CREATE, "--environment", "stp-other")
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        order = [c["program"] + ":" + c["argv"][0] for c in self.calls()
                 if c["program"] in ("account", "inventory", "engine", "leftovers")]
        self.assertEqual(order[:2], ["account:anchor", "inventory:before"])
        self.assertEqual(order[2], "engine:run")
        self.assertEqual(order[-2:], ["leftovers:--environment", "inventory:after"])
        before, after = self.inventory()
        (suite,) = self.calls("suite")
        run_id = os.path.basename(suite["argv"][0])
        given = dict(zip(before["argv"][1::2], before["argv"][2::2]))
        self.assertEqual(given["--environment"], "stp-other")
        self.assertEqual(given["--run"], run_id)
        self.assertEqual(given["--region"], "nyc3")
        self.assertEqual(given["--expected-default-vpc"], VPC)
        self.assertEqual(given["--expected-droplets"], "0")
        self.assertRegex(given["--expires-at"], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")
        self.assertEqual(given["--out"], f"{self.runs}/{run_id}.before.json")
        self.assertEqual(after["argv"], ["after", "--before", f"{self.runs}/{run_id}.before.json",
                                         "--out", f"{self.runs}/{run_id}.after.json"])
        # The run's own directory goes; the two inventories stay beside its log.
        self.assertEqual(self.run_dirs(), [])
        self.assertTrue((self.runs / f"{run_id}.before.json").exists())
        self.assertTrue((self.runs / f"{run_id}.after.json").exists())

    def test_the_expected_default_vpc_is_required_and_plain(self):
        for args, why in (([a for a in CREATE if a not in ("--expected-default-vpc", VPC)],
                           "--expected-default-vpc is required"),
                          ([*CREATE, "--expected-default-vpc", "a b"], "--expected-default-vpc must be")):
            with self.subTest(args):
                done = self.script("l4.sh", *args)
                self.assertEqual(done.returncode, 2, done.stdout + done.stderr)
                self.assertIn(why, done.stderr)
                self.assertEqual(self.calls(), [])
                self.assertEqual(self.run_dirs(), [])

    def test_another_default_vpc_creates_nothing(self):
        done = self.l4(STUB_ANCHOR="some-other-team-vpc")
        self.assertNotEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn("some-other-team-vpc", done.stderr)
        self.assertIn(VPC, done.stderr)
        self.assertEqual(self.steps(), [])
        self.assertEqual(self.inventory(), [])
        self.assertEqual(self.run_dirs(), [])

    def test_an_account_that_is_not_as_expected_creates_nothing(self):
        done = self.l4(STUB_FAIL="inventory-before")
        self.assertEqual(done.returncode, 2, done.stdout + done.stderr)
        self.assertEqual(self.steps(), [])
        self.assertEqual([c["argv"][0] for c in self.inventory()], ["before"])
        self.assertEqual(self.programs(), [])
        self.assertEqual(self.run_dirs(), [])

    def test_a_difference_after_the_teardown_fails_the_run_loudly(self):
        done = self.l4(STUB_FAIL="inventory-after")
        self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
        self.assertEqual(self.steps(), FULL)
        self.assertIn("ACCOUNT CHANGED", done.stderr)
        self.assertIn("inventory.py list --environment stp-vtest", done.stderr)
        self.assertIn("nothing was changed", done.stderr)
        # The comparison can be made again: the exact command is printed.
        (suite,) = self.calls("suite")
        run_id = os.path.basename(suite["argv"][0])
        self.assertIn("python3 -I deploy/digitalocean/inventory.py after "
                      f"--before {self.runs}/{run_id}.before.json "
                      f"--out {self.runs}/{run_id}.after.json\n", done.stderr)
        self.assertNotIn("--tolerate-run-tags", done.stderr)
        # Not fixed: nothing was asked of the engine or anything else afterwards.
        self.assertEqual(self.calls()[-1]["program"], "inventory")

    def test_a_difference_does_not_replace_the_status_of_a_failed_suite(self):
        done = self.l4(STUB_SUITE_EXIT="2", STUB_FAIL="inventory-after")
        self.assertEqual(done.returncode, 2, done.stdout + done.stderr)
        self.assertIn("ACCOUNT CHANGED", done.stderr)

    def test_nothing_applied_or_not_destroyed_means_no_second_look(self):
        for fail in ("init", "destroy"):
            with self.subTest(fail):
                self.log.unlink(missing_ok=True)
                self.l4(STUB_FAIL=fail)
                self.assertEqual([c["argv"][0] for c in self.inventory()], ["before"])

    def test_the_first_slice_scripts_use_the_same_guard(self):
        # up.sh leaves the run up, so the account is listed once, before.
        done = self.script("up.sh", *CREATE)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertEqual([c["argv"][0] for c in self.inventory()], ["before"])
        (run,) = self.run_dirs()
        done = self.script("down.sh", "--run", run.name)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        after = self.inventory()[-1]
        self.assertEqual(after["argv"][:2], ["after", "--before"])
        # Nothing sweeps the run's own tags there, so they may remain.
        self.assertIn("--tolerate-run-tags", after["argv"])
        for name, args in (("up.sh", CREATE), ("test.sh", ["--one-shot", *CREATE])):
            with self.subTest(name):
                self.log.unlink()
                wrong = self.script(name, *args, STUB_ANCHOR="other-vpc")
                self.assertNotEqual(wrong.returncode, 0)
                self.assertEqual(self.steps(), [])
                refused = self.script(name, *args, STUB_FAIL="inventory-before")
                self.assertEqual(refused.returncode, 2, refused.stdout + refused.stderr)
                self.assertEqual(self.steps(), [])

    def test_down_reports_a_difference(self):
        run = self.up()
        done = self.script("down.sh", "--run", run.name, STUB_FAIL="inventory-after")
        self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
        self.assertIn("ACCOUNT CHANGED", done.stderr)
        # down.sh cannot be run again once the run is destroyed: the command to compare is printed.
        self.assertIn("python3 -I deploy/digitalocean/inventory.py after "
                      f"--before {self.runs}/{run.name}.before.json "
                      f"--out {self.runs}/{run.name}.after.json --tolerate-run-tags\n", done.stderr)

    def test_down_cannot_be_repeated_after_a_clean_destroy(self):
        run = self.up()
        done = self.script("down.sh", "--run", run.name, STUB_FAIL="inventory-after")
        self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
        self.assertEqual(self.run_dirs(), [])
        again = self.script("down.sh", "--run", run.name)
        self.assertNotEqual(again.returncode, 0)
        self.assertIn("no local run", again.stderr)


class Deadline(L4Case):
    def test_a_hung_suite_is_stopped_and_the_run_destroyed(self):
        done = self.l4(STUB_SUITE_HANG="1", STP_VTEST_L4_DEADLINE="2")
        self.assertEqual(done.returncode, 124, done.stdout + done.stderr)
        self.assertIn("DEADLINE", done.stderr)
        self.assertEqual(self.steps(), FULL)
        self.assertEqual(self.programs(), ["suite", "leftovers"])
        self.assertEqual(self.calls()[-1]["program"], "inventory")
        self.assertEqual(self.run_dirs(), [])

    def test_a_deadline_already_reached_runs_no_suite_and_still_destroys(self):
        done = self.l4(STP_VTEST_L4_DEADLINE="0")
        self.assertEqual(done.returncode, 124, done.stdout + done.stderr)
        self.assertEqual(self.steps(), FULL)
        self.assertEqual(self.programs(), ["leftovers"])

    def test_the_deadline_falls_before_the_expiry(self):
        done = self.l4()
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        # 2h to live, ten minutes kept for the destroy, some seconds spent.
        seconds = int(re.search(r"suite has (\d+) seconds", done.stdout)[1])
        self.assertTrue(6500 < seconds <= 6600, seconds)

    def test_l4_needs_half_an_hour(self):
        for ttl, status in (("29m", 2), ("30m", 0)):
            with self.subTest(ttl):
                self.log.unlink(missing_ok=True)
                done = self.l4("--ttl", ttl, "--operator-cidr", CIDR, "--expected-default-vpc", VPC,
                               "--confirm-create")
                self.assertEqual(done.returncode, status, done.stdout + done.stderr)
                if status:
                    self.assertIn("below the minimum of 30m", done.stderr)
                    self.assertEqual(self.calls(), [])


class Preflight(L4Case):
    def test_the_cost_and_the_pinned_commit_come_before_the_demand_for_confirmation(self):
        # A repository of its own: the checkout the tests run in may not be one.
        repo = self.scratch / "repo"
        shutil.copytree(SCRIPTS, repo / "deploy/digitalocean", ignore=shutil.ignore_patterns("tests"))
        (repo / "infrastructure").mkdir()
        shutil.copy(REPO / "infrastructure/tofu-image.env", repo / "infrastructure")
        git = ["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@example.invalid"]
        for command in (["init", "-q"], ["add", "-A"], ["commit", "-q", "-m", "x"]):
            subprocess.run([*git, *command], check=True, capture_output=True)
        commit = subprocess.run([*git, "rev-parse", "--verify", "HEAD"], capture_output=True,
                                text=True, check=True).stdout.strip()
        script = repo / "deploy/digitalocean/l4.sh"
        done = subprocess.run(["bash", str(script), *CREATE[:-1]], env=self.env, text=True,
                              capture_output=True, stdin=subprocess.DEVNULL, timeout=60)
        self.assertEqual(done.returncode, 2, done.stdout + done.stderr)
        self.assertIn("needs --confirm-create", done.stderr)
        self.assertIn("0.21429 USD/hour", done.stdout)
        self.assertIn(f"commit that will be deployed: {commit}", done.stdout)
        self.assertNotIn("uncommitted", done.stdout)
        self.assertIn(f"expected default VPC: {VPC}", done.stdout)
        self.assertEqual(self.calls(), [])
        (repo / "stray").write_text("x")
        done = subprocess.run(["bash", str(script), *CREATE[:-1]], env=self.env, text=True,
                              capture_output=True, stdin=subprocess.DEVNULL, timeout=60)
        self.assertIn("uncommitted changes", done.stdout)

    def git_commit(self):
        done = subprocess.run(["git", "-C", str(REPO), "rev-parse", "--verify", "HEAD"],
                              capture_output=True, text=True, check=False)
        return done.stdout.strip() if done.returncode == 0 else "unknown"

    def test_the_suite_is_given_the_commit_that_was_printed(self):
        done = self.l4()
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        printed = re.search(r"commit that will be deployed: (\S+)", done.stdout)[1]
        (suite,) = self.calls("suite")
        self.assertEqual(suite["argv"][1:], [str(REPO), printed])
        self.assertEqual(printed, self.git_commit())

    def repo_copy(self):
        repo = self.scratch / "repo"
        shutil.copytree(SCRIPTS, repo / "deploy/digitalocean", ignore=shutil.ignore_patterns("tests"))
        (repo / "infrastructure").mkdir()
        shutil.copy(REPO / "infrastructure/tofu-image.env", repo / "infrastructure")
        return repo

    def commit_all(self, repo):
        git = ["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@example.invalid"]
        for command in (["init", "-q"], ["add", "-A"], ["commit", "-q", "-m", "x"]):
            subprocess.run([*git, *command], check=True, capture_output=True)

    def test_the_real_suite_is_not_started_from_a_dirty_tree_or_without_a_commit(self):
        # Only the stand-in suite of these tests may run without a commit to name.
        env = {k: v for k, v in self.env.items() if k != "STP_VTEST_L4_SUITE"}
        repo = self.repo_copy()
        script = repo / "deploy/digitalocean/l4.sh"

        def run():
            return subprocess.run(["bash", str(script), *CREATE], env=env, text=True,
                                  capture_output=True, stdin=subprocess.DEVNULL, timeout=60)

        done = run()          # not a repository at all
        self.assertEqual(done.returncode, 2, done.stdout + done.stderr)
        self.assertIn("no commit", done.stderr)
        self.commit_all(repo)
        (repo / "stray").write_text("x")
        done = run()
        self.assertEqual(done.returncode, 2, done.stdout + done.stderr)
        self.assertIn("uncommitted changes", done.stderr)
        self.assertEqual(self.calls(), [], "something was done before the refusal")

    def test_no_test_hook_is_accepted_with_a_real_token(self):
        for script, args in (("l4.sh", CREATE), ("up.sh", CREATE),
                             ("test.sh", ["--one-shot", *CREATE]),
                             ("down.sh", ["--run", "0a1b2c3d"]), ("status.sh", []),
                             ("reap.sh", [])):
            for hook in HOOKS:
                with self.subTest(script, hook=hook):
                    done = self.script(script, *args, drop=tuple(h for h in HOOKS if h != hook),
                                       DIGITALOCEAN_TOKEN=REAL_TOKEN,
                                       **{hook: str(self.scratch / "x")})
                    self.assertEqual(done.returncode, 2, done.stdout + done.stderr)
                    self.assertIn(f"{hook} is set", done.stderr)
                    self.assertIn("real", done.stderr)
                    self.assertEqual(self.calls(), [])
                    self.assertEqual(self.run_dirs(), [])
        # The names are shown; never a value.
        self.assertNotIn(str(self.scratch / "x"), done.stderr)

    def test_a_token_that_is_not_marked_as_a_test_token_is_real(self):
        for token in ("not-the-test-prefix-abc", "fake-token-for-offline-tests"):
            with self.subTest(token):
                done = self.script("l4.sh", *CREATE, DIGITALOCEAN_TOKEN=token)
                self.assertEqual(done.returncode, 2)
                self.assertIn("real", done.stderr)
                self.assertEqual(self.calls(), [])

    def test_the_runs_directory_must_be_outside_every_checkout(self):
        clone = self.scratch / "clone"
        (clone / ".git").mkdir(parents=True)
        (self.scratch / "link").symlink_to(REPO)
        for path in (REPO / "deploy/digitalocean/.runs", REPO / "x", clone / "runs",
                     self.scratch / "link/runs"):
            with self.subTest(path):
                done = self.l4(*CREATE, STP_VTEST_RUNS=str(path))
                self.assertEqual(done.returncode, 2, done.stdout + done.stderr)
                self.assertIn("run directory", done.stderr)
                self.assertIn("checkout", done.stderr)
                self.assertEqual(self.calls(), [])
                self.assertFalse(path.exists())

    def test_without_a_runs_directory_the_default_inside_the_checkout_is_refused(self):
        done = self.l4(*CREATE, drop=("STP_VTEST_RUNS",))
        self.assertEqual(done.returncode, 2, done.stdout + done.stderr)
        self.assertIn("--runs-dir", done.stderr)
        self.assertEqual(self.calls(), [])
        self.assertFalse((SCRIPTS / ".runs").exists())

    def test_the_runs_directory_can_be_given_as_an_argument(self):
        done = self.l4(*CREATE, "--runs-dir", str(self.runs), drop=("STP_VTEST_RUNS",))
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertTrue(list(self.runs.glob("*.before.json")))

    def lib(self, check, **env):
        """Run one function of lib.sh, with a real-looking token, and nothing else."""
        full = {"PATH": os.environ["PATH"], "HOME": "/home/nobody", "DIGITALOCEAN_TOKEN": REAL_TOKEN,
                **env}
        return subprocess.run(
            ["bash", "-c", f'PROG=t; usage() {{ :; }}; . "$1"; {check}', "bash", str(SCRIPTS / "lib.sh")],
            env=full, capture_output=True, text=True, timeout=60)

    def test_with_a_real_token_the_runs_directory_is_not_under_a_cleaned_path(self):
        for path, env in (("/tmp/stp-runs", {}), ("/var/tmp/stp-runs", {}), ("/dev/shm/x", {}),
                          ("/home/nobody/.cache/stp-runs", {}),
                          ("/srv/scratch/runs", {"TMPDIR": "/srv/scratch"}),
                          ("/home/other/.cache/stp-runs", {"XDG_CACHE_HOME": "/home/other/.cache"})):
            with self.subTest(path):
                done = self.lib(f'RUNS={path}; check_runs_dir', **env)
                self.assertEqual(done.returncode, 2, done.stdout + done.stderr)
                self.assertIn("cleaned", done.stderr)
        done = self.lib("RUNS=/var/lib/stp-vtest-runs; check_runs_dir")
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)

    def test_with_a_test_token_a_temporary_directory_is_fine(self):
        done = self.lib(f"RUNS={self.scratch}/runs; check_runs_dir", DIGITALOCEAN_TOKEN=TOKEN)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)


class Text(unittest.TestCase):
    def test_host_key_checking_is_never_turned_off(self):
        for path in (SCRIPTS / "l4").iterdir():
            if path.is_file():
                self.assertIsNone(
                    re.search(r"StrictHostKeyChecking(=|\", \")(?!yes)|ssh-keyscan|accept-new",
                              path.read_text()), path.name)


if __name__ == "__main__":
    unittest.main()
