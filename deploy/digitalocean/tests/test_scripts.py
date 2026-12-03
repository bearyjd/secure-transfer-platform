"""Offline tests of the shell scripts: refusals, and teardown on every way out.

    python3 -B -m unittest discover -s deploy/digitalocean/tests

OpenTofu, ssh and the account check are replaced by the programs in stubs/, and
any HTTPS from the reaper is pointed at a closed local port. Needs bash, git, ssh-keygen and GNU
date, as the scripts do. This shows what the scripts ask for and in what order,
not what DigitalOcean or a real host does.
"""
import json
import os
import pathlib
import re
import select
import shutil
import signal
import stat
import subprocess
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve().parent
SOURCE = HERE.parent
# The scripts that are run, in a repository of their own with one commit: they
# resolve and archive the commit of the repository they are in, and the
# checkout this test is in may have no repository the test can read (a work
# tree mounted into a container, for one). Made by setUpModule.
SCRIPTS = SOURCE
TOKEN = "fake-token-for-offline-tests-9c4d"
CIDR = "203.0.113.7/32"
VPC = "0f0e0d0c-default-vpc"
CREATE = ["--ttl", "2h", "--operator-cidr", CIDR, "--expected-default-vpc", VPC,
          "--confirm-create"]


def setUpModule():
    global SCRIPTS
    scratch = tempfile.TemporaryDirectory(prefix="stp-vtest-tree-")
    unittest.addModuleCleanup(scratch.cleanup)
    tree = pathlib.Path(scratch.name) / "repo"
    shutil.copytree(SOURCE, tree / "deploy/digitalocean",
                    ignore=shutil.ignore_patterns("tests", "__pycache__"))
    shutil.copytree(SOURCE.parent.parent / "infrastructure", tree / "infrastructure",
                    ignore=shutil.ignore_patterns(".terraform", "*.tfstate*", "__pycache__"))
    git = ["git", "-C", str(tree), "-c", "user.name=test", "-c", "user.email=test@example.invalid",
           "-c", "commit.gpgsign=false"]
    env = {"PATH": os.environ["PATH"], "HOME": scratch.name}
    for args in (["init", "-q"], ["add", "-A"], ["commit", "-q", "-m", "scripts under test"]):
        subprocess.run([*git, *args], env=env, check=True, capture_output=True)
    SCRIPTS = tree / "deploy/digitalocean"


class Case(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory(prefix="stp-vtest-scripts-")
        self.addCleanup(scratch.cleanup)
        self.scratch = pathlib.Path(scratch.name)
        self.runs = self.scratch / "runs"
        self.log = self.scratch / "calls.jsonl"
        self.env = {
            "PATH": f"{HERE / 'stubs'}:/usr/local/bin:/usr/bin:/bin",
            "HOME": str(self.scratch),
            "ENGINE": str(HERE / "stubs/engine"),
            "STP_VTEST_RUNS": str(self.runs),
            "STP_VTEST_ACCOUNT_CHECK": str(HERE / "stubs/account-check"),
            "STP_VTEST_INVENTORY": str(HERE / "stubs/inventory"),
            "STP_VTEST_BOOT_DEADLINE": "0",
            "STUB_LOG": str(self.log),
            "DIGITALOCEAN_TOKEN": TOKEN,
            # Nothing listens here, so no request can leave this machine.
            "https_proxy": "http://127.0.0.1:9",
            "HTTPS_PROXY": "http://127.0.0.1:9",
        }

    def script(self, name, *args, drop=(), bash_flags=(), **env):
        full = {k: v for k, v in {**self.env, **env}.items() if k not in drop}
        done = subprocess.run(
            ["bash", *bash_flags, str(SCRIPTS / name), *args], env=full,
            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=120)
        self.assertNotIn(TOKEN, done.stdout + done.stderr, "the token was printed")
        return done

    def calls(self, program=None):
        if not self.log.exists():
            return []
        calls = [json.loads(line) for line in self.log.read_text().splitlines()]
        for call in calls:
            self.assertNotIn(TOKEN, json.dumps(call["argv"]),
                             "the token was put on a command line")
        return [c for c in calls if program in (None, c["program"])]

    def steps(self):
        """The OpenTofu subcommands run, in order."""
        out = []
        for call in self.calls("engine"):
            argv = call["argv"]
            image = next(i for i, a in enumerate(argv) if a.startswith("ghcr.io/"))
            out.append(argv[image + 1])
        return out

    def account(self):
        """What was asked about the account, in order."""
        return [c["argv"] for c in self.calls("account")]

    def completed(self):
        """The OpenTofu subcommands that got to their end and succeeded."""
        return [c["argv"][0] for c in self.calls("completed")]

    def run_log(self):
        (log,) = self.runs.glob("*.log")
        return log.read_text()

    def run_dirs(self):
        return sorted(p for p in self.runs.glob("*") if p.is_dir()) if self.runs.exists() else []

    def up(self):
        done = self.script("up.sh", *CREATE)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        (run,) = self.run_dirs()
        self.log.unlink()
        return run


class Refusals(Case):
    def assert_refused(self, done, why):
        self.assertEqual(done.returncode, 2, done.stdout + done.stderr)
        self.assertIn(why, done.stderr)
        self.assertEqual(self.calls(), [], "something ran despite the refusal")
        self.assertEqual(self.run_dirs(), [], "a run directory was made despite the refusal")

    def creations(self):
        yield "up.sh", []
        yield "test.sh", ["--one-shot"]

    def check_creation(self, args, why, **kwargs):
        for name, prefix in self.creations():
            with self.subTest(name, args=args):
                done = self.script(name, *prefix, *args, **kwargs)
                self.assert_refused(done, why)
                # The price comes first, whatever is wrong.
                self.assertIn("0.21429 USD/hour", done.stdout)

    def test_without_confirmation(self):
        self.check_creation(["--ttl", "2h", "--operator-cidr", CIDR], "needs --confirm-create")

    def test_without_arguments(self):
        self.check_creation([], "--ttl is required")

    def test_bad_lifetimes(self):
        for ttl, why in (
                ("9h", "above the maximum of 8h"), ("481m", "above the maximum"),
                ("99999h", "above the maximum"), ("14m", "below the minimum"),
                ("0h", "whole number"), ("90", "whole number"), ("2d", "whole number"),
                ("1h30m", "whole number"), ("-1h", "whole number"), ("08h", "whole number"),
                ("123456h", "whole number"), ("a[$(id)]h", "whole number")):
            self.check_creation(["--ttl", ttl, "--operator-cidr", CIDR, "--confirm-create"], why)

    def test_longest_and_shortest_lifetimes_are_accepted(self):
        for ttl in ("15m", "8h", "480m"):
            done = self.script("up.sh", "--ttl", ttl, "--operator-cidr", CIDR,
                               "--expected-default-vpc", VPC, "--confirm-create")
            self.assertEqual(done.returncode, 0, done.stderr)

    def test_without_token(self):
        self.check_creation(CREATE, "DIGITALOCEAN_TOKEN is not set", drop=("DIGITALOCEAN_TOKEN",))
        self.check_creation(CREATE, "DIGITALOCEAN_TOKEN is not set", DIGITALOCEAN_TOKEN="")

    def test_token_with_whitespace(self):
        for value in ("two words", "ends-with-newline\n"):
            self.check_creation(CREATE, "contains spaces or control characters",
                                DIGITALOCEAN_TOKEN=value)

    def test_without_operator_range(self):
        self.check_creation(["--ttl", "2h", "--confirm-create"], "--operator-cidr is required")

    def test_operator_ranges(self):
        for cidr, why in (
                ("0.0.0.0/0", "must not be 0.0.0.0/0"), ("::/0", "must not be ::/0"),
                *((bad, "prefix of /24 to /32") for bad in (
                    "203.0.113.7", "203.0.113.7/0", "0.0.0.0/1", "203.0.113.0/23",
                    "203.0.113.7/33", "256.0.113.7/32", "203.0.113/32", "2001:db8::1/128",
                    "203.0.113.7/32,0.0.0.0/0", "203.0.113.7/32 ", "any"))):
            self.check_creation(["--ttl", "2h", "--operator-cidr", cidr, "--confirm-create"], why)

    def test_environment_and_region(self):
        self.check_creation([*CREATE, "--environment", "Prod"], "--environment must be")
        self.check_creation([*CREATE, "--environment", "x;id"], "--environment must be")
        self.check_creation([*CREATE, "--region", "moon"], "--region must be")

    def test_run_directory_path(self):
        for path in ("relative/runs", f"{self.scratch}/with space", f"{self.scratch}/50%"):
            self.check_creation(CREATE, "run directory path", STP_VTEST_RUNS=path)

    def test_missing_engine(self):
        self.check_creation(CREATE, "required program not found", ENGINE="no-such-engine")

    def test_unknown_and_incomplete_arguments(self):
        # Refused while reading the arguments, before there is anything to price.
        for name, prefix in self.creations():
            self.assert_refused(self.script(name, *prefix, *CREATE, "--force"),
                                "unknown argument --force")
            self.assert_refused(self.script(name, *prefix, "--ttl"), "--ttl needs a value")

    def test_stray_values_are_not_echoed(self):
        for name in ("up.sh", "test.sh", "down.sh", "status.sh", "reap.sh"):
            for stray in (TOKEN, f"--token={TOKEN}"):
                with self.subTest(name):
                    self.assert_refused(self.script(name, stray), "unknown argument (not a flag)")

    def test_down(self):
        self.assert_refused(self.script("down.sh"), "--run RUN_ID is required")
        for run in ("../../x", "ABCDEF12", "0a1b2c3", "0a1b2c3d/..", "*"):
            self.assert_refused(self.script("down.sh", "--run", run), "8 hexadecimal")
        self.assert_refused(self.script("down.sh", "--run", "0a1b2c3d"), "no local run")
        self.assert_refused(
            self.script("down.sh", "--run", "0a1b2c3d", drop=("DIGITALOCEAN_TOKEN",)),
            "DIGITALOCEAN_TOKEN is not set")

    def test_test(self):
        self.assert_refused(self.script("test.sh"), "--run RUN_ID is required")
        self.assert_refused(self.script("test.sh", "--run", "nope"), "8 hexadecimal")
        self.assert_refused(self.script("test.sh", "--run", "0a1b2c3d", "--confirm-create"),
                            "need --one-shot")
        self.assert_refused(self.script("test.sh", "--run", "0a1b2c3d", "--ttl", "1h"),
                            "need --one-shot")
        self.assert_refused(self.script("test.sh", "--one-shot", "--run", "0a1b2c3d", *CREATE),
                            "do not go together")
        done = self.script("test.sh", "--run", "0a1b2c3d")
        self.assertEqual(done.returncode, 1)
        self.assertIn("is not up", done.stderr)
        self.assertEqual(self.calls(), [])

    def test_reap_and_status_without_token(self):
        for name, args in (("reap.sh", []), ("reap.sh", ["--apply"]), ("status.sh", [])):
            with self.subTest(name, args=args):
                done = self.script(name, *args, drop=("DIGITALOCEAN_TOKEN",))
                self.assert_refused(done, "DIGITALOCEAN_TOKEN is not set")
        self.assertIn("local runs", self.script("status.sh", drop=("DIGITALOCEAN_TOKEN",)).stdout)

    def test_reap_and_status_environment_name(self):
        for name in ("reap.sh", "status.sh"):
            self.assert_refused(self.script(name, "--environment", "A B"), "--environment must be")

    def test_help_needs_nothing(self):
        for name in ("up.sh", "test.sh", "down.sh", "status.sh", "reap.sh"):
            done = self.script(name, "--help", drop=("DIGITALOCEAN_TOKEN",))
            self.assertEqual(done.returncode, 0)
            self.assertIn("usage:", done.stdout)
        self.assertEqual(self.calls(), [])

    def test_tracing_does_not_show_the_token(self):
        for name, args in (("up.sh", CREATE), ("reap.sh", []), ("status.sh", [])):
            self.script(name, *args, bash_flags=("-x",))   # script() looks for it


class UnreachableApi(Case):
    """A fake token and no way out: the reaper fails closed."""

    def test_reap_and_status(self):
        for name, args in (("reap.sh", ["--apply"]), ("reap.sh", []), ("status.sh", [])):
            with self.subTest(name, args=args):
                done = self.script(name, *args)
                self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
                self.assertIn("nothing deleted", done.stdout)

    def test_up_creates_nothing_when_the_account_cannot_be_read(self):
        # The real account check, not the stand-in.
        done = self.script("up.sh", *CREATE, drop=("STP_VTEST_ACCOUNT_CHECK",))
        self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
        self.assertIn("account: ERROR", done.stderr)
        self.assertIn("nothing was created", done.stderr)
        self.assertEqual(self.calls("engine"), [])
        self.assertEqual(self.run_dirs(), [])

    def test_down_destroys_nothing_when_the_account_cannot_be_checked(self):
        run = self.up()
        done = self.script("down.sh", "--run", run.name, drop=("STP_VTEST_ACCOUNT_CHECK",))
        self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
        self.assertIn("TEARDOWN FAILED", done.stderr)
        self.assertIn("account: ERROR", self.run_log())
        self.assertEqual(self.calls("engine"), [])
        self.assertEqual(self.run_dirs(), [run])


class Up(Case):
    def test_success_leaves_a_run_that_can_be_tested(self):
        done = self.script("up.sh", *CREATE, "--environment", "stp-other")
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertEqual(self.steps(), ["init", "apply", "output"])
        (run,) = self.run_dirs()
        values = json.loads((run / "tofu/run.auto.tfvars.json").read_text())
        self.assertEqual(values["run_id"], run.name)
        self.assertEqual(values["environment"], "stp-other")
        self.assertEqual(values["operator_cidr"], CIDR)
        self.assertRegex(values["expires_at"], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")
        self.assertNotIn(TOKEN, json.dumps(values))
        known = (run / "known_hosts").read_text().splitlines()
        self.assertEqual([line.split()[0] for line in known],
                         ["198.51.100.10", "198.51.100.20", "198.51.100.30"])
        for line, node in zip(known, ("bench", "high-drop", "low-drop")):
            self.assertEqual(line.split()[1:], values["host_keys"][node]["public"].split()[:2])
            self.assertFalse((run / f"hostkey-{node}").exists(), "second copy of a private key")
        self.assertEqual(len({k["public"] for k in values["host_keys"].values()}), 3)
        self.assertEqual(stat.S_IMODE(run.stat().st_mode), 0o700)
        for secret in ("tofu/run.auto.tfvars.json", "id_ed25519"):
            self.assertEqual(stat.S_IMODE((run / secret).stat().st_mode) & 0o077, 0, secret)

    def test_the_account_is_noted_before_anything_is_created(self):
        self.script("up.sh", *CREATE, "--region", "ams3")
        (run,) = self.run_dirs()
        self.assertEqual((run / "account-vpc").read_text(), "0f0e0d0c-default-vpc\n")
        order = [(c["program"], c["argv"][0]) for c in self.calls()
                 if c["program"] in ("account", "engine")]
        self.assertEqual(order[0], ("account", "anchor"))
        self.assertEqual(self.account(), [["anchor", "ams3"]])

    def test_an_account_that_cannot_be_noted_creates_nothing(self):
        for env in ({"STUB_FAIL": "anchor"}, {"STUB_ANCHOR": "not an id"}):
            with self.subTest(**env):
                done = self.script("up.sh", *CREATE, **env)
                self.assert_torn_down(done, [])
                self.assertIn("nothing was created", done.stderr)

    def test_everything_said_is_kept_in_the_run_log(self):
        done = self.script("up.sh", *CREATE)
        log = self.run_log()
        for said in ("engine: apply done", "engine: apply done (stderr)", "is up"):
            self.assertIn(said, log)
            self.assertIn(said, done.stdout)
        self.assertNotIn(TOKEN, log)
        (path,) = self.runs.glob("*.log")
        self.assertEqual(stat.S_IMODE(path.stat().st_mode) & 0o077, 0)

    def test_the_token_goes_to_the_container_by_name(self):
        self.script("up.sh", *CREATE)
        for call in self.calls("engine"):
            argv = call["argv"]
            self.assertTrue(call["token_in_env"])
            self.assertEqual(argv[argv.index("DIGITALOCEAN_TOKEN") - 1], "-e")
            self.assertIn("--cap-drop=ALL", argv)
            self.assertRegex(next(a for a in argv if a.startswith("ghcr.io/")),
                             r"@sha256:[0-9a-f]{64}$")

    def test_every_ssh_checks_the_known_host_key(self):
        self.script("up.sh", *CREATE)
        (run,) = self.run_dirs()
        self.script("test.sh", "--run", run.name)
        calls = self.calls("ssh")
        self.assertGreaterEqual(len(calls), 6)
        for call in calls:
            argv = call["argv"]
            options = [argv[i + 1] for i, a in enumerate(argv) if a == "-o"]
            self.assertIn("StrictHostKeyChecking=yes", options)
            self.assertIn(f"UserKnownHostsFile={run}/known_hosts", options)
            self.assertIn("GlobalKnownHostsFile=/dev/null", options)
            self.assertIn("UpdateHostKeys=no", options)
            self.assertEqual(argv[:2], ["-F", "/dev/null"])
            self.assertEqual(argv[-2], "bench@198.51.100.10")
            self.assertEqual(
                [o for o in options if o.startswith("StrictHostKeyChecking")],
                ["StrictHostKeyChecking=yes"])

    def assert_torn_down(self, done, steps):
        self.assertNotEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertEqual(self.steps(), steps, done.stdout + done.stderr)
        self.assertEqual(self.run_dirs(), [])

    def test_failed_init_creates_nothing_and_destroys_nothing(self):
        self.assert_torn_down(self.script("up.sh", *CREATE, STUB_FAIL="init"), ["init"])

    def test_failed_apply_is_destroyed(self):
        self.assert_torn_down(self.script("up.sh", *CREATE, STUB_FAIL="apply"),
                              ["init", "apply", "destroy"])

    def test_unreadable_outputs_are_destroyed(self):
        self.assert_torn_down(self.script("up.sh", *CREATE, STUB_ADDRESS="not-an-address"),
                              ["init", "apply", "output", "destroy"])

    def test_a_bench_that_never_answers_is_destroyed(self):
        self.assert_torn_down(self.script("up.sh", *CREATE, STUB_FAIL="ssh-connect"),
                              ["init", "apply", "output", "destroy"])

    def test_failed_cloud_init_is_destroyed(self):
        self.assert_torn_down(self.script("up.sh", *CREATE, STUB_FAIL="ssh-cloud-init"),
                              ["init", "apply", "output", "destroy"])

    def test_failed_teardown_keeps_the_state_and_says_so(self):
        done = self.script("up.sh", *CREATE, STUB_FAIL="apply,destroy")
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("TEARDOWN FAILED", done.stderr)
        (run,) = self.run_dirs()
        self.assertTrue((run / "tofu/terraform.tfstate").exists())


class Down(Case):
    def down(self, run, **env):
        return self.script("down.sh", "--run", run.name, **env)

    def assert_kept(self, done, run):
        self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
        self.assertIn("TEARDOWN FAILED", done.stderr)
        self.assertEqual(self.run_dirs(), [run])

    def test_destroys_then_removes_the_run(self):
        run = self.up()
        done = self.down(run)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(self.steps(), ["destroy"])
        self.assertEqual(self.run_dirs(), [])
        # The account before, the droplets after.
        asked = [(c["program"], c["argv"][0]) for c in self.calls()
                 if c["program"] in ("account", "engine")]
        self.assertEqual([a[0] for a in asked], ["account", "engine", "account"])
        self.assertEqual(self.account(), [["same-account", "0f0e0d0c-default-vpc"],
                                          ["none-left", run.name]])
        self.assertIn("destroyed", self.run_log())

    def test_a_registry_that_cannot_be_reached_does_not_stop_the_destroy(self):
        run = self.up()
        done = self.down(run, STUB_FAIL="init")
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertEqual(self.steps(), ["destroy"])
        self.assertEqual(self.run_dirs(), [])

    def test_a_failed_destroy_is_tried_once_more_after_an_init(self):
        run = self.up()
        done = self.down(run, STUB_FAIL="destroy-until-init")
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertEqual(self.steps(), ["destroy", "init", "destroy"])
        self.assertEqual(self.run_dirs(), [])

    def test_failure_keeps_the_run(self):
        run = self.up()
        for failing in ("destroy", "destroy,init"):
            self.log.unlink(missing_ok=True)
            self.assert_kept(self.down(run, STUB_FAIL=failing), run)
            self.assertEqual(self.steps(), ["destroy", "init", "destroy"])
            self.assertTrue((run / "tofu/terraform.tfstate").exists())
            self.assertEqual([a[0] for a in self.account()], ["same-account"])

    def test_the_wrong_account_destroys_nothing(self):
        run = self.up()
        done = self.down(run, STUB_FAIL="same-account")
        self.assert_kept(done, run)
        self.assertEqual(self.steps(), [])
        self.assertTrue((run / "tofu/terraform.tfstate").exists())
        self.assertNotIn(f"run {run.name}: destroyed", done.stdout)
        self.assertIn("same-account says no", self.run_log())

    def test_droplets_still_listed_keep_the_run(self):
        run = self.up()
        done = self.down(run, STUB_FAIL="none-left")
        self.assert_kept(done, run)
        self.assertEqual(self.steps(), ["destroy"])
        self.assertNotIn(f"run {run.name}: destroyed", done.stdout)
        # And it can be finished once they are gone.
        self.assertEqual(self.down(run).returncode, 0)
        self.assertEqual(self.run_dirs(), [])

    def test_a_run_without_a_record_of_its_account_is_not_destroyed(self):
        run = self.up()
        (run / "account-vpc").unlink()
        self.assert_kept(self.down(run), run)
        self.assertEqual(self.steps(), [])

    def test_removes_only_the_named_run(self):
        run = self.up()
        other = self.runs / "ffffffff"
        other.mkdir()
        self.script("down.sh", "--run", run.name)
        self.assertEqual(self.run_dirs(), [other])


class DownRefusesWhatIsNotARun(Case):
    """Nothing is removed that prepare_run did not make whole, or that a live
    process is still making."""

    def down(self, run):
        return self.script("down.sh", "--run", run.name)

    def assert_untouched(self, run, done):
        self.assertNotEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertTrue(run.is_dir(), done.stdout + done.stderr)
        self.assertNotIn("local files removed", done.stdout + done.stderr)
        self.assertEqual(self.steps(), [])

    def dead_pid(self):
        child = subprocess.Popen(["true"])
        child.wait()
        return child.pid

    def test_a_directory_that_is_not_a_run_is_kept(self):
        run = self.runs / "deadbeef"
        run.mkdir(parents=True)
        (run / "precious.txt").write_text("not a run")
        self.assert_untouched(run, self.down(run))
        self.assertTrue((run / "precious.txt").exists())

    def test_a_meta_file_and_an_empty_tofu_directory_are_not_a_run(self):
        run = self.runs / "cafebabe"
        (run / "tofu").mkdir(parents=True)
        (run / "meta").write_text("environment=stp-vtest\nregion=nyc3\n")
        self.assert_untouched(run, self.down(run))

    def test_a_symbolic_link_is_not_followed(self):
        target = self.scratch / "elsewhere"
        target.mkdir()
        (target / "precious.txt").write_text("x")
        self.runs.mkdir()
        link = self.runs / "deadbeef"
        link.symlink_to(target)
        done = self.down(link)
        self.assertNotEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertTrue((target / "precious.txt").exists())

    def test_every_file_a_run_always_has_is_required(self):
        for missing in ("meta", "tofu/run.auto.tfvars.json", "id_ed25519", "owner"):
            with self.subTest(missing=missing):
                run = self.up()
                (run / "apply-started").unlink()
                (run / missing).unlink()
                self.assert_untouched(run, self.down(run))
                shutil.rmtree(run)

    def test_a_run_whose_meta_names_no_valid_environment_is_kept(self):
        run = self.up()
        (run / "meta").write_text("environment=../x\nregion=nyc3\n")
        self.assert_untouched(run, self.down(run))

    def test_a_run_that_started_applying_without_its_files_is_kept(self):
        run = self.up()
        (run / "id_ed25519").unlink()
        self.assert_untouched(run, self.down(run))

    def test_a_run_a_live_process_is_still_making_is_kept(self):
        run = self.up()
        (run / "apply-started").unlink()
        (run / "owner").write_text(f"{os.getpid()}\n")
        self.assert_untouched(run, self.down(run))

    def test_an_owner_file_that_names_no_process_is_kept(self):
        run = self.up()
        (run / "apply-started").unlink()
        (run / "owner").write_text("not a number\n")
        self.assert_untouched(run, self.down(run))

    def test_a_run_is_marked_with_its_creator_when_it_is_made(self):
        run = self.up()
        self.assertRegex((run / "owner").read_text(), r"^[0-9]+\n$")

    def test_a_whole_run_whose_creator_has_gone_is_removed(self):
        run = self.up()
        (run / "apply-started").unlink()
        (run / "owner").write_text(f"{self.dead_pid()}\n")
        done = self.down(run)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn("apply never started", done.stdout + done.stderr)
        self.assertEqual(self.run_dirs(), [])
        self.assertEqual(self.steps(), [])

    def test_a_one_shot_that_fails_while_making_its_run_still_removes_it(self):
        broken = self.scratch / "broken-bin"
        broken.mkdir()
        tool = broken / "ssh-keygen"
        tool.write_text("#!/bin/sh\nexit 1\n")
        tool.chmod(0o755)
        done = self.script("test.sh", "--one-shot", *CREATE,
                           PATH=f"{broken}:{self.env['PATH']}")
        self.assertNotEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertEqual(self.run_dirs(), [])
        self.assertEqual(self.steps(), [])


class Test(Case):
    def test_copies_the_committed_tree_runs_both_checks_and_leaves_the_run_up(self):
        run = self.up()
        done = self.script("test.sh", "--run", run.name)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        commands = [c["argv"][-1] for c in self.calls("ssh")]
        self.assertIn("python3 deploy/virtual/bench.py && "
                      "python3 deploy/virtual/bench.py --negative-control", commands[-2])
        self.assertRegex(commands[-1], r"^rm -rf -- '/home/bench/stp-test\.AbCd1234'$")
        (copied,) = [c for c in self.calls("ssh") if "members" in c]
        committed = subprocess.run(
            ["git", "-C", str(SCRIPTS), "ls-tree", "-r", "--name-only", "--full-tree", "HEAD"],
            capture_output=True, text=True, check=True).stdout.split()
        files = [m for m in copied["members"] if m in committed]
        self.assertEqual(sorted(files), sorted(committed))
        self.assertEqual(self.run_dirs(), [run])
        self.assertEqual(self.steps(), [])

    def test_a_failing_bench_fails_the_script(self):
        run = self.up()
        done = self.script("test.sh", "--run", run.name, STUB_BENCH_EXIT="1")
        self.assertEqual(done.returncode, 1, done.stderr)
        self.assertIn("test FAILED", done.stderr)
        self.assertEqual(self.run_dirs(), [run])

    def test_refuses_an_unexpected_remote_directory(self):
        run = self.up()
        done = self.script("test.sh", "--run", run.name, STUB_REMOTE_DIR="/")
        self.assertEqual(done.returncode, 1)
        self.assertFalse([c for c in self.calls("ssh") if c["argv"][-1].startswith("rm ")])


class OneShot(Case):
    FULL = ["init", "apply", "output", "destroy"]

    def one_shot(self, **env):
        return self.script("test.sh", "--one-shot", *CREATE, **env)

    def test_success_destroys(self):
        done = self.one_shot()
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertEqual(self.steps(), self.FULL)
        self.assertEqual(self.run_dirs(), [])

    def test_a_failing_test_still_destroys_and_keeps_its_status(self):
        done = self.one_shot(STUB_BENCH_EXIT="7")
        self.assertEqual(done.returncode, 7, done.stdout + done.stderr)
        self.assertEqual(self.steps(), self.FULL)
        self.assertEqual(self.run_dirs(), [])

    def test_a_failing_creation_still_destroys(self):
        done = self.one_shot(STUB_FAIL="apply")
        self.assertNotEqual(done.returncode, 0)
        self.assertEqual(self.steps(), ["init", "apply", "destroy"])
        self.assertFalse(self.calls("ssh"))

    def test_another_account_at_teardown_fails_and_keeps_the_run(self):
        done = self.one_shot(STUB_FAIL="same-account")
        self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
        self.assertIn("TEARDOWN FAILED", done.stderr)
        self.assertEqual(self.steps(), ["init", "apply", "output"])
        self.assertEqual(len(self.run_dirs()), 1)

    def test_a_passing_test_with_a_failing_destroy_fails(self):
        done = self.one_shot(STUB_FAIL="destroy")
        self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
        self.assertIn("TEARDOWN FAILED", done.stderr)
        self.assertEqual(len(self.run_dirs()), 1)

    def test_both_failing_keeps_the_test_status(self):
        done = self.one_shot(STUB_BENCH_EXIT="7", STUB_FAIL="destroy")
        self.assertEqual(done.returncode, 7)
        self.assertIn("TEARDOWN FAILED", done.stderr)

    def interrupted(self, number):
        read_end, write_end = os.pipe()
        self.addCleanup(os.close, read_end)
        process = subprocess.Popen(
            ["bash", str(SCRIPTS / "test.sh"), "--one-shot", *CREATE],
            env={**self.env, "STUB_READY_FD": str(write_end)}, pass_fds=(write_end,),
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, start_new_session=True)
        os.close(write_end)
        try:
            ready, _, _ = select.select([read_end], [], [], 60)
            self.assertTrue(ready and os.read(read_end, 100), "the remote test never started")
            os.killpg(process.pid, number)   # as a terminal would: to the whole group
            out, err = process.communicate(timeout=60)
        finally:
            if process.poll() is None:
                os.killpg(process.pid, signal.SIGKILL)
                process.communicate()
        return process.returncode, out + err

    def assert_destroyed_after(self, number, status):
        returned, output = self.interrupted(number)
        self.assertEqual(returned, status, output)
        self.assertEqual(self.steps(), self.FULL, output)
        self.assertEqual(self.run_dirs(), [])

    def test_interrupt_destroys(self):
        self.assert_destroyed_after(signal.SIGINT, 130)

    def test_termination_destroys(self):
        self.assert_destroyed_after(signal.SIGTERM, 143)

    def signalled_during(self, step, number, command):
        """Signal the process group twice while an OpenTofu step is running."""
        ready_read, ready_write = os.pipe()
        go_read, go_write = os.pipe()
        process = subprocess.Popen(
            ["bash", str(SCRIPTS / command[0]), *command[1:]],
            env={**self.env, "STUB_HOLD_STEP": step,
                 "STUB_HOLD_FDS": f"{ready_write},{go_read}"},
            pass_fds=(ready_write, go_read), stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            start_new_session=True)
        os.close(ready_write)
        os.close(go_read)
        try:
            ready, _, _ = select.select([ready_read], [], [], 60)
            self.assertTrue(ready and os.read(ready_read, 100), f"no {step} started")
            os.killpg(process.pid, number)
            os.killpg(process.pid, number)
            os.write(go_write, b"g")
            out, err = process.communicate(timeout=60)
        finally:
            # First, so that a stand-in still held lets go: it is out of reach
            # of the kill, and has the pipes open.
            os.close(ready_read)
            os.close(go_write)
            if process.poll() is None:
                os.killpg(process.pid, signal.SIGKILL)
                process.communicate(timeout=60)
        self.assertIn(step, [c["argv"][0] for c in self.calls("finished")],
                      f"the {step} was cut short\n{out}{err}")
        return process.returncode, out + err

    SIGNALS = ((signal.SIGINT, 130), (signal.SIGTERM, 143), (signal.SIGHUP, 129))

    def test_a_signal_does_not_stop_the_destroy(self):
        for number, _ in self.SIGNALS:
            with self.subTest(number):
                self.log.unlink(missing_ok=True)
                status, output = self.signalled_during(
                    "destroy", number, ["test.sh", "--one-shot", *CREATE])
                self.assertEqual(status, 0, output)
                self.assertEqual(self.run_dirs(), [], output)

    def test_a_signal_does_not_stop_down(self):
        for number, _ in self.SIGNALS:
            with self.subTest(number):
                run = self.up()
                status, output = self.signalled_during(
                    "destroy", number, ["down.sh", "--run", run.name])
                self.assertEqual(status, 0, output)
                self.assertEqual(self.run_dirs(), [], output)

    def test_a_signal_during_apply_lets_it_finish_then_destroys(self):
        for command in (["test.sh", "--one-shot", *CREATE], ["up.sh", *CREATE]):
            for number, expected in self.SIGNALS:
                with self.subTest(command[0], signal=number):
                    self.log.unlink(missing_ok=True)
                    status, output = self.signalled_during("apply", number, command)
                    self.assertEqual(status, expected, output)
                    # Nothing after the apply but the teardown.
                    self.assertEqual(self.steps(), ["init", "apply", "destroy"], output)
                    self.assertEqual(self.run_dirs(), [], output)

    def test_hangup_destroys_and_keeps_a_log(self):
        self.assert_destroyed_after(signal.SIGHUP, 129)
        self.assertIn("destroyed", self.run_log())


class ReaderGone(Case):
    """`script 2>&1 | reader`, and the reader dies: nothing may depend on it."""

    def reader_dies(self, command, step=None, number=None, **env):
        """Close the reader while `step` (or the remote test) runs, then signal."""
        ready_read, ready_write = os.pipe()
        go_read, go_write = os.pipe()
        out_read, out_write = os.pipe()
        hold = ({"STUB_HOLD_STEP": step, "STUB_HOLD_FDS": f"{ready_write},{go_read}"}
                if step else {"STUB_READY_FD": str(ready_write)})
        process = subprocess.Popen(
            ["bash", str(SCRIPTS / command[0]), *command[1:]],
            env={**self.env, **hold, **env}, pass_fds=(ready_write, go_read),
            stdin=subprocess.DEVNULL, stdout=out_write, stderr=out_write,
            start_new_session=True)
        for fd in (ready_write, go_read, out_write):
            os.close(fd)
        try:
            ready, _, _ = select.select([ready_read], [], [], 60)
            self.assertTrue(ready and os.read(ready_read, 100), f"{step or 'test'} never started")
            os.close(out_read)   # the reader is gone
            out_read = None
            if number is not None:
                os.killpg(process.pid, number)
            if step:
                os.write(go_write, b"g")
            process.wait(timeout=60)
        finally:
            if process.poll() is None:
                os.killpg(process.pid, signal.SIGKILL)
                process.wait()
            for fd in (ready_read, go_write, out_read):
                if fd is not None:
                    os.close(fd)
        return process.returncode

    def assert_destroyed(self, steps):
        log = self.run_log()
        self.assertEqual(self.steps(), steps, log)
        self.assertEqual(self.completed(), [s for s in steps], log)
        self.assertEqual(self.run_dirs(), [], log)
        self.assertIn("engine: destroy done", log)
        self.assertRegex(log, r"run [0-9a-f]{8}: destroyed")

    def fresh(self):
        self.log.unlink(missing_ok=True)
        for path in self.runs.glob("*.log"):
            path.unlink()

    def test_during_apply_with_a_signal_the_apply_finishes_and_is_destroyed(self):
        for command in (["test.sh", "--one-shot", *CREATE], ["up.sh", *CREATE]):
            for number, expected in OneShot.SIGNALS:
                with self.subTest(command[0], signal=number):
                    self.fresh()
                    status = self.reader_dies(command, "apply", number)
                    self.assert_destroyed(["init", "apply", "destroy"])
                    self.assertEqual(status, expected)

    def test_during_apply_without_a_signal_the_apply_finishes(self):
        status = self.reader_dies(["up.sh", *CREATE], "apply")
        self.assertEqual(status, 0, self.run_log())
        self.assertEqual(self.completed(), ["init", "apply", "output"])
        self.assertEqual(len(self.run_dirs()), 1)

    def test_during_the_remote_test(self):
        for number, expected in OneShot.SIGNALS:
            with self.subTest(number):
                self.fresh()
                status = self.reader_dies(["test.sh", "--one-shot", *CREATE], number=number)
                self.assert_destroyed(["init", "apply", "output", "destroy"])
                self.assertEqual(status, expected)

    def test_during_the_destroy_of_a_one_shot_run(self):
        for number in (None, signal.SIGINT):
            with self.subTest(number):
                self.fresh()
                env = {"STUB_FAIL": "apply"} if number else {}
                self.reader_dies(["test.sh", "--one-shot", *CREATE], "destroy", number, **env)
                self.assertIn("destroy", self.completed())
                self.assertEqual(self.run_dirs(), [], self.run_log())

    def test_during_down(self):
        for number in (None, signal.SIGINT):
            with self.subTest(number):
                run = self.up()
                self.fresh()
                status = self.reader_dies(["down.sh", "--run", run.name], "destroy", number)
                self.assertEqual(status, 0, self.run_log())
                self.assert_destroyed(["destroy"])

    def test_a_failed_teardown_is_still_recorded(self):
        status = self.reader_dies(["test.sh", "--one-shot", *CREATE], "apply", signal.SIGINT,
                                  STUB_FAIL="destroy")
        self.assertNotEqual(status, 0)
        self.assertIn("TEARDOWN FAILED", self.run_log())
        (run,) = self.run_dirs()
        self.assertTrue((run / "tofu/terraform.tfstate").exists())


class ScriptText(unittest.TestCase):
    def test_host_key_checking_is_never_turned_off(self):
        for path in SCRIPTS.glob("*.sh"):
            text = path.read_text()
            self.assertIsNone(
                re.search(r"StrictHostKeyChecking[= ](?!yes)|ssh-keyscan|accept-new", text),
                path.name)


if __name__ == "__main__":
    unittest.main()
