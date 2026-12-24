"""Offline tests of the lab runner. No host is contacted: a fake Host answers,
or a stand-in program takes the place of ssh and runs the command here."""
import contextlib
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import types
import unittest

LAB = pathlib.Path(__file__).resolve().parent.parent
sys.path[:0] = [str(LAB), str(LAB.parent / "podman")]
import appliance  # noqa: E402
import demo  # noqa: E402
import device  # noqa: E402
import hostlib  # noqa: E402
import inventory  # noqa: E402
import probe  # noqa: E402
import runner  # noqa: E402

COMMIT = "c" * 40
AT = 1_800_000_000  # 2027-01
DEVICE = {"name": "dev-one", "transport": "local", "workdir": "lab-runs", "link": "eth", "ambient_note": "a room"}
FACTS = {"hostname": "standin", "arch": "aarch64", "kernel": "6.1", "os": "Some OS", "model": "A board",
         "mem_mb": 8000, "cpus": 4, "page_size": 16384, "podman": "5.4.0", "throttled": "0x0",
         "temp_c": 40.0, "root_device": "mmcblk0p2", "foreign_containers": []}


def arguments(*more):
    return runner.parser().parse_args(["--inventory", "i", "--device", "dev-one", "--history", "h",
                                       "--sizes", "16,32", "--per-size", "1", "--runs", "1", *more])


def result(run_id, commit=COMMIT, **changes):
    transfers = [{"route": route, "size": size, "stages": {"label": 0.5}, "delivered": True, "id": f"{route}-{size}"}
                 for size in (16, 32) for route in ("HIGH", "LOW")]
    value = {"run_id": run_id, "commit": commit, "workload": {"sizes": [16, 32], "per_size": 1, "seed": 1, "limit": 99},
             "gate_running": None, "temp_c_max": 55.5, "overhead": [0.1], "transfers": transfers, "batch": {"x": 1},
             "answers": {"promotion": {"acknowledged": 2}}, "error": None, "build_seconds": 2.0,
             "workload_seconds": 3.0, "not_cleaned": []}
    value.update(changes)
    return value


class FakeHost(hostlib.Host):
    """Answers as a device would, and fails at the step it is told to."""

    def __init__(self, fail=None, error=hostlib.LostContact, answer=None, facts=None):
        self.fail, self.error, self.answer = fail, error, answer
        self.given = dict(FACTS, **(facts or {}))
        self.calls, self.sectors, self.run_id = [], 100, None

    def step(self, name):
        self.calls.append(name)
        if self.fail == name:
            raise self.error(f"at {name}")

    def facts(self, workdir):
        self.step("facts-after" if "device" in self.calls else "facts")
        return self.given

    def counters(self, workdir):
        self.step("counters-after" if "device" in self.calls else "counters")
        self.sectors += 40
        return {"sectors_written": self.sectors, "load": 0.25, "disk_free_bytes": 1}

    def run(self, argv, *, timeout, env=None, input=None):
        if argv[0] == "rm":
            name = "rm"
        elif argv[0] == "make":
            name = "dev-deps"
        elif "unpack" in argv:
            name = "unpack"
        else:
            name = "device"
            self.run_id = argv[argv.index("--run-id") + 1]
            self.device_argv, self.device_timeout = argv, timeout
        self.step(name)
        return (1 if self.fail == f"{name}-status" else 0), b"", b"said so"

    def put(self, local, remote, *, timeout):
        self.step("put")

    def get(self, remote, local, *, timeout, limit=hostlib.OUTPUT_LIMIT):
        self.step("get")
        answer = self.answer(self.run_id) if self.answer else result(self.run_id)
        pathlib.Path(local).write_bytes(answer if isinstance(answer, bytes) else json.dumps(answer).encode())


def one(host, args=None, described=None):
    return runner.one_run(host, described or DEVICE, COMMIT, "d" * 64, pathlib.Path("src.tar"), args or arguments(), 0,
                          clock=lambda: AT, token=lambda n: "ab" * n)


class Records(unittest.TestCase):
    def test_a_passed_run(self):
        host = FakeHost()
        record = one(host)
        self.assertEqual(record["status"], "passed", record["error"])
        self.assertEqual(host.calls, ["facts", "counters", "put", "unpack", "device", "get", "counters-after",
                                      "facts-after", "rm"])
        want = {"at": AT, "commit": COMMIT, "device": "dev-one", "host": "standin", "run": 0, "arch": "aarch64",
                "model": "A board", "mem_mb": 8000, "cpus": 4, "kernel": "6.1", "os": "Some OS", "podman": "5.4.0",
                "page_size": 16384, "load_before": 0.25, "throttled_before": "0x0", "throttled_after": "0x0",
                "temp_c_max": 55.5, "sd_sectors_written_delta": 40, "ambient_note": "a room", "link": "eth",
                "runner_version": runner.RUNNER_VERSION, "remote_dir": None, "error": None}
        self.assertEqual({key: record[key] for key in want}, want)
        for key in ("gate_running", "overhead", "transfers", "batch", "answers", "workload", "build_seconds",
                    "workload_seconds", "not_cleaned"):
            self.assertIn(key, record)

    def test_the_device_ends_before_the_runner_gives_up(self):
        host = FakeHost()
        one(host, arguments("--timeout", "1000"))
        deadline = int(host.device_argv[host.device_argv.index("--deadline") + 1])
        self.assertLess(deadline, host.device_timeout)
        self.assertNotIn("--limit", host.device_argv)
        self.assertNotIn("--gate-lock", host.device_argv)

    def test_limit_gate_lock_and_dev_deps_are_passed_on(self):
        host = FakeHost()
        record = one(host, arguments("--limit", "99", "--dev-deps"), dict(DEVICE, gate_lock="~/gate.lock"))
        self.assertEqual(record["status"], "passed")
        self.assertEqual(host.device_argv[host.device_argv.index("--limit") + 1], "99")
        self.assertEqual(host.device_argv[host.device_argv.index("--gate-lock") + 1], "~/gate.lock")
        self.assertLess(host.calls.index("dev-deps"), host.calls.index("device"))

    def test_lost_contact_is_never_passed(self):
        for step in ("facts", "counters", "put", "unpack", "dev-deps", "device", "get", "counters-after",
                     "facts-after", "rm"):
            with self.subTest(step):
                record = one(FakeHost(fail=step), arguments("--dev-deps"))
                self.assertEqual(record["status"], "lost-contact")
                self.assertIn(step, record["error"])

    def test_a_step_that_fails_fails_the_run(self):
        for host in (FakeHost(fail="unpack-status"), FakeHost(fail="device-status"), FakeHost(fail="rm-status"),
                     FakeHost(fail="get", error=hostlib.HostError), FakeHost(fail="put", error=OSError)):
            with self.subTest(host.fail):
                self.assertEqual(one(host)["status"], "failed")

    def test_a_device_with_other_containers_is_refused(self):
        for found in (["0123456789ab"], None):
            host = FakeHost(facts={"foreign_containers": found})
            record = one(host)
            self.assertEqual((record["status"], host.calls), ("refused", ["facts"]))

    def test_facts_of_the_wrong_type_are_null(self):
        record = one(FakeHost(facts={"mem_mb": "much", "kernel": "k" * 501, "model": None}))
        self.assertEqual((record["mem_mb"], record["kernel"], record["model"]), (None, None, None))

    def test_a_result_that_does_not_pass(self):
        def transfers(change):
            def answer(run_id):
                value = result(run_id)
                change(value["transfers"])
                return value
            return answer

        cases = {
            "undelivered": transfers(lambda t: t[0].update(delivered=False)),
            "one missing": transfers(lambda t: t.pop()),
            "one twice": transfers(lambda t: t.__setitem__(1, dict(t[0]))),
            "no id": transfers(lambda t: t[0].pop("id")),
            "none at all": transfers(lambda t: t.clear()),
            "delivered not a bool": transfers(lambda t: t[0].update(delivered="yes")),
            "an unknown route": transfers(lambda t: t[0].update(route="MEDIUM")),
            "error": lambda i: result(i, error="Failed('x')"),
            "left behind": lambda i: result(i, not_cleaned=["container x"]),
            "another run": lambda i: result("other"),
            "another commit": lambda i: result(i, commit="e" * 40),
            "another workload": lambda i: result(i, workload={"sizes": [1], "per_size": 1, "seed": 1, "limit": 9}),
            "not JSON": lambda i: b"{",
            "not an object": lambda i: b"[]",
            "a member twice": lambda i: json.dumps(result(i))[:-1].encode() + b', "error": null}',
            "not a number": lambda i: json.dumps(result(i, temp_c_max=float("nan"))).encode(),
            "deeply nested": lambda i: b"[" * 100000,
            "a member missing": lambda i: {k: v for k, v in result(i).items() if k != "batch"},
        }
        for name, answer in cases.items():
            with self.subTest(name):
                host = FakeHost(answer=answer)
                record = one(host)
                self.assertEqual(record["status"], "failed")
                self.assertNotIn("rm", host.calls)
                self.assertTrue(record["remote_dir"].startswith("lab-runs/run-"))

    def test_the_limit_the_device_reports_is_the_one_asked_for(self):
        # The fake device reports 99. Asked for 99, it passes; asked for another,
        # or told by the device a limit that is no positive integer, it does not.
        for more, limit, status in (
                (("--limit", "99"), 99, "passed"), (("--limit", "100"), 99, "failed"),
                (("--limit", "99"), 100, "failed"), (("--limit", "99"), True, "failed"),
                (("--limit", "99"), "99", "failed"), ((), 99, "passed"), ((), 1, "passed"),
                ((), 0, "failed"), ((), -5, "failed"), ((), None, "failed"), ((), 99.0, "failed")):
            with self.subTest(more=more, limit=limit):
                def answer(run_id, limit=limit):
                    value = result(run_id)
                    value["workload"]["limit"] = limit
                    return value
                self.assertEqual(one(FakeHost(answer=answer), arguments(*more))["status"], status)

    def test_the_device_does_not_name_itself_or_judge_itself(self):
        record = one(FakeHost(answer=lambda i: result(i, device="other", status="passed", error="broke")))
        self.assertEqual((record["device"], record["status"]), ("dev-one", "failed"))

    def test_history_is_per_device_and_month_and_only_appended(self):
        with tempfile.TemporaryDirectory() as folder:
            first = one(FakeHost())
            path = runner.append(folder, first)
            runner.append(folder, one(FakeHost(fail="device")))
            self.assertEqual(path, pathlib.Path(folder) / "dev-one" / "202701.jsonl")
            lines = [json.loads(line) for line in path.read_text().splitlines()]
            self.assertEqual([line["status"] for line in lines], ["passed", "lost-contact"])
            self.assertEqual(lines[0], first)


class Inventory(unittest.TestCase):
    def test_a_deeply_nested_file_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp) / "devices.toml"
            path.write_text("device = " + "[" * 20000 + "]" * 20000)
            with self.assertRaises(inventory.Refused):
                inventory.load(path)

    def load(self, text):
        with tempfile.TemporaryDirectory() as folder:
            path = pathlib.Path(folder) / "devices.toml"
            path.write_text(text)
            return inventory.load(path), pathlib.Path(folder).resolve()

    def test_the_example(self):
        devices = inventory.load(LAB / "examples" / "devices.toml")
        self.assertEqual(sorted(devices), ["example-pi", "this-machine"])
        self.assertIsInstance(inventory.host(devices["this-machine"]), hostlib.LocalHost)
        host = inventory.host(devices["example-pi"])
        self.assertEqual((host.user, host.address, host.port), ("stp", "192.0.2.10", 22))
        self.assertEqual(host.known_hosts, str(LAB / "examples" / "keys" / "known_hosts"))

    def test_refusals(self):
        local = '[[device]]\nname = "a"\ntransport = "local"\nworkdir = "w"\n'
        ssh = local.replace("local", "ssh") + 'address = "192.0.2.1"\nuser = "u"\nkey = "k"\nknown_hosts = "h"\n'
        self.load(local)
        self.load(ssh)
        for name, text in {
            "empty": "", "another table": local + "[other]\n", "twice": local + local,
            "name": local.replace('"a"', '"A b"'), "transport": local.replace("local", "telnet"),
            "unknown key": local + 'password = "x"\n', "port of a local": local + "port = 22\n",
            "address of a local": local + 'address = "192.0.2.1"\n',
            "no known_hosts": ssh.replace('known_hosts = "h"\n', ""),
            "workdir up": local.replace('"w"', '"../w"'), "workdir option": local.replace('"w"', '"-w"'),
            "workdir shell": local.replace('"w"', '"a;b"'), "note not text": local + "link = 3\n",
            "address option": ssh.replace("192.0.2.1", "-oProxyCommand=x"), "user": ssh.replace('"u"', '"a b"'),
            "port text": ssh + 'port = "22"\n', "port range": ssh + "port = 0\n",
            "key with a space": ssh.replace('"k"', '"my key"'), "not TOML": "[[device",
        }.items():
            with self.subTest(name), self.assertRaises(inventory.Refused):
                self.load(text)


# A program that takes ssh's place: it notes its arguments and runs the command
# in a shell, in a directory that stands for the remote home.
STAND_IN = """#!{python}
import json, os, signal, subprocess, sys
with open({log!r}, "a") as f:
    f.write(json.dumps(sys.argv[1:]) + "\\n")
command = sys.argv[-1]
if command.startswith("blocks"):
    signal.pause()
if command.startswith("gone"):
    sys.stderr.write("ssh: connect to host: no route\\n")
    sys.exit(255)
sys.exit(subprocess.call(["/bin/sh", "-c", command], cwd={home!r}))
"""


@contextlib.contextmanager
def stand_in():
    with tempfile.TemporaryDirectory() as folder:
        folder = pathlib.Path(folder).resolve()
        home, log, program = folder / "home", folder / "log", folder / "ssh"
        home.mkdir()
        program.write_text(STAND_IN.format(python=sys.executable, log=str(log), home=str(home)))
        program.chmod(0o700)
        host = hostlib.SshHost("stp", "192.0.2.10", folder / "key", folder / "known_hosts", ssh=str(program))
        host.grace = 1
        yield types.SimpleNamespace(host=host, home=home, folder=folder,
                                    calls=lambda: [json.loads(line) for line in log.read_text().splitlines()])


class Hosts(unittest.TestCase):
    def test_ssh_is_strict_and_arguments_arrive_as_given(self):
        words = ["a b", "$HOME", "; false", "'", '"', "`x`", "*", "line\nline", ""]
        with stand_in() as ssh:
            status, output, _ = ssh.host.run(
                ["python3", "-c", "import json,sys,os; print(json.dumps([sys.argv[1:], os.environ['ONE']]))", *words],
                timeout=60, env={"ONE": "1 2"})
            self.assertEqual((status, json.loads(output)), (0, [words, "1 2"]))
            argv = ssh.calls()[0]
            for option in ("BatchMode=yes", "StrictHostKeyChecking=yes", "GlobalKnownHostsFile=/dev/null",
                           f"UserKnownHostsFile={ssh.folder / 'known_hosts'}", "IdentitiesOnly=yes",
                           "ForwardAgent=no"):
                self.assertEqual(argv[argv.index(option) - 1], "-o")
            self.assertEqual(argv[:2], ["-F", "/dev/null"])
            self.assertEqual(argv[-3:-1], ["--", "192.0.2.10"])

    def test_ssh_put_and_get(self):
        with stand_in() as ssh:
            local = ssh.folder / "sent"
            local.write_bytes(b"\0data" * 1000)
            ssh.host.put(local, "a/b/file", timeout=60)
            self.assertEqual((ssh.home / "a/b/file").read_bytes(), local.read_bytes())
            ssh.host.get("a/b/file", ssh.folder / "back", timeout=60)
            self.assertEqual((ssh.folder / "back").read_bytes(), local.read_bytes())
            for remote in ("a/b/file", "a/none"):
                with self.assertRaises(hostlib.HostError) as raised:
                    ssh.host.get(remote, ssh.folder / "short", timeout=60, limit=10)
                self.assertNotIsInstance(raised.exception, hostlib.LostContact)
            self.assertFalse((ssh.folder / "short").exists())
            with self.assertRaises(hostlib.HostError):
                ssh.host.put(local, "a/b/file/under", timeout=60)

    def test_ssh_that_fails_or_does_not_end_is_lost_contact(self):
        with stand_in() as ssh:
            with self.assertRaises(hostlib.LostContact):
                ssh.host.run(["gone"], timeout=60)
            with self.assertRaises(hostlib.LostContact):
                ssh.host.run(["blocks"], timeout=1)

    def test_local(self):
        with tempfile.TemporaryDirectory() as folder:
            home = pathlib.Path(folder)
            host = hostlib.LocalHost(home)
            host.grace = 1
            status, output, _ = host.run(["pwd"], timeout=60)
            self.assertEqual((status, output.decode().strip()), (0, str(home.resolve())))
            (home / "in").write_bytes(b"x" * 20)
            host.put(home / "in", "deep/er/file", timeout=60)
            host.get("deep/er/file", home / "out", timeout=60)
            self.assertEqual((home / "out").read_bytes(), b"x" * 20)
            with self.assertRaises(hostlib.HostError):
                host.get("deep/er/file", home / "out", timeout=60, limit=19)
            with self.assertRaises(hostlib.HostError):
                host.get("none", home / "out", timeout=60)
            with self.assertRaises(hostlib.HostError):
                host.put(home / "in", "in/under", timeout=60)
            with self.assertRaises(hostlib.HostError):
                host.run(["no-such-program-here"], timeout=60)
            with self.assertRaises(hostlib.LostContact):
                host.run([sys.executable, "-c", "import signal; signal.pause()"], timeout=1)

    def test_facts_and_counters(self):
        with tempfile.TemporaryDirectory() as folder:
            host = hostlib.LocalHost(folder)
            facts = host.facts("not-there-yet")
            self.assertEqual(sorted(facts), sorted(FACTS))
            self.assertEqual(facts["cpus"], os.cpu_count())
            self.assertGreater(facts["mem_mb"], 0)
            counters = host.counters("not-there-yet")
            self.assertEqual(sorted(counters), ["disk_free_bytes", "load", "sectors_written"])
            self.assertEqual(temperature_of(folder), 51.0)

    def test_an_archive_that_is_not_the_one_sent(self):
        with tempfile.TemporaryDirectory() as folder:
            archive = pathlib.Path(folder) / "a.tar"
            archive.write_bytes(b"changed on the way")
            with self.assertRaises(SystemExit):
                probe.unpack(str(archive), "0" * 64, f"{folder}/out")
            self.assertFalse(os.path.exists(f"{folder}/out"))


def temperature_of(folder):
    for number, value in enumerate(("48000", "51000", "not a number")):
        zone = pathlib.Path(folder) / f"thermal_zone{number}"
        zone.mkdir()
        (zone / "temp").write_text(value + "\n")
    return probe.temperature(folder)


def git(where, *args):
    subprocess.run(["git", "-C", str(where), "-c", "user.name=t", "-c", "user.email=t@example.invalid",
                    "-c", "commit.gpgsign=false", *args], check=True, capture_output=True)


# Stands for device.py in a checkout made by a test: it answers without a
# container. It reads a file of its own checkout, so a result shows what ran.
DEVICE_STAND_IN = """
import json, pathlib, sys
a = dict(zip(sys.argv[1::2], sys.argv[2::2]))
sizes = [int(x) for x in a["--sizes"].split(",")]
value = {"run_id": a["--run-id"], "commit": a["--commit"],
    "workload": {"sizes": sizes, "per_size": int(a["--per-size"]), "seed": int(a["--seed"]), "limit": 99},
    "gate_running": None, "temp_c_max": None, "overhead": [], "batch": {}, "answers": {}, "error": None,
    "build_seconds": 1, "workload_seconds": 1, "not_cleaned": [],
    "transfers": [{"route": r, "size": s, "stages": {}, "delivered": True, "id": f"{r}-{s}"}
                  for s in sizes for r in ("HIGH", "LOW")]}
value["answers"] = {"marker": {"value": int((pathlib.Path(__file__).parent / "marker").read_text())}}
pathlib.Path(a["--result"]).write_text(json.dumps(value))
"""


class Quiet(hostlib.Host):
    """A host whose facts and counters are given, over another host's run, put
    and get: the machine the tests run on need not have podman."""

    def __init__(self, inner):
        self.run, self.put, self.get = inner.run, inner.put, inner.get

    def facts(self, workdir):
        return FACTS

    def counters(self, workdir):
        return {"sectors_written": None, "load": 0.0, "disk_free_bytes": 1}


@contextlib.contextmanager
def checkout():
    with tempfile.TemporaryDirectory() as folder:
        folder = pathlib.Path(folder).resolve()
        source = folder / "source"
        (source / "deploy/lab").mkdir(parents=True)
        (source / "deploy/lab/device.py").write_text(DEVICE_STAND_IN)
        (source / "deploy/lab/marker").write_text("7")
        git(source, "init", "--quiet")
        git(source, "add", ".")
        git(source, "commit", "--quiet", "-m", "one")
        (folder / "devices.toml").write_text(
            '[[device]]\nname = "dev-one"\ntransport = "local"\nworkdir = "lab-runs"\n')
        head = subprocess.check_output(["git", "-C", str(source), "rev-parse", "HEAD"], text=True).strip()
        yield types.SimpleNamespace(folder=folder, source=source, head=head, history=folder / "history")


def start(repo, host, *more):
    said = []
    argv = ["--inventory", str(repo.folder / "devices.toml"), "--device", "dev-one", "--history", str(repo.history),
            "--source", str(repo.source), "--sizes", "16", "--per-size", "1", "--runs", "2", *more]
    status = runner.main(argv, make_host=lambda _: host, say=said.append)
    return status, said


def records(repo):
    return [json.loads(line) for path in sorted(repo.history.glob("dev-one/*.jsonl"))
            for line in path.read_text().splitlines()]


class WholeRun(unittest.TestCase):
    """The checkout is pinned, sent, unpacked and run, and the result fetched."""

    def whole(self, repo, host, home):
        status, said = start(repo, Quiet(host))
        found = records(repo)
        self.assertEqual(status, 0, [r["error"] for r in found])
        self.assertEqual([(r["status"], r["commit"], r["answers"]["marker"]["value"]) for r in found],
                         [("passed", repo.head, 7)] * 2)
        self.assertEqual(len(said), 2)
        self.assertEqual(list((home / "lab-runs").iterdir()), [], "a run's directory is left")

    def test_over_ssh(self):
        with checkout() as repo, stand_in() as ssh:
            self.whole(repo, ssh.host, ssh.home)

    def test_on_this_machine(self):
        with checkout() as repo:
            self.whole(repo, hostlib.LocalHost(repo.folder), repo.folder)

    def test_a_dirty_checkout_is_refused(self):
        for change in ("marker", "unknown"):
            with self.subTest(change), checkout() as repo:
                (repo.source / "deploy/lab" / change).write_text("8")
                status, _ = start(repo, FakeHost())
                self.assertEqual((status, records(repo)), (2, []))

    def test_what_cannot_start(self):
        with checkout() as repo:
            host = FakeHost()
            self.assertEqual(start(repo, host, "--device", "another")[0], 2)
            self.assertEqual(start(repo, host, "--history", str(repo.source / "history"))[0], 2)
            with tempfile.TemporaryDirectory() as no_checkout:
                self.assertEqual(start(repo, host, "--source", no_checkout)[0], 2)
            self.assertEqual(host.calls, [])

    def test_text_from_the_device_cannot_steer_the_terminal(self):
        sent = "\x1b[2J\x1b]0;x\x07\r\nrun 1: passed\x9b" + "z" * 5000
        with checkout() as repo:
            host = FakeHost(answer=lambda run_id: result(run_id, commit=repo.head, error=sent,
                                                         workload={"sizes": [16], "per_size": 1, "seed": 1,
                                                                   "limit": 99}))
            status, said = start(repo, host)
            self.assertEqual((status, [r["error"] for r in records(repo)]), (1, [sent] * 2), "the history keeps what was said")
        for line in said:
            self.assertEqual([c for c in line if not 32 <= ord(c) < 127], [])
            self.assertIn("error ?[2J?]0;x???run 1: passed?zz", line)
            self.assertLess(len(line), 2500)

    def test_a_run_that_did_not_pass_exits_1(self):
        with checkout() as repo:
            status, _ = start(repo, FakeHost(fail="device"))
            self.assertEqual((status, [r["status"] for r in records(repo)]), (1, ["lost-contact"] * 2))

    def test_an_interrupted_run_is_recorded(self):
        with checkout() as repo:
            status, _ = start(repo, FakeHost(fail="device", error=KeyboardInterrupt))
            self.assertEqual((status, [r["status"] for r in records(repo)]), (130, ["failed"]))


class OnTheDevice(unittest.TestCase):
    """device.py with a stand-in appliance."""

    def parts(self, undelivered=(), build=None):
        sent = []

        class Bench:
            running = {}

            def __init__(self, made, say):
                self.root = made

            def start(self, name):
                return None

            def path(self, relative):
                path = self.root / "data" / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                return path

            def control_status(self, want):
                return want

            def issue(self, route, name):
                sent.append(f"id-{name}")
                return {"transfer_id": f"id-{name}", "authorization_digest": "d", "route": route}

            def label(self, t):
                return None

            def associate(self, t):
                return None

            def send(self, authorization, item):
                number = int(authorization.split(".")[0][1:])
                return {"status": "PENDING", "route": "HIGH" if number % 2 else "LOW", "transfer_id": sent[-1]}

            def service(self, name):
                return {"received": ["x"]}

            def operator(self, program, command):
                return {"transfers": [{"transfer_id": i, "state": "RECONCILED"} for i in sent if i not in undelivered]}

        cleaned = []
        stand = types.SimpleNamespace(
            Demo=Bench, Transfer=demo.Transfer, ROUTES=demo.ROUTES, five_ws=demo.five_ws, require=demo.require,
            Failed=demo.Failed, first_line=lambda process, what: None, wait_for_file=lambda path: None,
            clean_up=lambda name, root: cleaned.append(name) or shutil.rmtree(root) or [])
        definition = types.SimpleNamespace(
            SIDES=appliance.SIDES, CLAPET_LIMIT=appliance.CLAPET_LIMIT, Refused=appliance.Refused, default_module_cache=lambda: "/unused",
            build=build or (lambda root, modules, demo: None),
            init=lambda root, name, limit: root)
        quiet = types.SimpleNamespace(temperature=lambda: 42.0)
        return definition, stand, quiet, cleaned

    def run_one(self, **parts):
        args = device.parser().parse_args(["--result", "r", "--run-id", "i", "--commit", COMMIT, "--sizes", "16,32",
                                           "--per-size", "1", "--seed", "1", "--limit", "99", "--deadline", "9"])
        definition, stand, quiet, cleaned = self.parts(**parts)
        found = device.one_run(args, definition, stand, quiet)
        self.assertEqual(len(cleaned), 1)
        return found, args

    def test_the_result_is_one_the_runner_accepts(self):
        found, _ = self.run_one()
        args = arguments()
        checked = runner.check_result(json.dumps(found).encode(), "i", COMMIT, args)
        self.assertTrue(runner.passed(checked, args), checked)
        self.assertEqual((len(checked["overhead"]), checked["temp_c_max"]), (5, 42.0))

    def test_a_result_takes_only_known_members_and_the_runners_workload(self):
        found, _ = self.run_one()
        args = arguments()
        found["transfers"][0]["x"] = "OVERFLOW"
        found["workload"]["y"] = "OVERFLOW"
        data = json.dumps(found).replace('"OVERFLOW"', "1e999").encode()
        checked = runner.check_result(data, "i", COMMIT, args)
        json.dumps(checked, allow_nan=False)
        self.assertNotIn("x", checked["transfers"][0])
        self.assertEqual(set(checked["workload"]), {"sizes", "per_size", "seed", "limit"})

    def test_only_a_reconciled_transfer_is_delivered(self):
        found, _ = self.run_one(undelivered=["id-t2"])
        self.assertEqual([t["delivered"] for t in found["transfers"]], [True, False, True, True])

    def test_an_error_is_recorded_and_cleaned_up_after(self):
        for error, want in ((appliance.Refused("no podman"), "no podman"), (device.Interrupted("SIGALRM"), "SIGALRM")):
            def build(root, modules, demo, error=error):
                raise error
            found, _ = self.run_one(build=build)
            self.assertIn(want, found["error"])
            self.assertEqual(found["transfers"], [])

    def test_the_names_used_are_there(self):
        for name in ("Demo", "Transfer", "ROUTES", "five_ws", "require", "Failed", "first_line", "wait_for_file",
                     "clean_up"):
            self.assertTrue(hasattr(demo, name), name)
        for name in ("SIDES", "Refused", "default_module_cache", "build", "init", "CLAPET_LIMIT"):
            self.assertTrue(hasattr(appliance, name), name)
        for name in ("start", "path", "control_status", "issue", "label", "associate", "send", "service",
                     "operator"):
            self.assertTrue(callable(getattr(demo.Demo, name)), name)

    def test_gate_lock(self):
        self.assertIsNone(device.gate_busy(None))
        with tempfile.NamedTemporaryFile() as lock:
            self.assertFalse(device.gate_busy(lock.name))
            self.assertFalse(device.gate_busy(lock.name + "-not-there"))
            holder = subprocess.Popen(
                [sys.executable, "-c", "import fcntl,sys; f=open(sys.argv[1]); fcntl.flock(f, fcntl.LOCK_EX); "
                 "print(flush=True); sys.stdin.read()", lock.name], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
            try:
                holder.stdout.readline()
                self.assertTrue(device.gate_busy(lock.name))
            finally:
                holder.communicate(timeout=60)


if __name__ == "__main__":
    unittest.main()
