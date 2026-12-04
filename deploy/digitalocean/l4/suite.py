#!/usr/bin/env python3
"""Deploy the platform on a run's three hosts and run the L4 probes there.

    suite.py RUN_DIR REPOSITORY COMMIT

Started by l4.sh, which creates the run and destroys it. COMMIT is the full id
that l4.sh printed before it asked for confirmation: exactly that commit is
deployed, and nothing is if the repository's HEAD is another by then. From the
machine it runs on, it reaches the hosts by SSH only.

    bench      CONTROL, SOURCE, clapet and both gateways; builds the images
    high-drop  HIGH-DROP
    low-drop   LOW-DROP and promotion

It copies the committed tree to each, builds the images on the bench and copies
the drops' to their hosts, makes synthetic keys on the bench and moves each
drop's to its host (through this machine's memory, into no file here), sends one
HIGH and one LOW transfer until signed HIGH receipts reconcile both in CONTROL,
and then probes.

The probes and what they expect are PROVISIONAL: no contract says how AT-20 and
AT-21 are judged (docs/ACCEPTANCE.md section 5), and docs/requests/T-130.md says
what was chosen. A run in which every probe is as expected does not by itself
mark either id as passing.

Exit status: 0 every expectation observed, 1 one was not, 2 the run could not be
carried out.
"""
import dataclasses
import ipaddress
import json
import pathlib
import re
import shlex
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
PROBE = "deploy/digitalocean/l4/probe.py"
NODE = "deploy/digitalocean/l4/node.py"
TREE = "stp-tree"
ROOT = "stp-l4"  # under the unprivileged user's home
NODES = ("bench", "high-drop", "low-drop")
USERS = {"bench": "bench", "high-drop": "stp", "low-drop": "stp"}
PORT = 443
HIGH_NAME = "high-drop.synthetic.invalid"
ROUTES = ("HIGH", "LOW")
UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[0-9a-f]{4}-[0-9a-f]{12}")
IMAGE_ID = re.compile(r"sha256:[0-9a-f]{64}")
STEP_TIMEOUT = 600
BUILD_TIMEOUT = 2400
NOT_PROVEN = ("AT-20 and AT-21 are NOT marked as passing by this run: the probes are provisional "
              "(docs/requests/T-130.md) and no judged test of either exists.")


class Failed(Exception):
    """The run could not be carried out."""


class Unexpected(Exception):
    """Something was observed other than it must be."""


# ------------------------------------------------------------------ probes


@dataclasses.dataclass(frozen=True)
class Identity:
    host: str            # where the credential is, and the probe runs
    server: str          # the configuration directory with HIGH-DROP's CA and certificate
    cert: str = ""       # under ~/stp-l4/config
    key: str = ""
    refused: bool = True  # HIGH-DROP must not take the certificate


# Every credential held on the LOW side, none at all, and the one HIGH
# management credential that shows the endpoint answers.
IDENTITIES = {
    "no-certificate": Identity("bench", "control-sync"),
    "gateway-low": Identity("bench", "gateway-high", "gateway-low/client.pem", "gateway-low/client.key"),
    "management-low": Identity("bench", "control-sync", "management-low/client.pem",
                               "management-low/client.key"),
    "drop-low-server": Identity("low-drop", "promotion", "drop-low/tls.pem", "drop-low/tls.key"),
    "promotion": Identity("low-drop", "promotion", "promotion/client.pem", "promotion/client.key",
                          refused=False),
    "management-high": Identity("bench", "control-sync", "control-sync/client.pem",
                                "control-sync/client.key", refused=False),
}
LOW_UNKNOWN = ("no-certificate", "gateway-low", "management-low", "drop-low-server")

# {high} and {promoted} are the ids of the HIGH and the promoted LOW transfer.
READS = (
    ("GET", "/v1/receipts"),
    ("HEAD", "/v1/receipts"),
    ("GET", "/v1/receipts/{high}"),
    ("GET", "/v1/receipts/{promoted}"),
    ("GET", "/v1/ingest/direct"),
    ("GET", "/v1/ingest/promotion"),
    ("GET", "/v1/packages/{high}"),
)
CHANGES = (
    ("POST", "/v1/ingest/direct"),
    ("POST", "/v1/receipts"),
    ("PUT", "/v1/receipts/{high}"),
    ("PATCH", "/v1/receipts/{high}"),
    ("DELETE", "/v1/receipts/{high}"),
    ("PUT", "/v1/ingest/promotion"),
    ("DELETE", "/v1/ingest/promotion"),
    ("POST", "/v1/ingest/promotion/"),
    ("POST", "/v1/ingest/promotion?list=1"),
    ("OPTIONS", "*"),
)
# The one request promotion may make is left out of CHANGES; no other identity
# of these may make it.
ADD = (("POST", "/v1/ingest/promotion"),)


@dataclasses.dataclass(frozen=True)
class Probe:
    group: str
    identity: str
    requests: tuple
    expect: str  # "refused" in the handshake, or "forbidden" by a 403


PROBES = (
    *(Probe("AT-20", name, READS, "refused") for name in LOW_UNKNOWN),
    Probe("AT-20", "promotion", READS, "forbidden"),
    *(Probe("AT-21", name, CHANGES + ADD, "refused") for name in LOW_UNKNOWN),
    Probe("AT-21", "promotion", CHANGES, "forbidden"),
)


@dataclasses.dataclass(frozen=True)
class Reach:
    source: str
    target: str
    port: int
    expect: str


# Some of what the cloud firewalls are asked to do between the hosts. Each
# "no-answer" is paired with a "connected" to the same host, so that a host that
# is down does not pass for a rule. It is on a port that the source's outbound
# rules allow (local.provisioning_egress in infrastructure/opentofu/main.tf):
# any other is dropped at the source, whatever the target accepts. No host here
# may send to port 22, so no probe shows who may reach it.
REACHES = (
    Reach("low-drop", "high-drop", 443, "connected"),
    Reach("low-drop", "high-drop", 80, "no-answer"),
    Reach("bench", "low-drop", 443, "connected"),
    Reach("high-drop", "low-drop", 443, "no-answer"),
)


def filled(requests, ids):
    return [[method, target.format(**ids)] for method, target in requests]


def judge(expect, requests, observations):
    """What is wrong with the observations of some requests; [] if nothing. An
    observation that shows nothing either way is wrong."""
    if (not isinstance(observations, list) or len(observations) != len(requests)
            or not all(isinstance(o, dict) for o in observations)):
        return [f"{len(requests)} requests, but not that many observations"]
    wrong = []
    for (method, target), seen in zip(requests, observations):
        if (seen.get("method"), seen.get("target")) != (method, target):
            ok = False
        elif expect == "refused":
            ok = seen.get("outcome") == "tls-refused"
        elif expect == "forbidden":
            # The body of an answer to HEAD is not judged (section 7.3).
            ok = (seen.get("outcome") == "answered" and seen.get("status") == 403
                  and (method == "HEAD" or seen.get("code") == "FORBIDDEN"))
        else:
            ok = False
        if not ok:
            wrong.append(f"{method} {target}: want {expect}, saw {seen.get('outcome')} "
                         f"status={seen.get('status')} code={seen.get('code')} {seen.get('detail', '')}")
    return wrong


CONTROL_READS = (("GET", "/v1/receipts"), ("GET", "/v1/receipts/{high}"), ("GET", "/v1/receipts/{promoted}"))
LEAST_RECEIPTS = (2, 1, 1)


def positive_control(requests, observations):
    """The digests of what the HIGH management identity was served, which must
    be receipts: a probe of an endpoint that holds nothing shows nothing."""
    if not isinstance(observations, list) or len(observations) != len(requests):
        raise Unexpected("the positive control did not answer every request")
    digests = []
    for (method, target), least, seen in zip(requests, LEAST_RECEIPTS, observations):
        if (not isinstance(seen, dict) or (seen.get("method"), seen.get("target")) != (method, target)
                or seen.get("outcome") != "answered" or seen.get("status") != 200
                or not isinstance(seen.get("receipts"), int) or seen["receipts"] < least
                or not isinstance(seen.get("body_sha256"), str)):
            raise Unexpected(f"positive control {method} {target}: want 200 with at least {least} "
                             f"receipts, saw {seen}")
        digests.append(seen["body_sha256"])
    return digests


# ------------------------------------------------------------------- hosts


class Hosts:
    """The three hosts of a run, reached by SSH with the run's key and the host
    keys made for the run."""

    def __init__(self, run_dir):
        self.dir = pathlib.Path(run_dir).resolve()
        self.addresses = {}
        for node in NODES:
            text = (self.dir / f"{node.replace('-', '_')}_ip").read_text().strip()
            self.addresses[node] = str(ipaddress.IPv4Address(text))
        if len(set(self.addresses.values())) != len(NODES):
            raise Failed("two hosts of the run have one address")

    def argv(self, node, user, command):
        if user not in ("root", USERS[node]):
            raise Failed(f"{user} is no user of {node}")
        # -F /dev/null: no user configuration can loosen host key checking.
        return ["ssh", "-F", "/dev/null", "-i", str(self.dir / "id_ed25519"),
                "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes", "-o", "ForwardAgent=no",
                "-o", "StrictHostKeyChecking=yes",
                "-o", f"UserKnownHostsFile={self.dir / 'known_hosts'}",
                "-o", "GlobalKnownHostsFile=/dev/null", "-o", "HostKeyAlgorithms=ssh-ed25519",
                "-o", "UpdateHostKeys=no", "-o", "ConnectTimeout=15", "-o", "ServerAliveInterval=30",
                f"{user}@{self.addresses[node]}", command]

    def run(self, node, command, user=None, stdin=b"", timeout=STEP_TIMEOUT):
        """The command's standard output. It must exit 0."""
        user = user or USERS[node]
        try:
            done = subprocess.run(self.argv(node, user, command), input=stdin, capture_output=True,
                                  timeout=timeout, check=False)
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise Failed(f"{node}: {type(exc).__name__} running: {command[:200]}") from exc
        if done.returncode != 0:
            tail = (done.stdout[-3000:] + done.stderr[-3000:]).decode(errors="replace")
            raise Failed(f"{node}: exit {done.returncode} running: {command[:200]}\n{tail}")
        return done.stdout

    def pipe(self, source, source_command, sink, sink_command, timeout=STEP_TIMEOUT):
        """One host's output as another's input. It is written to no file here."""
        first = second = None
        try:
            first = subprocess.Popen(self.argv(source, USERS[source], source_command),
                                     stdin=subprocess.DEVNULL, stdout=subprocess.PIPE)
            second = subprocess.Popen(self.argv(sink, USERS[sink], sink_command),
                                      stdin=first.stdout, stdout=subprocess.DEVNULL)
            first.stdout.close()
            statuses = (second.wait(timeout=timeout), first.wait(timeout=timeout))
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise Failed(f"copying from {source} to {sink}: {type(exc).__name__}") from exc
        finally:
            for process in (first, second):
                if process and process.poll() is None:
                    process.kill()
                    process.wait()
        if statuses != (0, 0):
            raise Failed(f"copying from {source} to {sink} failed (exit {statuses[1]} and {statuses[0]})")


def one_line(output, what):
    lines = output.splitlines()
    try:
        if len(lines) != 1:
            raise ValueError
        value = json.loads(lines[0])
        if not isinstance(value, dict):
            raise ValueError
    except (ValueError, RecursionError) as exc:
        raise Unexpected(f"{what}: not one JSON object: {output[:500]!r}") from exc
    return value


# ------------------------------------------------------------------- suite


COMMIT_ID = re.compile(r"[0-9a-f]{40}")


class Suite:
    def __init__(self, hosts, repo, say=print, *, commit):
        # The commit the owner confirmed: nothing else is deployed, and nothing is
        # deployed if the repository's HEAD is anything else by then.
        if not isinstance(commit, str) or not COMMIT_ID.fullmatch(commit):
            raise Failed("the commit to deploy is not a full commit id")
        self.commit = commit
        self.hosts = hosts
        self.repo = pathlib.Path(repo)
        self.say = say
        self.wrong = []

    def node_command(self, command, *args):
        words = " ".join(shlex.quote(str(a)) for a in args)
        return f'cd {TREE} && python3 -I -B {NODE} {command} --root "$HOME/{ROOT}" {words}'.rstrip()

    def node(self, host, command, *args, **options):
        return self.hosts.run(host, self.node_command(command, *args), **options)

    def line(self, host, command, *args, **options):
        return one_line(self.node(host, command, *args, **options), f"{host}: {command} {' '.join(args)}")

    # -------------------------------------------------------------- deploy

    def committed_tree(self):
        def git(*args):
            done = subprocess.run(["git", "-C", str(self.repo), *args], capture_output=True, check=False)
            if done.returncode != 0:
                raise Failed(f"git {args[0]} failed: {done.stderr[-500:].decode(errors='replace')}")
            return done.stdout

        head = git("rev-parse", "--verify", "HEAD").decode().strip()
        if head != self.commit:
            raise Failed(f"HEAD is {head}, not the commit {self.commit} that was confirmed "
                         "before the run; nothing is deployed")
        if git("status", "--porcelain"):
            self.say("note: the working tree has uncommitted changes; they are not copied")
        self.say(f"deploying commit {self.commit}")
        return git("archive", "--format=tar", self.commit)

    def deploy(self):
        tree = self.committed_tree()
        script = (HERE / "provision.sh").read_bytes()
        for host in NODES:
            self.say(f"provisioning {host}")
            self.hosts.run(host, f"bash -s -- {host}", user="root", stdin=script, timeout=BUILD_TIMEOUT)
            self.hosts.run(host, f"rm -rf {TREE} && mkdir {TREE} && tar -x -C {TREE}", stdin=tree)
        self.say("building the images on the bench")
        self.hosts.run("bench", f"cd {TREE} && make dev-deps", timeout=BUILD_TIMEOUT)
        self.hosts.run("bench", f'cd {TREE} && python3 -I -B deploy/podman/appliance.py build '
                       f'--root "$HOME/{ROOT}"', timeout=BUILD_TIMEOUT)
        self.say("making synthetic keys and certificates on the bench")
        self.node("bench", "init", "--high", self.hosts.addresses["high-drop"],
                  "--low", self.hosts.addresses["low-drop"])
        for host in ("high-drop", "low-drop"):
            images = self.node("bench", "images", "--host", host).decode().split()
            if not images or not all(IMAGE_ID.fullmatch(i) for i in images):
                raise Failed("the bench did not name the images by ID")
            for image in images:
                self.say(f"copying an image to {host}")
                self.hosts.pipe("bench", f"podman save {image}", host, "podman load", timeout=BUILD_TIMEOUT)
            self.say(f"moving the configuration of {host} to it")
            self.hosts.pipe("bench", self.node_command("export", "--host", host),
                            host, self.node_command("import", "--host", host))
            self.node(host, "check-images")
        self.node("bench", "forget")

    # ------------------------------------------------------------ transfers

    def seed(self):
        """One transfer of each route, as far as CONTROL's reconciliation."""
        for host, name in (("bench", "clapet"), ("high-drop", "drop-high"), ("low-drop", "drop-low")):
            self.node(host, "start", name)
        ids = {}
        for route in ROUTES:
            side = route.lower()
            provenance = {"who": "synthetic collector", "what": f"synthetic {route} sample",
                          "when": 1750000000, "where": "L4 test environment", "why": "L4 test"}
            self.node("bench", "put", f"control-exchange/{side}.provenance.json",
                      stdin=json.dumps(provenance).encode())
            self.node("bench", "put", f"ingest/{side}.bin",
                      stdin=f"synthetic {route} L4 data\n".encode() * 200)
            issued = self.line("bench", "control", "issue", "--route", route, "--valid-for", "3600",
                               "--provenance", f"/exchange/{side}.provenance.json",
                               "--out", f"/exchange/{side}.auth")
            transfer = issued.get("transfer_id")
            if issued.get("route") != route or not isinstance(transfer, str) or not UUID.fullmatch(transfer):
                raise Unexpected(f"CONTROL issued {issued} for {route}")
            ids[route] = transfer
            self.node("bench", "carry", side)
            sent = self.line("bench", "source", "send", "--authorization", f"/inbox/{side}.auth",
                             "--item", f"{side}.bin")
            if (sent.get("transfer_id"), sent.get("route"), sent.get("flow")) != (
                    transfer, route, f"route-{side}"):
                raise Unexpected(f"SOURCE answered {sent} for {route}")
            self.node("bench", "wait", "sent", side, transfer)
            self.node("bench", "wait", "spool", side, transfer)
        for route in ROUTES:
            line = self.line("bench", "run", f"gateway-{route.lower()}")
            answers = [(a.get("transfer_id"), a.get("result")) for a in line.get("acknowledged", [])]
            if answers != [(ids[route], "COLLECTED")]:
                raise Unexpected(f"the {route} gateway answered {line}")
        line = self.line("low-drop", "run", "promotion")
        if [a.get("transfer_id") for a in line.get("acknowledged", [])] != [ids["LOW"]]:
            raise Unexpected(f"promotion answered {line}")
        line = self.line("bench", "run", "control-sync")
        accepted = sorted((a.get("transfer_id"), a.get("collection"), a.get("outcome"))
                          for a in line.get("accepted", []))
        if line.get("refused") != [] or accepted != sorted((i, "HIGH", "COLLECTED") for i in ids.values()):
            raise Unexpected(f"CONTROL's sync answered {line}")
        # sync wrote an inbox, which status does not read: import takes the
        # receipts into CONTROL's state, offline (docs/ACCEPTANCE.md section 9.4).
        imported = self.line("bench", "control", "import")
        taken = sorted((a.get("transfer_id"), a.get("collection"), a.get("outcome"))
                       for a in imported.get("accepted", []))
        if imported.get("refused") != [] or taken != sorted((i, "HIGH", "COLLECTED") for i in ids.values()):
            raise Unexpected(f"CONTROL's import answered {imported}")
        status = self.line("bench", "control", "status")
        states = sorted((t.get("transfer_id"), t.get("state")) for t in status.get("transfers", []))
        if states != sorted((i, "RECONCILED") for i in ids.values()):
            raise Unexpected(f"CONTROL's status is {status}")
        self.say("both transfers are reconciled in CONTROL by signed HIGH receipts")
        return {"high": ids["HIGH"], "promoted": ids["LOW"]}

    # --------------------------------------------------------------- probes

    def probe_command(self, name):
        identity = IDENTITIES[name]
        config = f'"$HOME/{ROOT}/config'
        command = (f"cd {TREE} && python3 -I -B {PROBE} http "
                   f"--address {self.hosts.addresses['high-drop']} --port {PORT} --drop-name {HIGH_NAME} "
                   f'--server-ca {config}/{identity.server}/ca.pem" '
                   f'--server-cert {config}/{identity.server}/drop.pem"')
        if identity.cert:
            command += f' --client-cert {config}/{identity.cert}" --client-key {config}/{identity.key}"'
        if identity.refused:
            command += " --expect-refusal"
        return command

    def observe(self, name, requests):
        output = self.hosts.run(IDENTITIES[name].host, self.probe_command(name),
                                stdin=json.dumps(requests).encode())
        return one_line(output, f"probe as {name}").get("observations")

    def report(self, group, what, problems):
        self.say(f"{'as expected' if not problems else 'NOT AS EXPECTED'}  {group}  {what}")
        for problem in problems:
            self.say(f"    {problem}")
            self.wrong.append(f"{group} {what}: {problem}")

    def probe(self, ids):
        control = filled(CONTROL_READS, ids)
        before = positive_control(control, self.observe("management-high", control))
        for probe in PROBES:
            requests = filled(probe.requests, ids)
            problems = judge(probe.expect, requests, self.observe(probe.identity, requests))
            self.report(probe.group, f"{probe.identity}: {len(requests)} requests, want {probe.expect}",
                        problems)
        for reach in REACHES:
            command = (f"cd {TREE} && python3 -I -B {PROBE} tcp "
                       f"--address {self.hosts.addresses[reach.target]} --port {reach.port}")
            seen = one_line(self.hosts.run(reach.source, command), "a connection probe").get("outcome")
            self.report("firewall", f"{reach.source} to {reach.target}:{reach.port}, want {reach.expect}",
                        [] if seen == reach.expect else [f"saw {seen}"])
        after = positive_control(control, self.observe("management-high", control))
        self.report("AT-21", "HIGH-DROP serves the same receipts as before the probes",
                    [] if after == before else ["its receipts changed"])


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if len(argv) != 3 or not COMMIT_ID.fullmatch(argv[2]):
        print("usage: suite.py RUN_DIR REPOSITORY COMMIT (the full id of the commit to deploy)",
              file=sys.stderr)
        return 2

    def say(text):
        print(f"l4: {text}", flush=True)

    try:
        suite = Suite(Hosts(argv[0]), argv[1], say, commit=argv[2])
        suite.deploy()
        suite.probe(suite.seed())
    except Unexpected as exc:
        say(f"FAILED: {exc}")
        say(NOT_PROVEN)
        return 1
    except (Failed, OSError, ValueError) as exc:
        say(f"COULD NOT RUN: {exc}")
        say(NOT_PROVEN)
        return 2
    if suite.wrong:
        say(f"FAILED: {len(suite.wrong)} observations were not as expected")
    else:
        say("every probe was as expected")
    say(NOT_PROVEN)
    return 1 if suite.wrong else 0


if __name__ == "__main__":
    sys.exit(main())
