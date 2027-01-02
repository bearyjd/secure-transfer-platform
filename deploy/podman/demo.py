#!/usr/bin/env python3
"""The milestone demonstration with every service and clapet in its own container.

    make dev-deps
    python3 -I -B deploy/podman/demo.py

The sixteen steps of docs/HANDOFF.md section 30 for one HIGH and one LOW
transfer, then the two rejection cases, as tests/end-to-end runs them, with no
manual input. After them it runs what a person does later: a LOW transfer whose
policy does not mark it promotable, which stays AWAITING_RECEIPT at CONTROL
although LOW-DROP signed a receipt for it; one SOURCE `retry`; and `control
retire` of what `control import` took. It builds the images, makes a new appliance with synthetic keys in
a directory under TMPDIR, runs it and removes it again. The services and the
operator commands are started with appliance.py, as the systemd units start
them; systemd itself is not used. The demonstration also checks what each
long-running container was given and that a drop cannot be reached from the
other side's network.

After the sixteen steps it also does the retrieval of docs/ACCEPTANCE.md
sections 12 and 13: `receiver export` on each drop's state, then the offline
opener, in a container with no network that is given one recipient key, on each
export, and it compares the bytes it opens with what SOURCE was given. It shows
the opener refusing a changed export and writing nothing. Opening is not a
receipt: nothing here calls a transfer delivered.

A person's part is played by this program: it copies the bytes read from a
label picture to SOURCE (nothing is printed or scanned), puts synthetic files in
SOURCE's ingest directory, gives SOURCE a policy without promotion for one send,
takes away the marks `init` made for `control retire` and makes them again, as
README.md says a person does on an appliance made earlier, and in the
wrong-route case moves a package into the other flow, as no program of the
platform does.

It waits for events (a line from a container, a file that appears) under a
deadline. It never sleeps and nothing is tried again.

Exit status: 0 passed, 1 the demonstration failed, 2 it could not run or could
not clean up, 130 interrupted.
"""
import argparse
import base64
import ctypes
import dataclasses
import hashlib
import json
import os
import pathlib
import secrets
import select
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import appliance as definition  # noqa: E402

HIGH, LOW = "HIGH", "LOW"
ROUTES = (HIGH, LOW)
STEPS, REJECTIONS, RETRIEVALS = 16, 2, 3
VALIDITY = "3600"
# A time long ago, for an authorization that has expired.
PAST = "1700000000"
DEADLINE = 120
ACCEPTED, REFUSED = 0, 3

# What each long-running container must have been given, written out here and
# not taken from appliance.py: its network's side, and the directory of the
# appliance behind each path in it.
EXPECTED = {
    "clapet": (None, {"/spool/source": ("data/cds-ingress", True),
                      "/spool/high": ("data/high-side/spool", True),
                      "/spool/low": ("data/low-side/spool", True)}),
    "drop-high": ("high", {"/config": ("config/drop-high", False), "/data": ("data/drop-high", True)}),
    "drop-low": ("low", {"/config": ("config/drop-low", False), "/data": ("data/drop-low", True)}),
}


class Failed(Exception):
    """The demonstration saw something other than it must."""


class Interrupted(BaseException):
    pass


def require(condition, message):
    if not condition:
        raise Failed(message)


def other(route):
    return LOW if route == HIGH else HIGH


def flow(route):
    return f"route-{route.lower()}"


def one_line(output):
    """The one JSON object a program prints (docs/ACCEPTANCE.md section 2.3)."""
    require(output.endswith(b"\n") and output.count(b"\n") == 1 and len(output) <= 1 << 20,
            f"not exactly one line: {output[:2000]!r}")
    try:
        value = json.loads(output)
    except ValueError as exc:
        raise Failed(f"not JSON: {output[:2000]!r}") from exc
    require(isinstance(value, dict), f"not an object: {output[:2000]!r}")
    return value


def judge(what, status, output, errors, want_status):
    """Requires the exit status and exactly one line, and returns it."""
    detail = errors.decode(errors="replace")[-3000:]
    require(status == want_status, f"{what}: exit status {status}, want {want_status}: {output[:2000]!r} {detail}")
    require(b"WARNING: DATA RACE" not in errors, f"{what}: a race report")
    return one_line(output)


def tree(directory):
    """Every entry under the directory: its name, kind and content."""
    entries = []
    for base, names, files in os.walk(directory, onerror=_raise):
        for name in names + files:
            path = os.path.join(base, name)
            if os.path.islink(path):
                content = "link to " + os.readlink(path)
            elif os.path.isdir(path):
                content = "directory"
            else:
                content = hashlib.sha256(pathlib.Path(path).read_bytes()).hexdigest()
            entries.append((os.path.relpath(path, directory), content))
    return sorted(entries)


def _raise(error):
    raise error


def wait_for_file(path, deadline=DEADLINE):
    """Returns when something is at path, told of it by the kernel (inotify)."""
    libc = ctypes.CDLL(None, use_errno=True)
    descriptor = libc.inotify_init1(os.O_CLOEXEC | os.O_NONBLOCK)
    require(descriptor >= 0, "inotify is not available")
    created, moved_to = 0x100, 0x80
    end = time.monotonic() + deadline
    try:
        while True:
            # Watch the nearest directory that is there, then look: what appears
            # after the look is reported.
            parent = path.parent
            while not parent.is_dir():
                parent = parent.parent
            require(libc.inotify_add_watch(descriptor, os.fsencode(parent), created | moved_to) >= 0,
                    f"cannot watch {parent}")
            if os.path.lexists(path):
                return
            if path.parent != parent and path.parent.is_dir():
                continue
            remaining = end - time.monotonic()
            require(remaining > 0, f"not seen within {deadline} s: {path}")
            if select.select([descriptor], [], [], remaining)[0]:
                os.read(descriptor, 65536)
    finally:
        os.close(descriptor)


def wait_for_removal(path, deadline=DEADLINE):
    """Returns when nothing is at path, told of it by the kernel (inotify). The
    directory that holds it must be there."""
    libc = ctypes.CDLL(None, use_errno=True)
    descriptor = libc.inotify_init1(os.O_CLOEXEC | os.O_NONBLOCK)
    require(descriptor >= 0, "inotify is not available")
    moved_from, deleted = 0x40, 0x200
    end = time.monotonic() + deadline
    try:
        # Watch, then look: what goes after the look is reported.
        require(libc.inotify_add_watch(descriptor, os.fsencode(path.parent), moved_from | deleted) >= 0,
                f"cannot watch {path.parent}")
        while os.path.lexists(path):
            remaining = end - time.monotonic()
            require(remaining > 0, f"still there after {deadline} s: {path}")
            if select.select([descriptor], [], [], remaining)[0]:
                os.read(descriptor, 65536)
    finally:
        os.close(descriptor)


def first_line(process, what, deadline=DEADLINE):
    """The first line a running process writes on standard output."""
    descriptor = process.stdout.fileno()
    data = b""
    end = time.monotonic() + deadline
    while b"\n" not in data:
        remaining = end - time.monotonic()
        require(remaining > 0, f"{what} wrote no line within {deadline} s")
        if select.select([descriptor], [], [], remaining)[0]:
            chunk = os.read(descriptor, 65536)
            require(chunk, f"{what} ended before it wrote a line")
            data += chunk
    return one_line(data)


def check_container(name, found, appliance):
    """Judges one `podman inspect` result of a long-running container against
    EXPECTED."""
    side, mounts = EXPECTED[name]
    require(found["State"]["Running"] is True, f"{name} is not running")
    host = found["HostConfig"]
    require(host["ReadonlyRootfs"] is True, f"{name} can write its root file system")
    require(not found.get("EffectiveCaps"), f"{name} holds capabilities")
    require(not host.get("PortBindings"), f"{name} publishes a port")
    require("no-new-privileges" in " ".join(host.get("SecurityOpt") or []), f"{name} may gain privileges")
    require(found["Config"]["User"] == f"{definition.UID}:{definition.UID}", f"{name} runs as another user")
    networks = found["NetworkSettings"].get("Networks") or {}
    if side is None:
        require(host["NetworkMode"] == "none" and set(networks) <= {"none"}, f"{name} has a network")
    else:
        require(set(networks) == {appliance.networks[side].name}, f"{name} is on {sorted(networks)}")
    given = {m["Destination"]: (m["Source"], m["RW"]) for m in found["Mounts"]}
    want = {target: (str(appliance.root / source), rw) for target, (source, rw) in mounts.items()}
    require(given == want, f"{name} was given {given}, want {want}")


@dataclasses.dataclass
class Transfer:
    route: str
    name: str
    id: str = ""
    digest: str = ""
    package_digest: str = ""
    manifest: str = ""
    ciphertext: str = ""
    # Whether SOURCE's policy marked a LOW transfer for HIGH too.
    promotable: bool = True
    attempts: int = 1

    @property
    def package(self):
        return f"{self.id}.pkg"

    @property
    def item(self):
        return f"{self.name}.bin"

    @property
    def content(self):
        return f"synthetic {self.route} demonstration data, {self.name}\n".encode() * 200


def five_ws(route):
    return {"who": "synthetic collector", "what": f"synthetic {route} sample", "when": 1750000000,
            "where": "development bench", "why": "milestone demonstration"}


def gateway_line(**given):
    names = ("received", "duplicates", "quarantined", "acknowledged", "held", "pending")
    require(set(given) <= set(names), "no such member of a gateway's line")
    return {name: given.get(name, []) for name in names}


def promotion_line(*acknowledged):
    return {"acknowledged": list(acknowledged), "pending": [], "ineligible": [], "refused": []}


def source_transfers(transfers, state):
    return {"transfers": [{"transfer_id": t.id, "route": t.route, "state": state, "attempts": t.attempts}
                          for t in sorted(transfers, key=lambda t: t.id)]}


def control_transfers(transfers, reconciled):
    done = {t.id for t in reconciled}
    return {"transfers": [{"transfer_id": t.id, "route": t.route,
                           "state": "RECONCILED" if t.id in done else "AWAITING_RECEIPT"}
                          for t in sorted(transfers, key=lambda t: t.id)]}


class Demo:
    def __init__(self, appliance, say=print):
        self.checked_new_marks = False
        self.appliance = appliance
        self.root = appliance.root
        self.say = say
        self.done = self.shown = self.retrieved = 0
        self.running = {}

    def path(self, relative):
        return self.root / "data" / relative

    def note(self, text):
        self.say("    " + text)

    def step(self, number, title):
        self.done += 1
        require(number == self.done, f"step {number} is run as step {self.done}")
        self.say(f"=== Step {number} of {STEPS}: {title}")

    def rejection(self, title):
        self.shown += 1
        self.say(f"=== Rejection case {self.shown} of {REJECTIONS}: {title}")

    # -------------------------------------------------------------- running

    def command(self, what, argv, status, want=None):
        """Runs one command to its end and judges its answer."""
        try:
            done = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True,
                                  timeout=DEADLINE, check=False)
        except subprocess.TimeoutExpired as exc:
            raise Failed(f"{what} did not exit within {DEADLINE} s") from exc
        line = judge(what, done.returncode, done.stdout, done.stderr, status)
        self.note(f"$ {what}\n        exit {done.returncode}  {json.dumps(line)}")
        if want is not None:
            require(line == want, f"{what}: answered {line}, want {want}")
        return line

    def appliance_argv(self, command, *args):
        return [sys.executable, "-I", "-B", str(HERE / "appliance.py"), command, "--root", str(self.root), *args]

    def service(self, name, status=ACCEPTED, want=None):
        return self.command(f"appliance run {name}", self.appliance_argv("run", name), status, want)

    def operator(self, program, *args, status=ACCEPTED, want=None):
        return self.command(f"appliance {program} {' '.join(args)}",
                            self.appliance_argv(program, *args), status, want)

    def container(self, spec, name, status=ACCEPTED, want=None):
        """A container no service has: the demonstration's own tools and the
        faults it plays."""
        argv = definition.podman_argv(self.appliance, spec, name)
        return self.command(f"{spec.image} {' '.join(spec.args)}", argv, status, want)

    def start(self, name):
        log = open(self.root / f"{name}.log", "wb")
        with log:
            self.running[name] = subprocess.Popen(
                self.appliance_argv("run", name), stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE if name != "clapet" else log, stderr=log, start_new_session=True)
        return self.running[name]

    def stop(self, name):
        """Stops a service as its unit does, with SIGTERM to the podman that
        runs it, which passes it on, and returns that process's exit status.
        `podman stop` is not used: on a host whose AppArmor keeps podman from
        signalling pasta, it can report the removal of the last bridge
        container as a failure of its own (docs/requests/T-120.md)."""
        process = self.running[name]
        process.send_signal(signal.SIGTERM)
        try:
            status = process.wait(timeout=60)
        except subprocess.TimeoutExpired as exc:
            raise Failed(f"{name} did not exit") from exc
        del self.running[name]
        return status

    # ------------------------------------------------------------ the parts

    def transferctl(self, config, directory, *args, want=None):
        """The administration tool, with one role's appliance file and one data
        directory, both read-only, as /config/appliance and /input."""
        mounts = (*definition.config_files(config, "appliance"),
                  definition.Mount(f"data/{directory}", "/input", read_only=True))
        return self.container(definition.Spec("transferctl", args, mounts), "transferctl", want=want)

    def source(self, *args, status=ACCEPTED, want=None):
        return self.operator("source", *args, status=status, want=want)

    def source_status(self, want):
        self.source("status", want=want)

    def control_status(self, want):
        self.operator("control", "status", want=want)

    def control_takes_receipts(self, accepted):
        """CONTROL asks HIGH-DROP for its receipts, and then takes what that left
        in its inbox into its state. `status` shows nothing of a receipt before
        the second (docs/requests/F1.md). `accepted` is what sync takes, by its
        positions in the answer; import's positions are those of the inbox's
        entries, and one sync wrote one entry."""
        self.service("control-sync", want={"accepted": accepted, "refused": []})
        self.operator("control", "import", want={
            "accepted": [{**one, "position": 0} for one in accepted], "refused": [], "ignored": 0})

    def issue(self, route, name, status=ACCEPTED, want=None):
        provenance = route.lower() if route in ROUTES else "high"
        return self.operator("control", "issue", "--route", route, "--valid-for", VALIDITY,
                             "--provenance", f"/exchange/{provenance}.provenance.json",
                             "--out", f"/exchange/{name}.auth", status=status, want=want)

    def authorize(self, route, name):
        line = self.issue(route, name)
        require(line["route"] == route, f"CONTROL issued route {line['route']} for {route}")
        return Transfer(route, name, line["transfer_id"], line["authorization_digest"])

    def label(self, t):
        """CONTROL draws the label, the symbol is read in software, and SOURCE
        is given what was read."""
        self.operator("control", "label", "--transfer-id", t.id, "--out", f"/exchange/{t.id}.png")
        spec = definition.Spec(
            "demotool",
            ("read-label", "--appliance", "/config/appliance", "--authorization", f"/exchange/{t.name}.auth",
             "--picture", f"/exchange/{t.id}.png", "--out", f"/exchange/{t.name}.scanned"),
            (definition.config_mount("control"), definition.Mount("data/control-exchange", "/exchange")))
        line = self.container(spec, "demotool")
        read = self.path(f"control-exchange/{t.name}.scanned").read_bytes()
        signed = self.path(f"control-exchange/{t.name}.auth").read_bytes()
        require(read == signed and line == {"bytes": len(signed)},
                f"the label of {t.id} does not hold its signed authorization")
        self.hand_to_source(f"{t.name}.scanned", read)

    def hand_to_source(self, name, data):
        self.path(f"source-inbox/{name}").write_bytes(data)

    def send(self, authorization, item, status=ACCEPTED, want=None):
        return self.source("send", "--authorization", f"/inbox/{authorization}", "--item", item,
                           status=status, want=want)

    def associate(self, t):
        temporary = self.path(f"ingest/{t.item}.tmp")
        temporary.write_bytes(t.content)
        os.rename(temporary, self.path(f"ingest/{t.item}"))
        self.note(f"{t.route}: {t.item}, {len(t.content)} synthetic bytes")

    def source_container(self, arguments, target, source):
        """A SOURCE command as appliance.py gives it, but with another of the
        appliance's directories at target, or another file at target in one."""
        spec = definition.operator("source", arguments)
        if any(m.target == target for m in spec.mounts):
            mounts = tuple(dataclasses.replace(m, source=source) if m.target == target else m
                           for m in spec.mounts)
        else:
            require(any(target.startswith(f"{m.target}/") for m in spec.mounts), f"SOURCE is given no {target}")
            mounts = (*spec.mounts, definition.Mount(source, target, read_only=True))
        return self.container(dataclasses.replace(spec, mounts=mounts), "source")

    def pack(self, t, spool="cds-ingress", policy=None):
        """SOURCE packages the transfer's file into the spool, in its route's
        flow alone. A spool other than the appliance's is the wrong-route
        case's, and a policy other than the appliance's is the transfer's that
        is not promoted."""
        arguments = ["send", "--authorization", f"/inbox/{t.name}.scanned", "--item", t.item]
        if spool != "cds-ingress":
            line = self.source_container(arguments, "/spool", f"data/{spool}")
        elif policy:
            line = self.source_container(arguments, "/config/source-policy.json", policy)
        else:
            line = self.send(f"{t.name}.scanned", t.item)
        want = {"status": "PENDING", "transfer_id": t.id, "route": t.route, "flow": flow(t.route),
                "authorization_digest": t.digest}
        require({k: line.get(k) for k in want} == want, f"SOURCE answered {line}, want {want}")
        t.package_digest = line["package_digest"]
        held = f"{spool}/{flow(t.route)}/{t.package}"
        if spool == "cds-ingress" and "clapet" in self.running:
            # The device takes the package from the flow as soon as it is there.
            held = f"{spool}/{flow(t.route)}/sent/{t.package}"
            wait_for_file(self.path(held))
        data = self.path(held).read_bytes()
        require(t.content[:64] not in data, f"the package of {t.route} holds its content in clear")
        require(hashlib.sha256(data).hexdigest() == t.package_digest, "the package is not the one named")
        self.absent(f"{spool}/{flow(other(t.route))}/{t.package}")

    def absent(self, relative):
        require(not os.path.lexists(self.path(relative)), f"there must be nothing at {relative}")

    def released(self, t, side):
        spool = f"{side.lower()}-side/spool"
        wait_for_file(self.path(f"{spool}/{t.package}"))
        self.absent(f"{other(side).lower()}-side/spool/{t.package}")
        line = self.transferctl(f"gateway-{side.lower()}", spool, "package", "inspect", "--appliance",
                                "/config/appliance", "--package", f"/input/{t.package}")
        want = {"transfer_id": t.id, "route": t.route, "package_digest": t.package_digest,
                "authorization_digest": t.digest,
                # The appliance's policy marks LOW for promotion (D-16,
                # provisional).
                "recipients": [HIGH] if t.route == HIGH else [HIGH, LOW] if t.promotable else [LOW]}
        require({k: line.get(k) for k in want} == want, f"the package inspects as {line}, want {want}")
        t.manifest, t.ciphertext = line["manifest_digest"], line["ciphertext_digest"]

    def served(self, route):
        """The receipts the route's drop serves its management identity."""
        side = route.lower()
        config = "control-sync" if route == HIGH else "management-low"
        spec = definition.Spec(
            "demotool",
            ("receipts", "--drop", route, "--url", definition.drop_url(self.appliance, side),
             *definition.tls_client()),
            definition.config_files(config, "ca.pem", "drop.pem", "client.pem", "client.key"), network=side)
        line = self.container(spec, "demotool")
        return [base64.b64decode(text, validate=True) for text in line["receipts"]]

    def receipt(self, envelope, t, collection, receiver, ingest):
        name = f"{t.id}.{collection}.receipt"
        self.path(f"control-exchange/{name}").write_bytes(envelope)
        line = self.transferctl("control", "control-exchange", "receipt", "verify", "--appliance",
                                "/config/appliance", "--receipt", f"/input/{name}")
        want = {"transfer_id": t.id, "original_route": t.route, "outcome": "COLLECTED",
                "collection": collection, "receiver": receiver, "ingest": ingest,
                "authorization_digest": t.digest, "manifest_digest": t.manifest,
                "ciphertext_digest": t.ciphertext}
        require({k: line.get(k) for k in want} == want, f"the receipt reads {line}, want {want}")

    # ------------------------------------------------------------ retrieval

    def export_package(self, side, t, receipts):
        """A person runs `receiver export` for one transfer on a drop's state. It
        writes the package and its receipt, and nothing under the state."""
        name = definition.export_name(side, t.id)
        ingest = "PROMOTED" if (side, t.route) == ("high", LOW) else "DIRECT"
        state = self.path(f"drop-{side}/state")
        before = tree(state)
        self.appliance_command("export", side, t.id, want={
            "transfer_id": t.id, "route": t.route, "collection": side.upper(), "ingest": ingest,
            "package_digest": t.package_digest})
        require(tree(state) == before, f"export changed the state of drop-{side}")
        out = self.path(f"export/{name}")
        require(sorted(os.listdir(out)) == ["package.pkg", "receipt.cose"], f"{name} holds {os.listdir(out)}")
        package = (out / "package.pkg").read_bytes()
        require(hashlib.sha256(package).hexdigest() == t.package_digest, f"{name}: not the package SOURCE made")
        require((out / "receipt.cose").read_bytes() in receipts, f"{name}: not a receipt the drop serves")
        require(not any(stat.S_IMODE(os.lstat(out / n).st_mode) & 0o077 for n in os.listdir(out)),
                f"{name} can be read by others")
        return name

    def appliance_command(self, command, side, argument, want=None, status=ACCEPTED):
        return self.command(f"appliance {command} {side} {argument}",
                            self.appliance_argv(command, side, argument), status, want)

    def refused_open(self, side, name, member, code):
        """The opener is given an export in which one byte of one member has
        changed. It must refuse, and nothing may reach data/opened."""
        copy = f"{name}-{member.split('.')[0]}-changed"
        shutil.copytree(self.path(f"export/{name}"), self.path(f"export/{copy}"))
        target = self.path(f"export/{copy}/{member}")
        data = bytearray(target.read_bytes())
        data[-1 if member == "receipt.cose" else len(data) // 2] ^= 1
        target.write_bytes(bytes(data))
        before = tree(self.path("opened"))
        self.appliance_command("open", side, copy, want={"code": code}, status=REFUSED)
        require(tree(self.path("opened")) == before, f"the opener wrote something for {copy}")
        self.note(f"A changed byte of {member}: refused with {code}, and nothing is in data/opened.")

    def open_package(self, side, name, t):
        """The opener opens the export, and what it writes is what SOURCE was
        given: the file, and the signed authorization."""
        digest = hashlib.sha256(t.content).hexdigest()
        self.appliance_command("open", side, name, want={
            "transfer_id": t.id, "route": t.route, "collection": side.upper(),
            "ingest": "PROMOTED" if (side, t.route) == ("high", LOW) else "DIRECT",
            "content_digest": digest, "content_size": len(t.content)})
        out = self.path(f"opened/{name}")
        require(sorted(os.listdir(out)) == ["authorization.cose", "content"], f"{name} opened to {os.listdir(out)}")
        require((out / "content").read_bytes() == t.content, f"{name}: the opened bytes are not SOURCE's file")
        given = self.path(f"control-exchange/{t.name}.auth").read_bytes()
        require((out / "authorization.cose").read_bytes() == given, f"{name}: not the authorization SOURCE was given")
        require(not any(os.lstat(out / n).st_mode & 0o177 for n in os.listdir(out)), f"{name} is not mode 0600")
        self.note(f"{t.item}: {len(t.content)} bytes opened, the same as SOURCE was given.")

    def keys_stay_put(self):
        """A recipient key is in recipients/ and is given to the one `open`
        container: no service, no operator command and no container with a
        network is given it, and no file of the appliance outside it holds it."""
        keys = {}
        for side in definition.SIDES:
            path = self.root / definition.IDENTITIES[side]
            require(stat.S_IMODE(os.lstat(path).st_mode) == 0o600, f"{path} is not mode 0600")
            keys[side] = path.read_bytes()
            require(len(keys[side]) == 74, f"{path} is not one identity")
        require(stat.S_IMODE(os.lstat(self.root / definition.RECIPIENTS).st_mode) == 0o700, "recipients is not 0700")
        specs = [definition.service(self.appliance, name) for name in definition.SERVICES]
        specs += [definition.operator("control", [c]) for c in ("issue", "label", "status", "import", "retire")]
        specs += [definition.operator("source", [c]) for c in ("send", "retry", "status")]
        specs += [definition.export(side, "0" * 8 + "-0000-7000-8000-" + "0" * 12) for side in definition.SIDES]
        for spec in specs:
            for mount in spec.mounts:
                require(not mount.source.startswith(definition.RECIPIENTS), f"{spec.image} is given {mount.source}")
        for side in definition.SIDES:
            spec = definition.opener(side, "x")
            given = [m.source for m in spec.mounts if m.source.startswith(definition.RECIPIENTS)]
            require(given == [definition.IDENTITIES[side]] and spec.network == "",
                    f"open is given {given} with network {spec.network!r}")
        for base, _, files in os.walk(self.root, onerror=_raise):
            if pathlib.Path(base) == self.root / definition.RECIPIENTS:
                continue
            for name in files:
                path = pathlib.Path(base, name)
                if path.is_symlink():
                    continue
                data = path.read_bytes()
                for side, key in keys.items():
                    require(key not in data, f"the {side} recipient key is in {path}")
        self.note("The recipient keys are in recipients/ alone, given to `open` with no network, and in no")
        self.note("other file of the appliance.")

    def retrieve(self, sent, low_served, high_served):
        """Each drop's collected packages are exported and opened offline."""
        served = {"high": high_served, "low": low_served}
        cases = ((HIGH, "high"), (LOW, "high"), (LOW, "low"))
        for number, (route, side) in enumerate(cases, 1):
            self.retrieval(number, f"{route} transfer from {side.upper()}-DROP, opened with the {side.upper()} key")
            t = sent[route]
            name = self.export_package(side, t, served[side])
            if number == 1:
                self.refused_open(side, name, "package.pkg", "INCONSISTENT")
                self.refused_open(side, name, "receipt.cose", "BAD_SIGNATURE")
            self.open_package(side, name, t)
        self.keys_stay_put()
        self.note("Opening sends nothing to CONTROL and is no receipt: it still shows what step 16 showed.")
        self.control_status(control_transfers(list(sent.values()), list(sent.values())))

    def retrieval(self, number, title):
        self.retrieved += 1
        require(number == self.retrieved, f"retrieval {number} is run as {self.retrieved}")
        self.say(f"=== Retrieval {number} of {RETRIEVALS}: {title}")

    def reaches(self, side, target):
        spec = definition.Spec(
            "demotool", ("reach", "--address", f"{self.appliance.networks[target].drop}:{definition.PORT}"),
            (), network=side)
        return self.container(spec, "demotool")["reached"]

    def separate_containers(self):
        """The long-running services are containers of their own, given what
        EXPECTED says, and a drop is reached from its own side's network
        alone."""
        seen = set()
        for name in EXPECTED:
            output = definition.podman("inspect", definition.container_name(self.appliance, name)).stdout
            (found,) = json.loads(output)
            check_container(name, found, self.appliance)
            seen.add(found["Id"])
            self.note(f"{name}: running as container {found['Id'][:12]}")
        require(len(seen) == len(EXPECTED), "two services share a container")
        for target in definition.SIDES:
            require(self.reaches(target, target), f"the {target} drop is not reached from its own network")
            wrong = "low" if target == "high" else "high"
            require(not self.reaches(wrong, target), f"the {target} drop is reached from the {wrong} network")
            require(not self.reaches("", target), f"the {target} drop is reached with no network")

    # ----------------------------------------------------- the demonstration

    def run(self):
        sent = {}
        self.step(1, "Launch the CONTROL application")
        self.note("CONTROL is a command line program in this milestone; it has no screen.")
        self.control_status({"transfers": []})

        self.step(2, "Enter the five Ws")
        for route in ROUTES:
            text = json.dumps(five_ws(route))
            self.path(f"control-exchange/{route.lower()}.provenance.json").write_text(text)
            self.note(f"{route}: {text}")

        self.step(3, "Select HIGH or LOW")
        self.note("One transfer of each is made. Anything else is no route:")
        self.issue("BOTH", "refused", REFUSED, {"code": "BAD_ROUTE"})
        self.control_status({"transfers": []})

        self.step(4, "Generate a unique transfer ID")
        for route in ROUTES:
            sent[route] = self.authorize(route, route.lower())
        both = list(sent.values())
        require(sent[HIGH].id != sent[LOW].id, "two transfers have one id")
        for t in both:
            require(len(t.id) == 36 and t.id[14] == "7", f"{t.id} is not a version 7 UUID")

        self.step(5, "Create a valid signed QR authorization")
        self.note("The record of step 4 verifies under the keys SOURCE trusts, and under CONTROL's own")
        self.note("keys it holds the five Ws entered in step 2.")
        for t in both:
            line = self.transferctl("source", "control-exchange", "authorization", "verify", "--appliance",
                                    "/config/appliance", "--authorization", f"/input/{t.name}.auth")
            want = {"transfer_id": t.id, "route": t.route, "authorization_digest": t.digest,
                    "issuer": "control-01"}
            require({k: line.get(k) for k in want} == want, f"the authorization verifies as {line}")
            spec = definition.Spec(
                "demotool",
                ("provenance", "--appliance", "/config/appliance", "--authorization",
                 f"/exchange/{t.name}.auth"),
                (definition.config_mount("control"),
                 definition.Mount("data/control-exchange", "/exchange", read_only=True)))
            self.container(spec, "demotool", want=five_ws(t.route))

        self.step(6, "Generate a printable label")
        self.note("The QR symbol is read back from the picture in software. Nothing is printed or scanned.")
        for t in both:
            self.label(t)

        self.step(7, "Validate the authorization in SOURCE")
        self.note("With no file there yet SOURCE refuses for that alone (docs/ACCEPTANCE.md section 10.5).")
        for t in both:
            self.send(f"{t.name}.scanned", "not-there-yet.bin", REFUSED, {"code": "NO_INPUT"})
        self.source_status({"transfers": []})

        self.step(8, "Associate a synthetic file")
        for t in both:
            self.associate(t)

        self.step(9, "Encrypt and package the file")
        for t in both:
            self.pack(t)

        self.step(10, "Submit it through a mock CDS adapter")
        self.source_status(source_transfers(both, "PENDING"))
        self.start("clapet")
        for t in both:
            wait_for_file(self.path(f"cds-ingress/{flow(t.route)}/sent/{t.package}"))
        self.note("CDS_SUBMITTED says that the sending side handed the file on, and nothing more.")
        self.source_status(source_transfers(both, "CDS_SUBMITTED"))

        self.step(11, "Hand it to the matching simulated gateway")
        for t in both:
            self.released(t, t.route)

        self.step(12, "Upload it to the corresponding simulated receiver")
        for side in definition.SIDES:
            name = f"drop-{side}"
            line = first_line(self.start(name), name)
            want = {"ready": True, "address": f"{self.appliance.networks[side].drop}:{definition.PORT}"}
            require(line == want, f"{name} answered {line}, want {want}")
            self.note(f"{name} serves mutual TLS on {line['address']}.")
        for t in both:
            entry = {"transfer_id": t.id, "package_digest": t.package_digest}
            self.service(f"gateway-{t.route.lower()}",
                         want=gateway_line(received=[entry], acknowledged=[{**entry, "result": "COLLECTED"}]))
        self.note("A receiver's answer is no receipt, and CONTROL has seen none:")
        self.control_status(control_transfers(both, []))

        self.step(13, "Promote eligible LOW data into simulated HIGH collection")
        self.only_promotable(sent[LOW])
        self.service("promotion", want=promotion_line(
            {"transfer_id": sent[LOW].id, "package_digest": sent[LOW].package_digest}))

        self.step(14, "Generate signed receipts")
        promoted = sent[LOW]
        signed = self.path(f"drop-low/outbox/{promoted.id}.promote/receipt.cose").read_bytes()
        low_served = self.served(LOW)
        require(low_served == [signed], "LOW-DROP does not serve the one receipt in its outbox")
        self.receipt(signed, promoted, LOW, "low-drop-01", "DIRECT")
        high_served = self.served(HIGH)
        require(len(high_served) == 2, f"HIGH-DROP serves {len(high_served)} receipts, want 2")
        self.receipt(high_served[0], sent[HIGH], HIGH, "high-drop-01", "DIRECT")
        self.receipt(high_served[1], promoted, HIGH, "high-drop-01", "PROMOTED")

        self.step(15, "Verify receipts in CONTROL")
        accepted = [{"position": i, "transfer_id": t.id, "collection": HIGH, "outcome": "COLLECTED"}
                    for i, t in enumerate((sent[HIGH], sent[LOW]))]
        self.control_takes_receipts(accepted)

        self.step(16, "Display successful final reconciliation")
        self.control_status(control_transfers(both, both))
        for t in both:
            self.note(f"{t.route} transfer {t.id}: RECONCILED by a valid signed HIGH receipt")

        self.say("=== Containers")
        self.separate_containers()

        self.retrieve(sent, low_served, high_served)

        self.rejection("invalid authorizations")
        spare = self.invalid_authorizations(sent)
        self.rejection("wrong-route packages")
        misplaced = self.wrong_route(sent[LOW], low_served, high_served)

        self.note("Final state: HIGH-DROP has nothing new for CONTROL; only the two good transfers are reconciled.")
        self.control_takes_receipts([])
        self.control_status(control_transfers([*both, spare, *misplaced], both))

        self.say("=== After the milestone: what a person does later")
        self.operator_actions(sent, spare, misplaced)

        for side in definition.SIDES:
            status = self.stop(f"drop-{side}")
            require(status == 0, f"drop-{side} exited {status} when stopped")
        require(self.running["clapet"].poll() is None, "clapet ended during the demonstration")
        status = self.stop("clapet")
        require(status == 0, f"clapet exited {status} when stopped")
        require((self.done, self.shown, self.retrieved) == (STEPS, REJECTIONS, RETRIEVALS),
                f"{self.done} steps, {self.shown} rejection cases and {self.retrieved} retrievals were run")
        self.say(f"Demonstration complete: {self.done} steps, {self.retrieved} retrievals and {self.shown} "
                 "rejection cases, in containers,")
        self.say("then a LOW transfer left AWAITING_RECEIPT, a SOURCE retry and a CONTROL retire.")

    def only_promotable(self, t):
        names = sorted(os.listdir(self.path("drop-low/outbox")))
        require(names == [f"{t.id}.promote"], f"the promotion outbox holds {names}")

    def invalid_authorizations(self, sent):
        watched = ("cds-ingress", "high-side/spool", "low-side/spool", "ingest")
        before = [tree(self.path(d)) for d in watched]
        recorded = source_transfers(sent.values(), "CDS_SUBMITTED")
        item = sent[HIGH].item

        def refuses(authorization, code):
            self.send(authorization, item, REFUSED, {"code": code})

        self.note("An authorization with one bit of its signature changed:")
        spare = self.authorize(HIGH, "spare")
        altered = bytearray(self.path("control-exchange/spare.auth").read_bytes())
        altered[-1] ^= 1
        self.hand_to_source("altered.auth", bytes(altered))
        refuses("altered.auth", "BAD_SIGNATURE")

        self.note("An authorization of another CONTROL, whose key SOURCE does not trust:")
        for directory in ("stranger", "stranger/state", "stranger/out"):
            self.path(directory).mkdir(mode=0o700)
        self.container(definition.Spec(
            "transferctl", ("dev", "init", "--out", "/stranger/keys", "--max-package-size",
                            str(definition.DEFAULT_LIMIT)),
            (definition.Mount("data/stranger", "/stranger"),)), "transferctl")
        self.container(definition.Spec(
            "control",
            ("issue", "--appliance", "/config/control-01.appliance",
             "--signing-key", "/config/control-01.authorization-signing.seed", "--state", "/state",
             "--route", HIGH, "--valid-for", VALIDITY, "--provenance", "/exchange/high.provenance.json",
             "--out", "/out/stranger.auth"),
            (*(definition.Mount(f"data/stranger/keys/{name}", f"/config/{name}", read_only=True)
               for name in ("control-01.appliance", "control-01.authorization-signing.seed")),
             definition.Mount("data/stranger/state", "/state"), definition.Mount("data/stranger/out", "/out"),
             definition.Mount("data/control-exchange", "/exchange", read_only=True))), "control")
        self.hand_to_source("stranger.auth", self.path("stranger/out/stranger.auth").read_bytes())
        refuses("stranger.auth", "UNTRUSTED_KEY")

        self.note("An authorization whose time has run out, signed with CONTROL's own key:")
        self.container(definition.Spec(
            "transferctl",
            ("authorization", "create", "--appliance", "/config/appliance", "--signing-key",
             "/config/signing.seed", "--route", HIGH, "--valid-for", "60", "--now", PAST,
             "--out", "/exchange/expired.auth"),
            (definition.config_mount("control-issue"), definition.Mount("data/control-exchange", "/exchange"))),
            "transferctl")
        self.hand_to_source("expired.auth", self.path("control-exchange/expired.auth").read_bytes())
        refuses("expired.auth", "EXPIRED")

        self.note("The HIGH authorization that has been used:")
        refuses(f"{sent[HIGH].name}.scanned", "REPLAYED")

        require([tree(self.path(d)) for d in watched] == before,
                "something was written while SOURCE refused the authorizations")
        self.source_status(recorded)
        return spare

    def wrong_route(self, promoted, low_served, high_served):
        """SOURCE packages a transfer of each route aside, and each package is
        then put into the other route's flow, as no program of the platform
        does. That side's gateway must quarantine it and send it nowhere."""
        for directory in ("aside", f"aside/{flow(HIGH)}", f"aside/{flow(LOW)}"):
            self.path(directory).mkdir(mode=0o700)
        states = ("drop-high/state", "drop-low/state")
        untouched = [tree(self.path(d)) for d in states]
        misplaced = []
        for route in ROUTES:
            wrong = other(route)
            side = wrong.lower()
            t = self.authorize(route, f"misplaced-{route.lower()}")
            self.label(t)
            self.associate(t)
            self.pack(t, "aside")
            self.note(f"FAULT PLAYED BY THIS DEMONSTRATION: the {route} package is moved into {flow(wrong)}.")
            source = self.path(f"aside/{flow(route)}/{t.package}")
            refused = source.read_bytes()
            os.rename(source, self.path(f"cds-ingress/{flow(wrong)}/{t.package}"))
            wait_for_file(self.path(f"{side}-side/spool/{t.package}"))
            self.absent(f"{route.lower()}-side/spool/{t.package}")
            self.service(f"gateway-{side}", REFUSED,
                         gateway_line(quarantined=[{"name": t.package, "code": "WRONG_ROUTE"}]))
            held = [p for p in self.path(f"{side}-side/state").rglob("*")
                    if p.is_file() and not p.is_symlink() and p.read_bytes() == refused]
            require(held, f"the {wrong} gateway does not hold the package it refused")
            require(self.served(LOW) == low_served and self.served(HIGH) == high_served,
                    f"a drop has a new receipt after the refused transfer {t.id}")
            self.note(f"Neither drop serves a receipt for {t.id}.")
            misplaced.append(t)
        self.only_promotable(promoted)
        self.service("promotion", want=promotion_line())
        require([tree(self.path(d)) for d in states] == untouched, "a drop's state has changed")
        self.note("Neither drop's state has changed, and each gateway holds the package it refused.")
        return misplaced


    # ----------------------------------------------------- after the milestone

    def operator_actions(self, sent, spare, misplaced):
        reconciled = [sent[route] for route in ROUTES]
        issued = [*reconciled, spare, *misplaced]
        waiting = self.low_without_promotion(issued, reconciled)
        self.retry_source(sent[HIGH], [sent[LOW], waiting], misplaced)
        if self.checked_new_marks:
            for mark in definition.RETIRE_MARKS:
                try:
                    info = self.path(mark).lstat()
                except FileNotFoundError:
                    info = None  # a lost mark is a failure, not "could not run"
                require(info is not None and stat.S_ISREG(info.st_mode) and info.st_size == 0,
                        f"data/{mark} must still be an empty regular file")
        self.retire_inbox([*issued, waiting], reconciled)

    def policy_without_promotion(self):
        """A copy of SOURCE's policy that does not mark LOW for promotion, and
        where it is. The appliance's own policy is not changed."""
        policy = json.loads((self.root / "config/source-send/source-policy.json").read_bytes())
        policy["routes"][LOW]["promotable"] = False
        self.path("low-only").mkdir(mode=0o700)
        self.path("low-only/source-policy.json").write_text(json.dumps(policy))
        return "data/low-only/source-policy.json"

    def low_without_promotion(self, issued, reconciled):
        """A LOW transfer that is not promoted. LOW-DROP collects it and signs a
        receipt, which nothing carries to CONTROL, so CONTROL must go on showing
        AWAITING_RECEIPT. Promotion says it is not eligible and sends nothing to
        HIGH. Returns the transfer."""
        self.say("--- A LOW transfer that the policy does not mark promotable")
        before = self.served(LOW)
        t = self.authorize(LOW, "low-only")
        t.promotable = False
        self.label(t)
        self.associate(t)
        self.pack(t, policy=self.policy_without_promotion())
        self.released(t, LOW)
        entry = {"transfer_id": t.id, "package_digest": t.package_digest}
        self.service("gateway-low",
                     want=gateway_line(received=[entry], acknowledged=[{**entry, "result": "COLLECTED"}]))
        high = self.served(HIGH)
        self.service("promotion", want={**promotion_line(),
                                        "ineligible": [{"name": f"{t.id}.promote", "code": "NOT_ELIGIBLE"}]})
        require(self.served(HIGH) == high, f"HIGH-DROP has a new receipt after {t.id}")
        served = self.served(LOW)
        new = [envelope for envelope in served if envelope not in before]
        require(len(new) == 1 and len(served) == len(before) + 1,
                f"LOW-DROP serves {len(served)} receipts, {len(new)} of them new")
        self.receipt(new[0], t, LOW, "low-drop-01", "DIRECT")
        self.control_takes_receipts([])
        self.control_status(control_transfers([*issued, t], reconciled))
        self.note(f"LOW-DROP's signed LOW receipt shows that LOW collected {t.id}.")
        self.note("CONTROL asks HIGH-DROP alone for receipts, so it has none for this transfer: it stays")
        self.note("AWAITING_RECEIPT at CONTROL and is not reconciled there.")
        return t

    def retry_source(self, t, submitted, misplaced):
        """A person has SOURCE write the first package of t into its flow again.
        That submits it to the device once more and says nothing of what arrives:
        clapet-sim releases a transfer id once while it runs, so nothing here
        waits for a second release. The receipt that reconciled t stays the one
        there is."""
        self.say("--- SOURCE retry: the same package submitted once more")
        receipts = self.served(t.route)
        line = self.source("retry", "--authorization", f"/inbox/{t.name}.scanned")
        t.attempts += 1
        want = {"status": "PENDING", "transfer_id": t.id, "route": t.route, "flow": flow(t.route),
                "attempt": t.attempts, "package_digest": t.package_digest, "authorization_digest": t.digest}
        require({k: line.get(k) for k in want} == want, f"SOURCE answered {line}, want {want}")
        wait_for_removal(self.path(f"cds-ingress/{flow(t.route)}/{t.package}"))
        # A package this demonstration moved into the other flow is not in the
        # flow SOURCE looks at.
        listed = (source_transfers([t, *submitted], "CDS_SUBMITTED")["transfers"]
                  + source_transfers(misplaced, "UNKNOWN")["transfers"])
        self.source_status({"transfers": sorted(listed, key=lambda one: one["transfer_id"])})
        require(self.served(t.route) == receipts, f"the retry of {t.id} changed the receipts")
        self.note(f"Attempt {t.attempts} of {t.id} was submitted to the device. That is all SOURCE knows of it,")
        self.note("and it is no new receipt.")

    def retire_when_new(self):
        """`init` leaves the two marks under data/, empty, and no other file, and
        `control retire` runs with them: nobody has to mark anything."""
        nothing = hashlib.sha256(b"").hexdigest()
        files = [entry for entry in tree(self.root / "data") if entry[1] != "directory"]
        require(files == sorted((mark, nothing) for mark in definition.RETIRE_MARKS),
                f"a new appliance holds {files} under data/, not the two empty marks alone")
        self.checked_new_marks = True
        self.note("`init` marked CONTROL's inbox and archive, so retire runs on the new appliance as it is:")
        self.operator("control", "retire", want={"retired": 0, "kept": [], "ignored": 0})

    def unmark_for_retire(self):
        """Leaves the two directories as an appliance has them that was made
        before `init` marked them."""
        for mark in definition.RETIRE_MARKS:
            self.path(mark).unlink(missing_ok=True)

    def mark_for_retire(self):
        """What README.md has a person do once on an appliance made before `init`
        marked the two directories."""
        for mark in definition.RETIRE_MARKS:
            self.path(mark).touch(mode=0o600, exist_ok=False)
            self.note(f"A PERSON'S PART: touch data/{mark}")

    def retire_inbox(self, listed, reconciled):
        """`control retire`: refused while the two directories are not marked,
        and once they are it moves what `import` took into the archive. It
        records no receipt and changes nothing CONTROL shows."""
        self.say("--- CONTROL retire: what import took leaves the inbox for the archive")
        status = control_transfers(listed, reconciled)
        inbox, archive, state = (self.path(f"control-{d}") for d in ("inbox", "archive", "state"))
        self.unmark_for_retire()
        batches, recorded = tree(inbox), tree(state)
        require(batches, "the inbox holds nothing to retire")
        self.note("Without the marks, as on an appliance made earlier, retire refuses and changes nothing:")
        self.operator("control", "retire", status=REFUSED, want={"code": "STATE_UNAVAILABLE"})
        require((tree(inbox), tree(archive), tree(state)) == (batches, [], recorded),
                "a refused retire changed something")
        self.mark_for_retire()
        self.operator("control", "retire", want={"retired": len(batches), "kept": [], "ignored": 0})
        mark = hashlib.sha256(b"").hexdigest()
        require(tree(inbox) == [(".retire-inbox", mark)], f"the inbox holds {tree(inbox)}")
        require(tree(archive) == sorted([(".retire-archive", mark), *batches]),
                "the archive does not hold what the inbox held")
        require(tree(state) == recorded, "retire changed CONTROL's state")
        self.control_status(status)


def clean_up(name, root):
    """Removes the containers and networks that carry this run's label or name,
    and its directory. Returns what could not be removed."""
    left = []

    def containers():
        return definition.podman("ps", "--all", "--quiet", "--filter",
                                 f"label={definition.LABEL}={name}").stdout.decode().split()

    try:
        found = containers()
        if found:
            # Judged by what is left, not by the exit status: see Demo.stop.
            definition.podman("rm", "--force", "--ignore", "--time", "10", *found, check=False)
            left += [f"container {one}" for one in containers()]
        for side in definition.SIDES:
            network = f"{name}-{side}"
            if definition.network_exists(network):
                definition.inspect_network(name, network)
                definition.podman("network", "rm", network)
    except definition.Refused as exc:
        left.append(str(exc))
    try:
        shutil.rmtree(root)
    except OSError as exc:
        left.append(f"{root}: {exc}")
    return left


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter,
                                     allow_abbrev=False)
    parser.add_argument("--module-cache", default=definition.default_module_cache())
    args = parser.parse_args(argv)

    def interrupted(signum, _frame):
        for one in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
            signal.signal(one, signal.SIG_IGN)
        raise Interrupted(signum)

    for one in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        signal.signal(one, interrupted)

    name = f"stp-demo-{secrets.token_hex(4)}"
    root = pathlib.Path(tempfile.mkdtemp(prefix=f"{name}-")).resolve()
    demo = None
    status = 2
    try:
        print(f"Preparation: build the images and make a new appliance, {name}.", flush=True)
        definition.build(root, args.module_cache, demo=True)
        demo = Demo(definition.init(root, name), say=lambda text: print(text, flush=True))
        demo.retire_when_new()
        demo.run()
        status = 0
    except (Failed, KeyError) as exc:
        status = 1
        print(f"demonstration FAILED: {exc!r}", file=sys.stderr)
        for log in sorted(root.glob("*.log")):
            print(f"--- {log.name}\n{log.read_bytes()[-4000:].decode(errors='replace')}", file=sys.stderr)
    except (definition.Refused, OSError) as exc:
        print(f"demonstration could not run: {exc}", file=sys.stderr)
    except Interrupted:
        status = 130
    finally:
        left = clean_up(name, root)
        for process in (demo.running.values() if demo else ()):
            try:
                process.wait(timeout=60)
            except subprocess.TimeoutExpired:
                process.kill()
        for problem in left:
            print(f"could not clean up: {problem}", file=sys.stderr)
        if left and status == 0:
            status = 2
    return status


if __name__ == "__main__":
    sys.exit(main())
