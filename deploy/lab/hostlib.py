"""The machine a lab run happens on: this one (LocalHost) or another by ssh
(SshHost). Every command is an argv list. SshHost quotes it for the remote
shell; nothing builds a shell line out of a value by hand.

LostContact means that nothing is known about what the command did: it did not
end within its time limit, or ssh itself failed. ssh also answers 255 when the
remote command was killed or exited 255; that is taken as lost contact too.
"""
import json
import os
import pathlib
import re
import resource
import shlex
import shutil
import signal
import subprocess
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
OUTPUT_LIMIT = 4 << 20
PROBE_TIMEOUT = 120
# A remote path: relative to the login's home, or absolute. No character a
# shell treats specially, and nothing that reads as an option.
PATH = re.compile(r"(?!-)[A-Za-z0-9._/-]{1,400}")
ADDRESS = re.compile(r"(?!-)[A-Za-z0-9._:-]{1,253}")
USER = re.compile(r"[a-z_][a-z0-9_-]{0,31}")
ENV_NAME = re.compile(r"[A-Z_][A-Z0-9_]{0,63}")


class HostError(Exception):
    """A command on the host failed."""


class LostContact(HostError):
    """It is not known what the host did."""


def safe_path(path):
    if not isinstance(path, str) or not PATH.fullmatch(path) or ".." in path.split("/"):
        raise HostError(f"not a path the runner uses: {path!r}")
    return path


class Host:
    """run(), put(), get(), and from them facts() and counters()."""

    # How long a command that overran is given to clean up before it is killed.
    grace = 5

    def run(self, argv, *, timeout, env=None, input=None):
        """Returns (exit status, standard output, standard error)."""
        raise NotImplementedError

    def put(self, local, remote, *, timeout):
        raise NotImplementedError

    def get(self, remote, local, *, timeout, limit=OUTPUT_LIMIT):
        raise NotImplementedError

    def facts(self, workdir):
        return self._probe("facts", workdir)

    def counters(self, workdir):
        return self._probe("counters", workdir)

    def _probe(self, what, workdir):
        status, output, errors = self.run(
            ["python3", "-I", "-B", "-", what, safe_path(workdir)],
            timeout=PROBE_TIMEOUT, input=(HERE / "probe.py").read_bytes())
        if status != 0:
            raise HostError(f"{what}: exit status {status}: {tail(errors)}")
        try:
            value = json.loads(output)
        except (ValueError, RecursionError) as exc:
            raise HostError(f"{what}: not JSON") from exc
        if not isinstance(value, dict):
            raise HostError(f"{what}: not an object")
        return value

    def _execute(self, argv, *, timeout, stdin=b"", limit=OUTPUT_LIMIT, **popen):
        """Runs a local process under a time limit. stdin is bytes or a file's
        path. Output goes to files, so that a process that left a child behind
        cannot keep this one waiting."""
        with tempfile.TemporaryFile() as given, tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
            if isinstance(stdin, pathlib.Path):
                with open(stdin, "rb") as source:
                    shutil.copyfileobj(source, given)
            else:
                given.write(stdin)
            given.seek(0)
            try:
                process = subprocess.Popen(argv, stdin=given, stdout=out, stderr=err,
                                           start_new_session=True, **popen)
            except OSError as exc:
                raise HostError(f"cannot run {argv[0]}: {exc}") from exc
            try:
                status = process.wait(timeout=timeout)
            except subprocess.TimeoutExpired as exc:
                self._end(process)
                raise LostContact(f"no end within {timeout} s") from exc
            except BaseException:
                self._end(process)
                raise
            out.seek(0)
            err.seek(0)
            output, errors = out.read(limit + 1), err.read(OUTPUT_LIMIT)
        if len(output) > limit:
            raise HostError(f"more than {limit} bytes of output")
        return status, output, errors

    def _end(self, process):
        for one in (signal.SIGTERM, signal.SIGKILL):
            try:
                os.killpg(process.pid, one)
            except ProcessLookupError:
                pass
            try:
                process.wait(timeout=self.grace)
                break
            except subprocess.TimeoutExpired:
                continue
        # What is left of the group, if its first process went and others stayed.
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass


class LocalHost(Host):
    """This machine. A relative path is under home, as it is over ssh."""

    grace = 120

    def __init__(self, home=None):
        self.home = pathlib.Path(home) if home is not None else pathlib.Path.home()

    def _path(self, path):
        return self.home / safe_path(path)

    def run(self, argv, *, timeout, env=None, input=None):
        return self._execute(list(argv), timeout=timeout, stdin=input or b"", cwd=self.home,
                             env={**os.environ, **(env or {})})

    def put(self, local, remote, *, timeout):
        target = self._path(remote)
        try:
            target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            shutil.copyfile(local, target)
        except OSError as exc:
            raise HostError(f"put {remote}: {exc}") from exc

    def get(self, remote, local, *, timeout, limit=OUTPUT_LIMIT):
        try:
            with open(self._path(remote), "rb") as source:
                data = source.read(limit + 1)
            if len(data) > limit:
                raise HostError(f"get {remote}: more than {limit} bytes")
            pathlib.Path(local).write_bytes(data)
        except OSError as exc:
            raise HostError(f"get {remote}: {exc}") from exc


class SshHost(Host):
    """Another machine, by the system's ssh. It takes no user or system ssh
    configuration, asks nothing, and accepts only a host key that the given
    known_hosts file holds."""

    def __init__(self, user, address, key, known_hosts, port=22, ssh="ssh"):
        if not USER.fullmatch(user) or not ADDRESS.fullmatch(address):
            raise HostError(f"not a user and address: {user!r} {address!r}")
        if type(port) is not int or not 1 <= port <= 65535:
            raise HostError(f"not a port: {port!r}")
        key, known_hosts = str(key), str(known_hosts)
        for path in (key, known_hosts):
            # ssh splits and expands an option's value.
            if any(c in path for c in " \t\r\n\"'%$") or path.startswith("-"):
                raise HostError(f"ssh cannot be given this path: {path!r}")
        self.user, self.address, self.port = user, address, port
        self.key, self.known_hosts, self.ssh = key, known_hosts, ssh

    def argv(self, command):
        options = ["BatchMode=yes", "StrictHostKeyChecking=yes", f"UserKnownHostsFile={self.known_hosts}",
                   "GlobalKnownHostsFile=/dev/null", "UpdateHostKeys=no", "IdentitiesOnly=yes",
                   "ForwardAgent=no", "ClearAllForwardings=yes", "ControlMaster=no", "ControlPath=none",
                   "ConnectTimeout=15", "ServerAliveInterval=15", "ServerAliveCountMax=3"]
        argv = [self.ssh, "-F", "/dev/null", "-T", "-i", self.key, "-p", str(self.port), "-l", self.user]
        for option in options:
            argv += ["-o", option]
        return argv + ["--", self.address, command]

    def _ssh(self, command, *, timeout, stdin=b"", limit=OUTPUT_LIMIT):
        def bounded():
            # ssh writes only its two output files here.
            resource.setrlimit(resource.RLIMIT_FSIZE, (4 * OUTPUT_LIMIT, 4 * OUTPUT_LIMIT))

        status, output, errors = self._execute(self.argv(command), timeout=timeout, stdin=stdin,
                                               limit=limit, preexec_fn=bounded)
        if status == 255 or status < 0:
            raise LostContact(f"ssh: exit status {status}: {tail(errors)}")
        return status, output, errors

    def run(self, argv, *, timeout, env=None, input=None):
        words = list(argv)
        if env:
            if not all(ENV_NAME.fullmatch(name) for name in env):
                raise HostError(f"not environment names: {sorted(env)}")
            words = ["env", *(f"{name}={value}" for name, value in sorted(env.items())), *words]
        return self._ssh(shlex.join(words), timeout=timeout, stdin=input or b"")

    def put(self, local, remote, *, timeout):
        path = safe_path(remote)
        folder = shlex.quote(os.path.dirname(path) or ".")
        # The file is copied through a temporary one, so no limit of this side
        # applies to what is sent.
        command = f"umask 077 && mkdir -p -- {folder} && cat > {shlex.quote(path)}"
        status, _, errors = self._execute(self.argv(command), timeout=timeout, stdin=pathlib.Path(local))
        if status == 255 or status < 0:
            raise LostContact(f"put {remote}: ssh: exit status {status}: {tail(errors)}")
        if status != 0:
            raise HostError(f"put {remote}: exit status {status}: {tail(errors)}")

    def get(self, remote, local, *, timeout, limit=OUTPUT_LIMIT):
        command = shlex.join(["head", "-c", str(limit + 1), "--", safe_path(remote)])
        status, output, errors = self._ssh(command, timeout=timeout, limit=limit)
        if status != 0:
            raise HostError(f"get {remote}: exit status {status}: {tail(errors)}")
        pathlib.Path(local).write_bytes(output)


def tail(data, size=1500):
    return data[-size:].decode(errors="replace")
