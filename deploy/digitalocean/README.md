# Virtual test environment on DigitalOcean

A stand-in for the physical hardware and the cloud appliances. Synthetic data
only. `test.sh` runs the local bench on it; `l4.sh` deploys the platform's
services on it and probes them ([L4 run](#l4-run)).

**A live run of the first slice passed on 2026-12-01** (the local bench, as
merged on `main` at `42c587e`) **and was destroyed. It was not an L4 run:
`l4.sh` has never been run against a cloud.** The OpenTofu definition is also
validated and tested with a mocked provider, the scripts and the reaper with
offline tests and stand-ins. Treat the first run of changed code as a test of
that code, and check the control panel afterwards.

## What this stands in for

| Droplet | Size | Stands in for | `up.sh`, `test.sh` (Ubuntu 24.04) | `l4.sh` (Debian 13) |
| --- | --- | --- | --- | --- |
| bench | s-8vcpu-16gb | CONTROL, SOURCE, clapet, HIGH-GATEWAY, LOW-GATEWAY, as containers on one kernel (profile A) | Runs the [local bench](../virtual/README.md) | Builds the images; runs those five |
| HIGH-DROP | s-2vcpu-4gb | The HIGH-DROP appliance | An empty host with its firewall | The receiver |
| LOW-DROP | s-2vcpu-4gb | The LOW-DROP appliance | An empty host with its firewall | The receiver and promotion |

Each droplet is in its own VPC with its own firewall; what is and is not
restricted is in [../../infrastructure/README.md](../../infrastructure/README.md).

## What this cannot show

- **Physical reverse communication (AT-23) and alternative network paths
  (AT-24).** Both are L6: people, on the real equipment.
- **Timing channels.** The bench's components share a host, its CPU caches and
  its scheduler. Nothing here limits or measures what leaks that way.
- **Raspberry Pi 5 hardware.** The droplets are x86-64 virtual machines. ARM64
  builds, boot, power, storage wear and thermals are not exercised.
- **Peripherals.** No label printer, scanner or touchscreen.
- **Cloud administrative separation.** One team and one token manage all three
  droplets (see TM-34 in the threat model).
- **Nothing here is L4 evidence yet.** No live L4 run has been made, and the
  probes of `l4.sh` are provisional: AT-20 and AT-21 stay unproven.

## Cost

At list price, billed per second while a droplet exists (at least 60 seconds
or 0.01 USD each; a month is capped at 672 hours):

| Droplet | Per month | Per hour |
| --- | ---: | ---: |
| bench, s-8vcpu-16gb | 96 USD | 0.14286 USD |
| HIGH-DROP, s-2vcpu-4gb | 24 USD | 0.03571 USD |
| LOW-DROP, s-2vcpu-4gb | 24 USD | 0.03571 USD |
| Total | 144 USD | 0.21429 USD |

Two hours is about 0.43 USD; the longest life of 8 hours about 1.71 USD.
Taxes and bandwidth beyond the allowance are not included. Check current
prices before relying on these.

- **Powered-off droplets still bill.** Only destroying them stops it.
- **A spend alert does not cap spending.** It sends a message.
- **The expiry destroys nothing by itself.** `down.sh`, a one-shot run or the
  reaper does, and the reaper is not scheduled yet.

## Setup, once

1. Create a **separate DigitalOcean team** used for nothing else. The reaper
   and the token then cannot reach anything you care about.
2. In that team, **create one VPC by hand in the region you will use**
   (`nyc3` unless you pass `--region`) and leave it there. DigitalOcean makes
   the first VPC of a region its default, and a default VPC cannot be deleted.
   The definition refuses to run in a region without one, so that no run's own
   VPC becomes the default. The scripts also use it to tell whose token they
   hold: see [Teardown](#teardown).
3. Set a spend alert for the team.
4. Create a **custom-scoped token** in that team, with a short expiry. The
   scopes below follow from what the definition and the reaper do; they have
   not been checked against a live run. The control panel may add read scopes
   that these depend on.

   | Resource | Scopes |
   | --- | --- |
   | Droplets | `droplet:create`, `droplet:read`, `droplet:delete` |
   | VPCs | `vpc:create`, `vpc:read`, `vpc:delete` |
   | Firewalls | `firewall:create`, `firewall:read`, `firewall:update`, `firewall:delete` |
   | SSH keys | `ssh_key:create`, `ssh_key:read`, `ssh_key:delete` |
   | Tags | `tag:create`, `tag:read`, `tag:delete` |
   | Lookups | `regions:read`, `sizes:read`, `image:read`, `snapshot:read`, `actions:read` |

   The reaper alone needs `droplet:read` and `droplet:delete`, with the read
   scopes that DigitalOcean's scope reference lists for them (the Lookups row),
   and `tag:read`.
5. Put it in the environment of the shell that runs the scripts, as
   `DIGITALOCEAN_TOKEN`. Do not write it into any file in the repository. One
   way that keeps it out of the shell history:

   ```sh
   read -rs DIGITALOCEAN_TOKEN && export DIGITALOCEAN_TOKEN
   ```

The machine that runs the scripts needs Linux, bash, podman, OpenSSH, git,
Python 3, GNU date and util-linux. OpenTofu runs from the image pinned in
`infrastructure/tofu-image.env`.

## Use

```sh
# Create, test, destroy. Teardown runs whether creation or the test failed.
deploy/digitalocean/test.sh --one-shot --ttl 2h \
    --operator-cidr 203.0.113.7/32 --confirm-create

# Or in steps.
deploy/digitalocean/up.sh --ttl 2h --operator-cidr 203.0.113.7/32 --confirm-create
deploy/digitalocean/test.sh   --run RUN_ID
deploy/digitalocean/down.sh   --run RUN_ID

deploy/digitalocean/status.sh                 # local runs and the environment's droplets
deploy/digitalocean/reap.sh                   # what has expired (deletes nothing)
deploy/digitalocean/reap.sh --apply           # delete it
```

Replace `203.0.113.7/32` (a documentation address) with your own public IPv4
address.

`up.sh` prints the hourly cost, then refuses without `--confirm-create`, a
`--ttl` between 15m and 8h, a token, and an `--operator-cidr` of /24 or
narrower. Before creating anything it reads the id of the region's default VPC,
and stops if it cannot. If creation fails part way, it destroys what was
created.

`test.sh` copies the committed tree (`git archive HEAD`; uncommitted changes
are left out) to the bench host and runs the bench and its negative control
there. With `--run` the environment stays up afterwards.

## L4 run

One command creates a run, deploys the platform on it, probes it and destroys it:

```sh
deploy/digitalocean/l4.sh --ttl 2h --operator-cidr 203.0.113.7/32 --confirm-create
```

It costs what the droplets cost while they exist. **It has never been run
against a cloud.** How long it takes is not known. What was chosen for it, and
has not been decided, is in
[../../docs/requests/T-130.md](../../docs/requests/T-130.md).

1. Creates the run as `up.sh` does, with Debian 13, whose podman is new enough
   for [../podman](../podman/README.md).
2. Installs podman on the three hosts, as root over SSH. On each drop host it
   makes the user `stp` and lets unprivileged processes listen on port 443.
3. Copies the committed tree. On the bench, `make dev-deps` and
   `appliance.py build` build the images; the drops' are copied to their hosts.
4. On the bench, `transferctl dev init` and the appliance's certificate script
   make new keys and certificates naming the drops' public addresses. Each
   drop's files go to its host, through the memory of the machine running the
   script, and are removed from the bench.
5. Sends one HIGH and one LOW transfer, the LOW one promoted, until signed HIGH
   receipts reconcile both in CONTROL: `control-sync` fetches them into the
   inbox, and CONTROL's offline `import` takes them into its state, which is
   what `status` reads. A person's part, carrying the
   authorization to SOURCE, is played by a file copy.
6. Probes ([l4/suite.py](l4/suite.py) holds the table):

| Group | What | Expected |
| --- | --- | --- |
| AT-20 | Reads of HIGH-DROP with no certificate and with the LOW gateway's, LOW management's and LOW-DROP's server certificates | Refused in the TLS handshake |
| AT-20 | The same reads with the promotion certificate | 403 `FORBIDDEN` |
| AT-21 | Writes, deletes and other requests with the first four | Refused in the TLS handshake |
| AT-21 | Writes, deletes and other requests with the promotion certificate, its one permitted request aside | 403 `FORBIDDEN` |
| AT-21 | The management identity's receipt lists before and after | Unchanged |
| firewall | LOW-DROP to HIGH-DROP:80, HIGH-DROP to LOW-DROP:443 | No answer, while LOW-DROP to HIGH-DROP:443 and bench to LOW-DROP:443 connect |

"Refused in the TLS handshake" means an alert about the client certificate from
a server that first passed the probe's own checks; TLS 1.3 sends it after the
client's side of the handshake has ended. Anything else, an unclear answer
included, fails the run. Before probing, the HIGH management identity must be
served receipts for both transfers.

The firewall rows try two inbound rules and no more. A blocked port shows
something about its target only if the source may send to it, and the three
hosts may send to TCP 53, 80 and 443 alone. **Who may reach port 22 of a host is
therefore not observed**: no probe from these hosts can tell an open rule there
from a closed one.

7. Destroys the run, whatever happened, then runs `leftovers.py`: it fails if a
   droplet, VPC, firewall, SSH key or node tag of the run is still listed, and
   deletes the run's two tags (`stp-run:`, `stp-expires:`) once nothing carries
   them. The tag `stp-env:NAME`, the default VPC and the local log file stay.
   Volumes, snapshots and reserved addresses are not looked at.

| Exit | Meaning |
| --- | --- |
| 0 | Every probe as expected and nothing of the run listed. It does not mark AT-20 or AT-21 as passing |
| 1 | An expectation was not observed, or the teardown or the look for leftovers failed |
| 2 | Refused, or the deployment could not be carried out |
| 129, 130, 143 | Stopped by a signal, after the teardown |

A failure of a creation or destroy step exits with that step's own status.
`down.sh` does not look for leftovers. It prints the `leftovers.py` command for
the run it destroyed: run that after using it, or look in the control panel.

## Runs, keys and host keys

Each run has a directory, `deploy/digitalocean/.runs/RUN_ID/`, gitignored and
readable by you only. It holds the OpenTofu state, a copy of the definition as
it was at creation, the id of the account's default VPC, and an SSH key pair and
host keys made for that run. It is removed after a successful destroy. Treat it
as secret, and do not delete it while the droplets exist (`git clean -x` would).

Next to it, `.runs/RUN_ID.log` keeps what the scripts and OpenTofu said while
creating and destroying. It stays after the destroy, and holds the droplets'
addresses and your operator range. The remote bench's output is not in it.

Host keys are checked from the first connection: each droplet's host key is
generated locally and installed by cloud-init, so `known_hosts` is written
before contact and checking is never relaxed. The cost of this is that the
private host key travels in the droplet's user data. Processes on that droplet
can read it from the metadata service, and it is kept in the run directory. It
is used for that run's test machine only.

## Teardown

A one-shot run destroys its droplets after success, failure, Ctrl-C, SIGTERM
or a closed terminal. Ctrl-C and these signals do not cut short a creation:
OpenTofu finishes first, so that it records what it made, and the teardown
follows. They do not stop a destroy either, whether automatic or by `down.sh`.

The output may be piped, for example to `tee`. If the reader or the terminal
goes away, the work goes on and `.runs/RUN_ID.log` has what was said. A reader
that stays open but stops reading, such as a paused pager, can hold a step up
until it reads again or is closed.

A destroy, by `down.sh` or at the end of a run:

1. starts only if the token can see the default VPC noted when the run was
   created. To another team's token every resource of the run looks absent, so a
   destroy would remove nothing, report success, and take the only local record
   with it;
2. needs no access to the OpenTofu registry, since the provider is already in
   the run directory. If it fails, `init` is run to repair the installation and
   the destroy is tried once more;
3. counts as done only if no droplet tagged `stp-run:RUN_ID` is listed
   afterwards. Otherwise the run directory is kept: run `down.sh` again.

## When teardown does not happen

Teardown cannot happen if the processes are killed with SIGKILL, or the machine
stops or loses its network. It fails if DigitalOcean refuses the destroy or
cannot be asked, or the token is for another team. After any of these, run
`status.sh`, then `down.sh --run RUN_ID` or `reap.sh --apply`, and look at the
control panel. If the default VPC noted for a run has since been deleted,
`down.sh` will keep refusing: remove what is left in the control panel, then
delete the run directory.

## The reaper

`reaper.py`, run by `reap.sh`. A dry run unless `--apply` is given.

It deletes a droplet only if the droplet carries `stp-env:NAME` for the chosen
environment **and** exactly one tag of the form
`stp-expires:YYYYMMDDTHHMMSSZ` naming a time in the past. A droplet of the
environment with a missing, malformed or second expiry tag is reported and kept.
If any page of the listing fails, nothing is deleted. It deletes droplets one
at a time by id, never by tag.

| Exit | Meaning |
| --- | --- |
| 0 | Done; in a dry run, possibly with droplets it would delete |
| 1 | Needs a person: a bad expiry, or a listing or deletion failed |
| 2 | Refused to start: no token, or a bad environment name |

**It does not clean up** VPCs, firewalls, tags, SSH keys, volumes, snapshots,
reserved addresses or local run directories. After reaping a run that has a run
directory, `down.sh --run RUN_ID` removes the rest of what that run created.
Without the directory, remove the leftovers (their names contain
`ENVIRONMENT-RUN_ID`) in the control panel. Droplets without the environment tag are never touched.

## Tests

```sh
podman unshare unshare --net \
    python3 -B -m unittest discover -s deploy/digitalocean/tests   # no network
infrastructure/check.sh                                            # definition
```

The first command runs the tests in a network namespace with nothing but
loopback; plain `python3 -B -m unittest ...` also works, since the tests use a
fake transport and stand-ins for podman, ssh and the account check. The probe
tests (`test_l4_probe.py`) also need Go with the modules of `make dev-deps`, and
openssl: they start the real receiver on the loopback interface.

`make verify`, and so the gate, runs the `test_l4_*.py` tests through
`definition_test.go`. It does not run the others or `infrastructure/check.sh`.

## Next slices

1. A virtual scanner: signed labels fed to SOURCE as scanner input.
2. A virtual printer: print jobs captured and decoded.
3. A virtual screen: the kiosk front ends in a headless browser.
4. Per-role users, outbound rules narrowed to the architecture's paths, and
   judged L4 tests of AT-20 and AT-21.
5. Fault injection (L5): kill, disk full, clock skew, partition.
6. The reaper scheduled in CI, with its own token limited to what it needs.
