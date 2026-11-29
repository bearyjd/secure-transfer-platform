# Local bench

The first slice of the virtual test environment: the real `clapet-sim`, built
from `clapet/`, and a container for each of four appliance roles, on one host.
The cloud side is in [../digitalocean/](../digitalocean/README.md).

```sh
python3 deploy/virtual/bench.py                      # build, check, clean up
python3 deploy/virtual/bench.py --negative-control   # the checks fail when wired wrong
python3 deploy/virtual/bench.py --fault NAME         # one wrong wiring; see --help
```

Needs Linux, rootless podman and Python 3.11 or newer. Exit status: 0 passed,
1 a check failed, 2 the bench could not run or could not clean up, 130
interrupted.

## What runs

| Container | Spools mounted | Network |
| --- | --- | --- |
| clapet (`clapet-sim`) | source, high, low | none |
| control | none | none |
| source | source | none |
| high-gateway | high | none |
| low-gateway | low | none |

There are no platform services yet. The four appliance containers run a small
stand-in ([appliance.py](appliance.py)) that only does what the bench asks.
Control and the gateways have no network because there is nothing for them to
reach; that changes when receivers exist.

All containers run as the same unprivileged user with a read-only root file
system and no capabilities. What separates them here is which volumes are
mounted. Separate users and file permissions per role come with the services.

## What is checked

| Check ids | Claim |
| --- | --- |
| `network.*` | source and clapet have only the loopback interface |
| `visibility.*`, `mounts.clapet` | each container mounts its own spools and no others; a marker file per spool is searched for through the whole file system |
| `route.*` | a file submitted on route-high is released to the HIGH egress spool only, byte-identical; the same for low |
| `reject.*` | an empty file, a file one byte over the limit and three kinds of bad name are rejected and reach neither egress spool |
| `failclosed.*` | with the HIGH flow directory renamed away, or not writable, the submission fails and nothing appears on LOW |
| `audit.*` | clapet's audit stream shows each release on the intended side and no lost records |

The bench waits for events by reading clapet's audit stream with a deadline
(`--deadline`, 60 seconds per record). It does not sleep or retry. "Released to
the egress spool" is all a release means: it says nothing about arrival at a
receiver.

An absence on one side is concluded only after a later file, sent after the one
in question, has been released on that side.

## Negative control

`--negative-control` first requires a correctly wired run to pass, then runs
nine wrong wirings (a spool mounted where it does not belong, the two egress
spools swapped, source or clapet given a network) and requires each to fail
exactly the checks it should, no more and no fewer. The network used is
created with `--internal`, so it has no route out. Podman can report an error
from network teardown although the object is gone, so the bench judges removal
by listing what is left.

The `failclosed.high-missing` and `failclosed.high-unwritable` checks exercise
the stand-in submitter and clapet. They say nothing about the future SOURCE
service, which needs its own tests.

## Cleaning up

Every container, volume and network carries the label `stp.bench.run=<run id>`,
with a new run id each time. At the end, on failure and on SIGINT, SIGTERM or
SIGHUP, the bench removes what carries its own id and nothing else. SIGKILL or
a power cut leaves them; find them with:

```sh
podman ps --all --filter label=stp.bench.run
podman volume ls --filter label=stp.bench.run
podman network ls --filter label=stp.bench.run
```

Built images (`localhost/stp-bench/*` and their layers) are kept as a cache.

A signal during an image build is held until that build finishes, because
podman leaves a working container behind when a build is cut short. A second
signal stops at once; look at `podman ps --all --external` afterwards.

## Network use

Building the images uses the network: the base images are pulled, and clapet's
`Containerfile` installs packages and then runs clapet's own tests in the same
build. The appliance base image is pinned by digest; the base image and
packages in `clapet/Containerfile` are not. No container the bench starts has a
route to any network. Compare the open decision D-31.

## Limits

One host and one kernel: this is deployment profile A. See
`clapet/docs/ASSURANCE.md` for what that does and does not protect, and
[the cloud README](../digitalocean/README.md#what-this-cannot-show) for what
the environment as a whole cannot show.
