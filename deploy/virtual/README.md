# Local bench

The first slice of the virtual test environment: the real `clapet-sim`, built
from `clapet/`, and a container for each of four appliance roles, on one host.
The cloud side is in [../digitalocean/](../digitalocean/README.md).

```sh
python3 deploy/virtual/bench.py                      # build, check, clean up
python3 deploy/virtual/bench.py --negative-control   # every check can fail
python3 deploy/virtual/bench.py --fault NAME         # one deliberate fault; see --help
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

The bench runs no platform service; [../podman/](../podman/README.md) does. The
four appliance containers run a small stand-in ([appliance.py](appliance.py))
that only does what the bench asks. Control and the gateways have no network
because the bench starts nothing for them to reach.

All containers run as the same unprivileged user with a read-only root file
system and no capabilities. What separates them here is which volumes are
mounted. The bench has no separate users or file permissions per role.

## What is checked

| Check ids | Claim |
| --- | --- |
| `network.*` | source and clapet have only the loopback interface |
| `visibility.*`, `mounts.clapet` | each container mounts its own spools and no others; a marker file per spool is searched for through the whole file system |
| `route.*` | a file submitted on route-high is released to the HIGH egress spool, byte-identical, and nothing of it is on the LOW one; the same for low |
| `reject.*` | an empty file, a file one byte over the limit and three kinds of bad name are rejected and reach neither egress spool |
| `failclosed.*` | with the HIGH flow directory renamed away, or not writable, the submission fails and nothing of it appears on LOW or stays in the source spool |
| `spools.nothing-else` | at the end each egress spool holds its marker, the files released to it, an empty `.partial/` and nothing else |
| `audit.*` | clapet's audit stream shows each release on the intended side and no lost records |

A check of what is on an egress spool compares the whole of it, hidden names,
subdirectories and the content of every file included.

The bench waits for events by reading clapet's audit stream with a deadline
(`--deadline`, 60 seconds per record). It does not sleep or retry. "Released to
the egress spool" is all a release means: it says nothing about arrival at a
receiver.

An absence on one side is concluded only after a later file, sent after the one
in question, has been released on that side.

clapet reports lost cells at most once a second. So the run ends with a file
paced to take longer than that, and one on the other side, before the audit
stream is judged. A loss during these last two transfers, or in about the second
before the end, may not be reported yet: `audit.no-loss` speaks for what came
before.

## Negative control

`--negative-control` first requires a correctly wired run to pass, then runs
fourteen deliberate faults and requires each to fail exactly the checks it
should, no more and no fewer. It also refuses to pass if any check is expected
to fail under none of them.

| Faults | What is wrong |
| --- | --- |
| ten wirings and networks | a spool mounted where it does not belong (control, source or a gateway), the two egress spools swapped, source or clapet given a network |
| `stray-file-on-low-egress` | a file is put in the LOW egress spool's `.partial/` |
| `submitter-falls-back-to-low` | the stand-in submitter uses route-low when route-high cannot be used |
| `refused-inputs-are-acceptable` | the bench submits acceptable files where it expects refusals |
| `loss-record-in-audit` | the bench adds a loss record to the audit stream |

The last two change what the bench itself does or reads. They show that those
checks react, not that clapet can be made to accept bad input or to lose cells.
The network used is created with `--internal`, so it has no route out. Podman
can report an error from network teardown although the object is gone, so the
bench judges removal by listing what is left.

The `failclosed.high-missing` and `failclosed.high-unwritable` checks exercise
the stand-in submitter and clapet. They say nothing about the SOURCE service,
which the bench does not run.

## Cleaning up

Every container, volume and network carries the label `stp.bench.run=<run id>`,
with a new run id each time. At the end, on failure and on SIGINT, SIGTERM or
SIGHUP, the bench removes what carries its own id, with the unnamed volumes of
those containers, and nothing else. SIGKILL or a power cut leaves them; find
them with:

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

## Tests

```sh
python3 -B -m unittest discover -s deploy/virtual/tests   # no containers run
```

They cover the egress spool comparison and what removal relies on. The gate does
not run them, or the bench.

## Limits

One host and one kernel: this is deployment profile A. See
`clapet/docs/ASSURANCE.md` for what that does and does not protect, and
[the cloud README](../digitalocean/README.md#what-this-cannot-show) for what
the environment as a whole cannot show.
