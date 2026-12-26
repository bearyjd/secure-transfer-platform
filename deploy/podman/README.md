# Single-host appliance

Every service and `clapet-sim` as a container of its own, on one machine, with
rootless podman (docs/ARCHITECTURE.md, deployment A). It is for development,
with synthetic keys and synthetic data only. Choices made here that nobody has
decided yet are in [docs/requests/T-120.md](../../docs/requests/T-120.md).

Needs Linux, rootless podman 5, Python 3.11 or newer, and `make` for the Go
modules. The kernel must be 5.19 or later with Landlock switched on: without it
`clapet-sim` does not start and its image does not build. The only image pulled is the toolchain's base, pinned by digest.
A host of a [topology](#roles-on-more-than-one-host) that runs a gateway,
promotion or CONTROL's sync may also need `nft` (the `nftables` package).

**Docker: probable, not guaranteed.** Rootless podman 5 is the requirement and
the one engine this has been run on. Docker has not been tested with any of it,
and nothing here promises it. The images are ordinary OCI images, each holding
one static program and two text files, so another engine will probably run them. `appliance.py`
and `demo.py` will not run on Docker as they are: they call `podman` by name and
pass options of podman's own (`--userns=keep-id`, `--replace`,
`--read-only-tmpfs`, `--http-proxy`, an address given with `--network`, and
`--volume` and `--ignorefile` for the build).

One command also takes a topology file, so that a host runs some of the roles
and not the others: [Roles on more than one host](#roles-on-more-than-one-host).

How the keys and configuration files reach each container, who can read them,
and what a release in containers still lacks (rotation among it) is in
[KEYS-AND-CONFIG.md](KEYS-AND-CONFIG.md). It is a design note and decides
nothing.

Each image holds its program, this project's [license](../../LICENSE) as
`/LICENSE` and the third-party [notices](../../THIRD-PARTY-NOTICES.md) as
`/THIRD-PARTY-NOTICES.md`. No person has reviewed the notices, and they claim no
legal sufficiency: a person reads them before any image is distributed.
`tests/test_notices.py` fails when a module in `go.mod` or the version of the
toolchain is not in them; the notices are then updated from the new sources.

## Try it

```sh
make dev-deps                          # fills the module cache the build reads
python3 -I -B deploy/podman/demo.py    # the milestone demonstration, in containers
```

The demonstration builds the images, makes an appliance under `TMPDIR`, runs the
sixteen steps, then the retrieval below for three collected packages (one HIGH,
and the LOW one at each drop) and a changed export that the opener refuses, then
both rejection cases, and removes its containers, networks and directory. Exit
status 0 passed, 1 failed, 2 could not run or could not clean up.
After the milestone it also runs what a person does later: a LOW transfer sent
under a copy of SOURCE's policy that does not mark it promotable, one
`source retry`, and `control retire` on what `control import` took: refused
once the demonstration has taken away the marks `init` made, then run with marks
it makes again as a person would. `retire` also runs once on the new appliance,
before the transfers.
It is not part of `make verify` or CI, which start no containers of this kind.

## Make an appliance

```sh
A="python3 -I -B deploy/podman/appliance.py"
ROOT=$HOME/stp-appliance               # no spaces, ':' ',' '%' or '$'
$A build --root $ROOT
$A init  --root $ROOT --name stp-dev1
```

`init` makes two networks, new signing keys with `transferctl dev init`, new
certificates, one configuration directory for each role (CONTROL and SOURCE have
several, one for each set of files their commands read) and the data
directories, with the two empty marks that `control retire` needs. It overwrites
nothing. The recipient private keys are not kept,
so nothing packaged by this appliance can be decrypted, unless it was built with
`build --demo`: then they are kept in `$ROOT/recipients` for `open`, below. The certificates are valid
for 30 days; there is no renewal, and after that every connection is refused.

To start the services with systemd, see
[../systemd/README.md](../systemd/README.md). To start one by hand:

```sh
$A run --root $ROOT clapet             # stays in the foreground
$A run --root $ROOT drop-high          # likewise drop-low
$A run --root $ROOT gateway-high       # one run; likewise gateway-low, promotion
$A run --root $ROOT control-sync       # one run; leaves receipts in CONTROL's inbox
$A control --root $ROOT import         # takes them into CONTROL's state; status shows them after this
```

## Use it

Paths after `control` and `source` are paths inside their containers.

| Inside | On the host, under `$ROOT/data` | Who |
| --- | --- | --- |
| `/exchange` | `control-exchange` | CONTROL: five Ws in, authorizations and labels out |
| `/inbox` | `source-inbox` | SOURCE reads the scanned authorization |
| `/ingest` | `ingest` | SOURCE reads the file to send |

```sh
$A control --root $ROOT issue --route LOW --valid-for 3600 \
    --provenance /exchange/provenance.json --out /exchange/one.auth
# Carry the authorization to SOURCE. No printer or scanner is part of this.
cp $ROOT/data/control-exchange/one.auth $ROOT/data/source-inbox/
$A source --root $ROOT send --authorization /inbox/one.auth --item sample.bin
$A run --root $ROOT control-sync
$A control --root $ROOT import
$A control --root $ROOT status
```

SOURCE's `status` and CONTROL's `status` say what was submitted and what a valid
signed receipt shows. Only the latter shows that a transfer was collected.

A LOW transfer that SOURCE's policy does not mark promotable stays
AWAITING_RECEIPT at CONTROL, although LOW-DROP collects it and signs a receipt:
`control-sync` asks HIGH-DROP alone (`docs/ARCHITECTURE.md`), so no program
brings that receipt to CONTROL.

`$A source --root $ROOT retry --authorization /inbox/one.auth` writes the first
package into its flow again, within the policy's `max_attempts`. It submits the
package and shows nothing of what arrives: `clapet-sim` releases a transfer id
once while it runs.
`control-sync` only fetches receipts: it leaves them in an inbox, and `status`
shows nothing of them until `control import` has verified them and taken them
into CONTROL's state. Run `import` after each `control-sync`; it has no network
and no signing key, and says what it took and what it refused.

## Take a package out and open it

A person takes one collected package and its receipt out of a drop, and opens
them where a recipient key is kept (docs/ACCEPTANCE.md sections 12 and 13,
provisional, docs/requests/T-150.md). Needs `build --demo`, which builds the
opener's image and makes `init` keep the synthetic recipient keys.

```sh
$A export --root $ROOT high <transfer-id>     # writes data/export/high-<transfer-id>
$A open   --root $ROOT high high-<transfer-id>   # writes data/opened/high-<transfer-id>
```

`export` runs `receiver export` with the drop's appliance file and its state
read-only, no network, no signing seed and no key. `open` runs the offline
opener with no network. It is given the drop's appliance file, CONTROL's, one
recipient key (the one of the drop's own side, `$ROOT/recipients/<side>-recipient-01.identity`)
and the one export, read-only, and writes `content` and `authorization.cose`
under `data/opened/NAME`, only after every check has passed. No service, no
other operator command and no container with a network is given a recipient key,
and the demonstration checks that no other file of the appliance holds one. A
person carries an export from one directory to the other; no program does.

Opening shows that the package was made by SOURCE and collected by that drop.
It is not a receipt and sends nothing to CONTROL: only a valid signed receipt
shows that a drop collected a transfer. On this host `$ROOT/recipients` and the
drops' state are under one account, which is all that separates them.

## What each container is given

`appliance.py` is the one definition; `tests/` holds it to this table. Paths are
under `$ROOT`. All run with a read-only root file system, no capabilities, no
new privileges, no published port, and as one unprivileged user. This is one
host with every role; what differs on a host of a topology is under
[Roles on more than one host](#roles-on-more-than-one-host).

| Container | Network | Directories (`ro`: read only) |
| --- | --- | --- |
| `clapet` | none | `data/cds-ingress`, `data/high-side/spool`, `data/low-side/spool` |
| `source send` | none | `config/source-send` ro, `data/source-state`, `data/cds-ingress`, `data/ingest` ro, `data/source-inbox` ro |
| `source retry` | none | `config/source-retry` ro, `data/source-state`, `data/cds-ingress`, `data/source-inbox` ro |
| `source status` | none | `config/source` ro, `data/source-state`, `data/cds-ingress` |
| `control issue` | none | `config/control-issue` ro, `data/control-state`, `data/control-exchange` |
| `control label` | none | `config/control` ro, `data/control-state` ro, `data/control-exchange` |
| `control status` | none | `config/control` ro, `data/control-state` ro |
| `control import` | none | `config/control` ro, `data/control-state`, `data/control-inbox` ro; memory limit 1 GiB, no swap |
| `control retire` | none | `config/control` ro, `data/control-state` ro, `data/control-inbox`, `data/control-archive`; memory limit 1 GiB, no swap |
| `export` | none | `config/drop-{high,low}/appliance` ro (the file alone), `data/drop-{high,low}/state` ro, `data/export` |
| `open` | none | `config/drop-{high,low}/appliance` ro, `config/control/appliance` ro (the files alone), one file of `recipients` ro, one directory of `data/export` ro, `data/opened` |
| `control-sync` | high | `config/control-sync` ro, `data/control-state` ro, `data/control-inbox` over `/state/receipts` |
| `gateway-high` | high | `config/gateway-high` ro, `data/high-side` |
| `gateway-low` | low | `config/gateway-low` ro, `data/low-side` |
| `drop-high` | high, fixed address | `config/drop-high` ro, `data/drop-high` |
| `drop-low` | low, fixed address | `config/drop-low` ro, `data/drop-low` |
| `promotion` | high | `config/promotion` ro, `data/drop-low/outbox` ro, `data/promotion` |

Each container has a fixed name, so one command of `source` and one of `control`
run at a time (`run control-sync` has a name of its own). A second one is refused
with exit status 2 while the first runs; give it again when that has ended. A
container that is not running, as a power cut leaves it, is removed first. Of two
commands started at the same moment, either may fail with podman's own error (125
or 126) instead: its program did not run, so give it again.

Of CONTROL's and SOURCE's files, a signing seed is in `config/control-issue` and
`config/source-send` alone, and CONTROL's TLS key at HIGH-DROP in
`config/control-sync` alone. A role's directory holds only what its command
reads. `init` has `transferctl` check each role's appliance file, seed and
policy, and mounts those files only, no TLS key.

### What the networked part of CONTROL can write

`control-sync` has a network and a TLS key, so it is the part of CONTROL most
exposed. It is given CONTROL's state read-only, with `data/control-inbox`
mounted over the state's `receipts` directory, which is the one place it
writes. Only `control issue` and `control import` write the state that `status`
shows, and neither has a network. A compromised `control-sync` therefore cannot
remove or repackage what CONTROL has recorded; what it leaves in the inbox is
checked by `import` as `sync` checks it, entry by entry
([../../docs/requests/F1.md](../../docs/requests/F1.md), provisional).

This does not stop it from withholding a receipt before `import`, from filling
the inbox with junk (which stops later `control-sync` runs until a person
removes the junk; `control retire`, below, moves only what `import` took) or
from filling the disk. An appliance made before this change has none of the new
directories, and `appliance.py` refuses to run until they are there:

```sh
mkdir -m 700 $ROOT/data/control-inbox $ROOT/data/control-state/issued \
    $ROOT/data/control-state/receipts
```

(Records that `sync` already wrote into `control-state/receipts` stay where they
are and are part of CONTROL's state.)

An appliance made before `control retire` lacks its archive, and is refused in
the same way until it is there:

```sh
mkdir -m 700 $ROOT/data/control-archive
```

### Marking the inbox and the archive

`control retire` removes only from a directory marked as an inbox, and writes
only to one marked as an archive (`docs/ACCEPTANCE.md` section 9.6,
provisional). `init` makes both marks, as empty files, so a new appliance needs
no step here. On an appliance made before `init` did so, a person makes them,
once, before the first `retire`:

```sh
touch $ROOT/data/control-inbox/.retire-inbox
touch $ROOT/data/control-archive/.retire-archive
```

Without them `retire` answers `STATE_UNAVAILABLE` and changes nothing. Never mark
anything under `data/control-state`: a marked ledger of receipts would pass as
an inbox, and `retire` could empty it.

### Emptying CONTROL's inbox

`control import` reads at most 256 entries of the inbox in one run, in the order
of their names, which are the SHA-256 of what they hold and so say nothing of
age. It refuses the first entry past that with `INBOX_LIMIT` and exit status 3,
and takes nothing from it or from any entry after it. A transfer whose receipt
is in one of those stays AWAITING_RECEIPT, and `status` does not say why.
`control-sync` leaves one entry in each run that brings a receipt the inbox does
not hold yet. So the inbox must be emptied before it holds 256 entries, best at
200 (`ls $ROOT/data/control-inbox | wc -l`). The limit is `docs/ACCEPTANCE.md`
section 9.4's and is not changed here.

`control retire` (`docs/ACCEPTANCE.md` section 9.6, provisional) does the
emptying: it moves each entry that `import` took out of `data/control-inbox`
into `data/control-archive` and prints how many. A person runs it. No unit
runs it, and `control-sync` cannot: it is given no archive and its program
removes nothing. The demonstration runs it on the new appliance and again after
its transfers. Never remove the inbox itself, never the directory: it is the
mount point of the networked container.
Leave `.retire-inbox` in it. A compromised `control-sync` can remove that mark,
which only makes `retire` refuse.

```sh
# No control-sync is running (no unit starts it).
$A control --root $ROOT import         # take what can be taken first
$A control --root $ROOT retire         # {"retired":N,"kept":[...],"ignored":N}
$A run --root $ROOT control-sync
$A control --root $ROOT import
$A control --root $ROOT status
```

`retire` has no network, reads CONTROL's state without writing it, and moves an
entry only where the state already holds every receipt in it. It writes the
entry to the archive first and removes it from the inbox after, so a run that is
stopped loses nothing, and running it again finishes. Exit status 0 means that
nothing but its mark and unfinished writes (names that start with a dot) is left
in the inbox. A second `retire` while one runs is a fault (exit status 1) that
changes nothing. Exit status 3 means that entries were kept, each listed in `kept` by its
position in the order of the names, with a code:

| Code | The entry | What to do |
| --- | --- | --- |
| `NOT_IMPORTED` | A batch with a receipt that the state does not hold | Run `import`, then `retire` again. If `import` refuses it, it stays |
| `INBOX_LIMIT` | The first entry after the 256 that one run reads | Run `retire` again |
| `ENTRY_NOT_REGULAR`, `ENTRY_NAME`, `ENTRY_TOO_LARGE`, `ENTRY_DIGEST`, `ENTRY_MALFORMED` | Not a batch | `retire` never moves it. A person removes it, after looking at why it is there |
| `ARCHIVE_CONFLICT` | The archive has something else under the entry's name | Look at both files; `retire` replaces nothing |

What `import` took stays taken: CONTROL's state does not need the entries, and
nothing reads the archive as evidence. What this does not do:

- It removes no junk. An entry that `import` refuses stays until a person
  removes it, and can still crowd good entries out of the 256.
- It does not show that a receipt is missing.
- Nothing prunes the archive. HIGH-DROP serves its whole history of receipts to
  every `control-sync` run, and `sync` leaves in the inbox what the inbox does
  not hold, so the first run after a `retire` writes all of it again as one
  entry. `import` takes from it only what it does not hold yet, and the next
  `retire` moves it. Each round of the steps above therefore adds one copy of
  the receipts served to `data/control-archive`, which is on the same disk as
  everything else (retention is D-26, open).
- It was not tried while a `control-sync` or an `import` was running. Run it
  when neither is.

`high` and `low` are two podman `--internal` networks without name resolution.
A gateway and its spool share one mount because it moves packages by renaming.

## Roles on more than one host

**PROVISIONAL, and synthetic data only.** The contract is
[docs/MULTIHOST.md](../../docs/MULTIHOST.md); choices made here that nobody has
confirmed are in [docs/requests/T-263.md](../../docs/requests/T-263.md). It has
been run with three roots on one machine, with each client connecting to the
drop container's own address. It has not been run on two machines, and no program
of this repository has connected to a drop through the drop's published port.

A topology file says which host runs which role. One that gives no `drops` is
one host with every role, and nothing above changes:

```sh
$A init --root $ROOT --topology schemas/topology/single-host.json --host local
```

With `drops`, keys are made once, on a machine a person chooses, and each host
is given its own part of them. `deploy/hosts/examples/three-hosts.json` is an
example with documentation addresses; a real file holds the addresses of the
machines. On the provisioning machine, from the repository's root:

```sh
T=topology.json                        # the file of this deployment
$A build --root $HOME/stp-provision
go run ./deploy/hosts/certs make --topology $T --out $HOME/stp-bundles
$A provision --root $HOME/stp-provision --topology $T --bundles $HOME/stp-bundles
```

`certs make` makes the certificates and one bundle for each host, and prints
the SHA-256 of each bundle's `pins.json`. It is a Go program: where the machine
has no Go, build it in the image the Containerfile pins. `provision` adds to
each bundle the appliance records, signing seeds and release policy of that
host's directories, and removes the directory that held all of them.
`--max-package-size` is given to `provision`, not to `init`.

A person carries each bundle to its host, by removable media or over a session
the person has already authenticated. No program here sends or fetches it. On
that host:

```sh
$A build --root $ROOT
$A init  --root $ROOT --topology $T --host high-drop-example --bundle <the bundle>
```

Install `nftables` first on a host that has a client of a drop: the one with the
gateways and CONTROL, and LOW-DROP's, for promotion. Their networks are routed
(below), and podman's network program may need `nft` for those. Debian 13 only
recommends the package, so an installation without recommended packages lacks
it. `init` starts one container on each routed network and refuses if podman
cannot. It looks once: if `nft` is removed later, the runs fail, the transfers
stay pending, and only that host's journal says why.

`init` refuses, and leaves nothing behind, unless the bundle was made from this
topology file, holds the directories of this host and in each its own files and
no other, and every pin matches `pins.json`. It makes no key and no
certificate. It prints the SHA-256 of `pins.json`: **compare it with what the
provisioning machine printed, over another path than the bundle took**. No
program can tell that this was done. Then remove the carried copy and the one
on the provisioning machine (removed, not wiped).

`run`, `control`, `source` and `export` are then as above. A service or command
of a role that is not this host's is refused, and so is every role whose pins
do not match, or a changed `topology.json` or `pins.json`. A changed
certificate, name or address means new bundles for every host.

What differs from one host with every role:

- The networks are podman networks named `<name>-<host>-<side>`, one for each
  drop side the host serves or connects to. A network is **routed**, not
  `--internal`, only where a client of a drop is on it: a gateway, promotion or
  CONTROL's sync. A network that holds a drop alone stays `--internal`, and the
  drop's port is published on it. So the transfer host has two routed networks,
  HIGH-DROP's host none, and LOW-DROP's host one (`high`, for promotion).
  **A container of a gateway, of promotion or of CONTROL's sync can reach
  whatever its host can reach**, not one drop only: the LOW gateway's container
  can reach HIGH-DROP's address and port at the level of the network. What
  stops it is its program (one URL), its keys (no HIGH key) and HIGH-DROP, which
  pins no certificate of it. A drop's container on an internal network reaches
  nothing outside its host. This is PROVISIONAL (docs/requests/T-263.md).
- A drop publishes one port, on the topology's `listen` address. **Whoever can
  reach that address can reach the port**; what it answers is still decided by
  pinned mutual TLS (docs/ACCEPTANCE.md section 5). No program here sets up a
  firewall.
- No container that has no network on one host is given one.
- A client connects to the drop's `peer` host and port. A client whose drop is
  on the same host would have to reach that host's own address from a rootless
  container, which has not been tried and may not work; the transfer then stays
  pending.
- No recipient key is kept, so `open` is refused and nothing collected can be
  decrypted.
- The units of [../systemd](../systemd/README.md) start every service of one
  host, so `render-systemd` refuses here.

A transfer is delivered only where a valid signed receipt shows it: `control
status` on CONTROL's host, after `control import`. Carrying an authorization
from CONTROL's host to SOURCE's is a person's part, as on one host.

## Limits

- One kernel and one host user. What separates the containers is which
  directories and which network each is given. Whoever controls that user, or
  breaks out of a container, reaches every key and every spool.
- `data/source-state` is SOURCE's only memory of the transfer ids it has used.
  Rebuilding the images keeps it. Removing `$ROOT`, or putting back an older
  copy, forgets, and nothing notices.
- Nothing removes old packages, quarantined files or receipts (D-26, open).
- CONTROL's state and its inbox are under one host user and one disk. A
  compromised `control-sync` cannot write the state, but nothing here limits the
  size of the inbox or of the archive, and nothing but a person's `control
  retire` can empty the inbox (see above: `import` stops reading at 256
  entries). Rolling the whole state back is not noticed.
- `clapet-sim` is the CDS here. This says nothing about a physical cross-domain
  device.

## Remove it

Stop the units, then `$A networks --root $ROOT remove`. The directory holds keys
and SOURCE's state, and is removed by hand.
