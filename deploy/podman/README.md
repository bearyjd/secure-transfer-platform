# Single-host appliance

Every service and `clapet-sim` as a container of its own, on one machine, with
rootless podman (docs/ARCHITECTURE.md, deployment A). It is for development,
with synthetic keys and synthetic data only. Choices made here that nobody has
decided yet are in [docs/requests/T-120.md](../../docs/requests/T-120.md).

Needs Linux, rootless podman 5, Python 3.11 or newer, and `make` for the Go
modules. The only image pulled is the toolchain's base, pinned by digest.

**Docker: probable, not guaranteed.** Rootless podman 5 is the requirement and
the one engine this has been run on. Docker has not been tested with any of it,
and nothing here promises it. The images are ordinary OCI images, each holding
one static program, so another engine will probably run them. `appliance.py`
and `demo.py` will not run on Docker as they are: they call `podman` by name and
pass options of podman's own (`--userns=keep-id`, `--replace`,
`--read-only-tmpfs`, `--http-proxy`, an address given with `--network`, and
`--volume` and `--ignorefile` for the build).

How the keys and configuration files reach each container, who can read them,
and what a release in containers still lacks (rotation among it) is in
[KEYS-AND-CONFIG.md](KEYS-AND-CONFIG.md). It is a design note and decides
nothing.

## Try it

```sh
make dev-deps                          # fills the module cache the build reads
python3 -I -B deploy/podman/demo.py    # the milestone demonstration, in containers
```

The demonstration builds the images, makes an appliance under `TMPDIR`, runs the
sixteen steps and both rejection cases, and removes its containers, networks and
directory. Exit status 0 passed, 1 failed, 2 could not run or could not clean up.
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
directories. It overwrites nothing. The recipient private keys are not kept, so
nothing packaged by this appliance can be decrypted. The certificates are valid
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
`control-sync` only fetches receipts: it leaves them in an inbox, and `status`
shows nothing of them until `control import` has verified them and taken them
into CONTROL's state. Run `import` after each `control-sync`; it has no network
and no signing key, and says what it took and what it refused.

## What each container is given

`appliance.py` is the one definition; `tests/` holds it to this table. Paths are
under `$ROOT`. All run with a read-only root file system, no capabilities, no
new privileges, no published port, and as one unprivileged user.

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
| `control-sync` | high | `config/control-sync` ro, `data/control-state` ro, `data/control-inbox` over `/state/receipts` |
| `gateway-high` | high | `config/gateway-high` ro, `data/high-side` |
| `gateway-low` | low | `config/gateway-low` ro, `data/low-side` |
| `drop-high` | high, fixed address | `config/drop-high` ro, `data/drop-high` |
| `drop-low` | low, fixed address | `config/drop-low` ro, `data/drop-low` |
| `promotion` | high | `config/promotion` ro, `data/drop-low/outbox` ro, `data/promotion` |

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
empties the inbox; nothing here removes anything from it) or from filling the
disk. An appliance made before this change has none of the new directories, and
`appliance.py` refuses to run until they are there:

```sh
mkdir -m 700 $ROOT/data/control-inbox $ROOT/data/control-state/issued \
    $ROOT/data/control-state/receipts
```

(Records that `sync` already wrote into `control-state/receipts` stay where they
are and are part of CONTROL's state.)

### Emptying CONTROL's inbox

`control import` reads at most 256 entries of the inbox in one run, in the order
of their names, which are the SHA-256 of what they hold and so say nothing of
age. It refuses the first entry past that, and every one after it, with
`INBOX_LIMIT` and exit status 3, and it takes nothing from them. A transfer whose
receipt is in one of those stays AWAITING_RECEIPT, and `status` does not say
why. `control-sync` leaves one entry in each run that brings a receipt the inbox
does not hold yet. Nothing in this appliance does anything about that: no unit,
command or step of the demonstration empties or counts the inbox. A person must
empty the inbox, before it holds 256 entries and best at 200 (`ls
$ROOT/data/control-inbox | wc -l`). The limit is `docs/ACCEPTANCE.md` section
9.4's and is not changed here.

Move the entries out. Do not delete them, and never the directory: it is the
mount point of the networked container.

```sh
# No control-sync is running (no unit starts it).
$A control --root $ROOT import         # take what can be taken first
mkdir -p -m 700 $HOME/stp-archive/control-inbox       # outside $ROOT/data and $ROOT/config
mv $ROOT/data/control-inbox/* $HOME/stp-archive/control-inbox/
$A run --root $ROOT control-sync
$A control --root $ROOT import
$A control --root $ROOT status
```

What `import` took stays taken: CONTROL's state does not need the entries. The
glob leaves names that start with a dot, which are unfinished writes of a
running `control-sync`. HIGH-DROP serves its whole history of receipts to every
`control-sync` run, and `sync` leaves in the inbox what the inbox does not hold,
so the first run after the move writes all of it again as one entry. `import`
finds what it already holds, and takes only the receipts that an earlier run had
refused with `INBOX_LIMIT`. Whether the appliance should do this itself, for example with a
command that moves entries that `import` took into CONTROL's state, is not
decided here (docs/requests/T-120.md section 8).

`high` and `low` are two podman `--internal` networks without name resolution.
A gateway and its spool share one mount because it moves packages by renaming.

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
  size of the inbox or empties it (see above: `import` stops reading at 256
  entries), and rolling the whole state back is not noticed.
- `clapet-sim` is the CDS here. This says nothing about a physical cross-domain
  device.

## Remove it

Stop the units, then `$A networks --root $ROOT remove`. The directory holds keys
and SOURCE's state, and is removed by hand.
