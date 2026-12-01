# Single-host appliance

Every service and `clapet-sim` as a container of its own, on one machine, with
rootless podman (docs/ARCHITECTURE.md, deployment A). It is for development,
with synthetic keys and synthetic data only. Choices made here that nobody has
decided yet are in [docs/requests/T-120.md](../../docs/requests/T-120.md).

Needs Linux, rootless podman 5, Python 3.11 or newer, and `make` for the Go
modules. The only image pulled is the toolchain's base, pinned by digest.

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
$A run --root $ROOT control-sync       # one run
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
$A control --root $ROOT status
```

SOURCE's `status` and CONTROL's `status` say what was submitted and what a valid
signed receipt shows. Only the latter shows that a transfer was collected.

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
| `control label` | none | `config/control` ro, `data/control-state`, `data/control-exchange` |
| `control status` | none | `config/control` ro, `data/control-state` |
| `control-sync` | high | `config/control-sync` ro, `data/control-state` |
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
- `clapet-sim` is the CDS here. This says nothing about a physical cross-domain
  device.

## Remove it

Stop the units, then `$A networks --root $ROOT remove`. The directory holds keys
and SOURCE's state, and is removed by hand.
